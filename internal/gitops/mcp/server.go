/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package mcp implements the Streamable HTTP Model Context Protocol (MCP)
// server and the generic, policy-enforcing multi-repo GitOps workflow tools:
// discover overlays, check out a read-only snapshot pinned to the actively
// deployed revision, and submit policy-gated patches as proposal PRs.
package mcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/audit"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/auth"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/forge"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/semantdiff"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

const (
	ServerName    = "openstack-gitops-mcp"
	ServerVersion = "0.3.0"

	// ProtocolVersion is the only MCP specification revision this server
	// speaks: stateless, with the protocol version and client capabilities
	// carried in every request's _meta. The handshake-based revisions
	// (initialize, 2025-11-25 and earlier) are deliberately not supported.
	ProtocolVersion = "2026-07-28"

	// Reserved _meta keys (MCP 2026-07-28).
	metaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	metaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo         = "io.modelcontextprotocol/serverInfo"

	// MCP-defined JSON-RPC error codes (MCP 2026-07-28).
	errCodeHeaderMismatch             = -32020
	errCodeUnsupportedProtocolVersion = -32022

	maxRequestBodyBytes = 1 << 20 // 1 MiB

	ToolListOverlays   = "gitops_list_overlays"
	ToolCheckout       = "gitops_checkout"
	ToolSubmitPatches  = "gitops_submit_patches"
	ToolProposalStatus = "gitops_proposal_status"
)

var nonBranchSlugChars = regexp.MustCompile(`[^a-z0-9-]+`)

// OverlayRuntime bundles one configured overlay with its wired Git transport
// and forge adapter.
type OverlayRuntime struct {
	ID    string
	Pol   *policy.RepositoryOverlay
	Git   *gittransport.Client
	Forge forge.ForgeAdapter
}

// Server serves authenticated Streamable HTTP MCP JSON-RPC requests.
type Server struct {
	Policy   *policy.Policy
	Overlays map[string]*OverlayRuntime
	AuditLog *audit.Logger
	Now      func() time.Time
}

// NewServer creates a wired MCP Server instance.
func NewServer(pol *policy.Policy, overlays map[string]*OverlayRuntime, auditLog *audit.Logger) *Server {
	return &Server{
		Policy:   pol,
		Overlays: overlays,
		AuditLog: auditLog,
		Now:      time.Now,
	}
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id,omitempty"`
	Result  any           `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// requestMeta is the subset of params used for protocol negotiation.
type requestMeta struct {
	ProtocolVersion string         `json:"protocolVersion"` // initialize (rejected)
	Name            string         `json:"name"`            // tools/call
	Meta            map[string]any `json:"_meta"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolCallResult struct {
	Content           []toolContent `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError,omitempty"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ServeHTTP handles Streamable HTTP MCP JSON-RPC calls on /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sa := auth.ServiceAccountFromContext(r.Context())
	corrID := auth.CorrelationIDFromContext(r.Context())
	if sa == "" {
		// Defense in depth: never serve without authenticated SA context.
		http.Error(w, "unauthorized: missing authenticated identity", http.StatusUnauthorized)
		return
	}

	// No GET stream and no protocol-level sessions (so nothing to DELETE).
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeRPCError(w, nil, -32700, "failed reading request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	var req jsonRPCRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeRPCError(w, nil, -32700, "invalid JSON-RPC payload", http.StatusBadRequest)
		return
	}
	if req.JSONRPC != "2.0" {
		writeRPCError(w, decodeID(req.ID), -32600, "jsonrpc must be '2.0'", http.StatusBadRequest)
		return
	}

	// JSON-RPC notifications have no id and expect 202 Accepted with empty body.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		if strings.HasPrefix(req.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}

	reqID := decodeID(req.ID)
	start := time.Now()

	var meta requestMeta
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &meta); err != nil {
			writeRPCError(w, reqID, -32602, "params must be an object", http.StatusBadRequest)
			return
		}
	}

	if req.Method == "initialize" {
		// Handshake-based (pre-2026-07-28) client: tell it what we speak.
		writeUnsupportedVersion(w, reqID, meta.ProtocolVersion)
		return
	}
	if !validateRequest(w, r, reqID, req.Method, &meta) {
		return
	}
	reply := func(result map[string]any) {
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{metaServerInfo: serverInfo()}
		writeRPCResult(w, reqID, result)
	}

	switch req.Method {
	case "server/discover":
		reply(map[string]any{
			"supportedVersions": []string{ProtocolVersion},
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			// ttlMs and cacheScope are required in a discover result;
			// clients (e.g. rmcp) reject a result that omits them. Do not
			// let clients or intermediaries cache it: it is answered
			// per authenticated caller.
			"ttlMs":      0,
			"cacheScope": "private",
		})
	case "tools/list":
		s.AuditLog.Log(audit.Event{
			CorrelationID: corrID,
			AssistantSA:   sa,
			Method:        "tools/list",
			Decision:      "allow",
			DurationMS:    time.Since(start).Milliseconds(),
		})
		reply(map[string]any{
			"tools": s.toolDefinitions(),
		})
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPCError(w, reqID, -32602, "invalid tools/call params", http.StatusOK)
			return
		}
		res, auditEv := s.dispatchTool(r.Context(), sa, corrID, params.Name, params.Arguments)
		auditEv.CorrelationID = corrID
		auditEv.AssistantSA = sa
		auditEv.Method = "tools/call"
		auditEv.Tool = params.Name
		auditEv.DurationMS = time.Since(start).Milliseconds()
		s.AuditLog.Log(auditEv)
		out := map[string]any{"content": res.Content}
		if res.StructuredContent != nil {
			out["structuredContent"] = res.StructuredContent
		}
		if res.IsError {
			out["isError"] = true
		}
		reply(out)
	default:
		// Unknown methods are 404 + -32601 so clients can tell us apart
		// from a legacy HTTP+SSE endpoint.
		writeRPCError(w, reqID, -32601, fmt.Sprintf("method %q not found", req.Method), http.StatusNotFound)
	}
}

func serverInfo() map[string]any {
	return map[string]any{"name": ServerName, "version": ServerVersion}
}

// validateRequest enforces the MCP 2026-07-28 per-request metadata and
// Streamable HTTP header/body consistency rules. Every request must carry
// them; there is no header-less or handshake-based fallback. It writes an
// error response and returns false if the request must be rejected.
func validateRequest(w http.ResponseWriter, r *http.Request, id any, method string, meta *requestMeta) bool {
	headerVer := r.Header.Get("MCP-Protocol-Version")
	metaVer, _ := meta.Meta[metaProtocolVersion].(string)

	if metaVer == "" {
		writeRPCError(w, id, -32602, "missing required _meta field "+metaProtocolVersion, http.StatusBadRequest)
		return false
	}
	if headerVer == "" {
		writeRPCError(w, id, errCodeHeaderMismatch, "Header mismatch: missing required MCP-Protocol-Version header", http.StatusBadRequest)
		return false
	}
	if headerVer != metaVer {
		writeRPCError(w, id, errCodeHeaderMismatch, fmt.Sprintf("Header mismatch: MCP-Protocol-Version header value %q does not match body value %q", headerVer, metaVer), http.StatusBadRequest)
		return false
	}
	if metaVer != ProtocolVersion {
		writeUnsupportedVersion(w, id, metaVer)
		return false
	}
	if _, has := meta.Meta[metaClientCapabilities].(map[string]any); !has {
		writeRPCError(w, id, -32602, "missing required _meta field "+metaClientCapabilities, http.StatusBadRequest)
		return false
	}
	if hm := r.Header.Get("Mcp-Method"); hm != method {
		writeRPCError(w, id, errCodeHeaderMismatch, fmt.Sprintf("Header mismatch: Mcp-Method header value %q does not match body value %q", hm, method), http.StatusBadRequest)
		return false
	}
	if method == "tools/call" {
		hn, err := decodeHeaderValue(r.Header.Get("Mcp-Name"))
		if err != nil || hn != meta.Name {
			writeRPCError(w, id, errCodeHeaderMismatch, fmt.Sprintf("Header mismatch: Mcp-Name header value %q does not match body value %q", r.Header.Get("Mcp-Name"), meta.Name), http.StatusBadRequest)
			return false
		}
	}
	return true
}

// decodeHeaderValue decodes the MCP "=?base64?...?=" header sentinel.
func decodeHeaderValue(v string) (string, error) {
	const prefix, suffix = "=?base64?", "?="
	if len(v) >= len(prefix)+len(suffix) && strings.HasPrefix(v, prefix) && strings.HasSuffix(v, suffix) {
		b, err := base64.StdEncoding.DecodeString(v[len(prefix) : len(v)-len(suffix)])
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return v, nil
}

func writeUnsupportedVersion(w http.ResponseWriter, id any, requested string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &jsonRPCError{
			Code:    errCodeUnsupportedProtocolVersion,
			Message: "Unsupported protocol version",
			Data: map[string]any{
				"supported": []string{ProtocolVersion},
				"requested": requested,
			},
		},
	})
}

func (s *Server) toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        ToolListOverlays,
			Description: "List the configured GitOps overlay repositories the agent may work with, including repoURL, baseBranch, an optional description of what each overlay is for, the paths it may read (allowedPaths), the write scope enforced on submission (editProfile: paths, GVKs, field paths, file limits), and (if known) the Argo CD Application name that deploys each overlay so the agent can query its actively-deployed revision.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
		},
		{
			Name:        ToolCheckout,
			Description: "Prepare a read-only source snapshot of each requested overlay, pinned to a caller-supplied actively-deployed commit SHA. By default the archive is NOT returned in the tool result (it would only land in your context, not on disk). Instead each overlay result contains a ready-to-run shell `downloadCommand` that streams the gzip tar through the local auth proxy straight into a local directory and initialises a git baseline; run it in your shell. The server validates the SHA is a real commit on the overlay's protected base branch and archives only the overlay's allowedPaths (never .git or governance files). Set inline=true only if you have no shell: the base64 tar.gz is then returned in the result.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"overlays"},
				"properties": map[string]any{
					"inline": map[string]any{"type": "boolean", "description": "Return archiveBase64 in the tool result instead of a downloadCommand. Default false."},
					"overlays": map[string]any{
						"type":     "array",
						"minItems": 1,
						"items": map[string]any{
							"type":                 "object",
							"additionalProperties": false,
							"required":             []string{"id", "deployedCommitSha"},
							"properties": map[string]any{
								"id":                map[string]any{"type": "string", "description": "Configured overlay id (from gitops_list_overlays)."},
								"deployedCommitSha": map[string]any{"type": "string", "description": "40-char lowercase hex SHA of the actively-deployed revision (e.g. Argo CD status.sync.revision)."},
							},
						},
					},
				},
			},
		},
		{
			Name:        ToolSubmitPatches,
			Description: "Submit locally drafted unified diffs (one per overlay) as signed proposal branches and PRs/MRs. Each diff is re-applied by the server on the pinned base SHA and validated against the overlay's editProfile (path/GVK/field/hygiene/size gates). Never merges or pushes to the protected base branch. Proposals are independent per overlay; results are reported per overlay.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"proposals"},
				"properties": map[string]any{
					"title": map[string]any{"type": "string", "description": "Optional shared title/summary applied to each PR/MR."},
					"proposals": map[string]any{
						"type":     "array",
						"minItems": 1,
						"items": map[string]any{
							"type":                 "object",
							"additionalProperties": false,
							"required":             []string{"id", "baseCommitSha", "unifiedDiff", "rationale"},
							"properties": map[string]any{
								"id":            map[string]any{"type": "string", "description": "Configured overlay id."},
								"baseCommitSha": map[string]any{"type": "string", "description": "The exact deployed commit SHA this diff was generated against (from gitops_checkout)."},
								"unifiedDiff":   map[string]any{"type": "string", "description": "Minimal unified diff generated against baseCommitSha."},
								"rationale":     map[string]any{"type": "string", "description": "Human-readable change summary for the PR description."},
							},
						},
					},
				},
			},
		},
		{
			Name:        ToolProposalStatus,
			Description: "Check review state, CI checks, approvals, and merged commit SHA for a proposal (PR/MR number or standalone proposal branch) on a given overlay.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"id", "proposalId"},
				"properties": map[string]any{
					"id":         map[string]any{"type": "string", "description": "Configured overlay id."},
					"proposalId": map[string]any{"type": "string", "description": "PR/MR number (GitHub/GitLab/Forgejo/Bitbucket/Gerrit) or proposal branch name (standalone)."},
				},
			},
		},
	}
}

func (s *Server) dispatchTool(ctx context.Context, sa, corrID, toolName string, rawArgs json.RawMessage) (toolCallResult, audit.Event) {
	switch toolName {
	case ToolListOverlays:
		return s.handleListOverlays()
	case ToolCheckout:
		return s.handleCheckout(ctx, rawArgs)
	case ToolSubmitPatches:
		return s.handleSubmitPatches(ctx, sa, corrID, rawArgs)
	case ToolProposalStatus:
		return s.handleProposalStatus(ctx, rawArgs)
	default:
		return errorToolResult(fmt.Errorf("unknown tool %q", toolName)), audit.Event{
			Decision: "deny",
			Reason:   "unknown tool",
		}
	}
}

func (s *Server) sortedOverlayIDs() []string {
	ids := make([]string, 0, len(s.Overlays))
	for id := range s.Overlays {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (s *Server) handleListOverlays() (toolCallResult, audit.Event) {
	overlays := make([]map[string]any, 0, len(s.Overlays))
	for _, id := range s.sortedOverlayIDs() {
		rt := s.Overlays[id]
		overlays = append(overlays, map[string]any{
			"id":               rt.ID,
			"forge":            rt.Pol.Forge,
			"repoURL":          rt.Pol.RepoURL,
			"baseBranch":       rt.Pol.BaseBranch,
			"branchPrefix":     rt.Pol.BranchPrefix,
			"allowedPaths":     rt.Pol.AllowedPaths,
			"argoApp":          rt.Pol.ArgoApp,
			"maxOpenProposals": rt.Pol.MaxOpenProposals,
			"description":      rt.Pol.Description,
			"editProfile":      editProfileSummary(rt.Pol.EditProfile),
		})
	}
	return okToolResult(map[string]any{
		"overlays":        overlays,
		"maxArchiveBytes": s.Policy.Limits.MaxArchiveBytes,
		"maxDiffBytes":    s.Policy.Limits.MaxDiffBytes,
		"workflow": []string{
			"1. For each overlay, query its Argo CD Application (argoApp) for status.sync.revision.",
			"2. Call gitops_checkout with {id, deployedCommitSha} per overlay, then run each returned downloadCommand in your shell; it downloads, extracts and creates a local git baseline in ./<id>.",
			"3. Edit files locally, staying within the overlay's editProfile (paths, GVKs, field paths), and 'git diff' to produce a minimal unified diff per overlay. Read any AGENTS.md in the snapshot first.",
			"4. Call gitops_submit_patches with {id, baseCommitSha, unifiedDiff, rationale} per overlay.",
		},
	}), audit.Event{Decision: "allow"}
}

// editProfileSummary exposes the write scope (Semantic Diff Gate) so the agent
// can plan edits that will pass instead of discovering limits by rejection.
func editProfileSummary(p *policy.PatchProfile) map[string]any {
	if p == nil {
		return nil
	}
	return map[string]any{
		"allowedPaths":      p.AllowedPaths,
		"allowedGVKs":       p.AllowedGVKs,
		"allowedFieldPaths": p.AllowedFieldPaths,
		"deniedFieldPaths":  p.DeniedFieldPaths,
		"allowFileCreation": p.AllowFileCreation,
		"allowFileDeletion": p.AllowFileDeletion,
		"maxFiles":          p.MaxFiles,
	}
}

func (s *Server) handleCheckout(ctx context.Context, rawArgs json.RawMessage) (toolCallResult, audit.Event) {
	var args struct {
		Inline   bool `json:"inline"`
		Overlays []struct {
			ID                string `json:"id"`
			DeployedCommitSHA string `json:"deployedCommitSha"`
		} `json:"overlays"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return errorToolResult(err), audit.Event{Decision: "deny", Reason: err.Error()}
	}
	if len(args.Overlays) == 0 {
		err := fmt.Errorf("overlays must list at least one overlay")
		return errorToolResult(err), audit.Event{Decision: "deny", Reason: err.Error()}
	}

	results := make([]map[string]any, 0, len(args.Overlays))
	okCount := 0
	for _, req := range args.Overlays {
		rt, ok := s.Overlays[req.ID]
		if !ok {
			results = append(results, map[string]any{"id": req.ID, "status": "error", "error": fmt.Sprintf("unknown overlay %q", req.ID)})
			continue
		}
		if !args.Inline {
			if !validator.IsValidCommitSHA(req.DeployedCommitSHA) {
				results = append(results, map[string]any{"id": req.ID, "status": "error", "error": fmt.Sprintf("commit SHA %q is not a valid 40-char lowercase hex SHA", req.DeployedCommitSHA)})
				continue
			}
			okCount++
			path := checkoutDownloadPath(req.ID, req.DeployedCommitSHA)
			results = append(results, map[string]any{
				"id":              req.ID,
				"status":          "ok",
				"baseCommitSha":   req.DeployedCommitSHA,
				"archiveFormat":   "tar.gz",
				"downloadPath":    path,
				"suggestedDir":    req.ID,
				"downloadCommand": checkoutDownloadCommand(req.ID, req.DeployedCommitSHA, path),
				"note":            "Run downloadCommand in your shell. The SHA is verified against the protected base branch at download time; on failure curl prints the server's error.",
			})
			continue
		}
		archive, files, err := rt.Git.ArchiveAtSHA(ctx, req.DeployedCommitSHA, rt.Pol.AllowedPaths, s.Policy.Limits.MaxArchiveBytes)
		if err != nil {
			results = append(results, map[string]any{"id": req.ID, "status": "error", "error": err.Error()})
			continue
		}
		okCount++
		results = append(results, map[string]any{
			"id":            req.ID,
			"status":        "ok",
			"baseCommitSha": req.DeployedCommitSHA,
			"archiveFormat": "tar.gz;base64",
			"archiveBase64": base64.StdEncoding.EncodeToString(archive),
			"archiveBytes":  len(archive),
			"files":         files,
			"suggestedDir":  req.ID,
		})
	}

	decision := "allow"
	if okCount == 0 {
		decision = "error"
	}
	return okToolResult(map[string]any{"overlays": results}), audit.Event{
		Decision: decision,
		Reason:   fmt.Sprintf("checked out %d/%d overlays", okCount, len(args.Overlays)),
	}
}

// checkoutDownloadPath is the authenticated HTTP path serving an overlay archive.
func checkoutDownloadPath(id, sha string) string {
	return "/checkout/" + url.PathEscape(id) + ".tgz?sha=" + sha
}

// checkoutDownloadCommand builds a shell one-liner that streams the archive via
// the loopback mcp-auth-proxy (which injects the SA token) into ./<id> and
// creates a local git baseline. Overlay ids are policy-controlled; they are
// single-quoted defensively.
func checkoutDownloadCommand(id, sha, path string) string {
	q := "'" + strings.ReplaceAll(id, "'", `'\''`) + "'"
	return fmt.Sprintf(
		"mkdir -p %[1]s && curl -sS --fail-with-body \"${MCP_PROXY_URL:-http://127.0.0.1:9100}%[2]s\" | tar -xzf - -C %[1]s && git -C %[1]s init -q && git -C %[1]s add -A && git -C %[1]s -c user.name=baseline -c user.email=baseline@localhost commit -q -m 'baseline %[3]s'",
		q, path, sha)
}

// ServeCheckout streams a gzip tar of an overlay's allowedPaths at a pinned SHA:
//
//	GET /checkout/{overlayId}.tgz?sha=<40-hex>
//
// It must be wrapped by auth.Middleware. It exists so shell-capable agents can
// pipe the archive straight to disk via the auth proxy instead of copying it
// through the model context.
func (s *Server) ServeCheckout(w http.ResponseWriter, r *http.Request) {
	sa := auth.ServiceAccountFromContext(r.Context())
	corrID := auth.CorrelationIDFromContext(r.Context())
	if sa == "" {
		http.Error(w, "unauthorized: missing authenticated identity", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	start := time.Now()
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/checkout/"), ".tgz")
	sha := r.URL.Query().Get("sha")

	logEv := func(decision, reason string) {
		s.AuditLog.Log(audit.Event{
			CorrelationID: corrID,
			AssistantSA:   sa,
			Method:        "GET /checkout",
			Tool:          ToolCheckout,
			Decision:      decision,
			Reason:        reason,
			DurationMS:    time.Since(start).Milliseconds(),
		})
	}

	rt, ok := s.Overlays[id]
	if !ok || !strings.HasSuffix(r.URL.Path, ".tgz") {
		logEv("deny", fmt.Sprintf("unknown overlay %q", id))
		http.Error(w, fmt.Sprintf("unknown overlay %q", id), http.StatusNotFound)
		return
	}
	if !validator.IsValidCommitSHA(sha) {
		logEv("deny", "invalid sha")
		http.Error(w, "sha query parameter must be a 40-char lowercase hex commit SHA", http.StatusBadRequest)
		return
	}
	archive, _, err := rt.Git.ArchiveAtSHA(r.Context(), sha, rt.Pol.AllowedPaths, s.Policy.Limits.MaxArchiveBytes)
	if err != nil {
		logEv("deny", err.Error())
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	logEv("allow", fmt.Sprintf("streamed %s@%s (%d bytes)", id, sha, len(archive)))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	w.Header().Set("X-Base-Commit-Sha", sha)
	_, _ = w.Write(archive)
}

func (s *Server) handleSubmitPatches(ctx context.Context, sa, corrID string, rawArgs json.RawMessage) (toolCallResult, audit.Event) {
	var args struct {
		Title     string `json:"title"`
		Proposals []struct {
			ID            string `json:"id"`
			BaseCommitSHA string `json:"baseCommitSha"`
			UnifiedDiff   string `json:"unifiedDiff"`
			Rationale     string `json:"rationale"`
		} `json:"proposals"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return errorToolResult(err), audit.Event{Decision: "deny", Reason: err.Error()}
	}
	if len(args.Proposals) == 0 {
		err := fmt.Errorf("proposals must list at least one patch")
		return errorToolResult(err), audit.Event{Decision: "deny", Reason: err.Error()}
	}

	results := make([]map[string]any, 0, len(args.Proposals))
	okCount := 0
	for _, p := range args.Proposals {
		res, ev := s.submitOne(ctx, sa, corrID, p.ID, p.BaseCommitSHA, p.UnifiedDiff, p.Rationale, args.Title)
		ev.CorrelationID = corrID
		ev.AssistantSA = sa
		ev.Method = "tools/call"
		ev.Tool = ToolSubmitPatches
		s.AuditLog.Log(ev)
		if ev.Decision == "allow" {
			okCount++
		}
		results = append(results, res)
	}

	decision := "allow"
	if okCount == 0 {
		decision = "deny"
	} else if okCount < len(args.Proposals) {
		decision = "partial"
	}
	return okToolResult(map[string]any{
			"results":        results,
			"proposed":       okCount,
			"total":          len(args.Proposals),
			"nextHumanSteps": "Review each PR/MR diff and CI, then merge into the overlay's protected base branch and sync Argo CD.",
		}), audit.Event{
			Decision: decision,
			Reason:   fmt.Sprintf("proposed %d/%d overlays", okCount, len(args.Proposals)),
		}
}

// submitOne validates and proposes a single overlay patch. It returns a result
// map for the tool response plus a per-overlay audit event.
func (s *Server) submitOne(ctx context.Context, sa, corrID, id, baseCommitSHA, unifiedDiff, rationale, sharedTitle string) (map[string]any, audit.Event) {
	ev := audit.Event{Environment: id, CommitSHA: baseCommitSHA}

	rt, ok := s.Overlays[id]
	if !ok {
		ev.Decision, ev.Reason = "deny", "unknown overlay"
		return map[string]any{"id": id, "status": "error", "error": fmt.Sprintf("unknown overlay %q", id)}, ev
	}
	if err := s.validateRationale(rationale); err != nil {
		ev.Decision, ev.Reason = "deny", err.Error()
		return map[string]any{"id": id, "status": "error", "error": err.Error()}, ev
	}
	if err := s.enforceOpenProposalQuota(ctx, rt); err != nil {
		ev.Decision, ev.Reason = "deny", err.Error()
		return map[string]any{"id": id, "status": "error", "error": err.Error()}, ev
	}

	branch := buildProposalBranch(rt.Pol.BranchPrefix, "patch", id)
	title := sharedTitle
	if strings.TrimSpace(title) == "" {
		title = fmt.Sprintf("chore(%s): policy-gated GitOps patch", id)
	}
	body := fmt.Sprintf(
		"## GitOps Patch Proposal\n\n- **Overlay:** `%s`\n- **Base Commit SHA:** `%s`\n- **Assistant SA:** `%s`\n- **Correlation ID:** `%s`\n\n### Rationale\n%s\n",
		id, baseCommitSHA, sa, corrID, rationale,
	)

	commitMsg := gittransport.FormatCommitMessage(
		title,
		rationale,
		gittransport.ProvenanceTrailers{
			ProposedByAssistant: assistantNameFromSA(sa),
			AssistantSA:         sa,
			WorkflowTool:        ToolSubmitPatches,
			CorrelationID:       corrID,
			GerritChangeID:      gerritChangeID(rt.Pol.Forge),
		},
	)

	var changes []semantdiff.FieldChange
	pushRes, err := rt.Git.ProposeChangeAtSHA(ctx, baseCommitSHA, branch, commitMsg, func(ws *gittransport.Workspace) ([]string, error) {
		touchedFiles, err := semantdiff.CheckPatchHygiene(unifiedDiff, baseCommitSHA, ws.BaseCommitSHA, s.Policy.Limits.MaxDiffBytes, rt.Pol.EditProfile)
		if err != nil {
			return nil, err
		}
		changes, err = semantdiff.ApplyAndEvaluate(ctx, ws.Dir, unifiedDiff, touchedFiles, rt.Pol.EditProfile)
		if err != nil {
			return nil, err
		}
		return touchedFiles, nil
	}, nil)
	if err != nil {
		ev.Decision, ev.Reason = "deny", err.Error()
		return map[string]any{"id": id, "status": "error", "error": err.Error()}, ev
	}

	propRef, err := rt.Forge.CreateOrUpdateProposal(ctx, forge.ProposalRequest{
		Branch:     pushRes.Branch,
		BaseBranch: rt.Pol.BaseBranch,
		Title:      title,
		Body:       body,
		CommitSHA:  pushRes.CommitSHA,
	})
	if err != nil {
		ev.Decision, ev.Reason, ev.Branch, ev.CommitSHA = "error", err.Error(), pushRes.Branch, pushRes.CommitSHA
		return map[string]any{"id": id, "status": "error", "error": err.Error(), "branch": pushRes.Branch, "commitSha": pushRes.CommitSHA}, ev
	}

	ev.Decision, ev.Branch, ev.CommitSHA, ev.ProposalRef = "allow", pushRes.Branch, pushRes.CommitSHA, propRef.ID
	return map[string]any{
		"id":            id,
		"status":        "proposed",
		"proposal":      propRef,
		"baseCommitSha": pushRes.BaseCommitSHA,
		"commitSha":     pushRes.CommitSHA,
		"signed":        pushRes.Signed,
		"fieldChanges":  changes,
		"diff":          pushRes.Diff,
	}, ev
}

func (s *Server) handleProposalStatus(ctx context.Context, rawArgs json.RawMessage) (toolCallResult, audit.Event) {
	var args struct {
		ID         string `json:"id"`
		ProposalID string `json:"proposalId"`
	}
	if err := decodeStrictJSON(rawArgs, &args); err != nil {
		return errorToolResult(err), audit.Event{Decision: "deny", Reason: err.Error()}
	}
	rt, ok := s.Overlays[args.ID]
	if !ok {
		err := fmt.Errorf("unknown overlay %q", args.ID)
		return errorToolResult(err), audit.Event{Environment: args.ID, Decision: "deny", Reason: err.Error()}
	}
	if strings.TrimSpace(args.ProposalID) == "" {
		err := fmt.Errorf("proposalId is required")
		return errorToolResult(err), audit.Event{Environment: args.ID, Decision: "deny", Reason: err.Error()}
	}
	st, err := rt.Forge.GetProposalStatus(ctx, args.ProposalID)
	if err != nil {
		return errorToolResult(err), audit.Event{Environment: args.ID, ProposalRef: args.ProposalID, Decision: "error", Reason: err.Error()}
	}
	return okToolResult(st), audit.Event{
		Environment: args.ID,
		ProposalRef: st.ProposalID,
		Branch:      st.Branch,
		CommitSHA:   st.MergeCommitSHA,
		Decision:    "allow",
	}
}

func gerritChangeID(forgeName string) string {
	if forgeName != policy.ForgeGerrit {
		return ""
	}
	var b [20]byte
	_, _ = rand.Read(b[:])
	return "I" + hex.EncodeToString(b[:])
}

func (s *Server) validateRationale(text string) error {
	if strings.TrimSpace(text) == "" {
		return fmt.Errorf("rationale is required")
	}
	if len(text) > s.Policy.Limits.MaxRationaleChars {
		return fmt.Errorf("text length (%d) exceeds policy limit (%d chars)", len(text), s.Policy.Limits.MaxRationaleChars)
	}
	if err := validator.CheckSafeText("rationale", text); err != nil {
		return err
	}
	return validator.ScanSecrets("rationale", text)
}

func (s *Server) enforceOpenProposalQuota(ctx context.Context, rt *OverlayRuntime) error {
	open, err := rt.Forge.ListOpenProposals(ctx, rt.Pol.BranchPrefix)
	if err != nil {
		return fmt.Errorf("checking open proposals quota: %w", err)
	}
	if len(open) >= rt.Pol.MaxOpenProposals {
		return fmt.Errorf("open proposal quota reached (%d/%d open under %q); merge or close existing proposals first",
			len(open), rt.Pol.MaxOpenProposals, rt.Pol.BranchPrefix)
	}
	return nil
}

func buildProposalBranch(prefix, kind, detail string) string {
	slug := func(v string) string {
		v = strings.ToLower(v)
		v = nonBranchSlugChars.ReplaceAllString(v, "-")
		v = strings.Trim(v, "-")
		if len(v) > 40 {
			v = strings.TrimRight(v[:40], "-")
		}
		return v
	}
	var suffix [3]byte
	_, _ = rand.Read(suffix[:])
	return fmt.Sprintf("%s%s-%s-%s", prefix, slug(kind), slug(detail), hex.EncodeToString(suffix[:]))
}

func assistantNameFromSA(sa string) string {
	// system:serviceaccount:<namespace>:<name> -> <namespace>/<name>
	parts := strings.Split(sa, ":")
	if len(parts) == 4 && parts[0] == "system" && parts[1] == "serviceaccount" {
		return parts[2] + "/" + parts[3]
	}
	return sa
}

func decodeStrictJSON(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid tool arguments: %w", err)
	}
	return nil
}

func okToolResult(payload any) toolCallResult {
	b, _ := json.MarshalIndent(payload, "", "  ")
	return toolCallResult{
		Content:           []toolContent{{Type: "text", Text: string(b)}},
		StructuredContent: payload,
	}
}

func errorToolResult(err error) toolCallResult {
	return toolCallResult{
		Content: []toolContent{{Type: "text", Text: err.Error()}},
		IsError: true,
	}
}

func decodeID(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var id any
	if err := json.Unmarshal(raw, &id); err != nil {
		return string(raw)
	}
	return id
}

func writeRPCResult(w http.ResponseWriter, id any, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeRPCError(w http.ResponseWriter, id any, code int, msg string, httpStatus int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &jsonRPCError{Code: code, Message: msg},
	})
}
