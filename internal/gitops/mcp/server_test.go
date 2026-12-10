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

package mcp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/audit"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/auth"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/forge"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

type staticVerifier struct {
	sa string
}

func (s staticVerifier) Verify(_ context.Context, tok, _ string) (string, error) {
	if tok == "valid-projected-token" {
		return s.sa, nil
	}
	return "", os.ErrPermission
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=admin",
		"GIT_AUTHOR_EMAIL=admin@example.com",
		"GIT_COMMITTER_NAME=admin",
		"GIT_COMMITTER_EMAIL=admin@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

const versionFileRel = "clusters/prod/controlplane/openstack-version.yaml"

func setupGitOpsRepo(t *testing.T) (bareDir, headSHA string) {
	t.Helper()
	root := t.TempDir()
	bareDir = filepath.Join(root, "rhoso-gitops.git")
	runTestGit(t, root, "init", "--bare", "-b", "main", bareDir)

	seed := filepath.Join(root, "seed")
	runTestGit(t, root, "clone", bareDir, seed)

	files := map[string]string{
		versionFileRel: `apiVersion: core.openstack.org/v1beta1
kind: OpenStackVersion
metadata:
  name: openstack-version
  namespace: openstack
spec:
  targetVersion: "0.0.1"
`,
		"clusters/prod/dataplane/nodesets/rack1.yaml": `apiVersion: dataplane.openstack.org/v1beta1
kind: OpenStackDataPlaneNodeSet
metadata:
  name: openstack-edpm-rack1
  namespace: openstack
spec: {}
`,
	}
	for rel, content := range files {
		full := filepath.Join(seed, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runTestGit(t, seed, "add", ".")
	runTestGit(t, seed, "commit", "-m", "seed gitops repo")
	runTestGit(t, seed, "push", "origin", "main")
	headSHA = strings.TrimSpace(runTestGit(t, seed, "rev-parse", "HEAD"))
	return bareDir, headSHA
}

// makeDiff clones the bare repo at baseSHA, applies a find/replace edit to rel,
// and returns the resulting unified diff (as an agent working locally would).
func makeDiff(t *testing.T, bareDir, baseSHA, rel, find, replace string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "edit")
	runTestGit(t, filepath.Dir(dir), "clone", bareDir, dir)
	runTestGit(t, dir, "checkout", baseSHA)
	full := filepath.Join(dir, filepath.FromSlash(rel))
	raw, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(raw), find, replace, 1)
	if updated == string(raw) {
		t.Fatalf("edit of %s was a no-op (find %q not present)", rel, find)
	}
	if err := os.WriteFile(full, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	return runTestGit(t, dir, "diff")
}

func callMCPTool(t *testing.T, handler http.Handler, token, toolName string, args map[string]any) (int, toolCallResult) {
	t.Helper()
	argsJSON, _ := json.Marshal(args)
	rpcReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": json.RawMessage(argsJSON),
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    ProtocolVersion,
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			},
		},
	}
	body, _ := json.Marshal(rpcReq)
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("MCP-Protocol-Version", ProtocolVersion)
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", toolName)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		return rec.Code, toolCallResult{}
	}
	var rpcResp struct {
		Result toolCallResult `json:"result"`
		Error  *jsonRPCError  `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
		t.Fatalf("failed decoding RPC response: %v\nbody: %s", err, rec.Body.String())
	}
	if rpcResp.Error != nil {
		t.Fatalf("unexpected RPC error: %+v", rpcResp.Error)
	}
	return rec.Code, rpcResp.Result
}

func humanMergeBranch(t *testing.T, bareDir, branch string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "human")
	runTestGit(t, filepath.Dir(dir), "clone", bareDir, dir)
	runTestGit(t, dir, "fetch", "origin", branch)
	runTestGit(t, dir, "merge", "--no-ff", "origin/"+branch, "-m", "Merge reviewed "+branch)
	runTestGit(t, dir, "push", "origin", "main")
}

func tarFileNames(t *testing.T, b64 string) []string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode base64 archive: %v", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		names = append(names, h.Name)
	}
	return names
}

func newTestServer(t *testing.T, bareDir string) (http.Handler, *bytes.Buffer) {
	t.Helper()
	ov := &policy.RepositoryOverlay{
		RepositoryPolicy: policy.RepositoryPolicy{
			Forge:            policy.ForgeStandalone,
			RepoURL:          bareDir,
			BaseBranch:       "main",
			BranchPrefix:     "ai-proposed/",
			MaxOpenProposals: 5,
			AuthorName:       "openstack-gitops-mcp",
			AuthorEmail:      "gitops-mcp@openstack.local",
		},
		ArgoApp:      "rhoso-prod-ctlplane",
		Description:  "Prod control plane version overlay.",
		AllowedPaths: []string{"clusters/prod/**"},
		EditProfile: &policy.PatchProfile{
			AllowedPaths:      []string{"clusters/prod/**"},
			AllowedGVKs:       []string{"core.openstack.org/v1beta1/OpenStackVersion"},
			AllowedFieldPaths: []string{"/spec/targetVersion"},
			MaxFiles:          4,
		},
	}
	pol := &policy.Policy{
		Repositories: map[string]*policy.RepositoryOverlay{"prod": ov},
		Auth: policy.AuthPolicy{
			TokenReviewAudience:    "gitops-mcp.assistant.openstack.org",
			AllowedServiceAccounts: []string{"system:serviceaccount:openstack:openstackassistant-upgrade"},
		},
		Limits: policy.LimitsPolicy{
			MaxDiffBytes:           8192,
			MaxRationaleChars:      2000,
			MaxArchiveBytes:        1 << 20,
			RequestsPerMinutePerSA: 100,
		},
	}
	if err := pol.Validate(); err != nil {
		t.Fatal(err)
	}

	gitClient, err := gittransport.NewClient(gittransport.Config{
		Policy:                         ov.RepositoryPolicy,
		AllowLocalFileProtocolForTests: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	overlays := map[string]*OverlayRuntime{
		"prod": {ID: "prod", Pol: ov, Git: gitClient, Forge: forge.NewStandaloneAdapter(ov.RepositoryPolicy, gitClient)},
	}

	var auditBuf bytes.Buffer
	auditLog := audit.NewLogger(&auditBuf)
	mcpSrv := NewServer(pol, overlays, auditLog)

	verifier := staticVerifier{sa: "system:serviceaccount:openstack:openstackassistant-upgrade"}
	limiter := auth.NewRateLimiter(100)
	mux := http.NewServeMux()
	mux.Handle("/mcp", auth.Middleware(verifier, pol.Auth, limiter, auditLog, mcpSrv))
	mux.Handle("/checkout/", auth.Middleware(verifier, pol.Auth, limiter, auditLog, http.HandlerFunc(mcpSrv.ServeCheckout)))
	return mux, &auditBuf
}

func TestListOverlaysCheckoutSubmitWorkflow(t *testing.T) {
	bareDir, headSHA := setupGitOpsRepo(t)
	handler, auditBuf := newTestServer(t, bareDir)
	const tok = "valid-projected-token"

	// 0. Unauthenticated request must fail with 401.
	if code, _ := callMCPTool(t, handler, "", ToolListOverlays, nil); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", code)
	}

	// 1. tools/list returns the 4 generic tools.
	listReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(modernBody("tools/list", "")))
	listReq.Header.Set("Authorization", "Bearer "+tok)
	for k, v := range modernHeaders("tools/list") {
		listReq.Header.Set(k, v)
	}
	listRec := httptest.NewRecorder()
	handler.ServeHTTP(listRec, listReq)
	for _, name := range []string{ToolListOverlays, ToolCheckout, ToolSubmitPatches, ToolProposalStatus} {
		if !strings.Contains(listRec.Body.String(), name) {
			t.Fatalf("tools/list missing %s: %s", name, listRec.Body.String())
		}
	}

	// 2. list_overlays exposes the overlay + its argoApp hint.
	_, listRes := callMCPTool(t, handler, tok, ToolListOverlays, nil)
	if listRes.IsError || !strings.Contains(listRes.Content[0].Text, "rhoso-prod-ctlplane") {
		t.Fatalf("list_overlays unexpected: %+v", listRes)
	}
	// ...and its description and write scope (editProfile).
	var listPayload struct {
		Overlays []struct {
			Description string `json:"description"`
			EditProfile struct {
				AllowedGVKs       []string `json:"allowedGVKs"`
				AllowedFieldPaths []string `json:"allowedFieldPaths"`
			} `json:"editProfile"`
		} `json:"overlays"`
	}
	if err := json.Unmarshal([]byte(listRes.Content[0].Text), &listPayload); err != nil || len(listPayload.Overlays) != 1 {
		t.Fatalf("decoding list_overlays: %v: %s", err, listRes.Content[0].Text)
	}
	if got := listPayload.Overlays[0]; got.Description != "Prod control plane version overlay." ||
		len(got.EditProfile.AllowedFieldPaths) != 1 || got.EditProfile.AllowedFieldPaths[0] != "/spec/targetVersion" ||
		len(got.EditProfile.AllowedGVKs) != 1 {
		t.Fatalf("list_overlays missing description/editProfile: %+v", got)
	}

	// 3. checkout at a bogus SHA is rejected per-overlay.
	_, badRes := callMCPTool(t, handler, tok, ToolCheckout, map[string]any{
		"overlays": []map[string]any{{"id": "prod", "deployedCommitSha": strings.Repeat("a", 40)}},
	})
	if !strings.Contains(badRes.Content[0].Text, "error") {
		t.Fatalf("expected checkout of unreachable SHA to error: %s", badRes.Content[0].Text)
	}

	// 4. checkout at the deployed SHA returns a snapshot archive with only allowedPaths.
	_, coRes := callMCPTool(t, handler, tok, ToolCheckout, map[string]any{
		"inline":   true,
		"overlays": []map[string]any{{"id": "prod", "deployedCommitSha": headSHA}},
	})
	if coRes.IsError {
		t.Fatalf("checkout failed: %s", coRes.Content[0].Text)
	}
	var coPayload struct {
		Overlays []struct {
			ID            string `json:"id"`
			Status        string `json:"status"`
			BaseCommitSHA string `json:"baseCommitSha"`
			ArchiveBase64 string `json:"archiveBase64"`
		} `json:"overlays"`
	}
	if err := json.Unmarshal([]byte(coRes.Content[0].Text), &coPayload); err != nil {
		t.Fatal(err)
	}
	if len(coPayload.Overlays) != 1 || coPayload.Overlays[0].Status != "ok" {
		t.Fatalf("unexpected checkout payload: %+v", coPayload)
	}
	names := tarFileNames(t, coPayload.Overlays[0].ArchiveBase64)
	foundVersion := false
	for _, n := range names {
		if strings.Contains(n, ".git/") {
			t.Fatalf("archive leaked git metadata: %s", n)
		}
		if n == versionFileRel {
			foundVersion = true
		}
	}
	if !foundVersion {
		t.Fatalf("archive missing %s; got %v", versionFileRel, names)
	}

	// 5. submit a valid patch (allowed /spec/targetVersion change).
	diff := makeDiff(t, bareDir, headSHA, versionFileRel, `targetVersion: "0.0.1"`, `targetVersion: "0.0.2"`)
	_, subRes := callMCPTool(t, handler, tok, ToolSubmitPatches, map[string]any{
		"proposals": []map[string]any{{
			"id":            "prod",
			"baseCommitSha": headSHA,
			"unifiedDiff":   diff,
			"rationale":     "Bump targetVersion to 0.0.2 after readiness checks.",
		}},
	})
	if subRes.IsError {
		t.Fatalf("submit failed: %s", subRes.Content[0].Text)
	}
	var subPayload struct {
		Proposed int `json:"proposed"`
		Results  []struct {
			ID       string            `json:"id"`
			Status   string            `json:"status"`
			Proposal forge.ProposalRef `json:"proposal"`
			Error    string            `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(subRes.Content[0].Text), &subPayload); err != nil {
		t.Fatal(err)
	}
	if subPayload.Proposed != 1 || subPayload.Results[0].Status != "proposed" {
		t.Fatalf("expected 1 proposed, got: %+v", subPayload)
	}
	branch := subPayload.Results[0].Proposal.Branch
	if !strings.HasPrefix(branch, "ai-proposed/patch-prod-") {
		t.Fatalf("unexpected branch: %q", branch)
	}

	// 6. proposal_status reports open, then merged after a human merge.
	_, stOpen := callMCPTool(t, handler, tok, ToolProposalStatus, map[string]any{"id": "prod", "proposalId": branch})
	if stOpen.IsError || !strings.Contains(stOpen.Content[0].Text, `"state": "open"`) {
		t.Fatalf("expected open status: %s", stOpen.Content[0].Text)
	}
	humanMergeBranch(t, bareDir, branch)
	_, stMerged := callMCPTool(t, handler, tok, ToolProposalStatus, map[string]any{"id": "prod", "proposalId": branch})
	if stMerged.IsError || !strings.Contains(stMerged.Content[0].Text, `"state": "merged"`) {
		t.Fatalf("expected merged status: %s", stMerged.Content[0].Text)
	}

	// Audit log must be structured and never leak the bearer token.
	if strings.Contains(auditBuf.String(), tok) {
		t.Fatal("audit log leaked bearer token")
	}
	if !strings.Contains(auditBuf.String(), `"tool":"gitops_submit_patches"`) {
		t.Fatalf("missing structured audit for submit:\n%s", auditBuf.String())
	}
}

func TestSubmitGateRejections(t *testing.T) {
	bareDir, headSHA := setupGitOpsRepo(t)
	handler, _ := newTestServer(t, bareDir)
	const tok = "valid-projected-token"

	// A change to a field outside editProfile.allowedFieldPaths must be rejected.
	badFieldDiff := makeDiff(t, bareDir, headSHA, versionFileRel, "name: openstack-version", "name: tampered-version")
	_, res := callMCPTool(t, handler, tok, ToolSubmitPatches, map[string]any{
		"proposals": []map[string]any{{
			"id":            "prod",
			"baseCommitSha": headSHA,
			"unifiedDiff":   badFieldDiff,
			"rationale":     "attempt to change metadata.name",
		}},
	})
	if res.Results0Status(t) != "error" {
		t.Fatalf("expected gate rejection for disallowed field: %s", res.Content[0].Text)
	}

	// A secret in the rationale must be rejected.
	okDiff := makeDiff(t, bareDir, headSHA, versionFileRel, `targetVersion: "0.0.1"`, `targetVersion: "0.0.2"`)
	_, secRes := callMCPTool(t, handler, tok, ToolSubmitPatches, map[string]any{
		"proposals": []map[string]any{{
			"id":            "prod",
			"baseCommitSha": headSHA,
			"unifiedDiff":   okDiff,
			"rationale":     "leak ghp_1234567890abcdef1234567890abcdef1234",
		}},
	})
	if secRes.Results0Status(t) != "error" {
		t.Fatalf("expected secret in rationale to be rejected: %s", secRes.Content[0].Text)
	}
}

// Results0Status is a tiny test helper decoding the first per-overlay result status.
func (r toolCallResult) Results0Status(t *testing.T) string {
	t.Helper()
	var p struct {
		Results []struct {
			Status string `json:"status"`
		} `json:"results"`
	}
	if len(r.Content) == 0 {
		return ""
	}
	_ = json.Unmarshal([]byte(r.Content[0].Text), &p)
	if len(p.Results) == 0 {
		return ""
	}
	return p.Results[0].Status
}

func TestCheckoutDownloadRoute(t *testing.T) {
	bareDir, headSHA := setupGitOpsRepo(t)
	handler, _ := newTestServer(t, bareDir)
	tok := "valid-projected-token"

	// Default checkout returns a downloadCommand and NO inline archive.
	_, res := callMCPTool(t, handler, tok, ToolCheckout, map[string]any{
		"overlays": []map[string]any{{"id": "prod", "deployedCommitSha": headSHA}},
	})
	if res.IsError || strings.Contains(res.Content[0].Text, "archiveBase64") {
		t.Fatalf("default checkout must not inline archive: %s", res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, "/checkout/prod.tgz?sha="+headSHA) {
		t.Fatalf("missing downloadPath: %s", res.Content[0].Text)
	}

	get := func(path, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := get("/checkout/prod.tgz?sha="+headSHA, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated download = %d, want 401", rec.Code)
	}
	if rec := get("/checkout/nope.tgz?sha="+headSHA, tok); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown overlay = %d, want 404", rec.Code)
	}
	if rec := get("/checkout/prod.tgz?sha=main", tok); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad sha = %d, want 400", rec.Code)
	}
	if rec := get("/checkout/prod.tgz?sha="+strings.Repeat("a", 40), tok); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unreachable sha = %d, want 422", rec.Code)
	}

	rec := get("/checkout/prod.tgz?sha="+headSHA, tok)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/gzip" {
		t.Fatalf("download = %d %q: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	names := tarFileNames(t, base64.StdEncoding.EncodeToString(rec.Body.Bytes()))
	found := false
	for _, n := range names {
		if strings.Contains(n, ".git/") {
			t.Fatalf("archive leaked git metadata: %s", n)
		}
		found = found || n == versionFileRel
	}
	if !found {
		t.Fatalf("archive missing %s; got %v", versionFileRel, names)
	}
}
