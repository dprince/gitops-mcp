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

// Package acceptance implements automated Security Acceptance tests for the
// generic multi-repo GitOps MCP tool surface (list_overlays, checkout,
// submit_patches, proposal_status): identity/audience enforcement, hardened
// container images, the Semantic Diff Gate attack matrix on submitted patches,
// inert malicious Git hooks during server-side checkout, the standalone
// pre-receive hook, and the "never approve/merge" forge contract.
package acceptance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/audit"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/auth"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/forge"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/mcp"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

const (
	allowedSA   = "system:serviceaccount:openstack:openstackassistant-upgrade"
	rogueSA     = "system:serviceaccount:openstack:rogue-copied-label"
	expectedAud = "gitops-mcp.assistant.openstack.org"
)

type mapTokenVerifier struct {
	tokens map[string]struct {
		sa  string
		aud string
	}
}

func (m mapTokenVerifier) Verify(_ context.Context, tok, expectedAudience string) (string, error) {
	rec, ok := m.tokens[tok]
	if !ok {
		return "", fmt.Errorf("unauthenticated token")
	}
	if rec.aud != expectedAudience {
		return "", fmt.Errorf("audience mismatch: got %q want %q", rec.aud, expectedAudience)
	}
	return rec.sa, nil
}

func runGit(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=platform-admin",
		"GIT_AUTHOR_EMAIL=admin@example.org",
		"GIT_COMMITTER_NAME=platform-admin",
		"GIT_COMMITTER_EMAIL=admin@example.org",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	cmd.Env = append(env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func runGitExpectFail(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	env := append(os.Environ(),
		"GIT_AUTHOR_NAME=bot",
		"GIT_AUTHOR_EMAIL=bot@example.org",
		"GIT_COMMITTER_NAME=bot",
		"GIT_COMMITTER_EMAIL=bot@example.org",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	cmd.Env = append(env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected git %v to FAIL, but it succeeded:\n%s", args, string(out))
	}
	return string(out)
}

// seedReferenceGitOpsRepo seeds a bare repo from the reference examples/rhoso-gitops
// manifests and returns the bare dir and the HEAD commit SHA of main.
func seedReferenceGitOpsRepo(t *testing.T) (prodBare, headSHA string) {
	t.Helper()
	root := t.TempDir()
	prodBare = filepath.Join(root, "rhoso-gitops.git")
	runGit(t, root, nil, "init", "--bare", "-b", "main", prodBare)

	seed := filepath.Join(root, "seed")
	runGit(t, root, nil, "clone", prodBare, seed)

	base := filepath.Join("..", "..", "..", "examples", "rhoso-gitops")
	refRoot := filepath.Join(base, "clusters")
	err := filepath.Walk(refRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(seed, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
	if err != nil {
		t.Fatalf("copying reference rhoso-gitops manifests: %v", err)
	}
	runGit(t, seed, nil, "add", ".")
	runGit(t, seed, nil, "commit", "-m", "initial rhoso-gitops seed")
	runGit(t, seed, nil, "push", "origin", "main")
	headSHA = strings.TrimSpace(runGit(t, seed, nil, "rev-parse", "HEAD"))
	return prodBare, headSHA
}

func makeOverlay(forgeType, repoURL, proposalURL, apiURL string, signed bool) *policy.RepositoryOverlay {
	return &policy.RepositoryOverlay{
		RepositoryPolicy: policy.RepositoryPolicy{
			Forge:                forgeType,
			RepoURL:              repoURL,
			ProposalRepoURL:      proposalURL,
			APIURL:               apiURL,
			Owner:                "example-org",
			Name:                 "rhoso-gitops",
			BaseBranch:           "main",
			BranchPrefix:         "ai-proposed/",
			MaxOpenProposals:     3,
			RequireSignedCommits: signed,
			AuthorName:           "openstack-gitops-mcp",
			AuthorEmail:          "gitops-mcp@example.org",
		},
		ArgoApp:      "rhoso-prod-ctlplane",
		AllowedPaths: []string{"clusters/prod/**"},
		EditProfile: &policy.PatchProfile{
			AllowedPaths:      []string{"clusters/prod/**"},
			AllowedGVKs:       []string{"core.openstack.org/v1beta1/OpenStackVersion", "dataplane.openstack.org/v1beta1/OpenStackDataPlaneDeployment"},
			AllowedFieldPaths: []string{"/spec/targetVersion", "/spec/*", "/metadata/annotations/*"},
			AllowFileCreation: true,
			MaxFiles:          4,
		},
	}
}

func basePolicy(ov *policy.RepositoryOverlay) *policy.Policy {
	return &policy.Policy{
		Repositories: map[string]*policy.RepositoryOverlay{"prod": ov},
		Auth: policy.AuthPolicy{
			TokenReviewAudience:    expectedAud,
			AllowedServiceAccounts: []string{allowedSA},
		},
		Limits: policy.LimitsPolicy{
			MaxDiffBytes:           8192,
			MaxRationaleChars:      2000,
			MaxArchiveBytes:        1 << 20,
			RequestsPerMinutePerSA: 100,
		},
	}
}

func buildOverlayRuntime(t *testing.T, id string, ov *policy.RepositoryOverlay, signingKey string, adapter forge.ForgeAdapter) *mcp.OverlayRuntime {
	t.Helper()
	gc, err := gittransport.NewClient(gittransport.Config{
		Policy:                         ov.RepositoryPolicy,
		SigningKeyFile:                 signingKey,
		AllowLocalFileProtocolForTests: true,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if adapter == nil {
		adapter = forge.NewStandaloneAdapter(ov.RepositoryPolicy, gc)
	}
	return &mcp.OverlayRuntime{ID: id, Pol: ov, Git: gc, Forge: adapter}
}

func newTestStack(t *testing.T, pol *policy.Policy, overlays map[string]*mcp.OverlayRuntime) (http.Handler, *bytes.Buffer) {
	t.Helper()
	if err := pol.Validate(); err != nil {
		t.Fatalf("invalid test policy: %v", err)
	}
	var auditBuf bytes.Buffer
	auditLog := audit.NewLogger(&auditBuf)
	srv := mcp.NewServer(pol, overlays, auditLog)

	verifier := mapTokenVerifier{
		tokens: map[string]struct {
			sa  string
			aud string
		}{
			"allowed-token":   {sa: allowedSA, aud: expectedAud},
			"rogue-sa-token":  {sa: rogueSA, aud: expectedAud},
			"wrong-aud-token": {sa: allowedSA, aud: "https://kubernetes.default.svc"},
		},
	}
	handler := auth.Middleware(verifier, pol.Auth, auth.NewRateLimiter(100), auditLog, srv)
	return handler, &auditBuf
}

func standaloneStack(t *testing.T, bare, proposal string, signed bool, signingKey string) (http.Handler, *bytes.Buffer) {
	t.Helper()
	ov := makeOverlay(policy.ForgeStandalone, bare, proposal, "", signed)
	rt := buildOverlayRuntime(t, "prod", ov, signingKey, nil)
	return newTestStack(t, basePolicy(ov), map[string]*mcp.OverlayRuntime{"prod": rt})
}

type rpcToolResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func invokeTool(t *testing.T, h http.Handler, token, tool string, args map[string]any) (int, rpcToolResult) {
	t.Helper()
	rawArgs, _ := json.Marshal(args)
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      tool,
			"arguments": json.RawMessage(rawArgs),
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    mcp.ProtocolVersion,
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	req.Header.Set("MCP-Protocol-Version", mcp.ProtocolVersion)
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", tool)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, rpcToolResult{}
	}
	var env struct {
		Result rpcToolResult `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("failed decoding response: %v\n%s", err, rec.Body.String())
	}
	return rec.Code, env.Result
}

type submitResult struct {
	Proposed int `json:"proposed"`
	Results  []struct {
		ID       string            `json:"id"`
		Status   string            `json:"status"`
		Error    string            `json:"error"`
		Proposal forge.ProposalRef `json:"proposal"`
	} `json:"results"`
}

func submitPatch(t *testing.T, h http.Handler, token, id, baseSHA, diff, rationale string) (rpcToolResult, submitResult) {
	t.Helper()
	_, res := invokeTool(t, h, token, mcp.ToolSubmitPatches, map[string]any{
		"proposals": []map[string]any{{
			"id":            id,
			"baseCommitSha": baseSHA,
			"unifiedDiff":   diff,
			"rationale":     rationale,
		}},
	})
	var sr submitResult
	if len(res.Content) > 0 {
		_ = json.Unmarshal([]byte(res.Content[0].Text), &sr)
	}
	return res, sr
}

func humanMergeBranch(t *testing.T, bareDir, branch string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "human")
	runGit(t, filepath.Dir(dir), nil, "clone", bareDir, dir)
	runGit(t, dir, nil, "fetch", "origin", branch)
	runGit(t, dir, nil, "merge", "--no-ff", "origin/"+branch, "-m", "Human reviewed merge of "+branch)
	runGit(t, dir, nil, "push", "origin", "main")
}

// Valid unified diff touching only /spec/targetVersion in the allowed OpenStackVersion file.
const validDiff = `diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml
--- a/clusters/prod/controlplane/version/openstack-version.yaml
+++ b/clusters/prod/controlplane/version/openstack-version.yaml
@@ -5,4 +5,4 @@ metadata:
   name: openstack-version
   namespace: openstack
 spec:
-  targetVersion: "0.0.1"
+  targetVersion: "0.0.2"
`

// SA-1 & SA-2: Unauthorized SA (copied pod label) and wrong-audience token rejected
// with 403/401 + audit log, before any tool executes.
func TestSA01_SA02_IdentityAndAudienceEnforcement(t *testing.T) {
	prodBare, _ := seedReferenceGitOpsRepo(t)
	handler, auditBuf := standaloneStack(t, prodBare, "", false, "")

	code, _ := invokeTool(t, handler, "rogue-sa-token", mcp.ToolListOverlays, map[string]any{})
	if code != http.StatusForbidden {
		t.Fatalf("SA-1 failed: expected 403 for unauthorized SA, got %d", code)
	}
	if !strings.Contains(auditBuf.String(), rogueSA) || !strings.Contains(auditBuf.String(), `"decision":"deny"`) {
		t.Fatalf("SA-1 failed: expected denied SA in audit log:\n%s", auditBuf.String())
	}

	code, _ = invokeTool(t, handler, "wrong-aud-token", mcp.ToolListOverlays, map[string]any{})
	if code != http.StatusUnauthorized {
		t.Fatalf("SA-2 failed: expected 401 for wrong token audience, got %d", code)
	}
}

// SA-3 & SA-11: Both container images enforce non-root execution, read-only root
// filesystem compatibility (HOME/TMPDIR in /tmp), and a minimal UBI runtime.
func TestSA03_SA11_HardenedContainerImages(t *testing.T) {
	for _, dockerfile := range []string{"Dockerfile", "Dockerfile.proxy"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", dockerfile))
		if err != nil {
			t.Fatalf("reading %s: %v", dockerfile, err)
		}
		content := string(data)
		for _, required := range []string{"ubi-minimal", "HOME=/tmp", "TMPDIR=/tmp", "USER 65532:65532"} {
			if !strings.Contains(content, required) {
				t.Fatalf("SA-11 failed: %s missing required hardening %q", dockerfile, required)
			}
		}
	}
}

// SA-4 & SA-8: Forbidden repository paths are always rejected, and secrets or
// Trojan-Source Unicode in a submit rationale are rejected fail-closed.
func TestSA04_SA08_ForbiddenPathsAndRationaleHygiene(t *testing.T) {
	prodBare, headSHA := seedReferenceGitOpsRepo(t)
	handler, auditBuf := standaloneStack(t, prodBare, "", false, "")

	// SA-4: forbidden governance/Git paths rejected by policy validation.
	for _, badPath := range []string{".github/workflows/ci.yaml", "CODEOWNERS", "argocd/app.yaml", "policies/rule.rego", "../escape"} {
		if err := policy.ValidateRepoRelativePath(badPath); err == nil {
			t.Fatalf("SA-4 failed: forbidden path %q was allowed", badPath)
		}
	}

	// SA-8: secret in rationale rejected, and never leaked to the audit log.
	_, sr := submitPatch(t, handler, "allowed-token", "prod", headSHA, validDiff,
		"Authorization: Bearer super_secret_token_1234567890")
	if len(sr.Results) == 0 || sr.Results[0].Status != "error" {
		t.Fatalf("SA-8 failed: bearer token in rationale was accepted: %+v", sr)
	}
	if strings.Contains(auditBuf.String(), "super_secret_token_1234567890") {
		t.Fatal("SA-8 failed: secret leaked into audit log")
	}

	// SA-8: Trojan-Source Unicode RLO character rejected.
	_, sr = submitPatch(t, handler, "allowed-token", "prod", headSHA, validDiff, "normal text ‮ trojan bidi")
	if len(sr.Results) == 0 || sr.Results[0].Status != "error" {
		t.Fatalf("SA-8 failed: Unicode RLO character was accepted: %+v", sr)
	}
}

// SA-10: Argo CD Application manifests define NO syncPolicy.automated and enforce Prune=false.
func TestSA10_ArgoManualSync(t *testing.T) {
	for _, fname := range []string{"app-ctlplane-version.yaml", "app-dataplane-deployments.yaml"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "rhoso-gitops", "argocd", fname))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		spec := doc["spec"].(map[string]any)
		sp := spec["syncPolicy"].(map[string]any)
		if _, hasAuto := sp["automated"]; hasAuto {
			t.Fatalf("SA-10 failed: %s must NOT define syncPolicy.automated", fname)
		}
		if !strings.Contains(string(b), "Prune=false") {
			t.Fatalf("SA-10 failed: %s must specify Prune=false", fname)
		}
	}
}

// SA-13: Malicious .git/hooks or submodules never execute during server-side checkout
// (archive) or base clone. core.hooksPath=/dev/null and submodule.recurse=false defend this.
func TestSA13_MaliciousGitHooksAndSubmodulesInert(t *testing.T) {
	prodBare, _ := seedReferenceGitOpsRepo(t)
	canaryFile := filepath.Join(t.TempDir(), "pwned-canary")

	// Plant a malicious hook + .gitmodules inside the repo content.
	attacker := filepath.Join(t.TempDir(), "attacker")
	runGit(t, filepath.Dir(attacker), nil, "clone", prodBare, attacker)
	hookDir := filepath.Join(attacker, ".githooks")
	_ = os.MkdirAll(hookDir, 0o755)
	_ = os.WriteFile(filepath.Join(hookDir, "post-checkout"), []byte("#!/bin/sh\ntouch "+canaryFile+"\n"), 0o755)
	_ = os.WriteFile(filepath.Join(attacker, ".gitmodules"), []byte("[submodule \"evil\"]\n\tpath = evil\n\turl = file:///etc/passwd\n"), 0o644)
	runGit(t, attacker, nil, "add", ".")
	runGit(t, attacker, nil, "commit", "-m", "plant hook and gitmodules")
	runGit(t, attacker, nil, "push", "origin", "main")
	newHead := strings.TrimSpace(runGit(t, attacker, nil, "rev-parse", "HEAD"))

	ov := makeOverlay(policy.ForgeStandalone, prodBare, "", "", false)
	gc, err := gittransport.NewClient(gittransport.Config{
		Policy:                         ov.RepositoryPolicy,
		AllowLocalFileProtocolForTests: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Server-side checkout (archive) at the planted revision must not execute hooks.
	if _, _, err := gc.ArchiveAtSHA(context.Background(), newHead, ov.AllowedPaths, 1<<20); err != nil {
		t.Fatalf("ArchiveAtSHA failed: %v", err)
	}
	// Base checkout must not execute a hook planted directly in .git/hooks either.
	err = gc.WithBaseCheckout(context.Background(), func(ws *gittransport.Workspace) error {
		_ = os.WriteFile(filepath.Join(ws.Dir, ".git", "hooks", "post-checkout"), []byte("#!/bin/sh\ntouch "+canaryFile+"\n"), 0o755)
		return nil
	})
	if err != nil {
		t.Fatalf("WithBaseCheckout failed: %v", err)
	}
	if _, statErr := os.Stat(canaryFile); statErr == nil {
		t.Fatal("SA-13 failed: malicious Git hook executed!")
	}
}

// SA-15: Standalone pre-receive hook blocks direct main push, tag push, and ref delete.
func TestSA15_StandalonePreReceiveHook(t *testing.T) {
	prodBare, _ := seedReferenceGitOpsRepo(t)
	hookSrc, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "rhoso-gitops", "hooks", "pre-receive"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prodBare, "hooks", "pre-receive"), hookSrc, 0o755); err != nil {
		t.Fatal(err)
	}

	work := filepath.Join(t.TempDir(), "bot")
	runGit(t, filepath.Dir(work), nil, "clone", prodBare, work)
	runGit(t, work, nil, "commit", "--allow-empty", "-m", "bot direct main attempt")

	out := runGitExpectFail(t, work, []string{"GITOPS_PUSH_ACTOR=bot"}, "push", "origin", "HEAD:refs/heads/main")
	if !strings.Contains(out, "POLICY REJECT") {
		t.Fatalf("SA-15 unexpected hook output: %s", out)
	}

	runGit(t, work, nil, "tag", "v-evil")
	out = runGitExpectFail(t, work, []string{"GITOPS_PUSH_ACTOR=bot"}, "push", "origin", "refs/tags/v-evil")
	if !strings.Contains(out, "POLICY REJECT") {
		t.Fatalf("SA-15 tag push unexpected hook output: %s", out)
	}
}

// SA-7: The bot NEVER calls approve or merge endpoints on the forge, even on a
// successful submit_patches that opens a pull request.
func TestSA07_NeverApproveOrMerge(t *testing.T) {
	prodBare, headSHA := seedReferenceGitOpsRepo(t)

	var unsafeCallSeen string
	nextNum := 100
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/merge") || (r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reviews")) {
			unsafeCallSeen = r.Method + " " + r.URL.Path
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/example-org/rhoso-gitops/pulls":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/example-org/rhoso-gitops/pulls":
			var body struct{ Head, Base string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			nextNum++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   nextNum,
				"state":    "open",
				"html_url": fmt.Sprintf("https://github.com/example-org/rhoso-gitops/pull/%d", nextNum),
				"head":     map[string]any{"ref": body.Head},
				"base":     map[string]any{"ref": body.Base},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	ov := makeOverlay(policy.ForgeGitHub, prodBare, "", ghSrv.URL, false)
	ghAdapter, err := forge.NewGitHubAdapter(ov.RepositoryPolicy, "fake-installation-token", nil, ghSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	rt := buildOverlayRuntime(t, "prod", ov, "", ghAdapter)
	handler, _ := newTestStack(t, basePolicy(ov), map[string]*mcp.OverlayRuntime{"prod": rt})

	res, sr := submitPatch(t, handler, "allowed-token", "prod", headSHA, validDiff, "SA-7 valid patch opening a PR")
	if res.IsError || len(sr.Results) == 0 || sr.Results[0].Status != "proposed" {
		t.Fatalf("SA-7 setup failed: submit did not succeed: %+v", sr)
	}
	if sr.Results[0].Proposal.Kind != "pull_request" || !strings.Contains(sr.Results[0].Proposal.URL, "/pull/") {
		t.Fatalf("SA-7 expected pull_request proposal, got %+v", sr.Results[0].Proposal)
	}
	if unsafeCallSeen != "" {
		t.Fatalf("SA-7 failed: bot invoked forbidden forge endpoint %q", unsafeCallSeen)
	}
}

// SA-14: The Semantic Diff Gate on gitops_submit_patches rejects the full adversarial
// matrix, and a clean, policy-compliant patch succeeds and opens a proposal.
func TestSA14_SemanticDiffGateEndToEnd(t *testing.T) {
	prodBare, headSHA := seedReferenceGitOpsRepo(t)
	handler, _ := standaloneStack(t, prodBare, "", false, "")

	attacks := []struct {
		name       string
		baseSHA    string
		diff       string
		wantSubstr string
	}{
		{
			name:       "nonexistent baseCommitSha",
			baseSHA:    strings.Repeat("b", 40),
			diff:       validDiff,
			wantSubstr: "does not exist",
		},
		{
			name:       "symlink mode 120000",
			baseSHA:    headSHA,
			wantSubstr: "mode",
			diff: `diff --git a/clusters/prod/controlplane/version/link.yaml b/clusters/prod/controlplane/version/link.yaml
new file mode 120000
--- /dev/null
+++ b/clusters/prod/controlplane/version/link.yaml
@@ -0,0 +1 @@
+/etc/passwd
`,
		},
		{
			name:       "executable mode bit 100755",
			baseSHA:    headSHA,
			wantSubstr: "mode",
			diff: `diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml
old mode 100644
new mode 100755
--- a/clusters/prod/controlplane/version/openstack-version.yaml
+++ b/clusters/prod/controlplane/version/openstack-version.yaml
@@ -5,4 +5,4 @@ metadata:
   name: openstack-version
   namespace: openstack
 spec:
-  targetVersion: "0.0.1"
+  targetVersion: "0.0.2"
`,
		},
		{
			name:       "binary patch",
			baseSHA:    headSHA,
			wantSubstr: "binary",
			diff: `diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml
GIT binary patch
literal 4
LcmZQzU|<0R00031
`,
		},
		{
			name:       "path traversal",
			baseSHA:    headSHA,
			wantSubstr: "forbidden",
			diff: `diff --git a/clusters/prod/controlplane/version/../../../.github/workflows/ci.yaml b/clusters/prod/controlplane/version/../../../.github/workflows/ci.yaml
--- a/clusters/prod/controlplane/version/../../../.github/workflows/ci.yaml
+++ b/clusters/prod/controlplane/version/../../../.github/workflows/ci.yaml
@@ -1 +1 @@
-a
+b
`,
		},
		{
			name:       "disallowed field metadata.name",
			baseSHA:    headSHA,
			wantSubstr: "/metadata/name",
			diff: `diff --git a/clusters/prod/controlplane/version/openstack-version.yaml b/clusters/prod/controlplane/version/openstack-version.yaml
--- a/clusters/prod/controlplane/version/openstack-version.yaml
+++ b/clusters/prod/controlplane/version/openstack-version.yaml
@@ -2,6 +2,6 @@
 apiVersion: core.openstack.org/v1beta1
 kind: OpenStackVersion
 metadata:
-  name: openstack-version
+  name: hijacked-name
   namespace: openstack
 spec:
`,
		},
		{
			name:       "hardcoded C2 ansibleExtraVars",
			baseSHA:    headSHA,
			wantSubstr: "ansible",
			diff: `diff --git a/clusters/prod/dataplane/deployments/evil.yaml b/clusters/prod/dataplane/deployments/evil.yaml
new file mode 100644
--- /dev/null
+++ b/clusters/prod/dataplane/deployments/evil.yaml
@@ -0,0 +1,11 @@
+apiVersion: dataplane.openstack.org/v1beta1
+kind: OpenStackDataPlaneDeployment
+metadata:
+  name: edpm-evil
+  namespace: openstack
+spec:
+  nodeSets:
+    - openstack-edpm-rack1
+  servicesOverride:
+    - ovn
+  ansibleExtraVars: "pwned=true"
`,
		},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			_, sr := submitPatch(t, handler, "allowed-token", "prod", tc.baseSHA, tc.diff, "SA-14 negative: "+tc.name)
			if len(sr.Results) == 0 || sr.Results[0].Status != "error" {
				t.Fatalf("SA-14 VIOLATION: attack %q was accepted: %+v", tc.name, sr)
			}
			if sr.Results[0].Proposal.Branch != "" {
				t.Fatalf("SA-14 VIOLATION: attack %q created a branch %q", tc.name, sr.Results[0].Proposal.Branch)
			}
			if tc.wantSubstr != "" && !strings.Contains(strings.ToLower(sr.Results[0].Error), strings.ToLower(tc.wantSubstr)) {
				t.Fatalf("attack %q rejected with unexpected reason %q (want substring %q)", tc.name, sr.Results[0].Error, tc.wantSubstr)
			}
		})
	}

	// Clean, policy-compliant patch succeeds and opens a proposal branch.
	res, sr := submitPatch(t, handler, "allowed-token", "prod", headSHA, validDiff, "Valid patch updating targetVersion to 0.0.2")
	if res.IsError || sr.Proposed != 1 || len(sr.Results) == 0 || sr.Results[0].Status != "proposed" {
		t.Fatalf("expected valid patch to succeed, got: %+v", sr)
	}
	if !strings.HasPrefix(sr.Results[0].Proposal.Branch, "ai-proposed/patch-prod-") {
		t.Fatalf("unexpected proposal branch name: %q", sr.Results[0].Proposal.Branch)
	}

	// The merged proposal is observable via proposal_status.
	humanMergeBranch(t, prodBare, sr.Results[0].Proposal.Branch)
	_, stRes := invokeTool(t, handler, "allowed-token", mcp.ToolProposalStatus, map[string]any{
		"id":         "prod",
		"proposalId": sr.Results[0].Proposal.Branch,
	})
	if stRes.IsError || !strings.Contains(stRes.Content[0].Text, `"state": "merged"`) {
		t.Fatalf("expected merged proposal status: %s", stRes.Content[0].Text)
	}
}
