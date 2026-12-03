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

package forge

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

const testSHA40 = "0123456789abcdef0123456789abcdef01234567"
const testMergeSHA40 = "fedcba9876543210fedcba9876543210fedcba98"

func TestGitHubAdapterAppJWTAndPRLifecycle(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})

	merged := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/999/access_tokens":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				http.Error(w, "missing JWT", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_ephemeral_installation_token",
				"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/rhoso-gitops/pulls":
			if r.Header.Get("Authorization") != "Bearer ghs_ephemeral_installation_token" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			if r.URL.Query().Get("head") != "" {
				_ = json.NewEncoder(w).Encode([]any{})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"number":   101,
					"state":    "open",
					"html_url": "https://github.com/org/rhoso-gitops/pull/101",
					"head":     map[string]any{"ref": "ai-proposed/minor-update-0-0-2", "sha": testSHA40},
					"base":     map[string]any{"ref": "main"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/org/rhoso-gitops/pulls":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   101,
				"state":    "open",
				"html_url": "https://github.com/org/rhoso-gitops/pull/101",
				"head":     map[string]any{"ref": "ai-proposed/minor-update-0-0-2", "sha": testSHA40},
				"base":     map[string]any{"ref": "main"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/org/rhoso-gitops/pulls/101":
			st := "open"
			mSHA := ""
			if merged {
				st = "closed"
				mSHA = testMergeSHA40
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":           101,
				"state":            st,
				"merged":           merged,
				"merge_commit_sha": mSHA,
				"html_url":         "https://github.com/org/rhoso-gitops/pull/101",
				"head":             map[string]any{"ref": "ai-proposed/minor-update-0-0-2", "sha": testSHA40},
				"base":             map[string]any{"ref": "main"},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/check-runs"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"check_runs": []map[string]any{{"name": "opa-policy", "status": "completed", "conclusion": "success"}},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/reviews"):
			_ = json.NewEncoder(w).Encode([]map[string]any{{"state": "APPROVED"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adapter, err := NewGitHubAdapter(policy.RepositoryPolicy{
		Forge:                policy.ForgeGitHub,
		APIURL:               srv.URL,
		Owner:                "org",
		Name:                 "rhoso-gitops",
		BaseBranch:           "main",
		BranchPrefix:         "ai-proposed/",
		GitHubAppID:          12345,
		GitHubInstallationID: 999,
	}, "", keyPEM, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	ref, err := adapter.CreateOrUpdateProposal(context.Background(), ProposalRequest{
		Branch:     "ai-proposed/minor-update-0-0-2",
		BaseBranch: "main",
		Title:      "Bump OpenStackVersion to 0.0.2",
		Body:       "Details",
		CommitSHA:  testSHA40,
	})
	if err != nil {
		t.Fatalf("CreateOrUpdateProposal failed: %v", err)
	}
	if ref.ID != "101" || ref.Kind != "pull_request" {
		t.Fatalf("unexpected ProposalRef: %+v", ref)
	}

	open, err := adapter.ListOpenProposals(context.Background(), "ai-proposed/")
	if err != nil || len(open) != 1 {
		t.Fatalf("expected 1 open proposal, got %v (err=%v)", open, err)
	}

	// Before merge -> GetMergedCommitSHA MUST fail
	if _, err := adapter.GetMergedCommitSHA(context.Background(), "101"); err == nil {
		t.Fatal("expected GetMergedCommitSHA to fail for unmerged PR")
	}

	// After merge -> returns exact 40-char merge commit SHA
	merged = true
	sha, err := adapter.GetMergedCommitSHA(context.Background(), "101")
	if err != nil || sha != testMergeSHA40 {
		t.Fatalf("expected merged SHA %s, got %q (err=%v)", testMergeSHA40, sha, err)
	}

	// Also verify GitTokenProvider returns x-access-token + installation token
	u, p, err := adapter.GitTokenProvider()(context.Background())
	if err != nil || u != "x-access-token" || p != "ghs_ephemeral_installation_token" {
		t.Fatalf("unexpected GitTokenProvider result: user=%q pass=%q err=%v", u, p, err)
	}
}

func TestGitLabAndForgejoAdapters(t *testing.T) {
	// GitLab mock
	glSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "gl-pat-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests"):
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/merge_requests"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"iid":           42,
				"state":         "opened",
				"web_url":       "https://gitlab.corp.local/org/rhoso/-/merge_requests/42",
				"source_branch": "ai-proposed/stage-ovn-dataplane",
				"target_branch": "main",
				"sha":           testSHA40,
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/42"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"iid":              42,
				"state":            "merged",
				"web_url":          "https://gitlab.corp.local/org/rhoso/-/merge_requests/42",
				"source_branch":    "ai-proposed/stage-ovn-dataplane",
				"target_branch":    "main",
				"sha":              testSHA40,
				"merge_commit_sha": testMergeSHA40,
				"head_pipeline":    map[string]any{"status": "success"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer glSrv.Close()

	gl, err := NewGitLabAdapter(policy.RepositoryPolicy{
		Forge:           policy.ForgeGitLab,
		APIURL:          glSrv.URL,
		GitLabProjectID: "77",
		BaseBranch:      "main",
		BranchPrefix:    "ai-proposed/",
	}, "gl-pat-token", glSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	mrRef, err := gl.CreateOrUpdateProposal(context.Background(), ProposalRequest{
		Branch:     "ai-proposed/stage-ovn-dataplane",
		BaseBranch: "main",
		Title:      "Advance stage",
		Body:       "Details",
		CommitSHA:  testSHA40,
	})
	if err != nil || mrRef.ID != "42" || mrRef.Kind != "merge_request" {
		t.Fatalf("unexpected GitLab MR ref: %+v (err=%v)", mrRef, err)
	}
	glSHA, err := gl.GetMergedCommitSHA(context.Background(), "42")
	if err != nil || glSHA != testMergeSHA40 {
		t.Fatalf("expected GitLab merged SHA %s, got %q (err=%v)", testMergeSHA40, glSHA, err)
	}

	// Forgejo mock
	fjSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token fj-bot-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode([]any{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   7,
				"state":    "open",
				"html_url": "https://forgejo.corp.local/org/rhoso/pulls/7",
				"head":     map[string]any{"ref": "ai-proposed/edpm-ovn", "sha": testSHA40},
				"base":     map[string]any{"ref": "main"},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/7"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":           7,
				"state":            "closed",
				"merged":           true,
				"merged_commit_id": testMergeSHA40,
				"html_url":         "https://forgejo.corp.local/org/rhoso/pulls/7",
				"head":             map[string]any{"ref": "ai-proposed/edpm-ovn", "sha": testSHA40},
				"base":             map[string]any{"ref": "main"},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/status"):
			_ = json.NewEncoder(w).Encode(map[string]any{"state": "success", "statuses": []map[string]any{{"context": "ci", "status": "success"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fjSrv.Close()

	fj, err := NewForgejoAdapter(policy.RepositoryPolicy{
		Forge:        policy.ForgeForgejo,
		APIURL:       fjSrv.URL,
		Owner:        "org",
		Name:         "rhoso",
		BaseBranch:   "main",
		BranchPrefix: "ai-proposed/",
	}, "fj-bot-token", fjSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	fjRef, err := fj.CreateOrUpdateProposal(context.Background(), ProposalRequest{
		Branch:     "ai-proposed/edpm-ovn",
		BaseBranch: "main",
		Title:      "Add EDPM OVN deployment",
		Body:       "Details",
		CommitSHA:  testSHA40,
	})
	if err != nil || fjRef.ID != "7" {
		t.Fatalf("unexpected Forgejo PR ref: %+v (err=%v)", fjRef, err)
	}
	fjSHA, err := fj.GetMergedCommitSHA(context.Background(), "7")
	if err != nil || fjSHA != testMergeSHA40 {
		t.Fatalf("expected Forgejo merged SHA %s, got %q (err=%v)", testMergeSHA40, fjSHA, err)
	}
}

func runGitTestCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func TestStandaloneAdapterWithBareRepoPreReceiveHook(t *testing.T) {
	root := t.TempDir()
	bareDir := filepath.Join(root, "rhoso-gitops.git")
	runGitTestCmd(t, root, "init", "--bare", "-b", "main", bareDir)

	seedDir := filepath.Join(root, "seed")
	runGitTestCmd(t, root, "clone", bareDir, seedDir)
	versionPath := filepath.Join(seedDir, "clusters", "prod", "controlplane", "openstack-version.yaml")
	if err := os.MkdirAll(filepath.Dir(versionPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionPath, []byte("apiVersion: core.openstack.org/v1beta1\nkind: OpenStackVersion\nmetadata:\n  name: openstack-version\nspec:\n  targetVersion: \"0.0.1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTestCmd(t, seedDir, "add", ".")
	runGitTestCmd(t, seedDir, "commit", "-m", "initial")
	runGitTestCmd(t, seedDir, "push", "origin", "main")

	// Install server-side pre-receive hook restricting non-admin pushes to refs/heads/ai-proposed/*
	hookPath := filepath.Join(bareDir, "hooks", "pre-receive")
	hookScript := `#!/bin/sh
if [ "$ALLOW_ADMIN_MERGE" = "1" ]; then
  exit 0
fi
while read oldrev newrev refname; do
  case "$refname" in
    refs/heads/ai-proposed/*) ;;
    *)
      echo "POLICY REJECT: bot may only push to refs/heads/ai-proposed/* (got $refname)" >&2
      exit 1
      ;;
  esac
done
exit 0
`
	if err := os.WriteFile(hookPath, []byte(hookScript), 0o755); err != nil {
		t.Fatal(err)
	}

	repoPol := policy.RepositoryPolicy{
		Forge:        policy.ForgeStandalone,
		RepoURL:      bareDir,
		BaseBranch:   "main",
		BranchPrefix: "ai-proposed/",
		AuthorName:   "openstack-gitops-mcp",
		AuthorEmail:  "gitops-mcp@openstack.local",
	}
	gitClient, err := gittransport.NewClient(gittransport.Config{
		Policy:                         repoPol,
		AllowLocalFileProtocolForTests: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	adapter := NewStandaloneAdapter(repoPol, gitClient)
	branch := "ai-proposed/minor-update-0-0-2"

	pushRes, err := gitClient.ProposeChange(context.Background(), branch, "chore: bump version", func(ws *gittransport.Workspace) ([]string, error) {
		rel := "clusters/prod/controlplane/openstack-version.yaml"
		full := filepath.Join(ws.Dir, filepath.FromSlash(rel))
		raw, _ := os.ReadFile(full)
		_ = os.WriteFile(full, []byte(strings.Replace(string(raw), `"0.0.1"`, `"0.0.2"`, 1)), 0o644)
		return []string{rel}, nil
	}, nil)
	if err != nil {
		t.Fatalf("expected bot push to ai-proposed/* to pass pre-receive hook: %v", err)
	}

	ref, err := adapter.CreateOrUpdateProposal(context.Background(), ProposalRequest{
		Branch:     branch,
		BaseBranch: "main",
		CommitSHA:  pushRes.CommitSHA,
	})
	if err != nil || ref.Kind != "branch" || len(ref.ReviewCommands) == 0 {
		t.Fatalf("unexpected standalone proposal ref: %+v (err=%v)", ref, err)
	}

	// Open proposals lists our branch; GetMergedCommitSHA fails before human merge
	open, err := adapter.ListOpenProposals(context.Background(), "ai-proposed/")
	if err != nil || len(open) != 1 || open[0].Branch != branch {
		t.Fatalf("expected 1 open standalone branch, got %+v (err=%v)", open, err)
	}
	if _, err := adapter.GetMergedCommitSHA(context.Background(), branch); err == nil {
		t.Fatal("expected unmerged standalone branch to fail GetMergedCommitSHA")
	}

	// Human merges into main (with admin override env for the hook)
	humanDir := filepath.Join(root, "human")
	runGitTestCmd(t, root, "clone", bareDir, humanDir)
	runGitTestCmd(t, humanDir, "fetch", "origin", branch)
	runGitTestCmd(t, humanDir, "merge", "--no-ff", "origin/"+branch, "-m", "Human reviewed merge")
	expectedMergeSHA := strings.TrimSpace(runGitTestCmd(t, humanDir, "rev-parse", "HEAD"))
	pushCmd := exec.Command("git", "push", "origin", "main")
	pushCmd.Dir = humanDir
	pushCmd.Env = append(os.Environ(), "ALLOW_ADMIN_MERGE=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := pushCmd.CombinedOutput(); err != nil {
		t.Fatalf("human admin push failed: %v\n%s", err, string(out))
	}

	gotSHA, err := adapter.GetMergedCommitSHA(context.Background(), branch)
	if err != nil || gotSHA != expectedMergeSHA {
		t.Fatalf("expected merged SHA %s, got %q (err=%v)", expectedMergeSHA, gotSHA, err)
	}
	// Once merged, ListOpenProposals should no longer count it as open
	openAfter, err := adapter.ListOpenProposals(context.Background(), "ai-proposed/")
	if err != nil || len(openAfter) != 0 {
		t.Fatalf("expected 0 open proposals after merge, got %+v (err=%v)", openAfter, err)
	}
}

func TestBitbucketAdapterMock(t *testing.T) {
	var created, updated bool
	prState := "OPEN"
	mergeHash := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer bb-repo-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Never approve or merge!
		if strings.Contains(r.URL.Path, "/approve") || strings.Contains(r.URL.Path, "/merge") || strings.Contains(r.URL.Path, "/decline") {
			t.Errorf("Bitbucket adapter must NEVER call approve/merge/decline endpoint: %s %s", r.Method, r.URL.Path)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repositories/acme/rhoso-gitops/pullrequests":
			values := []map[string]any{}
			if created && prState == "OPEN" {
				values = append(values, map[string]any{
					"id":    19,
					"state": "OPEN",
					"links": map[string]any{"html": map[string]any{"href": "https://bitbucket.org/acme/rhoso-gitops/pull-requests/19"}},
					"source": map[string]any{
						"branch": map[string]any{"name": "ai-proposed/minor-update-0-0-2"},
						"commit": map[string]any{"hash": testSHA40},
					},
					"destination": map[string]any{
						"branch": map[string]any{"name": "main"},
					},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"values": values})
		case r.Method == http.MethodPost && r.URL.Path == "/repositories/acme/rhoso-gitops/pullrequests":
			created = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    19,
				"state": "OPEN",
				"links": map[string]any{"html": map[string]any{"href": "https://bitbucket.org/acme/rhoso-gitops/pull-requests/19"}},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/repositories/acme/rhoso-gitops/pullrequests/19":
			updated = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    19,
				"state": "OPEN",
				"links": map[string]any{"html": map[string]any{"href": "https://bitbucket.org/acme/rhoso-gitops/pull-requests/19"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repositories/acme/rhoso-gitops/pullrequests/19":
			resp := map[string]any{
				"id":    19,
				"state": prState,
				"links": map[string]any{"html": map[string]any{"href": "https://bitbucket.org/acme/rhoso-gitops/pull-requests/19"}},
				"source": map[string]any{
					"branch": map[string]any{"name": "ai-proposed/minor-update-0-0-2"},
					"commit": map[string]any{"hash": testSHA40},
				},
				"destination": map[string]any{
					"branch": map[string]any{"name": "main"},
				},
				"participants": []map[string]any{{"approved": true}, {"approved": false}},
			}
			if mergeHash != "" {
				resp["merge_commit"] = map[string]any{"hash": mergeHash}
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodGet && r.URL.Path == "/repositories/acme/rhoso-gitops/pullrequests/19/statuses":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"values": []map[string]any{
					{"name": "opa-policy-check", "state": "SUCCESSFUL"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adapter, err := NewBitbucketAdapter(policy.RepositoryPolicy{
		Forge:        policy.ForgeBitbucket,
		Owner:        "acme",
		Name:         "rhoso-gitops",
		APIURL:       srv.URL,
		BaseBranch:   "main",
		BranchPrefix: "ai-proposed/",
	}, "bb-repo-token", srv.Client())
	if err != nil {
		t.Fatalf("NewBitbucketAdapter: %v", err)
	}

	ref, err := adapter.CreateOrUpdateProposal(context.Background(), ProposalRequest{
		Branch:     "ai-proposed/minor-update-0-0-2",
		BaseBranch: "main",
		Title:      "Propose 0.0.2",
		Body:       "body",
		CommitSHA:  testSHA40,
	})
	if err != nil || !created || ref.ID != "19" || ref.Kind != "pull_request" {
		t.Fatalf("unexpected create result: ref=%+v created=%v err=%v", ref, created, err)
	}

	// Second call updates the open PR instead of duplicating
	if _, err := adapter.CreateOrUpdateProposal(context.Background(), ProposalRequest{
		Branch:     "ai-proposed/minor-update-0-0-2",
		BaseBranch: "main",
		Title:      "Propose 0.0.2 updated",
		Body:       "body2",
		CommitSHA:  testSHA40,
	}); err != nil || !updated {
		t.Fatalf("expected PR update, updated=%v err=%v", updated, err)
	}

	open, err := adapter.ListOpenProposals(context.Background(), "ai-proposed/")
	if err != nil || len(open) != 1 || open[0].ID != "19" {
		t.Fatalf("expected 1 open Bitbucket PR, got %+v (err=%v)", open, err)
	}

	// Unmerged PR must fail GetMergedCommitSHA
	if _, err := adapter.GetMergedCommitSHA(context.Background(), "19"); err == nil {
		t.Fatal("expected unmerged Bitbucket PR to fail GetMergedCommitSHA")
	}

	// Short/abbreviated merge commit hash must also be rejected (requires full 40-char SHA)
	prState = "MERGED"
	mergeHash = "fedcba987654"
	if _, err := adapter.GetMergedCommitSHA(context.Background(), "19"); err == nil {
		t.Fatal("expected short merge_commit hash to be rejected")
	}

	mergeHash = testMergeSHA40
	st, err := adapter.GetProposalStatus(context.Background(), "19")
	if err != nil || st.Approvals != 1 || len(st.Checks) != 1 || st.State != "merged" {
		t.Fatalf("unexpected Bitbucket PR status: %+v (err=%v)", st, err)
	}
	sha, err := adapter.GetMergedCommitSHA(context.Background(), "19")
	if err != nil || sha != testMergeSHA40 {
		t.Fatalf("expected merged SHA %s, got %q (err=%v)", testMergeSHA40, sha, err)
	}
}

func TestGerritAdapterMock(t *testing.T) {
	changeStatus := "NEW"
	currentRev := testSHA40

	writeGerritJSON := func(w http.ResponseWriter, v any) {
		raw, _ := json.Marshal(v)
		_, _ = w.Write([]byte(")]}'\n"))
		_, _ = w.Write(raw)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Gerrit adapter must NEVER post reviews, vote, or submit!
		if r.Method != http.MethodGet || strings.Contains(r.URL.Path, "/submit") || strings.Contains(r.URL.Path, "/review") {
			t.Errorf("Gerrit adapter must NEVER mutate/vote/submit via REST: %s %s", r.Method, r.URL.Path)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/a/changes/":
			q := r.URL.Query().Get("q")
			if strings.Contains(q, "status:open") && changeStatus != "NEW" {
				writeGerritJSON(w, []any{})
				return
			}
			writeGerritJSON(w, []map[string]any{
				{
					"id":               "org%2Frhoso-gitops~main~I0123456789abcdef0123456789abcdef01234567",
					"project":          "org/rhoso-gitops",
					"branch":           "main",
					"change_id":        "I0123456789abcdef0123456789abcdef01234567",
					"topic":            "ai-proposed-minor-update-0-0-2",
					"status":           changeStatus,
					"_number":          4210,
					"current_revision": currentRev,
				},
			})
		case "/a/changes/4210/detail":
			writeGerritJSON(w, map[string]any{
				"id":               "org%2Frhoso-gitops~main~I0123456789abcdef0123456789abcdef01234567",
				"project":          "org/rhoso-gitops",
				"branch":           "main",
				"change_id":        "I0123456789abcdef0123456789abcdef01234567",
				"topic":            "ai-proposed-minor-update-0-0-2",
				"status":           changeStatus,
				"_number":          4210,
				"current_revision": currentRev,
				"labels": map[string]any{
					"Code-Review": map[string]any{"approved": map[string]any{"name": "Platform Reviewer"}},
					"Verified":    map[string]any{"approved": map[string]any{"name": "Zuul CI"}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	adapter, err := NewGerritAdapter(policy.RepositoryPolicy{
		Forge:        policy.ForgeGerrit,
		Owner:        "org",
		Name:         "rhoso-gitops",
		APIURL:       srv.URL,
		BaseBranch:   "main",
		BranchPrefix: "ai-proposed/",
	}, "gitops-bot:http-password", srv.Client())
	if err != nil {
		t.Fatalf("NewGerritAdapter: %v", err)
	}

	ref, err := adapter.CreateOrUpdateProposal(context.Background(), ProposalRequest{
		Branch:     "ai-proposed/minor-update-0-0-2",
		BaseBranch: "main",
		CommitSHA:  testSHA40,
	})
	if err != nil || ref.ID != "4210" || ref.Kind != "gerrit_change" {
		t.Fatalf("unexpected Gerrit proposal ref: %+v (err=%v)", ref, err)
	}

	open, err := adapter.ListOpenProposals(context.Background(), "ai-proposed/")
	if err != nil || len(open) != 1 || open[0].ID != "4210" {
		t.Fatalf("expected 1 open Gerrit change, got %+v (err=%v)", open, err)
	}

	if _, err := adapter.GetMergedCommitSHA(context.Background(), "4210"); err == nil {
		t.Fatal("expected unmerged Gerrit change to fail GetMergedCommitSHA")
	}

	changeStatus = "MERGED"
	currentRev = testMergeSHA40
	st, err := adapter.GetProposalStatus(context.Background(), "4210")
	if err != nil || st.State != "merged" || st.Approvals != 1 || len(st.Checks) != 1 || st.Checks[0].Status != "success" {
		t.Fatalf("unexpected Gerrit status: %+v (err=%v)", st, err)
	}
	sha, err := adapter.GetMergedCommitSHA(context.Background(), "4210")
	if err != nil || sha != testMergeSHA40 {
		t.Fatalf("expected merged Gerrit SHA %s, got %q (err=%v)", testMergeSHA40, sha, err)
	}
}
