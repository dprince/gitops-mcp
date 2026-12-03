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

package gittransport

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

func runCmd(t *testing.T, dir string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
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
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, string(out))
	}
	return string(out)
}

func setupBareRepoWithInitialCommit(t *testing.T) (bareDir string) {
	t.Helper()
	root := t.TempDir()
	bareDir = filepath.Join(root, "prod.git")
	runCmd(t, root, "git", "init", "--bare", "-b", "main", bareDir)

	seedDir := filepath.Join(root, "seed")
	runCmd(t, root, "git", "clone", bareDir, seedDir)
	versionFile := filepath.Join(seedDir, "clusters", "prod", "controlplane", "openstack-version.yaml")
	if err := os.MkdirAll(filepath.Dir(versionFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(versionFile, []byte("apiVersion: core.openstack.org/v1beta1\nkind: OpenStackVersion\nmetadata:\n  name: openstack-version\nspec:\n  targetVersion: \"0.0.1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(t, seedDir, "git", "add", ".")
	runCmd(t, seedDir, "git", "commit", "-m", "initial commit")
	runCmd(t, seedDir, "git", "push", "origin", "main")
	return bareDir
}

func TestRefspecGuardAndSSHRequirements(t *testing.T) {
	// SSH without known_hosts must fail closed
	_, err := NewClient(Config{
		Policy: policy.RepositoryPolicy{
			Forge:        policy.ForgeStandalone,
			RepoURL:      "ssh://git@git.corp.local/rhoso-gitops.git",
			BaseBranch:   "main",
			BranchPrefix: "ai-proposed/",
		},
	})
	if err == nil {
		t.Fatal("expected SSH repo without sshKnownHostsFile to fail closed")
	}

	// RequireSignedCommits without key must fail closed
	_, err = NewClient(Config{
		Policy: policy.RepositoryPolicy{
			Forge:                policy.ForgeStandalone,
			RepoURL:              "https://git.corp.local/rhoso-gitops.git",
			BaseBranch:           "main",
			BranchPrefix:         "ai-proposed/",
			RequireSignedCommits: true,
		},
	})
	if err == nil {
		t.Fatal("expected requireSignedCommits without SigningKeyFile to fail closed")
	}

	c, err := NewClient(Config{
		Policy: policy.RepositoryPolicy{
			Forge:        policy.ForgeStandalone,
			RepoURL:      "https://git.corp.local/rhoso-gitops.git",
			BaseBranch:   "main",
			BranchPrefix: "ai-proposed/",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	badBranches := []string{"main", "refs/heads/ai-proposed/foo", "ai-proposed/a..b", "ai-proposed/bad.lock", "feature/foo"}
	for _, b := range badBranches {
		if err := c.ValidateProposalBranch(b); err == nil {
			t.Fatalf("expected branch %q to be rejected by refspec guard", b)
		}
	}
	if err := c.ValidateProposalBranch("ai-proposed/minor-update-0-0-2"); err != nil {
		t.Fatalf("expected valid proposal branch to pass: %v", err)
	}
}

func TestProposeSignedCommitTwoRepoAndMergeDetection(t *testing.T) {
	prodBare := setupBareRepoWithInitialCommit(t)

	// Create a second bare repo acting as the isolated proposal mirror
	mirrorRoot := t.TempDir()
	proposalBare := filepath.Join(mirrorRoot, "proposals.git")
	runCmd(t, mirrorRoot, "git", "clone", "--bare", prodBare, proposalBare)

	// Generate an ephemeral Ed25519 SSH signing key
	keyDir := t.TempDir()
	signingKey := filepath.Join(keyDir, "bot_signing_ed25519")
	runCmd(t, keyDir, "ssh-keygen", "-t", "ed25519", "-N", "", "-f", signingKey)

	client, err := NewClient(Config{
		Policy: policy.RepositoryPolicy{
			Forge:                policy.ForgeStandalone,
			RepoURL:              prodBare,
			ProposalRepoURL:      proposalBare,
			BaseBranch:           "main",
			BranchPrefix:         "ai-proposed/",
			RequireSignedCommits: true,
			AuthorName:           "openstack-gitops-mcp",
			AuthorEmail:          "gitops-mcp@openstack.local",
		},
		SigningKeyFile:                 signingKey,
		AllowLocalFileProtocolForTests: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	branch := "ai-proposed/minor-update-0-0-2"
	commitMsg := FormatCommitMessage(
		"chore(rhoso): bump targetVersion to 0.0.2",
		"Automated proposal",
		ProvenanceTrailers{
			ProposedByAssistant:   "openstack/openstackassistant-upgrade",
			AssistantSA:           "system:serviceaccount:openstack:openstackassistant-upgrade",
			WorkflowTool:          "gitops_propose_version_update",
			ReadinessReportDigest: "sha256:9f86d081884c7d659a2feaa0c55ad015",
			CorrelationID:         "corr-1234",
		},
	)

	res, err := client.ProposeChange(context.Background(), branch, commitMsg, func(ws *Workspace) ([]string, error) {
		rel := "clusters/prod/controlplane/openstack-version.yaml"
		full := filepath.Join(ws.Dir, filepath.FromSlash(rel))
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, err
		}
		updated := strings.Replace(string(raw), `"0.0.1"`, `"0.0.2"`, 1)
		if err := os.WriteFile(full, []byte(updated), 0o644); err != nil {
			return nil, err
		}
		return []string{rel}, nil
	}, nil)
	if err != nil {
		t.Fatalf("ProposeChange failed: %v", err)
	}
	if !res.Signed || !validator.IsValidCommitSHA(res.CommitSHA) {
		t.Fatalf("expected signed commit with valid 40-char SHA, got %+v", res)
	}

	// Verify the commit actually has an SSH signature and provenance trailers in proposalBare,
	// while prodBare does NOT have the proposal branch (two-repo isolation!).
	prodRefs := runCmd(t, mirrorRoot, "git", "--git-dir="+prodBare, "for-each-ref")
	if strings.Contains(prodRefs, branch) {
		t.Fatalf("two-repo isolation violated: branch %q appeared in prodBare", branch)
	}
	rawCommit := runCmd(t, mirrorRoot, "git", "--git-dir="+proposalBare, "cat-file", "-p", res.CommitSHA)
	if !strings.Contains(rawCommit, "-----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("expected SSH signature in commit object:\n%s", rawCommit)
	}
	if !strings.Contains(rawCommit, "Workflow-Tool: gitops_propose_version_update") {
		t.Fatalf("expected provenance trailer in commit:\n%s", rawCommit)
	}

	// ListProposalBranches should see the open branch on proposalBare
	openBranches, err := client.ListProposalBranches(context.Background(), "ai-proposed/")
	if err != nil {
		t.Fatalf("ListProposalBranches failed: %v", err)
	}
	if len(openBranches) != 1 || openBranches[0].Name != branch {
		t.Fatalf("unexpected open branches: %+v", openBranches)
	}

	// Before human merge: FindMergedProposalCommit must report NOT merged
	merged, _, _, err := client.FindMergedProposalCommit(context.Background(), branch)
	if err != nil {
		t.Fatalf("FindMergedProposalCommit before merge failed: %v", err)
	}
	if merged {
		t.Fatal("expected proposal NOT to be reported merged before human merge")
	}

	// Simulate human administrator fetching from proposal mirror, merging --no-ff into prod main, and pushing
	humanDir := filepath.Join(t.TempDir(), "human")
	runCmd(t, filepath.Dir(humanDir), "git", "clone", prodBare, humanDir)
	runCmd(t, humanDir, "git", "remote", "add", "proposals", proposalBare)
	runCmd(t, humanDir, "git", "fetch", "proposals", branch)
	runCmd(t, humanDir, "git", "merge", "--no-ff", "proposals/"+branch, "-m", "Merge reviewed RHOSO update")
	expectedMergeSHA := strings.TrimSpace(runCmd(t, humanDir, "git", "rev-parse", "HEAD"))
	runCmd(t, humanDir, "git", "push", "origin", "main")

	// After human merge: FindMergedProposalCommit must return merged=true and exact 40-char merge SHA
	merged, mergedSHA, _, err := client.FindMergedProposalCommit(context.Background(), branch)
	if err != nil {
		t.Fatalf("FindMergedProposalCommit after merge failed: %v", err)
	}
	if !merged || mergedSHA != expectedMergeSHA {
		t.Fatalf("expected merged=true sha=%s, got merged=%v sha=%s", expectedMergeSHA, merged, mergedSHA)
	}
}
