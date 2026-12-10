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

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExamplePolicyFileParses(t *testing.T) {
	path := filepath.Join("..", "..", "..", "examples", "policy.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("example policy not found: %v", err)
	}
	if _, err := LoadFile(path); err != nil {
		t.Fatalf("examples/policy.yaml failed strict validation: %v", err)
	}
}

const validPolicyYAML = `
repositories:
  prod-controlplane:
    forge: standalone
    repoURL: ssh://git@git.internal.corp/rhoso-gitops.git
    proposalRepoURL: ssh://git@git.internal.corp/rhoso-gitops-proposals.git
    sshKnownHostsFile: /etc/gitops-mcp/ssh/known_hosts
    requireSignedCommits: true
    argoApp: rhoso-prod-ctlplane
    allowedPaths:
      - clusters/prod/**
    editProfile:
      allowedPaths:
        - clusters/prod/**/*.yaml
      allowedGVKs:
        - core.openstack.org/v1beta1/OpenStackVersion
      allowedFieldPaths:
        - /spec/targetVersion
auth:
  tokenReviewAudience: openstack-gitops-mcp.rhoso-gitops
  allowedServiceAccounts:
    - system:serviceaccount:openstack:openstackassistant-upgrade
`

func TestParseValidPolicyAndDefaults(t *testing.T) {
	p, err := Parse([]byte(validPolicyYAML))
	if err != nil {
		t.Fatalf("expected valid policy, got error: %v", err)
	}
	ov, err := p.Overlay("prod-controlplane")
	if err != nil {
		t.Fatalf("expected overlay: %v", err)
	}
	if ov.BaseBranch != "main" {
		t.Fatalf("expected default baseBranch main, got %q", ov.BaseBranch)
	}
	if ov.BranchPrefix != "ai-proposed/" {
		t.Fatalf("expected default branchPrefix ai-proposed/, got %q", ov.BranchPrefix)
	}
	if ov.MaxOpenProposals != DefaultMaxOpenProposals {
		t.Fatalf("expected default maxOpenProposals, got %d", ov.MaxOpenProposals)
	}
	if ov.EditProfile.MaxFiles != DefaultEditProfileMaxFiles {
		t.Fatalf("expected default editProfile maxFiles, got %d", ov.EditProfile.MaxFiles)
	}
	if ov.EffectivePushURL() != "ssh://git@git.internal.corp/rhoso-gitops-proposals.git" {
		t.Fatalf("unexpected effective push URL: %q", ov.EffectivePushURL())
	}
	if p.Limits.MaxArchiveBytes != DefaultMaxArchiveBytes {
		t.Fatalf("expected default maxArchiveBytes, got %d", p.Limits.MaxArchiveBytes)
	}
	if !p.Auth.IsServiceAccountAllowed("system:serviceaccount:openstack:openstackassistant-upgrade") {
		t.Fatal("expected SA to be allowed")
	}
	if p.Auth.IsServiceAccountAllowed("system:serviceaccount:openstack:other") {
		t.Fatal("expected other SA to be rejected")
	}
	if _, err := p.Overlay("nope"); err == nil {
		t.Fatal("expected unknown overlay to error")
	}
}

func TestValidateRepoRelativePathRejectsForbidden(t *testing.T) {
	bad := []string{
		"",
		"/etc/passwd",
		"../escape/file.yaml",
		".git/config",
		".github/workflows/ci.yaml",
		"argocd/app.yaml",
		"CODEOWNERS",
		"policies/rule.rego",
		".git/**",
		"argocd/**",
	}
	for _, p := range bad {
		if err := ValidateRepoRelativePath(p); err == nil {
			t.Errorf("expected path %q to be rejected", p)
		}
	}
	good := []string{"clusters/prod/**", "clusters/prod/*.yaml", "overlays/base/kustomization.yaml"}
	for _, p := range good {
		if err := ValidateRepoRelativePath(p); err != nil {
			t.Errorf("expected path %q to be accepted, got %v", p, err)
		}
	}
}

func TestParseRejectsInvalidPolicies(t *testing.T) {
	const auth = `
auth:
  tokenReviewAudience: aud
  allowedServiceAccounts:
    - system:serviceaccount:openstack:openstackassistant-upgrade
`
	cases := map[string]string{
		"no-repositories": auth,
		"missing-editProfile": `
repositories:
  r1:
    forge: github
    repoURL: https://github.com/o/r.git
    allowedPaths: [clusters/prod/**]
` + auth,
		"missing-allowedPaths": `
repositories:
  r1:
    forge: github
    repoURL: https://github.com/o/r.git
    editProfile:
      allowedPaths: [clusters/prod/**]
      allowedGVKs: [core.openstack.org/v1beta1/OpenStackVersion]
      allowedFieldPaths: [/spec/targetVersion]
` + auth,
		"bad-forge": `
repositories:
  r1:
    forge: svn
    repoURL: https://x/r.git
    allowedPaths: [clusters/prod/**]
    editProfile:
      allowedPaths: [clusters/prod/**]
      allowedGVKs: [g]
      allowedFieldPaths: [/x]
` + auth,
		"forbidden-allowedPath": `
repositories:
  r1:
    forge: github
    repoURL: https://x/r.git
    allowedPaths: [.git/**]
    editProfile:
      allowedPaths: [clusters/prod/**]
      allowedGVKs: [g]
      allowedFieldPaths: [/x]
` + auth,
		"unknown-field": `
repositories:
  r1:
    forge: github
    repoURL: https://x/r.git
    bogusField: true
    allowedPaths: [clusters/prod/**]
    editProfile:
      allowedPaths: [clusters/prod/**]
      allowedGVKs: [g]
      allowedFieldPaths: [/x]
` + auth,
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(y)); err == nil {
				t.Fatalf("expected policy %q to be rejected", name)
			}
		})
	}
}

func TestPerForgeFixturesParse(t *testing.T) {
	const tail = `
    allowedPaths:
      - clusters/prod/**
    editProfile:
      allowedPaths:
        - clusters/prod/**/*.yaml
      allowedGVKs:
        - core.openstack.org/v1beta1/OpenStackVersion
      allowedFieldPaths:
        - /spec/targetVersion
auth:
  tokenReviewAudience: openstack-gitops-mcp.rhoso-gitops
  allowedServiceAccounts:
    - system:serviceaccount:openstack:openstackassistant-upgrade
`
	cases := map[string]string{
		"github": `
repositories:
  prod:
    forge: github
    repoURL: https://github.com/example-org/rhoso-gitops.git
    apiURL: https://api.github.com
    owner: example-org
    name: rhoso-gitops
    requireSignedCommits: true` + tail,
		"gitlab": `
repositories:
  prod:
    forge: gitlab
    repoURL: https://gitlab.corp.local/rhoso/gitops-prod.git
    caBundleFile: /etc/gitops-mcp/ca/ca.crt` + tail,
		"gerrit": `
repositories:
  prod:
    forge: gerrit
    repoURL: ssh://bot@review.corp.local:29418/rhoso/gitops-prod
    sshKnownHostsFile: /etc/gitops-mcp/ssh/known_hosts` + tail,
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(y)); err != nil {
				t.Fatalf("fixture %s failed strict Parse: %v", name, err)
			}
		})
	}
}

func TestMultipleOverlays(t *testing.T) {
	const y = `
repositories:
  prod:
    forge: github
    repoURL: https://github.com/o/prod.git
    allowedPaths: [clusters/prod/**]
    editProfile:
      allowedPaths: [clusters/prod/**]
      allowedGVKs: [g]
      allowedFieldPaths: [/x]
  staging:
    forge: gitlab
    repoURL: https://gitlab/o/staging.git
    forgeTokenFile: /etc/gitops-mcp/credentials/staging-token
    gitTokenFile: /etc/gitops-mcp/credentials/staging-git-token
    allowedPaths: [clusters/staging/**]
    editProfile:
      allowedPaths: [clusters/staging/**]
      allowedGVKs: [g]
      allowedFieldPaths: [/x]
auth:
  tokenReviewAudience: aud
  allowedServiceAccounts: [system:serviceaccount:openstack:a]
`
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(p.Repositories) != 2 {
		t.Fatalf("expected 2 overlays, got %d", len(p.Repositories))
	}
	for _, id := range []string{"prod", "staging"} {
		if _, err := p.Overlay(id); err != nil {
			t.Fatalf("overlay %q: %v", id, err)
		}
	}
	if !strings.HasPrefix(p.Repositories["prod"].RepoURL, "https://github.com") {
		t.Fatal("unexpected prod repoURL")
	}
	if p.Repositories["staging"].ForgeTokenFile != "/etc/gitops-mcp/credentials/staging-token" {
		t.Fatalf("unexpected staging forgeTokenFile: %q", p.Repositories["staging"].ForgeTokenFile)
	}
}

func TestParseDescription(t *testing.T) {
	const y = `
repositories:
  r1:
    forge: github
    repoURL: https://github.com/o/r.git
    description: Control plane overlay for prod.
    allowedPaths: [clusters/prod/**]
    editProfile:
      allowedPaths: [clusters/prod/**]
      allowedGVKs: [core.openstack.org/v1beta1/OpenStackVersion]
      allowedFieldPaths: [/spec/targetVersion]
auth:
  tokenReviewAudience: aud
  allowedServiceAccounts:
    - system:serviceaccount:openstack:openstackassistant-upgrade
`
	p, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ov := p.Repositories["r1"]
	if ov.Description != "Control plane overlay for prod." {
		t.Fatalf("description = %q", ov.Description)
	}
}
