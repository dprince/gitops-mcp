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

// Package policy loads and validates the administrator-owned immutable policy
// configuration for openstack-gitops-mcp.
package policy

import (
	"fmt"
	"os"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	ForgeGitHub     = "github"
	ForgeGitLab     = "gitlab"
	ForgeForgejo    = "forgejo"
	ForgeBitbucket  = "bitbucket"
	ForgeGerrit     = "gerrit"
	ForgeStandalone = "standalone"

	DefaultBaseBranch             = "main"
	DefaultBranchPrefix           = "ai-proposed/"
	DefaultMaxOpenProposals       = 3
	DefaultMaxDiffBytes           = 8192
	DefaultMaxRationaleChars      = 2000
	DefaultRequestsPerMinutePerSA = 10
	DefaultMaxArchiveBytes        = 1 << 20 // 1 MiB per-overlay checkout archive cap
	DefaultEditProfileMaxFiles    = 4
)

// Policy is the root administrator-owned configuration loaded from policy.yaml.
type Policy struct {
	Repositories map[string]*RepositoryOverlay `yaml:"repositories"`
	Auth         AuthPolicy                    `yaml:"auth"`
	Limits       LimitsPolicy                  `yaml:"limits"`
}

// RepositoryOverlay is one configured GitOps overlay repository the agent may
// check out (read-only snapshot) and propose patches against.
type RepositoryOverlay struct {
	RepositoryPolicy `yaml:",inline"`
	// AllowedPaths are repo-relative globs that bound what the checkout snapshot
	// archive exposes to the agent (read scope).
	AllowedPaths []string `yaml:"allowedPaths"`
	// ArgoApp is an optional discovery hint naming the Argo CD Application that
	// deploys this overlay, so the agent knows which revision to pin to. Metadata only.
	ArgoApp string `yaml:"argoApp,omitempty"`
	// Description is optional free-text guidance shown to the agent by
	// gitops_list_overlays (what the overlay deploys and which changes belong
	// in it). Metadata only; it grants no authority.
	Description string `yaml:"description,omitempty"`
	// EditProfile is the mandatory Semantic Diff Gate governing what the agent may
	// change when submitting a patch (write scope).
	EditProfile *PatchProfile `yaml:"editProfile"`
}

// RepositoryPolicy defines the target Git repository, forge adapter, and push safety settings.
type RepositoryPolicy struct {
	// Forge selects the review adapter: github | gitlab | forgejo | bitbucket | gerrit | standalone.
	Forge string `yaml:"forge"`
	// RepoURL is the authoritative GitOps repository URL (HTTPS or SSH).
	RepoURL string `yaml:"repoURL"`
	// ProposalRepoURL, when set, directs bot pushes to a separate proposal repository
	// while reading baseBranch from RepoURL (two-repo isolation for bare Git servers).
	ProposalRepoURL string `yaml:"proposalRepoURL,omitempty"`
	// APIURL is the forge REST API base URL (e.g., https://api.github.com).
	APIURL string `yaml:"apiURL,omitempty"`
	// Owner is the repository owner/org (or GitLab group/namespace).
	Owner string `yaml:"owner,omitempty"`
	// Name is the repository/project name.
	Name string `yaml:"name,omitempty"`
	// GitLabProjectID optionally overrides URL-encoded owner/name for GitLab.
	GitLabProjectID string `yaml:"gitlabProjectID,omitempty"`
	// GitHubAppID and GitHubInstallationID configure GitHub App token minting.
	GitHubAppID          int64 `yaml:"githubAppID,omitempty"`
	GitHubInstallationID int64 `yaml:"githubInstallationID,omitempty"`
	// BaseBranch is the protected target branch (default: "main").
	BaseBranch string `yaml:"baseBranch,omitempty"`
	// BranchPrefix restricts all bot-pushed branches (default: "ai-proposed/").
	BranchPrefix string `yaml:"branchPrefix,omitempty"`
	// MaxOpenProposals caps concurrent open bot PRs/branches (default: 3).
	MaxOpenProposals int `yaml:"maxOpenProposals,omitempty"`
	// RequireSignedCommits requires an SSH signing key for every bot commit.
	RequireSignedCommits bool `yaml:"requireSignedCommits"`
	// SSHKnownHostsFile points to a pinned known_hosts file for SSH remotes.
	SSHKnownHostsFile string `yaml:"sshKnownHostsFile,omitempty"`
	// CABundleFile points to a custom CA bundle for HTTPS Git / forge API calls.
	CABundleFile string `yaml:"caBundleFile,omitempty"`
	// ForgeTokenFile optionally overrides the global --forge-token-file for this overlay
	// (for example, to bind each GitLab overlay to its own repo-scoped Project Access Token).
	ForgeTokenFile string `yaml:"forgeTokenFile,omitempty"`
	// GitTokenFile optionally overrides the global --git-token-file for this overlay.
	GitTokenFile string `yaml:"gitTokenFile,omitempty"`
	// AuthorName and AuthorEmail set Git commit author/committer metadata.
	AuthorName  string `yaml:"authorName,omitempty"`
	AuthorEmail string `yaml:"authorEmail,omitempty"`
}

// EffectivePushURL returns ProposalRepoURL when configured, otherwise RepoURL.
func (r RepositoryPolicy) EffectivePushURL() string {
	if r.ProposalRepoURL != "" {
		return r.ProposalRepoURL
	}
	return r.RepoURL
}

// AuthPolicy defines workload identity verification via Kubernetes TokenReview.
type AuthPolicy struct {
	// TokenReviewAudience is the mandatory projected ServiceAccount token audience.
	TokenReviewAudience string `yaml:"tokenReviewAudience"`
	// AllowedServiceAccounts is the exact allow-list of Kubernetes SA usernames,
	// e.g. "system:serviceaccount:openstack:openstackassistant-upgrade".
	AllowedServiceAccounts []string `yaml:"allowedServiceAccounts"`
}

// IsServiceAccountAllowed reports whether subject is explicitly permitted.
func (a AuthPolicy) IsServiceAccountAllowed(subject string) bool {
	for _, allowed := range a.AllowedServiceAccounts {
		if allowed == subject {
			return true
		}
	}
	return false
}

// PatchProfile defines strict Semantic Diff Gate allow-lists for a repository's
// proposed patches.
type PatchProfile struct {
	AllowedPaths      []string `yaml:"allowedPaths"`
	AllowedGVKs       []string `yaml:"allowedGVKs"`
	AllowedFieldPaths []string `yaml:"allowedFieldPaths"`
	DeniedFieldPaths  []string `yaml:"deniedFieldPaths,omitempty"`
	AllowFileCreation bool     `yaml:"allowFileCreation,omitempty"`
	AllowFileDeletion bool     `yaml:"allowFileDeletion,omitempty"`
	MaxFiles          int      `yaml:"maxFiles,omitempty"`
}

// LimitsPolicy bounds request rates, diff sizes, rationale lengths, and archive sizes.
type LimitsPolicy struct {
	MaxDiffBytes           int `yaml:"maxDiffBytes,omitempty"`
	MaxRationaleChars      int `yaml:"maxRationaleChars,omitempty"`
	MaxArchiveBytes        int `yaml:"maxArchiveBytes,omitempty"`
	RequestsPerMinutePerSA int `yaml:"requestsPerMinutePerSA,omitempty"`
}

// LoadFile reads, parses, applies defaults to, and validates a policy YAML file.
func LoadFile(filePath string) (*Policy, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("reading policy file %s: %w", filePath, err)
	}
	return Parse(data)
}

// Parse unmarshals, applies safe defaults to, and validates policy YAML bytes.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parsing policy YAML: %w", err)
	}
	p.applyDefaults()
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) applyDefaults() {
	if p.Limits.MaxDiffBytes <= 0 {
		p.Limits.MaxDiffBytes = DefaultMaxDiffBytes
	}
	if p.Limits.MaxRationaleChars <= 0 {
		p.Limits.MaxRationaleChars = DefaultMaxRationaleChars
	}
	if p.Limits.MaxArchiveBytes <= 0 {
		p.Limits.MaxArchiveBytes = DefaultMaxArchiveBytes
	}
	if p.Limits.RequestsPerMinutePerSA <= 0 {
		p.Limits.RequestsPerMinutePerSA = DefaultRequestsPerMinutePerSA
	}
	for _, ov := range p.Repositories {
		if ov == nil {
			continue
		}
		if ov.BaseBranch == "" {
			ov.BaseBranch = DefaultBaseBranch
		}
		if ov.BranchPrefix == "" {
			ov.BranchPrefix = DefaultBranchPrefix
		}
		if ov.MaxOpenProposals <= 0 {
			ov.MaxOpenProposals = DefaultMaxOpenProposals
		}
		if ov.AuthorName == "" {
			ov.AuthorName = "openstack-gitops-mcp"
		}
		if ov.AuthorEmail == "" {
			ov.AuthorEmail = "openstack-gitops-mcp@openstack.local"
		}
		if ov.EditProfile != nil && ov.EditProfile.MaxFiles <= 0 {
			ov.EditProfile.MaxFiles = DefaultEditProfileMaxFiles
		}
	}
}

// Validate enforces fail-closed invariants on the administrator policy.
func (p *Policy) Validate() error {
	if strings.TrimSpace(p.Auth.TokenReviewAudience) == "" {
		return fmt.Errorf("auth.tokenReviewAudience is required")
	}
	if len(p.Auth.AllowedServiceAccounts) == 0 {
		return fmt.Errorf("auth.allowedServiceAccounts must list at least one ServiceAccount")
	}
	if len(p.Repositories) == 0 {
		return fmt.Errorf("repositories must define at least one overlay")
	}
	for id, ov := range p.Repositories {
		if ov == nil {
			return fmt.Errorf("repository overlay %q cannot be nil", id)
		}
		if err := validateOverlayID(id); err != nil {
			return err
		}
		if err := ov.validate(id); err != nil {
			return err
		}
	}
	return nil
}

func (ov *RepositoryOverlay) validate(id string) error {
	switch ov.Forge {
	case ForgeGitHub, ForgeGitLab, ForgeForgejo, ForgeBitbucket, ForgeGerrit, ForgeStandalone:
	default:
		return fmt.Errorf("overlay %q: unsupported forge %q (expected github, gitlab, forgejo, bitbucket, gerrit, or standalone)", id, ov.Forge)
	}
	if strings.TrimSpace(ov.RepoURL) == "" {
		return fmt.Errorf("overlay %q: repoURL is required", id)
	}
	if !strings.HasSuffix(ov.BranchPrefix, "/") || strings.HasPrefix(ov.BranchPrefix, "/") || strings.Contains(ov.BranchPrefix, "..") {
		return fmt.Errorf("overlay %q: branchPrefix %q must be a safe non-empty prefix ending with '/'", id, ov.BranchPrefix)
	}
	if ov.BranchPrefix == ov.BaseBranch+"/" {
		return fmt.Errorf("overlay %q: branchPrefix must not match baseBranch", id)
	}
	if len(ov.AllowedPaths) == 0 {
		return fmt.Errorf("overlay %q: allowedPaths must list at least one repo-relative glob", id)
	}
	for _, ap := range ov.AllowedPaths {
		if err := ValidateRepoRelativePath(ap); err != nil {
			return fmt.Errorf("overlay %q allowedPath %q: %w", id, ap, err)
		}
	}
	if ov.EditProfile == nil {
		return fmt.Errorf("overlay %q: editProfile is required", id)
	}
	prof := ov.EditProfile
	if len(prof.AllowedPaths) == 0 || len(prof.AllowedGVKs) == 0 || len(prof.AllowedFieldPaths) == 0 {
		return fmt.Errorf("overlay %q editProfile must configure allowedPaths, allowedGVKs, and allowedFieldPaths", id)
	}
	for _, ap := range prof.AllowedPaths {
		if err := ValidateRepoRelativePath(ap); err != nil {
			return fmt.Errorf("overlay %q editProfile allowedPath %q: %w", id, ap, err)
		}
	}
	return nil
}

func validateOverlayID(id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("repository overlay id must not be empty")
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return fmt.Errorf("repository overlay id %q must be alphanumeric with '-' or '_'", id)
		}
	}
	return nil
}

// ValidateRepoRelativePath ensures p is a clean relative path inside the repository
// and never targets forbidden governance or Git metadata directories.
// Trailing "/*" or "/**" glob suffixes are permitted for allow-list globs.
func ValidateRepoRelativePath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("path must not be empty")
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must be relative to repository root", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q must not contain '..'", p)
		}
	}
	// Strip trailing glob segments before checking the forbidden-area prefix.
	check := p
	check = strings.TrimSuffix(check, "/**")
	check = strings.TrimSuffix(check, "/*")
	cleaned := path.Clean(check)
	forbiddenPrefixes := []string{".git", ".github", ".gitlab-ci.yml", "CODEOWNERS", "argocd", "policies"}
	for _, f := range forbiddenPrefixes {
		if cleaned == f || strings.HasPrefix(cleaned, f+"/") {
			return fmt.Errorf("path %q targets forbidden repository area %q", p, f)
		}
	}
	return nil
}

// Overlay looks up a configured repository overlay by id.
func (p *Policy) Overlay(id string) (*RepositoryOverlay, error) {
	ov, ok := p.Repositories[id]
	if !ok || ov == nil {
		return nil, fmt.Errorf("unknown repository overlay %q", id)
	}
	return ov, nil
}
