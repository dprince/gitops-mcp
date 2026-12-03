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

// Package forge provides a pluggable ForgeAdapter abstraction supporting
// GitHub, GitLab, Forgejo/Gitea, and Standalone Bare Git servers.
package forge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

// ProposalRequest carries the metadata needed to open or report a GitOps proposal.
type ProposalRequest struct {
	Branch      string
	BaseBranch  string
	Title       string
	Body        string
	CommitSHA   string
	Environment string
	Component   string // "controlPlaneVersion" or "dataPlaneDeployments"
}

// ProposalRef identifies an opened PR, MR, or standalone proposal branch.
type ProposalRef struct {
	ID             string   `json:"proposalId"`
	Kind           string   `json:"kind"` // "pull_request", "merge_request", or "branch"
	URL            string   `json:"url,omitempty"`
	Branch         string   `json:"branch"`
	HeadCommitSHA  string   `json:"headCommitSha,omitempty"`
	ReviewCommands []string `json:"reviewCommands,omitempty"`
}

// CheckSummary summarizes a CI check run or commit status.
type CheckSummary struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion,omitempty"`
}

// ProposalStatus describes the review/CI/merge state of a proposal.
type ProposalStatus struct {
	ProposalID     string         `json:"proposalId"`
	State          string         `json:"state"` // "open", "merged", "closed"
	Branch         string         `json:"branch,omitempty"`
	BaseBranch     string         `json:"baseBranch,omitempty"`
	URL            string         `json:"url,omitempty"`
	HeadCommitSHA  string         `json:"headCommitSha,omitempty"`
	MergeCommitSHA string         `json:"mergeCommitSha,omitempty"`
	Approvals      int            `json:"approvals"`
	Checks         []CheckSummary `json:"checks,omitempty"`
	ReviewCommands []string       `json:"reviewCommands,omitempty"`
}

// ForgeAdapter abstracts review/merge tracking across Git servers.
// Importantly, NO ForgeAdapter method ever approves or merges a proposal.
type ForgeAdapter interface {
	CreateOrUpdateProposal(ctx context.Context, req ProposalRequest) (*ProposalRef, error)
	GetProposalStatus(ctx context.Context, proposalID string) (*ProposalStatus, error)
	ListOpenProposals(ctx context.Context, branchPrefix string) ([]ProposalRef, error)
	GetMergedCommitSHA(ctx context.Context, proposalID string) (string, error)
}

// AdapterConfig holds runtime credentials and dependencies for building a ForgeAdapter.
type AdapterConfig struct {
	RepoPolicy      policy.RepositoryPolicy
	Token           string // Static PAT/Project Access Token (GitLab/Forgejo/optional GitHub)
	GitHubAppKeyPEM []byte // RSA private key PEM for GitHub App JWT minting
	GitClient       *gittransport.Client
	HTTPClient      *http.Client // Optional override (defaults to hardened TLS client)
}

// NewHTTPClient builds an HTTP client enforcing TLS 1.2+, optional custom CA,
// and blocking cross-host redirects so credentials are never leaked on redirect.
func NewHTTPClient(caBundleFile string) (*http.Client, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if strings.TrimSpace(caBundleFile) != "" {
		caPEM, err := os.ReadFile(caBundleFile)
		if err != nil {
			return nil, fmt.Errorf("reading forge CA bundle %s: %w", caBundleFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("failed to parse forge CA bundle %s", caBundleFile)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("refusing cross-host redirect from %q to %q", via[0].URL.Host, req.URL.Host)
			}
			return nil
		},
	}, nil
}

// NewAdapter constructs the ForgeAdapter configured by cfg.RepoPolicy.Forge.
func NewAdapter(cfg AdapterConfig) (ForgeAdapter, error) {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		var err error
		httpClient, err = NewHTTPClient(cfg.RepoPolicy.CABundleFile)
		if err != nil {
			return nil, err
		}
	}

	switch cfg.RepoPolicy.Forge {
	case policy.ForgeGitHub:
		return NewGitHubAdapter(cfg.RepoPolicy, cfg.Token, cfg.GitHubAppKeyPEM, httpClient)
	case policy.ForgeGitLab:
		return NewGitLabAdapter(cfg.RepoPolicy, cfg.Token, httpClient)
	case policy.ForgeForgejo:
		return NewForgejoAdapter(cfg.RepoPolicy, cfg.Token, httpClient)
	case policy.ForgeBitbucket:
		return NewBitbucketAdapter(cfg.RepoPolicy, cfg.Token, httpClient)
	case policy.ForgeGerrit:
		return NewGerritAdapter(cfg.RepoPolicy, cfg.Token, httpClient)
	case policy.ForgeStandalone:
		if cfg.GitClient == nil {
			return nil, fmt.Errorf("standalone forge adapter requires a gittransport.Client")
		}
		return NewStandaloneAdapter(cfg.RepoPolicy, cfg.GitClient), nil
	default:
		return nil, fmt.Errorf("unsupported forge %q", cfg.RepoPolicy.Forge)
	}
}
