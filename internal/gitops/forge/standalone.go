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
	"fmt"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

// StandaloneAdapter supports standalone bare Git servers (plain SSH/HTTPS,
// Gitolite, cgit, Gogs-without-PRs, air-gapped environments) with zero forge
// API calls. It supports both single-repo (with pre-receive hook) and
// two-repository proposal-mirror isolation.
type StandaloneAdapter struct {
	repoPol   policy.RepositoryPolicy
	gitClient *gittransport.Client
}

// NewStandaloneAdapter builds a standalone bare-Git ForgeAdapter.
func NewStandaloneAdapter(repoPol policy.RepositoryPolicy, gitClient *gittransport.Client) *StandaloneAdapter {
	return &StandaloneAdapter{
		repoPol:   repoPol,
		gitClient: gitClient,
	}
}

func (s *StandaloneAdapter) CreateOrUpdateProposal(_ context.Context, req ProposalRequest) (*ProposalRef, error) {
	if err := s.gitClient.ValidateProposalBranch(req.Branch); err != nil {
		return nil, err
	}
	return &ProposalRef{
		ID:             req.Branch,
		Kind:           "branch",
		Branch:         req.Branch,
		HeadCommitSHA:  req.CommitSHA,
		ReviewCommands: s.buildReviewCommands(req.Branch),
	}, nil
}

func (s *StandaloneAdapter) GetProposalStatus(ctx context.Context, proposalID string) (*ProposalStatus, error) {
	if err := s.gitClient.ValidateProposalBranch(proposalID); err != nil {
		return nil, fmt.Errorf("standalone proposalId must be a proposal branch name: %w", err)
	}
	merged, mergedSHA, headSHA, err := s.gitClient.FindMergedProposalCommit(ctx, proposalID)
	if err != nil {
		return nil, err
	}
	state := "open"
	if merged {
		state = "merged"
	}
	return &ProposalStatus{
		ProposalID:     proposalID,
		State:          state,
		Branch:         proposalID,
		BaseBranch:     s.repoPol.BaseBranch,
		HeadCommitSHA:  headSHA,
		MergeCommitSHA: mergedSHA,
		ReviewCommands: s.buildReviewCommands(proposalID),
	}, nil
}

func (s *StandaloneAdapter) ListOpenProposals(ctx context.Context, branchPrefix string) ([]ProposalRef, error) {
	if branchPrefix == "" {
		branchPrefix = s.repoPol.BranchPrefix
	}
	branches, err := s.gitClient.ListProposalBranches(ctx, branchPrefix)
	if err != nil {
		return nil, err
	}
	out := make([]ProposalRef, 0, len(branches))
	for _, b := range branches {
		// Only count branches not yet merged into baseBranch as open proposals.
		merged, _, _, err := s.gitClient.FindMergedProposalCommit(ctx, b.Name)
		if err == nil && merged {
			continue
		}
		out = append(out, ProposalRef{
			ID:             b.Name,
			Kind:           "branch",
			Branch:         b.Name,
			HeadCommitSHA:  b.SHA,
			ReviewCommands: s.buildReviewCommands(b.Name),
		})
	}
	return out, nil
}

func (s *StandaloneAdapter) GetMergedCommitSHA(ctx context.Context, proposalID string) (string, error) {
	st, err := s.GetProposalStatus(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if st.State != "merged" {
		return "", fmt.Errorf("proposal branch %q has not been merged into protected branch %q", proposalID, s.repoPol.BaseBranch)
	}
	if !validator.IsValidCommitSHA(st.MergeCommitSHA) {
		return "", fmt.Errorf("proposal branch %q merged SHA %q is invalid", proposalID, st.MergeCommitSHA)
	}
	return st.MergeCommitSHA, nil
}

func (s *StandaloneAdapter) buildReviewCommands(branch string) []string {
	base := s.repoPol.BaseBranch
	if s.repoPol.ProposalRepoURL != "" && s.repoPol.ProposalRepoURL != s.repoPol.RepoURL {
		// Two-Repository Proposal-Mirror workflow
		return []string{
			fmt.Sprintf("git remote get-url proposals >/dev/null 2>&1 || git remote add proposals %s", s.repoPol.ProposalRepoURL),
			fmt.Sprintf("git fetch origin %s && git fetch proposals %s", base, branch),
			fmt.Sprintf("git log --show-signature origin/%s..proposals/%s", base, branch),
			fmt.Sprintf("git diff origin/%s...proposals/%s", base, branch),
			fmt.Sprintf("git checkout %s && git merge --no-ff --gpg-sign proposals/%s && git push origin %s", base, branch, base),
		}
	}
	// Single-Repository Bare Git workflow
	return []string{
		fmt.Sprintf("git fetch origin %s %s", base, branch),
		fmt.Sprintf("git log --show-signature origin/%s..origin/%s", base, branch),
		fmt.Sprintf("git diff origin/%s...origin/%s", base, branch),
		fmt.Sprintf("git checkout %s && git merge --no-ff --gpg-sign origin/%s && git push origin %s", base, branch, base),
	}
}
