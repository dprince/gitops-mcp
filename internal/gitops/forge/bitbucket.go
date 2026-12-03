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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

const defaultBitbucketAPIURL = "https://api.bitbucket.org/2.0"

// BitbucketAdapter interacts with Bitbucket Cloud REST API v2.0 using a
// single-repository Access Token (never approving or merging PRs).
type BitbucketAdapter struct {
	repoPol    policy.RepositoryPolicy
	apiURL     string
	token      string
	httpClient *http.Client
}

// NewBitbucketAdapter builds a Bitbucket ForgeAdapter.
func NewBitbucketAdapter(repoPol policy.RepositoryPolicy, token string, httpClient *http.Client) (*BitbucketAdapter, error) {
	if repoPol.Owner == "" || repoPol.Name == "" {
		return nil, fmt.Errorf("bitbucket forge requires repository.owner (workspace) and repository.name (repo slug)")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("bitbucket forge requires a Repository Access Token")
	}
	apiURL := strings.TrimRight(repoPol.APIURL, "/")
	if apiURL == "" {
		apiURL = defaultBitbucketAPIURL
	}
	return &BitbucketAdapter{
		repoPol:    repoPol,
		apiURL:     apiURL,
		token:      strings.TrimSpace(token),
		httpClient: httpClient,
	}, nil
}

type bitbucketPR struct {
	ID    int    `json:"id"`
	State string `json:"state"` // OPEN, MERGED, DECLINED, SUPERSEDED
	Links struct {
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"links"`
	Source struct {
		Branch struct {
			Name string `json:"name"`
		} `json:"branch"`
		Commit struct {
			Hash string `json:"hash"`
		} `json:"commit"`
	} `json:"source"`
	Destination struct {
		Branch struct {
			Name string `json:"name"`
		} `json:"branch"`
	} `json:"destination"`
	MergeCommit *struct {
		Hash string `json:"hash"`
	} `json:"merge_commit"`
	Participants []struct {
		Approved bool `json:"approved"`
	} `json:"participants"`
}

func (b *BitbucketAdapter) CreateOrUpdateProposal(ctx context.Context, req ProposalRequest) (*ProposalRef, error) {
	openPRs, err := b.listOpenRaw(ctx)
	if err != nil {
		return nil, err
	}
	var existing *bitbucketPR
	for i := range openPRs {
		if openPRs[i].Source.Branch.Name == req.Branch && openPRs[i].Destination.Branch.Name == req.BaseBranch {
			existing = &openPRs[i]
			break
		}
	}

	var pr bitbucketPR
	if existing != nil {
		payload := map[string]any{
			"title":       req.Title,
			"description": req.Body,
		}
		if err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("/repositories/%s/%s/pullrequests/%d", b.repoPol.Owner, b.repoPol.Name, existing.ID), payload, &pr); err != nil {
			return nil, err
		}
	} else {
		payload := map[string]any{
			"title":       req.Title,
			"description": req.Body,
			"source": map[string]any{
				"branch": map[string]any{"name": req.Branch},
			},
			"destination": map[string]any{
				"branch": map[string]any{"name": req.BaseBranch},
			},
		}
		if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("/repositories/%s/%s/pullrequests", b.repoPol.Owner, b.repoPol.Name), payload, &pr); err != nil {
			return nil, err
		}
	}

	return &ProposalRef{
		ID:            strconv.Itoa(pr.ID),
		Kind:          "pull_request",
		URL:           pr.Links.HTML.Href,
		Branch:        req.Branch,
		HeadCommitSHA: req.CommitSHA,
	}, nil
}

func (b *BitbucketAdapter) GetProposalStatus(ctx context.Context, proposalID string) (*ProposalStatus, error) {
	prID, err := parsePositiveID(proposalID)
	if err != nil {
		return nil, err
	}
	var pr bitbucketPR
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repositories/%s/%s/pullrequests/%d", b.repoPol.Owner, b.repoPol.Name, prID), nil, &pr); err != nil {
		return nil, err
	}

	state := strings.ToLower(pr.State)
	if state == "declined" || state == "superseded" {
		state = "closed"
	}

	approvals := 0
	for _, p := range pr.Participants {
		if p.Approved {
			approvals++
		}
	}

	mergeSHA := ""
	if pr.MergeCommit != nil {
		mergeSHA = pr.MergeCommit.Hash
	}

	var checks []CheckSummary
	var statuses struct {
		Values []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"values"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repositories/%s/%s/pullrequests/%d/statuses", b.repoPol.Owner, b.repoPol.Name, prID), nil, &statuses); err == nil {
		for _, s := range statuses.Values {
			checks = append(checks, CheckSummary{Name: s.Name, Status: strings.ToLower(s.State)})
		}
	}

	return &ProposalStatus{
		ProposalID:     strconv.Itoa(pr.ID),
		State:          state,
		Branch:         pr.Source.Branch.Name,
		BaseBranch:     pr.Destination.Branch.Name,
		URL:            pr.Links.HTML.Href,
		HeadCommitSHA:  pr.Source.Commit.Hash,
		MergeCommitSHA: mergeSHA,
		Approvals:      approvals,
		Checks:         checks,
	}, nil
}

func (b *BitbucketAdapter) ListOpenProposals(ctx context.Context, branchPrefix string) ([]ProposalRef, error) {
	if branchPrefix == "" {
		branchPrefix = b.repoPol.BranchPrefix
	}
	openPRs, err := b.listOpenRaw(ctx)
	if err != nil {
		return nil, err
	}
	var out []ProposalRef
	for _, pr := range openPRs {
		if pr.Destination.Branch.Name != b.repoPol.BaseBranch || !strings.HasPrefix(pr.Source.Branch.Name, branchPrefix) {
			continue
		}
		out = append(out, ProposalRef{
			ID:            strconv.Itoa(pr.ID),
			Kind:          "pull_request",
			URL:           pr.Links.HTML.Href,
			Branch:        pr.Source.Branch.Name,
			HeadCommitSHA: pr.Source.Commit.Hash,
		})
	}
	return out, nil
}

func (b *BitbucketAdapter) GetMergedCommitSHA(ctx context.Context, proposalID string) (string, error) {
	st, err := b.GetProposalStatus(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if st.State != "merged" {
		return "", fmt.Errorf("bitbucket PR #%s is in state %q, not merged", proposalID, st.State)
	}
	if st.BaseBranch != b.repoPol.BaseBranch {
		return "", fmt.Errorf("bitbucket PR #%s targeted %q instead of protected baseBranch %q", proposalID, st.BaseBranch, b.repoPol.BaseBranch)
	}
	if !validator.IsValidCommitSHA(st.MergeCommitSHA) {
		return "", fmt.Errorf("bitbucket PR #%s has invalid merge_commit hash %q (must be full 40-char SHA)", proposalID, st.MergeCommitSHA)
	}
	return st.MergeCommitSHA, nil
}

func (b *BitbucketAdapter) listOpenRaw(ctx context.Context) ([]bitbucketPR, error) {
	var page struct {
		Values []bitbucketPR `json:"values"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repositories/%s/%s/pullrequests?state=OPEN&pagelen=50", b.repoPol.Owner, b.repoPol.Name), nil, &page); err != nil {
		return nil, err
	}
	return page.Values, nil
}

func (b *BitbucketAdapter) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.apiURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "openstack-gitops-mcp")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("bitbucket API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("bitbucket API %s %s returned status %d", method, path, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decoding bitbucket API response: %w", err)
		}
	}
	return nil
}
