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
	"net/url"
	"strconv"
	"strings"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

const defaultGitLabAPIURL = "https://gitlab.com/api/v4"

// GitLabAdapter interacts with GitLab / self-hosted GitLab via a single-project
// Project Access Token (never approving or merging MRs).
type GitLabAdapter struct {
	repoPol    policy.RepositoryPolicy
	apiURL     string
	projectRef string
	token      string
	httpClient *http.Client
}

// NewGitLabAdapter builds a GitLab ForgeAdapter.
func NewGitLabAdapter(repoPol policy.RepositoryPolicy, token string, httpClient *http.Client) (*GitLabAdapter, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("gitlab forge requires a Project Access Token")
	}
	projectRef := strings.TrimSpace(repoPol.GitLabProjectID)
	if projectRef == "" {
		if repoPol.Owner == "" || repoPol.Name == "" {
			return nil, fmt.Errorf("gitlab forge requires repository.gitlabProjectID or repository.owner + repository.name")
		}
		projectRef = url.PathEscape(repoPol.Owner + "/" + repoPol.Name)
	}
	apiURL := strings.TrimRight(repoPol.APIURL, "/")
	if apiURL == "" {
		apiURL = defaultGitLabAPIURL
	}
	return &GitLabAdapter{
		repoPol:    repoPol,
		apiURL:     apiURL,
		projectRef: projectRef,
		token:      strings.TrimSpace(token),
		httpClient: httpClient,
	}, nil
}

type gitlabMR struct {
	IID            int    `json:"iid"`
	State          string `json:"state"`
	WebURL         string `json:"web_url"`
	SourceBranch   string `json:"source_branch"`
	TargetBranch   string `json:"target_branch"`
	SHA            string `json:"sha"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	HeadPipeline   *struct {
		Status string `json:"status"`
	} `json:"head_pipeline"`
}

func (g *GitLabAdapter) CreateOrUpdateProposal(ctx context.Context, req ProposalRequest) (*ProposalRef, error) {
	q := url.Values{}
	q.Set("state", "opened")
	q.Set("source_branch", req.Branch)
	q.Set("target_branch", req.BaseBranch)

	var existing []gitlabMR
	if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/projects/%s/merge_requests?%s", g.projectRef, q.Encode()), nil, &existing); err != nil {
		return nil, err
	}

	var mr gitlabMR
	if len(existing) > 0 {
		payload := map[string]any{
			"title":       req.Title,
			"description": req.Body,
		}
		if err := g.doJSON(ctx, http.MethodPut, fmt.Sprintf("/projects/%s/merge_requests/%d", g.projectRef, existing[0].IID), payload, &mr); err != nil {
			return nil, err
		}
	} else {
		payload := map[string]any{
			"source_branch": req.Branch,
			"target_branch": req.BaseBranch,
			"title":         req.Title,
			"description":   req.Body,
		}
		if err := g.doJSON(ctx, http.MethodPost, fmt.Sprintf("/projects/%s/merge_requests", g.projectRef), payload, &mr); err != nil {
			return nil, err
		}
	}

	return &ProposalRef{
		ID:            strconv.Itoa(mr.IID),
		Kind:          "merge_request",
		URL:           mr.WebURL,
		Branch:        req.Branch,
		HeadCommitSHA: req.CommitSHA,
	}, nil
}

func (g *GitLabAdapter) GetProposalStatus(ctx context.Context, proposalID string) (*ProposalStatus, error) {
	iid, err := parsePositiveID(proposalID)
	if err != nil {
		return nil, err
	}
	var mr gitlabMR
	if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/projects/%s/merge_requests/%d", g.projectRef, iid), nil, &mr); err != nil {
		return nil, err
	}

	state := mr.State
	if state == "opened" {
		state = "open"
	}

	var checks []CheckSummary
	if mr.HeadPipeline != nil {
		checks = append(checks, CheckSummary{
			Name:   "gitlab-pipeline",
			Status: mr.HeadPipeline.Status,
		})
	}

	return &ProposalStatus{
		ProposalID:     strconv.Itoa(mr.IID),
		State:          state,
		Branch:         mr.SourceBranch,
		BaseBranch:     mr.TargetBranch,
		URL:            mr.WebURL,
		HeadCommitSHA:  mr.SHA,
		MergeCommitSHA: mr.MergeCommitSHA,
		Checks:         checks,
	}, nil
}

func (g *GitLabAdapter) ListOpenProposals(ctx context.Context, branchPrefix string) ([]ProposalRef, error) {
	if branchPrefix == "" {
		branchPrefix = g.repoPol.BranchPrefix
	}
	var mrs []gitlabMR
	if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/projects/%s/merge_requests?state=opened&target_branch=%s&per_page=100", g.projectRef, url.QueryEscape(g.repoPol.BaseBranch)), nil, &mrs); err != nil {
		return nil, err
	}
	var out []ProposalRef
	for _, mr := range mrs {
		if !strings.HasPrefix(mr.SourceBranch, branchPrefix) {
			continue
		}
		out = append(out, ProposalRef{
			ID:            strconv.Itoa(mr.IID),
			Kind:          "merge_request",
			URL:           mr.WebURL,
			Branch:        mr.SourceBranch,
			HeadCommitSHA: mr.SHA,
		})
	}
	return out, nil
}

func (g *GitLabAdapter) GetMergedCommitSHA(ctx context.Context, proposalID string) (string, error) {
	st, err := g.GetProposalStatus(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if st.State != "merged" {
		return "", fmt.Errorf("merge request !%s is in state %q, not merged", proposalID, st.State)
	}
	if st.BaseBranch != g.repoPol.BaseBranch {
		return "", fmt.Errorf("merge request !%s targeted %q instead of protected baseBranch %q", proposalID, st.BaseBranch, g.repoPol.BaseBranch)
	}
	if !validator.IsValidCommitSHA(st.MergeCommitSHA) {
		return "", fmt.Errorf("merge request !%s has invalid merge_commit_sha %q", proposalID, st.MergeCommitSHA)
	}
	return st.MergeCommitSHA, nil
}

func (g *GitLabAdapter) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.apiURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", g.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "openstack-gitops-mcp")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("gitlab API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("gitlab API %s %s returned status %d", method, path, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decoding gitlab API response: %w", err)
		}
	}
	return nil
}
