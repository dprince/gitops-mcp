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

// ForgejoAdapter interacts with self-hosted Forgejo / Gitea instances via REST API v1.
type ForgejoAdapter struct {
	repoPol    policy.RepositoryPolicy
	apiURL     string
	token      string
	httpClient *http.Client
}

// NewForgejoAdapter builds a Forgejo/Gitea ForgeAdapter.
func NewForgejoAdapter(repoPol policy.RepositoryPolicy, token string, httpClient *http.Client) (*ForgejoAdapter, error) {
	if repoPol.Owner == "" || repoPol.Name == "" {
		return nil, fmt.Errorf("forgejo forge requires repository.owner and repository.name")
	}
	if strings.TrimSpace(repoPol.APIURL) == "" {
		return nil, fmt.Errorf("forgejo forge requires repository.apiURL (e.g. https://git.corp.local/api/v1)")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("forgejo forge requires an API token")
	}
	return &ForgejoAdapter{
		repoPol:    repoPol,
		apiURL:     strings.TrimRight(repoPol.APIURL, "/"),
		token:      strings.TrimSpace(token),
		httpClient: httpClient,
	}, nil
}

type forgejoPR struct {
	Number         int    `json:"number"`
	State          string `json:"state"`
	HTMLURL        string `json:"html_url"`
	Merged         bool   `json:"merged"`
	MergedCommitID string `json:"merged_commit_id"`
	Head           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

func (f *ForgejoAdapter) CreateOrUpdateProposal(ctx context.Context, req ProposalRequest) (*ProposalRef, error) {
	openPRs, err := f.listRawOpenPRs(ctx)
	if err != nil {
		return nil, err
	}
	var matched *forgejoPR
	for i := range openPRs {
		if openPRs[i].Head.Ref == req.Branch && openPRs[i].Base.Ref == req.BaseBranch {
			matched = &openPRs[i]
			break
		}
	}

	var pr forgejoPR
	if matched != nil {
		payload := map[string]any{
			"title": req.Title,
			"body":  req.Body,
		}
		if err := f.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/repos/%s/%s/pulls/%d", f.repoPol.Owner, f.repoPol.Name, matched.Number), payload, &pr); err != nil {
			return nil, err
		}
	} else {
		payload := map[string]any{
			"title": req.Title,
			"body":  req.Body,
			"head":  req.Branch,
			"base":  req.BaseBranch,
		}
		if err := f.doJSON(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls", f.repoPol.Owner, f.repoPol.Name), payload, &pr); err != nil {
			return nil, err
		}
	}

	return &ProposalRef{
		ID:            strconv.Itoa(pr.Number),
		Kind:          "pull_request",
		URL:           pr.HTMLURL,
		Branch:        req.Branch,
		HeadCommitSHA: req.CommitSHA,
	}, nil
}

func (f *ForgejoAdapter) GetProposalStatus(ctx context.Context, proposalID string) (*ProposalStatus, error) {
	prNum, err := parsePositiveID(proposalID)
	if err != nil {
		return nil, err
	}
	var pr forgejoPR
	if err := f.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls/%d", f.repoPol.Owner, f.repoPol.Name, prNum), nil, &pr); err != nil {
		return nil, err
	}
	state := pr.State
	if pr.Merged {
		state = "merged"
	}

	var checks []CheckSummary
	if pr.Head.SHA != "" {
		var combined struct {
			State    string `json:"state"`
			Statuses []struct {
				Context string `json:"context"`
				Status  string `json:"status"`
			} `json:"statuses"`
		}
		if err := f.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/commits/%s/status", f.repoPol.Owner, f.repoPol.Name, pr.Head.SHA), nil, &combined); err == nil {
			for _, s := range combined.Statuses {
				checks = append(checks, CheckSummary{Name: s.Context, Status: s.Status})
			}
		}
	}

	return &ProposalStatus{
		ProposalID:     strconv.Itoa(pr.Number),
		State:          state,
		Branch:         pr.Head.Ref,
		BaseBranch:     pr.Base.Ref,
		URL:            pr.HTMLURL,
		HeadCommitSHA:  pr.Head.SHA,
		MergeCommitSHA: pr.MergedCommitID,
		Checks:         checks,
	}, nil
}

func (f *ForgejoAdapter) ListOpenProposals(ctx context.Context, branchPrefix string) ([]ProposalRef, error) {
	if branchPrefix == "" {
		branchPrefix = f.repoPol.BranchPrefix
	}
	prs, err := f.listRawOpenPRs(ctx)
	if err != nil {
		return nil, err
	}
	var out []ProposalRef
	for _, pr := range prs {
		if pr.Base.Ref != f.repoPol.BaseBranch || !strings.HasPrefix(pr.Head.Ref, branchPrefix) {
			continue
		}
		out = append(out, ProposalRef{
			ID:            strconv.Itoa(pr.Number),
			Kind:          "pull_request",
			URL:           pr.HTMLURL,
			Branch:        pr.Head.Ref,
			HeadCommitSHA: pr.Head.SHA,
		})
	}
	return out, nil
}

func (f *ForgejoAdapter) GetMergedCommitSHA(ctx context.Context, proposalID string) (string, error) {
	st, err := f.GetProposalStatus(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if st.State != "merged" {
		return "", fmt.Errorf("forgejo PR #%s is in state %q, not merged", proposalID, st.State)
	}
	if st.BaseBranch != f.repoPol.BaseBranch {
		return "", fmt.Errorf("forgejo PR #%s targeted %q instead of protected baseBranch %q", proposalID, st.BaseBranch, f.repoPol.BaseBranch)
	}
	if !validator.IsValidCommitSHA(st.MergeCommitSHA) {
		return "", fmt.Errorf("forgejo PR #%s has invalid merged_commit_id %q", proposalID, st.MergeCommitSHA)
	}
	return st.MergeCommitSHA, nil
}

func (f *ForgejoAdapter) listRawOpenPRs(ctx context.Context) ([]forgejoPR, error) {
	var prs []forgejoPR
	if err := f.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls?state=open&limit=100", f.repoPol.Owner, f.repoPol.Name), nil, &prs); err != nil {
		return nil, err
	}
	return prs, nil
}

func (f *ForgejoAdapter) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.apiURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "token "+f.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "openstack-gitops-mcp")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := f.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("forgejo API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("forgejo API %s %s returned status %d", method, path, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decoding forgejo API response: %w", err)
		}
	}
	return nil
}
