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
	"encoding/base64"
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

// GerritAdapter interacts with Gerrit Code Review REST API (handling Gerrit's
// XSSI `)]}'` response prefix). Pushes strictly target refs/for/<baseBranch>
// via gittransport; this adapter NEVER votes Code-Review+2 or submits changes.
type GerritAdapter struct {
	repoPol    policy.RepositoryPolicy
	apiURL     string
	project    string
	authHeader string
	httpClient *http.Client
}

// NewGerritAdapter builds a Gerrit ForgeAdapter.
// token may be "username:http_password" (HTTP Basic) or a raw Bearer token.
func NewGerritAdapter(repoPol policy.RepositoryPolicy, token string, httpClient *http.Client) (*GerritAdapter, error) {
	if strings.TrimSpace(repoPol.APIURL) == "" {
		return nil, fmt.Errorf("gerrit forge requires repository.apiURL (e.g. https://review.corp.local)")
	}
	project := repoPol.Name
	if repoPol.Owner != "" && repoPol.Name != "" {
		project = repoPol.Owner + "/" + repoPol.Name
	}
	if strings.TrimSpace(project) == "" {
		return nil, fmt.Errorf("gerrit forge requires repository.name (and optional repository.owner)")
	}
	tok := strings.TrimSpace(token)
	var authHeader string
	if tok != "" {
		if strings.Contains(tok, ":") {
			authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(tok))
		} else {
			authHeader = "Bearer " + tok
		}
	}
	return &GerritAdapter{
		repoPol:    repoPol,
		apiURL:     strings.TrimRight(repoPol.APIURL, "/"),
		project:    project,
		authHeader: authHeader,
		httpClient: httpClient,
	}, nil
}

type gerritChange struct {
	ID              string `json:"id"`
	Project         string `json:"project"`
	Branch          string `json:"branch"`
	ChangeID        string `json:"change_id"`
	Topic           string `json:"topic"`
	Status          string `json:"status"` // NEW, MERGED, ABANDONED
	Number          int    `json:"_number"`
	CurrentRevision string `json:"current_revision"`
	Labels          map[string]struct {
		Approved *struct {
			Name string `json:"name"`
		} `json:"approved"`
		Recommended *struct {
			Name string `json:"name"`
		} `json:"recommended"`
	} `json:"labels"`
}

func (g *GerritAdapter) CreateOrUpdateProposal(ctx context.Context, req ProposalRequest) (*ProposalRef, error) {
	// Gerrit creates/updates the review automatically when gittransport pushes to
	// refs/for/<baseBranch>%topic=<topic>. Look up the resulting change by topic.
	topic := strings.ReplaceAll(req.Branch, "/", "-")
	q := fmt.Sprintf("project:%s branch:%s topic:%s", g.project, req.BaseBranch, topic)
	var changes []gerritChange
	if err := g.doJSON(ctx, http.MethodGet, "/changes/?q="+url.QueryEscape(q)+"&o=CURRENT_REVISION", &changes); err != nil {
		return nil, err
	}
	if len(changes) == 0 {
		return &ProposalRef{
			ID:            topic,
			Kind:          "gerrit_change",
			URL:           fmt.Sprintf("%s/q/topic:%s", g.apiURL, url.PathEscape(topic)),
			Branch:        req.Branch,
			HeadCommitSHA: req.CommitSHA,
		}, nil
	}
	ch := changes[0]
	return &ProposalRef{
		ID:            strconv.Itoa(ch.Number),
		Kind:          "gerrit_change",
		URL:           fmt.Sprintf("%s/c/%s/+/%d", g.apiURL, g.project, ch.Number),
		Branch:        req.Branch,
		HeadCommitSHA: req.CommitSHA,
	}, nil
}

func (g *GerritAdapter) GetProposalStatus(ctx context.Context, proposalID string) (*ProposalStatus, error) {
	cleaned := strings.TrimSpace(proposalID)
	if cleaned == "" {
		return nil, fmt.Errorf("proposalId is required")
	}
	var ch gerritChange
	if err := g.doJSON(ctx, http.MethodGet, "/changes/"+url.PathEscape(cleaned)+"/detail?o=CURRENT_REVISION", &ch); err != nil {
		return nil, err
	}

	state := "open"
	mergeSHA := ""
	switch strings.ToUpper(ch.Status) {
	case "MERGED":
		state = "merged"
		mergeSHA = ch.CurrentRevision
	case "ABANDONED":
		state = "closed"
	}

	approvals := 0
	var checks []CheckSummary
	if cr, ok := ch.Labels["Code-Review"]; ok && cr.Approved != nil {
		approvals++
	}
	if ver, ok := ch.Labels["Verified"]; ok {
		status := "pending"
		if ver.Approved != nil {
			status = "success"
		}
		checks = append(checks, CheckSummary{Name: "gerrit-verified", Status: status})
	}

	return &ProposalStatus{
		ProposalID:     strconv.Itoa(ch.Number),
		State:          state,
		Branch:         ch.Topic,
		BaseBranch:     ch.Branch,
		URL:            fmt.Sprintf("%s/c/%s/+/%d", g.apiURL, ch.Project, ch.Number),
		HeadCommitSHA:  ch.CurrentRevision,
		MergeCommitSHA: mergeSHA,
		Approvals:      approvals,
		Checks:         checks,
	}, nil
}

func (g *GerritAdapter) ListOpenProposals(ctx context.Context, branchPrefix string) ([]ProposalRef, error) {
	if branchPrefix == "" {
		branchPrefix = g.repoPol.BranchPrefix
	}
	topicPrefix := strings.ReplaceAll(branchPrefix, "/", "-")
	q := fmt.Sprintf("project:%s branch:%s status:open", g.project, g.repoPol.BaseBranch)
	var changes []gerritChange
	if err := g.doJSON(ctx, http.MethodGet, "/changes/?q="+url.QueryEscape(q)+"&o=CURRENT_REVISION", &changes); err != nil {
		return nil, err
	}
	var out []ProposalRef
	for _, ch := range changes {
		if !strings.HasPrefix(ch.Topic, topicPrefix) {
			continue
		}
		out = append(out, ProposalRef{
			ID:            strconv.Itoa(ch.Number),
			Kind:          "gerrit_change",
			URL:           fmt.Sprintf("%s/c/%s/+/%d", g.apiURL, ch.Project, ch.Number),
			Branch:        ch.Topic,
			HeadCommitSHA: ch.CurrentRevision,
		})
	}
	return out, nil
}

func (g *GerritAdapter) GetMergedCommitSHA(ctx context.Context, proposalID string) (string, error) {
	st, err := g.GetProposalStatus(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if st.State != "merged" {
		return "", fmt.Errorf("gerrit change %s is in state %q, not merged", proposalID, st.State)
	}
	if st.BaseBranch != g.repoPol.BaseBranch {
		return "", fmt.Errorf("gerrit change %s targeted branch %q instead of protected baseBranch %q", proposalID, st.BaseBranch, g.repoPol.BaseBranch)
	}
	if !validator.IsValidCommitSHA(st.MergeCommitSHA) {
		return "", fmt.Errorf("gerrit change %s has invalid merged commit SHA %q", proposalID, st.MergeCommitSHA)
	}
	return st.MergeCommitSHA, nil
}

func (g *GerritAdapter) doJSON(ctx context.Context, method, path string, out any) error {
	prefix := ""
	if g.authHeader != "" {
		prefix = "/a"
	}
	req, err := http.NewRequestWithContext(ctx, method, g.apiURL+prefix+path, nil)
	if err != nil {
		return err
	}
	if g.authHeader != "" {
		req.Header.Set("Authorization", g.authHeader)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "openstack-gitops-mcp")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("gerrit API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("gerrit API %s %s returned status %d", method, path, resp.StatusCode)
	}
	// Strip Gerrit's mandatory XSSI magic prefix ")]}'\n"
	trimmed := bytes.TrimPrefix(raw, []byte(")]}'\n"))
	trimmed = bytes.TrimPrefix(trimmed, []byte(")]}'\r\n"))
	if out != nil && len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, out); err != nil {
			return fmt.Errorf("decoding gerrit API response: %w", err)
		}
	}
	return nil
}
