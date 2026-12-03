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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/validator"
)

const defaultGitHubAPIURL = "https://api.github.com"

// GitHubAdapter interacts with GitHub / GitHub Enterprise via short-lived
// GitHub App installation tokens (preferred) or a repo-scoped token.
type GitHubAdapter struct {
	repoPol    policy.RepositoryPolicy
	apiURL     string
	httpClient *http.Client

	staticToken string
	appKey      *rsa.PrivateKey

	mu          sync.Mutex
	cachedToken string
	tokenExpiry time.Time
}

// NewGitHubAdapter builds a GitHub ForgeAdapter.
func NewGitHubAdapter(repoPol policy.RepositoryPolicy, staticToken string, appKeyPEM []byte, httpClient *http.Client) (*GitHubAdapter, error) {
	if repoPol.Owner == "" || repoPol.Name == "" {
		return nil, fmt.Errorf("github forge requires repository.owner and repository.name")
	}
	apiURL := strings.TrimRight(repoPol.APIURL, "/")
	if apiURL == "" {
		apiURL = defaultGitHubAPIURL
	}
	var parsedKey *rsa.PrivateKey
	if len(appKeyPEM) > 0 {
		if repoPol.GitHubAppID <= 0 || repoPol.GitHubInstallationID <= 0 {
			return nil, fmt.Errorf("github app key provided but githubAppID and githubInstallationID are required")
		}
		var err error
		parsedKey, err = parseRSAPrivateKey(appKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("parsing GitHub App private key: %w", err)
		}
	} else if strings.TrimSpace(staticToken) == "" {
		return nil, fmt.Errorf("github forge requires either a GitHub App private key or a forge token")
	}
	return &GitHubAdapter{
		repoPol:     repoPol,
		apiURL:      apiURL,
		httpClient:  httpClient,
		staticToken: strings.TrimSpace(staticToken),
		appKey:      parsedKey,
	}, nil
}

// GitTokenProvider returns a gittransport.TokenProvider using the freshly minted
// 1-hour GitHub App installation token (username "x-access-token").
func (g *GitHubAdapter) GitTokenProvider() gittransport.TokenProvider {
	return func(ctx context.Context) (string, string, error) {
		tok, err := g.getToken(ctx)
		if err != nil {
			return "", "", err
		}
		return "x-access-token", tok, nil
	}
}

func (g *GitHubAdapter) getToken(ctx context.Context) (string, error) {
	if g.appKey == nil {
		return g.staticToken, nil
	}
	g.mu.Lock()
	if g.cachedToken != "" && time.Now().Add(2*time.Minute).Before(g.tokenExpiry) {
		tok := g.cachedToken
		g.mu.Unlock()
		return tok, nil
	}
	g.mu.Unlock()

	jwtToken, err := signGitHubAppJWT(g.repoPol.GitHubAppID, g.appKey, time.Now())
	if err != nil {
		return "", err
	}

	reqBody, _ := json.Marshal(map[string]any{
		"repositories": []string{g.repoPol.Name},
	})
	endpoint := fmt.Sprintf("%s/app/installations/%d/access_tokens", g.apiURL, g.repoPol.GitHubInstallationID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+jwtToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "openstack-gitops-mcp")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("minting GitHub App installation token: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("GitHub App token mint failed with status %d", resp.StatusCode)
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("decoding GitHub App token response: %w", err)
	}
	if out.Token == "" {
		return "", fmt.Errorf("GitHub App token response missing token")
	}
	if out.ExpiresAt.IsZero() {
		out.ExpiresAt = time.Now().Add(55 * time.Minute)
	}

	g.mu.Lock()
	g.cachedToken = out.Token
	g.tokenExpiry = out.ExpiresAt
	g.mu.Unlock()
	return out.Token, nil
}

type githubPR struct {
	Number         int    `json:"number"`
	State          string `json:"state"`
	HTMLURL        string `json:"html_url"`
	Merged         bool   `json:"merged"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	Head           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

func (g *GitHubAdapter) CreateOrUpdateProposal(ctx context.Context, req ProposalRequest) (*ProposalRef, error) {
	// Check if an open PR already exists for this branch.
	q := url.Values{}
	q.Set("state", "open")
	q.Set("head", g.repoPol.Owner+":"+req.Branch)
	q.Set("base", req.BaseBranch)
	var existing []githubPR
	if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls?%s", g.repoPol.Owner, g.repoPol.Name, q.Encode()), nil, &existing); err != nil {
		return nil, err
	}

	var pr githubPR
	if len(existing) > 0 {
		payload := map[string]any{
			"title": req.Title,
			"body":  req.Body,
		}
		if err := g.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/repos/%s/%s/pulls/%d", g.repoPol.Owner, g.repoPol.Name, existing[0].Number), payload, &pr); err != nil {
			return nil, err
		}
	} else {
		payload := map[string]any{
			"title": req.Title,
			"body":  req.Body,
			"head":  req.Branch,
			"base":  req.BaseBranch,
		}
		if err := g.doJSON(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls", g.repoPol.Owner, g.repoPol.Name), payload, &pr); err != nil {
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

func (g *GitHubAdapter) GetProposalStatus(ctx context.Context, proposalID string) (*ProposalStatus, error) {
	prNum, err := parsePositiveID(proposalID)
	if err != nil {
		return nil, err
	}
	var pr githubPR
	if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls/%d", g.repoPol.Owner, g.repoPol.Name, prNum), nil, &pr); err != nil {
		return nil, err
	}

	state := pr.State
	if pr.Merged {
		state = "merged"
	}

	var checks []CheckSummary
	if pr.Head.SHA != "" {
		var cr struct {
			CheckRuns []struct {
				Name       string `json:"name"`
				Status     string `json:"status"`
				Conclusion string `json:"conclusion"`
			} `json:"check_runs"`
		}
		if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/commits/%s/check-runs", g.repoPol.Owner, g.repoPol.Name, pr.Head.SHA), nil, &cr); err == nil {
			for _, c := range cr.CheckRuns {
				checks = append(checks, CheckSummary{Name: c.Name, Status: c.Status, Conclusion: c.Conclusion})
			}
		}
	}

	approvals := 0
	var reviews []struct {
		State string `json:"state"`
	}
	if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", g.repoPol.Owner, g.repoPol.Name, prNum), nil, &reviews); err == nil {
		for _, r := range reviews {
			if strings.EqualFold(r.State, "APPROVED") {
				approvals++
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
		MergeCommitSHA: pr.MergeCommitSHA,
		Approvals:      approvals,
		Checks:         checks,
	}, nil
}

func (g *GitHubAdapter) ListOpenProposals(ctx context.Context, branchPrefix string) ([]ProposalRef, error) {
	if branchPrefix == "" {
		branchPrefix = g.repoPol.BranchPrefix
	}
	var prs []githubPR
	if err := g.doJSON(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls?state=open&base=%s&per_page=100", g.repoPol.Owner, g.repoPol.Name, url.QueryEscape(g.repoPol.BaseBranch)), nil, &prs); err != nil {
		return nil, err
	}
	var out []ProposalRef
	for _, pr := range prs {
		if !strings.HasPrefix(pr.Head.Ref, branchPrefix) {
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

func (g *GitHubAdapter) GetMergedCommitSHA(ctx context.Context, proposalID string) (string, error) {
	st, err := g.GetProposalStatus(ctx, proposalID)
	if err != nil {
		return "", err
	}
	if st.State != "merged" {
		return "", fmt.Errorf("pull request #%s is in state %q, not merged", proposalID, st.State)
	}
	if st.BaseBranch != g.repoPol.BaseBranch {
		return "", fmt.Errorf("pull request #%s targeted %q instead of protected baseBranch %q", proposalID, st.BaseBranch, g.repoPol.BaseBranch)
	}
	if !validator.IsValidCommitSHA(st.MergeCommitSHA) {
		return "", fmt.Errorf("pull request #%s has invalid mergeCommitSha %q", proposalID, st.MergeCommitSHA)
	}
	return st.MergeCommitSHA, nil
}

func (g *GitHubAdapter) doJSON(ctx context.Context, method, path string, body any, out any) error {
	tok, err := g.getToken(ctx)
	if err != nil {
		return err
	}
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
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "openstack-gitops-mcp")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("github API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("github API %s %s returned status %d", method, path, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decoding github API response: %w", err)
		}
	}
	return nil
}

func parsePositiveID(id string) (int, error) {
	cleaned := strings.TrimPrefix(strings.TrimSpace(id), "#")
	cleaned = strings.TrimPrefix(cleaned, "!")
	n, err := strconv.Atoi(cleaned)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid proposalId %q: expected positive integer", id)
	}
	return n, nil
}

func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not an RSA private key")
	}
	return rsaKey, nil
}

func signGitHubAppJWT(appID int64, key *rsa.PrivateKey, now time.Time) (string, error) {
	headerJSON := `{"alg":"RS256","typ":"JWT"}`
	claimsJSON, err := json.Marshal(map[string]any{
		"iat": now.Add(-30 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": strconv.FormatInt(appID, 10),
	})
	if err != nil {
		return "", err
	}
	headerEnc := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	claimsEnc := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := headerEnc + "." + claimsEnc

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("signing GitHub App JWT: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
