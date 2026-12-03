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

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/audit"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

func TestK8sTokenReviewVerifier(t *testing.T) {
	tmpDir := t.TempDir()
	tokenFile := filepath.Join(tmpDir, "token")
	if err := os.WriteFile(tokenFile, []byte("reviewer-sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const expectedAud = "gitops-mcp.assistant.openstack.org"

	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/apis/authentication.k8s.io/v1/tokenreviews" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer reviewer-sa-token" {
			http.Error(w, "unauthorized reviewer", http.StatusUnauthorized)
			return
		}
		var req tokenReviewRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		resp := tokenReviewResponse{}
		switch req.Spec.Token {
		case "valid-token":
			resp.Status.Authenticated = true
			resp.Status.Audiences = []string{expectedAud}
			resp.Status.User.Username = "system:serviceaccount:openstack:openstackassistant-upgrade"
		case "wrong-aud-token":
			resp.Status.Authenticated = true
			resp.Status.Audiences = []string{"https://kubernetes.default.svc"}
			resp.Status.User.Username = "system:serviceaccount:openstack:openstackassistant-upgrade"
		case "expired-token":
			resp.Status.Authenticated = false
			resp.Status.Error = "token has expired"
		default:
			resp.Status.Authenticated = false
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer apiServer.Close()

	verifier := &K8sTokenReviewVerifier{
		APIServerURL: apiServer.URL,
		TokenFile:    tokenFile,
		HTTPClient:   apiServer.Client(),
	}

	sa, err := verifier.Verify(context.Background(), "valid-token", expectedAud)
	if err != nil {
		t.Fatalf("expected valid token to succeed, got error: %v", err)
	}
	if sa != "system:serviceaccount:openstack:openstackassistant-upgrade" {
		t.Fatalf("unexpected SA: %q", sa)
	}

	if _, err := verifier.Verify(context.Background(), "wrong-aud-token", expectedAud); err == nil {
		t.Fatal("expected wrong audience token to be rejected")
	}
	if _, err := verifier.Verify(context.Background(), "expired-token", expectedAud); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
	if _, err := verifier.Verify(context.Background(), "", expectedAud); err == nil {
		t.Fatal("expected empty token to be rejected")
	}
}

type fakeVerifier struct {
	tokens map[string]string
}

func (f fakeVerifier) Verify(_ context.Context, bearerToken, _ string) (string, error) {
	sa, ok := f.tokens[bearerToken]
	if !ok {
		return "", os.ErrPermission
	}
	return sa, nil
}

func TestMiddlewareAuthzRateLimitAndHeaderStrip(t *testing.T) {
	var auditBuf bytes.Buffer
	auditLog := audit.NewLogger(&auditBuf)

	authPol := policy.AuthPolicy{
		TokenReviewAudience: "gitops-mcp.assistant.openstack.org",
		AllowedServiceAccounts: []string{
			"system:serviceaccount:openstack:openstackassistant-upgrade",
		},
	}

	verifier := fakeVerifier{
		tokens: map[string]string{
			"allowed-secret-token": "system:serviceaccount:openstack:openstackassistant-upgrade",
			"other-sa-token":       "system:serviceaccount:openstack:rogue-pod",
		},
	}

	limiter := NewRateLimiter(2)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	limiter.nowFunc = func() time.Time { return now }

	var seenAuthHeader string
	var seenSA string
	handler := Middleware(verifier, authPol, limiter, auditLog, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuthHeader = r.Header.Get("Authorization")
		seenSA = ServiceAccountFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Missing bearer token -> 401
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", rec.Code)
	}

	// 2. Invalid bearer token -> 401
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer bad-token")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad token, got %d", rec.Code)
	}

	// 3. Valid token but SA not in allow-list -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer other-sa-token")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized SA, got %d", rec.Code)
	}

	// 4. Allowed SA (1st & 2nd requests succeed; Authorization stripped downstream)
	for i := 0; i < 2; i++ {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer allowed-secret-token")
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, rec.Code)
		}
		if seenAuthHeader != "" {
			t.Fatalf("expected Authorization header stripped downstream, got %q", seenAuthHeader)
		}
		if seenSA != "system:serviceaccount:openstack:openstackassistant-upgrade" {
			t.Fatalf("unexpected SA in context: %q", seenSA)
		}
	}

	// 5. 3rd request within same minute -> 429 rate limited
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer allowed-secret-token")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when rate limit exceeded, got %d", rec.Code)
	}

	// 6. After 1 minute -> allowed again
	now = now.Add(time.Minute)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer allowed-secret-token")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after window refill, got %d", rec.Code)
	}

	// Verify raw bearer tokens never appear in audit logs
	logOut := auditBuf.String()
	for _, secret := range []string{"allowed-secret-token", "other-sa-token", "bad-token"} {
		if strings.Contains(logOut, secret) {
			t.Fatalf("audit log leaked bearer token %q", secret)
		}
	}
}
