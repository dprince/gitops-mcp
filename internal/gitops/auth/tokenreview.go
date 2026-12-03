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

// Package auth authenticates every incoming MCP request using Kubernetes
// TokenReview with a dedicated projected-token audience and enforces an exact
// ServiceAccount allow-list plus per-identity rate limiting.
package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/audit"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
)

type contextKey string

const (
	serviceAccountCtxKey contextKey = "authenticatedServiceAccount"
	correlationIDCtxKey  contextKey = "correlationID"

	defaultServiceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultServiceAccountCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// ServiceAccountFromContext retrieves the authenticated ServiceAccount username.
func ServiceAccountFromContext(ctx context.Context) string {
	v, _ := ctx.Value(serviceAccountCtxKey).(string)
	return v
}

// CorrelationIDFromContext retrieves the request correlation ID.
func CorrelationIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(correlationIDCtxKey).(string)
	return v
}

// WithIdentity injects an authenticated ServiceAccount and correlation ID into ctx (useful for tests).
func WithIdentity(ctx context.Context, sa, correlationID string) context.Context {
	ctx = context.WithValue(ctx, serviceAccountCtxKey, sa)
	ctx = context.WithValue(ctx, correlationIDCtxKey, correlationID)
	return ctx
}

// TokenVerifier validates a raw bearer token for an expected audience and
// returns the authenticated Kubernetes username (e.g. system:serviceaccount:ns:name).
type TokenVerifier interface {
	Verify(ctx context.Context, bearerToken, expectedAudience string) (string, error)
}

// K8sTokenReviewVerifier calls the Kubernetes authentication.k8s.io/v1 TokenReview API.
type K8sTokenReviewVerifier struct {
	APIServerURL string
	TokenFile    string
	HTTPClient   *http.Client
}

// NewInClusterTokenReviewVerifier constructs a TokenReview verifier using the
// pod's mounted Kubernetes API host, CA certificate, and ServiceAccount token.
func NewInClusterTokenReviewVerifier() (*K8sTokenReviewVerifier, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("KUBERNETES_SERVICE_HOST/PORT not set")
	}
	caPEM, err := os.ReadFile(defaultServiceAccountCAFile)
	if err != nil {
		return nil, fmt.Errorf("reading Kubernetes CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("failed to parse Kubernetes CA cert")
	}
	return &K8sTokenReviewVerifier{
		APIServerURL: fmt.Sprintf("https://%s:%s", host, port),
		TokenFile:    defaultServiceAccountTokenFile,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			},
		},
	}, nil
}

type tokenReviewRequest struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Spec       tokenReviewSpec `json:"spec"`
}

type tokenReviewSpec struct {
	Token     string   `json:"token"`
	Audiences []string `json:"audiences"`
}

type tokenReviewResponse struct {
	Status struct {
		Authenticated bool     `json:"authenticated"`
		Audiences     []string `json:"audiences"`
		Error         string   `json:"error"`
		User          struct {
			Username string `json:"username"`
		} `json:"user"`
	} `json:"status"`
}

// Verify posts a TokenReview request for bearerToken bound strictly to expectedAudience.
func (v *K8sTokenReviewVerifier) Verify(ctx context.Context, bearerToken, expectedAudience string) (string, error) {
	if strings.TrimSpace(bearerToken) == "" {
		return "", fmt.Errorf("empty bearer token")
	}
	reviewerTokenBytes, err := os.ReadFile(v.TokenFile)
	if err != nil {
		return "", fmt.Errorf("reading TokenReview caller token: %w", err)
	}
	reviewerToken := strings.TrimSpace(string(reviewerTokenBytes))

	payload := tokenReviewRequest{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenReview",
		Spec: tokenReviewSpec{
			Token:     bearerToken,
			Audiences: []string{expectedAudience},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	endpoint := strings.TrimRight(v.APIServerURL, "/") + "/apis/authentication.k8s.io/v1/tokenreviews"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+reviewerToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := v.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("calling Kubernetes TokenReview: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("reading TokenReview response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("TokenReview API returned status %d", resp.StatusCode)
	}

	var parsed tokenReviewResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", fmt.Errorf("decoding TokenReview response: %w", err)
	}
	if !parsed.Status.Authenticated {
		if parsed.Status.Error != "" {
			return "", fmt.Errorf("token not authenticated: %s", parsed.Status.Error)
		}
		return "", fmt.Errorf("token not authenticated")
	}

	audienceMatched := false
	for _, aud := range parsed.Status.Audiences {
		if aud == expectedAudience {
			audienceMatched = true
			break
		}
	}
	if !audienceMatched {
		return "", fmt.Errorf("token audience does not match required audience %q", expectedAudience)
	}
	if parsed.Status.User.Username == "" {
		return "", fmt.Errorf("authenticated token missing username")
	}
	return parsed.Status.User.Username, nil
}

// RateLimiter enforces per-ServiceAccount fixed-window/sliding token-bucket rate limits.
type RateLimiter struct {
	mu      sync.Mutex
	perMin  int
	buckets map[string]*tokenBucket
	nowFunc func() time.Time
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

// NewRateLimiter creates a per-identity rate limiter permitting requestsPerMinute requests/min.
func NewRateLimiter(requestsPerMinute int) *RateLimiter {
	if requestsPerMinute <= 0 {
		requestsPerMinute = 10
	}
	return &RateLimiter{
		perMin:  requestsPerMinute,
		buckets: make(map[string]*tokenBucket),
		nowFunc: time.Now,
	}
}

// Allow consumes one token for identity or returns false if rate-limited.
func (rl *RateLimiter) Allow(identity string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.nowFunc()
	b, ok := rl.buckets[identity]
	if !ok {
		rl.buckets[identity] = &tokenBucket{
			tokens:     float64(rl.perMin) - 1,
			lastRefill: now,
		}
		return true
	}

	elapsedMin := now.Sub(b.lastRefill).Minutes()
	b.tokens += elapsedMin * float64(rl.perMin)
	if b.tokens > float64(rl.perMin) {
		b.tokens = float64(rl.perMin)
	}
	b.lastRefill = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// Middleware authenticates, authorizes, and rate-limits every HTTP request to the MCP endpoint.
func Middleware(
	verifier TokenVerifier,
	authPol policy.AuthPolicy,
	limiter *RateLimiter,
	auditLog *audit.Logger,
	next http.Handler,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		corrID := audit.NewCorrelationID()
		w.Header().Set("X-Correlation-Id", corrID)

		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			auditLog.Log(audit.Event{
				CorrelationID: corrID,
				Method:        r.Method,
				Decision:      "deny",
				Reason:        "missing bearer token",
				DurationMS:    time.Since(start).Milliseconds(),
			})
			http.Error(w, "unauthorized: bearer token required", http.StatusUnauthorized)
			return
		}
		rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		// Strip inbound credential before passing downstream.
		r.Header.Del("Authorization")

		sa, err := verifier.Verify(r.Context(), rawToken, authPol.TokenReviewAudience)
		if err != nil {
			auditLog.Log(audit.Event{
				CorrelationID: corrID,
				Method:        r.Method,
				Decision:      "deny",
				Reason:        "token authentication failed: " + err.Error(),
				DurationMS:    time.Since(start).Milliseconds(),
			})
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if !authPol.IsServiceAccountAllowed(sa) {
			auditLog.Log(audit.Event{
				CorrelationID: corrID,
				AssistantSA:   sa,
				Method:        r.Method,
				Decision:      "deny",
				Reason:        "service account not in allow-list",
				DurationMS:    time.Since(start).Milliseconds(),
			})
			http.Error(w, "forbidden: service account not authorized", http.StatusForbidden)
			return
		}

		if limiter != nil && !limiter.Allow(sa) {
			auditLog.Log(audit.Event{
				CorrelationID: corrID,
				AssistantSA:   sa,
				Method:        r.Method,
				Decision:      "deny",
				Reason:        "rate limit exceeded",
				DurationMS:    time.Since(start).Milliseconds(),
			})
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}

		ctx := WithIdentity(r.Context(), sa, corrID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
