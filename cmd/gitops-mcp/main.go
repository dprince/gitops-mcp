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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/audit"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/auth"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/forge"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/gittransport"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/mcp"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/tlsconfig"
)

func main() {
	var (
		policyFile       = flag.String("policy", envOrDefault("GITOPS_MCP_POLICY_FILE", "/etc/gitops-mcp/policy.yaml"), "Path to administrator-owned policy.yaml")
		listenAddr       = flag.String("listen", envOrDefault("GITOPS_MCP_LISTEN_ADDR", ":8443"), "HTTPS listen address")
		tlsCertFile      = flag.String("tls-cert", envOrDefault("GITOPS_MCP_TLS_CERT", "/etc/gitops-mcp/tls/tls.crt"), "TLS certificate file path (hot-reloaded on rotation)")
		tlsKeyFile       = flag.String("tls-key", envOrDefault("GITOPS_MCP_TLS_KEY", "/etc/gitops-mcp/tls/tls.key"), "TLS private key file path (hot-reloaded on rotation)")
		tlsClientCAFile  = flag.String("tls-client-ca", envOrDefault("GITOPS_MCP_TLS_CLIENT_CA", ""), "Optional CA bundle file enabling mutual TLS (mTLS) client certificate verification (hot-reloaded on rotation)")
		sshKeyFile       = flag.String("ssh-key", envOrDefault("GITOPS_MCP_SSH_KEY", ""), "Optional SSH private key file for Git SSH transport")
		signingKeyFile   = flag.String("signing-key", envOrDefault("GITOPS_MCP_SIGNING_KEY", ""), "Path to Ed25519 SSH signing key for Git commits")
		gitUsername      = flag.String("git-username", envOrDefault("GITOPS_MCP_GIT_USERNAME", "oauth2"), "Username paired with --git-token-file for HTTPS Git auth")
		gitTokenFile     = flag.String("git-token-file", envOrDefault("GITOPS_MCP_GIT_TOKEN_FILE", ""), "Optional file containing HTTPS Git token")
		forgeTokenFile   = flag.String("forge-token-file", envOrDefault("GITOPS_MCP_FORGE_TOKEN_FILE", ""), "Optional file containing Forge API token (GitLab/Forgejo/Bitbucket/Gerrit/GitHub)")
		githubAppKeyFile = flag.String("github-app-key-file", envOrDefault("GITOPS_MCP_GITHUB_APP_KEY_FILE", ""), "Optional PEM file containing GitHub App RSA private key")
		tempBaseDir      = flag.String("temp-dir", envOrDefault("GITOPS_MCP_TEMP_DIR", "/tmp"), "Base directory for ephemeral per-request Git workspaces")
	)
	flag.Parse()

	if err := run(
		*policyFile, *listenAddr, *tlsCertFile, *tlsKeyFile, *tlsClientCAFile,
		*sshKeyFile, *signingKeyFile, *gitUsername, *gitTokenFile,
		*forgeTokenFile, *githubAppKeyFile, *tempBaseDir,
	); err != nil {
		log.Fatalf("openstack-gitops-mcp fatal error: %v", err)
	}
}

func run(
	policyFile, listenAddr, tlsCertFile, tlsKeyFile, tlsClientCAFile,
	sshKeyFile, signingKeyFile, gitUsername, gitTokenFile,
	forgeTokenFile, githubAppKeyFile, tempBaseDir string,
) error {
	pol, err := policy.LoadFile(policyFile)
	if err != nil {
		return fmt.Errorf("loading policy: %w", err)
	}

	forgeToken, err := readOptionalTrimmedFile(forgeTokenFile)
	if err != nil {
		return fmt.Errorf("reading forge token file: %w", err)
	}
	gitToken, err := readOptionalTrimmedFile(gitTokenFile)
	if err != nil {
		return fmt.Errorf("reading git token file: %w", err)
	}
	var ghAppKeyPEM []byte
	if strings.TrimSpace(githubAppKeyFile) != "" {
		ghAppKeyPEM, err = os.ReadFile(githubAppKeyFile)
		if err != nil {
			return fmt.Errorf("reading GitHub App key file: %w", err)
		}
	}

	creds := overlayCreds{
		forgeToken:     forgeToken,
		gitToken:       gitToken,
		gitUsername:    gitUsername,
		ghAppKeyPEM:    ghAppKeyPEM,
		sshKeyFile:     sshKeyFile,
		signingKeyFile: signingKeyFile,
	}
	overlays := make(map[string]*mcp.OverlayRuntime, len(pol.Repositories))
	for id, ov := range pol.Repositories {
		rt, err := buildOverlay(id, ov, creds, tempBaseDir)
		if err != nil {
			return fmt.Errorf("overlay %q: %w", id, err)
		}
		overlays[id] = rt
	}

	verifier, err := auth.NewInClusterTokenReviewVerifier()
	if err != nil {
		return fmt.Errorf("initializing Kubernetes TokenReview verifier: %w", err)
	}

	auditLog := audit.NewLogger(os.Stdout)
	limiter := auth.NewRateLimiter(pol.Limits.RequestsPerMinutePerSA)
	mcpServer := mcp.NewServer(pol, overlays, auditLog)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.Handle("/mcp", auth.Middleware(verifier, pol.Auth, limiter, auditLog, mcpServer))
	mux.Handle("/checkout/", auth.Middleware(verifier, pol.Auth, limiter, auditLog, http.HandlerFunc(mcpServer.ServeCheckout)))

	tlsReloader, err := tlsconfig.NewReloader(tlsconfig.Options{
		CertFile:     tlsCertFile,
		KeyFile:      tlsKeyFile,
		ClientCAFile: tlsClientCAFile,
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         tlsReloader.TLSConfig(),
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("openstack-gitops-mcp listening on https://%s (overlays=%d, mtls=%v)",
			listenAddr, len(overlays), strings.TrimSpace(tlsClientCAFile) != "")
		// Certs and optional mTLS client CAs are supplied dynamically by tlsReloader.TLSConfig().
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down gracefully", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
}

// overlayCreds holds the global (flag-sourced) credentials applied to each overlay.
type overlayCreds struct {
	forgeToken     string
	gitToken       string
	gitUsername    string
	ghAppKeyPEM    []byte
	sshKeyFile     string
	signingKeyFile string
}

// buildOverlay wires one configured overlay into a Git transport + forge adapter.
func buildOverlay(id string, ov *policy.RepositoryOverlay, creds overlayCreds, tempBaseDir string) (*mcp.OverlayRuntime, error) {
	forgeToken := creds.forgeToken
	if strings.TrimSpace(ov.ForgeTokenFile) != "" {
		tok, err := readOptionalTrimmedFile(ov.ForgeTokenFile)
		if err != nil {
			return nil, fmt.Errorf("reading overlay forgeTokenFile: %w", err)
		}
		forgeToken = tok
	}
	gitToken := creds.gitToken
	if strings.TrimSpace(ov.GitTokenFile) != "" {
		tok, err := readOptionalTrimmedFile(ov.GitTokenFile)
		if err != nil {
			return nil, fmt.Errorf("reading overlay gitTokenFile: %w", err)
		}
		gitToken = tok
	}

	httpClient, err := forge.NewHTTPClient(ov.CABundleFile)
	if err != nil {
		return nil, fmt.Errorf("initializing forge HTTP client: %w", err)
	}

	var (
		tokenProvider gittransport.TokenProvider
		forgeAdapter  forge.ForgeAdapter
	)

	// Build GitHub adapter first when forge == github so we can reuse its
	// 1-hour GitHub App installation token provider for HTTPS Git transport.
	if ov.Forge == policy.ForgeGitHub {
		ghAdapter, err := forge.NewGitHubAdapter(ov.RepositoryPolicy, forgeToken, creds.ghAppKeyPEM, httpClient)
		if err != nil {
			return nil, fmt.Errorf("initializing GitHub adapter: %w", err)
		}
		forgeAdapter = ghAdapter
		if gitToken == "" && creds.sshKeyFile == "" {
			tokenProvider = ghAdapter.GitTokenProvider()
		}
	}

	if tokenProvider == nil && gitToken != "" {
		u, p := creds.gitUsername, gitToken
		tokenProvider = func(_ context.Context) (string, string, error) { return u, p, nil }
	} else if tokenProvider == nil && forgeToken != "" && creds.sshKeyFile == "" &&
		(ov.Forge == policy.ForgeGitLab || ov.Forge == policy.ForgeForgejo || ov.Forge == policy.ForgeBitbucket) {
		u, p := creds.gitUsername, forgeToken
		tokenProvider = func(_ context.Context) (string, string, error) { return u, p, nil }
	}

	gitClient, err := gittransport.NewClient(gittransport.Config{
		Policy:         ov.RepositoryPolicy,
		SSHKeyFile:     creds.sshKeyFile,
		SigningKeyFile: creds.signingKeyFile,
		TokenProvider:  tokenProvider,
		TempBaseDir:    tempBaseDir,
	})
	if err != nil {
		return nil, fmt.Errorf("initializing Git transport: %w", err)
	}

	if forgeAdapter == nil {
		forgeAdapter, err = forge.NewAdapter(forge.AdapterConfig{
			RepoPolicy:      ov.RepositoryPolicy,
			Token:           forgeToken,
			GitHubAppKeyPEM: creds.ghAppKeyPEM,
			GitClient:       gitClient,
			HTTPClient:      httpClient,
		})
		if err != nil {
			return nil, fmt.Errorf("initializing forge adapter: %w", err)
		}
	}

	return &mcp.OverlayRuntime{ID: id, Pol: ov, Git: gitClient, Forge: forgeAdapter}, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func readOptionalTrimmedFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}
