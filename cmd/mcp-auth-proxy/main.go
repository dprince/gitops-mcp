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
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		if err := runHealthcheckCmd(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "mcp-auth-proxy healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var (
		listenAddr      = flag.String("listen", envOrDefault("MCP_PROXY_LISTEN", defaultListenAddr), "Loopback HTTP listen address (non-loopback refused)")
		upstreamURL     = flag.String("upstream", envOrDefault("MCP_PROXY_UPSTREAM", ""), "Upstream HTTPS MCP server URL")
		tokenFile       = flag.String("token-file", envOrDefault("MCP_PROXY_TOKEN_FILE", ""), "Path to rotating projected ServiceAccount token file")
		caFile          = flag.String("ca-file", envOrDefault("MCP_PROXY_CA_FILE", ""), "Optional PEM CA bundle file for upstream HTTPS verification (hot-reloaded)")
		clientCertFile  = flag.String("client-cert", envOrDefault("MCP_PROXY_CLIENT_CERT", ""), "Optional PEM client certificate file for mTLS (hot-reloaded)")
		clientKeyFile   = flag.String("client-key", envOrDefault("MCP_PROXY_CLIENT_KEY", ""), "Optional PEM client private key file for mTLS (hot-reloaded)")
		tokenCacheTTL   = flag.Duration("token-cache-ttl", envDurationOrDefault("MCP_PROXY_TOKEN_CACHE_TTL", defaultTokenCacheTTL), "Cache TTL for reading --token-file before re-reading")
		upstreamTimeout = flag.Duration("upstream-timeout", envDurationOrDefault("MCP_PROXY_UPSTREAM_TIMEOUT", defaultUpstreamTimeout), "Upstream response header timeout")
	)
	flag.Parse()

	cfg := Config{
		ListenAddr:      *listenAddr,
		UpstreamURL:     *upstreamURL,
		TokenFile:       *tokenFile,
		CAFile:          *caFile,
		ClientCertFile:  *clientCertFile,
		ClientKeyFile:   *clientKeyFile,
		TokenCacheTTL:   *tokenCacheTTL,
		UpstreamTimeout: *upstreamTimeout,
	}

	if strings.TrimSpace(*caFile) == "" {
		log.Printf("warning: --ca-file not set; upstream TLS is verified against the system trust store. " +
			"An internal cert-manager-signed endpoint will fail the TLS handshake (fail-closed) unless its CA is set via --ca-file.")
	}

	if err := run(cfg); err != nil {
		log.Fatalf("mcp-auth-proxy fatal error: %v", err)
	}
}

func run(cfg Config) error {
	proxy, err := NewProxy(cfg)
	if err != nil {
		return err
	}
	defer proxy.Close()

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", cfg.ListenAddr, err)
	}

	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		// WriteTimeout is intentionally 0 so long-lived MCP Streamable HTTP / SSE
		// responses are not prematurely severed; upstream response budgets are
		// enforced by --upstream-timeout on the upstream transport.
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("mcp-auth-proxy listening on http://%s -> %s (ca=%v, mtls=%v, tokenCacheTTL=%s, upstreamTimeout=%s)",
			ln.Addr().String(),
			proxy.upstream.String(),
			strings.TrimSpace(cfg.CAFile) != "",
			strings.TrimSpace(cfg.ClientCertFile) != "",
			cfg.TokenCacheTTL,
			cfg.UpstreamTimeout,
		)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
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

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		log.Printf("mcp-auth-proxy: ignoring invalid duration %s=%q: %v", key, v, err)
		return fallback
	}
	return d
}
