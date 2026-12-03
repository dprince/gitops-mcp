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
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultHealthcheckTimeout = 3 * time.Second
	maxHealthcheckBodyBytes   = 512
)

func runHealthcheckCmd(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("MCP_PROXY_LISTEN", defaultListenAddr), "Loopback address of running mcp-auth-proxy (host:port)")
	timeout := fs.Duration("timeout", defaultHealthcheckTimeout, "Timeout for healthcheck HTTP request")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	return checkHealth(context.Background(), *addr, *timeout)
}

func checkHealth(ctx context.Context, addr string, timeout time.Duration) error {
	addr = strings.TrimSpace(addr)
	if err := ValidateLoopbackAddr(addr); err != nil {
		return fmt.Errorf("invalid healthcheck --addr: %w", err)
	}
	if timeout <= 0 {
		return errors.New("healthcheck --timeout must be positive")
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := (&url.URL{
		Scheme: "http",
		Host:   addr,
		Path:   "/healthz",
	}).String()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("building healthcheck request: %w", err)
	}

	transport := &http.Transport{
		// Explicitly disable HTTP_PROXY/NO_PROXY lookup so loopback probes
		// always dial 127.0.0.1 / ::1 directly inside the container netns.
		Proxy: nil,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request to %s failed: %w", target, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHealthcheckBodyBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxHealthcheckBodyBytes))
		msg := strings.TrimSpace(string(body))
		if msg != "" {
			return fmt.Errorf("healthcheck %s returned status %d: %s", target, resp.StatusCode, msg)
		}
		return fmt.Errorf("healthcheck %s returned status %d", target, resp.StatusCode)
	}

	return nil
}
