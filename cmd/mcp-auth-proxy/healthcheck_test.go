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
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHealthcheckCmd_SucceedsWhenProxyHealthyAndFailsWhenTokenMissing(t *testing.T) {
	pki := generateTestPKI(t, "upstream.test")
	tmpDir := t.TempDir()
	caFile := filepath.Join(tmpDir, "ca.crt")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(tmpDir, "token")
	if err := os.WriteFile(tokenFile, []byte("projected-sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLS}}
	upstream.StartTLS()
	defer upstream.Close()

	_, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:    "127.0.0.1:9100",
		UpstreamURL:   upstream.URL,
		TokenFile:     tokenFile,
		CAFile:        caFile,
		TokenCacheTTL: 10 * time.Millisecond,
	})
	addr := strings.TrimPrefix(proxyURL, "http://")

	// Must succeed even if HTTP_PROXY points to a dead endpoint.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")

	if err := runHealthcheckCmd([]string{"--addr=" + addr}); err != nil {
		t.Fatalf("expected healthcheck to succeed, got error: %v", err)
	}

	// Remove token file; proxy /healthz returns 503 and healthcheck must fail.
	if err := os.Remove(tokenFile); err != nil {
		t.Fatal(err)
	}
	err := runHealthcheckCmd([]string{"--addr=" + addr})
	if err == nil {
		t.Fatal("expected healthcheck to fail when token file is missing")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected 503 status in error, got: %v", err)
	}
}

func TestHealthcheckCmd_RefusesNonLoopbackAddr(t *testing.T) {
	invalidAddrs := []string{
		"0.0.0.0:9100",
		":9100",
		"10.0.0.1:9100",
		"example.com:9100",
		"",
	}
	for _, addr := range invalidAddrs {
		if err := runHealthcheckCmd([]string{"--addr=" + addr}); err == nil {
			t.Errorf("expected healthcheck to reject non-loopback addr %q", addr)
		}
	}
}

func TestHealthcheckCmd_FailsOnUnreachableLoopbackPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	if err := runHealthcheckCmd([]string{"--addr=" + closedAddr, "--timeout=500ms"}); err == nil {
		t.Fatalf("expected healthcheck to fail against closed port %s", closedAddr)
	}
}

func TestHealthcheckCmd_RejectsUnexpectedArgsAndInvalidTimeout(t *testing.T) {
	if err := runHealthcheckCmd([]string{"--addr=127.0.0.1:9100", "extra"}); err == nil {
		t.Fatal("expected healthcheck to reject unexpected positional arguments")
	}
	if err := runHealthcheckCmd([]string{"--addr=127.0.0.1:9100", "--timeout=0s"}); err == nil {
		t.Fatal("expected healthcheck to reject non-positive timeout")
	}
}
