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
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/audit"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/auth"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/mcp"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/policy"
	"github.com/openstack-k8s-operators/gitops-mcp/internal/gitops/tlsconfig"
)

type testPKI struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPEM     []byte
	caPool    *x509.CertPool
	serverPEM []byte
	keyPEM    []byte
	serverTLS tls.Certificate
}

func generateTestPKI(t *testing.T, cn string) testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn + "-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	serverPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})
	tlsCert, err := tls.X509KeyPair(serverPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	return testPKI{
		caCert:    caCert,
		caKey:     caKey,
		caPEM:     caPEM,
		caPool:    pool,
		serverPEM: serverPEM,
		keyPEM:    keyPEM,
		serverTLS: tlsCert,
	}
}

func issueClientCert(t *testing.T, pki testPKI, cn string, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, pki.caCert, &key.PublicKey, pki.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func startLoopbackProxyServer(t *testing.T, cfg Config) (*Proxy, string) {
	t.Helper()
	p, err := NewProxy(cfg)
	if err != nil {
		t.Fatalf("NewProxy failed: %v", err)
	}
	t.Cleanup(p.Close)
	ts := httptest.NewServer(p)
	t.Cleanup(ts.Close)
	return p, ts.URL
}

func TestValidateLoopbackAddr(t *testing.T) {
	valid := []string{
		"127.0.0.1:9100",
		"127.0.0.2:8080",
		"[::1]:9100",
		"localhost:9100",
		"LOCALHOST:9100",
	}
	for _, addr := range valid {
		if err := ValidateLoopbackAddr(addr); err != nil {
			t.Errorf("expected loopback address %q to be accepted, got error: %v", addr, err)
		}
	}

	invalid := []string{
		"",
		":9100",
		"0.0.0.0:9100",
		"[::]:9100",
		"192.168.1.10:9100",
		"10.0.0.1:9100",
		"example.com:9100",
		"127.0.0.1",
		"127.0.0.1:",
	}
	for _, addr := range invalid {
		if err := ValidateLoopbackAddr(addr); err == nil {
			t.Errorf("expected non-loopback/invalid address %q to be rejected", addr)
		}
	}

	// Verify NewProxy refuses non-loopback bind and non-HTTPS upstream.
	if _, err := NewProxy(Config{
		ListenAddr:  "0.0.0.0:9100",
		UpstreamURL: "https://127.0.0.1:8443/mcp",
		TokenFile:   "/tmp/token",
	}); err == nil {
		t.Fatal("expected NewProxy to refuse 0.0.0.0 bind")
	}
	if _, err := NewProxy(Config{
		ListenAddr:  "127.0.0.1:9100",
		UpstreamURL: "http://127.0.0.1:8443/mcp",
		TokenFile:   "/tmp/token",
	}); err == nil {
		t.Fatal("expected NewProxy to refuse non-HTTPS upstream")
	}
	if _, err := NewProxy(Config{
		ListenAddr:     "127.0.0.1:9100",
		UpstreamURL:    "https://127.0.0.1:8443/mcp",
		TokenFile:      "/tmp/token",
		ClientCertFile: "/tmp/only-cert.pem",
	}); err == nil {
		t.Fatal("expected NewProxy to refuse --client-cert without --client-key")
	}
}

func TestRewriteUpstreamPath(t *testing.T) {
	cases := []struct {
		upstream string
		req      string
		want     string
	}{
		{"/mcp", "/mcp", "/mcp"},
		{"/mcp", "/", "/mcp"},
		{"/mcp", "/mcp/events", "/mcp/events"},
		{"/api/v1/mcp", "/mcp", "/api/v1/mcp"},
		{"/api/v1/mcp", "/mcp/sse", "/api/v1/mcp/sse"},
		{"/api/v1/mcp", "/api/v1/mcp", "/api/v1/mcp"},
		{"/api/v1/mcp", "/api/v1/mcp/events", "/api/v1/mcp/events"},
		{"", "/mcp", "/mcp"},
		{"/", "/mcp", "/mcp"},
		{"/v1", "/other", "/v1/other"},
	}
	for _, tc := range cases {
		if got := rewriteUpstreamPath(tc.upstream, tc.req); got != tc.want {
			t.Errorf("rewriteUpstreamPath(%q, %q) = %q, want %q", tc.upstream, tc.req, got, tc.want)
		}
	}
}

func TestProxyInjectsBearerAndStripsClientAuthorization(t *testing.T) {
	pki := generateTestPKI(t, "upstream")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("projected-sa-token-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		gotAuth  string
		gotPath  string
		gotQuery string
		gotBody  string
	)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLS}}
	upstream.StartTLS()
	defer upstream.Close()

	_, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:    "127.0.0.1:9100",
		UpstreamURL:   upstream.URL + "/mcp",
		TokenFile:     tokenFile,
		CAFile:        caFile,
		TokenCacheTTL: 5 * time.Second,
	})

	req, err := http.NewRequest(http.MethodPost, proxyURL+"/mcp?session=abc", strings.NewReader(`{"jsonrpc":"2.0"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer attacker-supplied-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if gotAuth != "Bearer projected-sa-token-1" {
		t.Fatalf("expected injected bearer token, got %q", gotAuth)
	}
	if gotPath != "/mcp" {
		t.Fatalf("expected path /mcp (no duplication), got %q", gotPath)
	}
	if gotQuery != "session=abc" {
		t.Fatalf("expected query session=abc, got %q", gotQuery)
	}
	if gotBody != `{"jsonrpc":"2.0"}` {
		t.Fatalf("unexpected upstream body %q", gotBody)
	}

	// Verify /healthz returns 200 when token and TLS config are loaded.
	hResp, err := http.Get(proxyURL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", hResp.StatusCode)
	}
}

func TestProxyReReadsRotatedToken(t *testing.T) {
	pki := generateTestPKI(t, "upstream")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate Kubernetes projected-volume symlink structure:
	// <dir>/token -> ..data/token -> ..v1/token
	v1Dir := filepath.Join(dir, "..v1")
	v2Dir := filepath.Join(dir, "..v2")
	if err := os.MkdirAll(v1Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(v2Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v1Dir, "token"), []byte("token-rotation-v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v2Dir, "token"), []byte("token-rotation-v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	dataLink := filepath.Join(dir, "..data")
	if err := os.Symlink("..v1", dataLink); err != nil {
		t.Fatal(err)
	}
	tokenLink := filepath.Join(dir, "token")
	if err := os.Symlink("..data/token", tokenLink); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var receivedAuths []string
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		receivedAuths = append(receivedAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLS}}
	upstream.StartTLS()
	defer upstream.Close()

	p, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:    "127.0.0.1:9100",
		UpstreamURL:   upstream.URL + "/mcp",
		TokenFile:     tokenLink,
		CAFile:        caFile,
		TokenCacheTTL: 5 * time.Second,
	})

	// Request 1 -> v1
	resp1, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()

	// Atomic kubelet symlink swap -> v2 (same length, inside 5s TTL!)
	tmpLink := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink("..v2", tmpLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpLink, dataLink); err != nil {
		t.Fatal(err)
	}

	// Request 2 -> must immediately pick up v2!
	resp2, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()

	// In-place overwrite with same length + advance clock past TTL -> v3
	if err := os.WriteFile(filepath.Join(v2Dir, "token"), []byte("token-rotation-v3"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.tokens.now = func() time.Time { return time.Now().Add(10 * time.Second) }

	resp3, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	want := []string{"Bearer token-rotation-v1", "Bearer token-rotation-v2", "Bearer token-rotation-v3"}
	if len(receivedAuths) != len(want) {
		t.Fatalf("expected %d upstream calls, got %d: %v", len(want), len(receivedAuths), receivedAuths)
	}
	for i := range want {
		if receivedAuths[i] != want[i] {
			t.Fatalf("request %d auth = %q, want %q", i, receivedAuths[i], want[i])
		}
	}
}

func TestProxyFailsClosedOnMissingOrEmptyToken(t *testing.T) {
	pki := generateTestPKI(t, "upstream")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var upstreamHits atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLS}}
	upstream.StartTLS()
	defer upstream.Close()

	// Start with token file missing.
	_, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:    "127.0.0.1:9100",
		UpstreamURL:   upstream.URL + "/mcp",
		TokenFile:     tokenFile,
		CAFile:        caFile,
		TokenCacheTTL: 5 * time.Second,
	})

	resp, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when token missing, got %d", resp.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream must NOT be contacted when token is missing (hits=%d)", upstreamHits.Load())
	}

	hResp, err := http.Get(proxyURL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /healthz 503 when token missing, got %d", hResp.StatusCode)
	}

	// Empty token file must also fail closed.
	if err := os.WriteFile(tokenFile, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when token empty, got %d", resp.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream must NOT be contacted when token is empty (hits=%d)", upstreamHits.Load())
	}

	// Write valid token -> recovers.
	if err := os.WriteFile(tokenFile, []byte("valid-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("expected 200 and 1 hit after restoring token, got status=%d hits=%d", resp.StatusCode, upstreamHits.Load())
	}

	// Delete token mid-flight -> immediately fails closed even inside cache TTL!
	if err := os.Remove(tokenFile); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || upstreamHits.Load() != 1 {
		t.Fatalf("expected 503 and no new upstream hit after token deletion, got status=%d hits=%d", resp.StatusCode, upstreamHits.Load())
	}
}

func TestProxyMTLSHandshakeAndClientCertHotReload(t *testing.T) {
	pki := generateTestPKI(t, "mtls-upstream")
	clientCert1, clientKey1 := issueClientCert(t, pki, "assistant-client-1", 10)
	clientCert2, clientKey2 := issueClientCert(t, pki, "assistant-client-2", 11)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	tokenFile := filepath.Join(dir, "token")
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")

	for path, data := range map[string][]byte{
		caFile:    pki.caPEM,
		tokenFile: []byte("mtls-sa-token"),
		certFile:  clientCert1,
		keyFile:   clientKey1,
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var mu sync.Mutex
	var gotCN string
	var gotAuth string
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			gotCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	upstream.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverTLS},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	upstream.StartTLS()
	defer upstream.Close()

	// Without client cert -> TLS handshake rejected -> 502.
	_, noMTLSURL := startLoopbackProxyServer(t, Config{
		ListenAddr:  "127.0.0.1:9101",
		UpstreamURL: upstream.URL + "/mcp",
		TokenFile:   tokenFile,
		CAFile:      caFile,
	})
	badResp, err := http.Post(noMTLSURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when mTLS client cert missing, got %d", badResp.StatusCode)
	}

	// With client cert 1 -> succeeds and presents assistant-client-1.
	_, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:     "127.0.0.1:9100",
		UpstreamURL:    upstream.URL + "/mcp",
		TokenFile:      tokenFile,
		CAFile:         caFile,
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
	})

	resp1, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with mTLS client cert 1, got %d", resp1.StatusCode)
	}
	mu.Lock()
	if gotCN != "assistant-client-1" || gotAuth != "Bearer mtls-sa-token" {
		mu.Unlock()
		t.Fatalf("unexpected CN=%q auth=%q", gotCN, gotAuth)
	}
	mu.Unlock()

	// Atomically rotate client cert+key to client 2.
	tmpCert := filepath.Join(dir, "tls.crt.new")
	tmpKey := filepath.Join(dir, "tls.key.new")
	if err := os.WriteFile(tmpCert, clientCert2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpKey, clientKey2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpCert, certFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpKey, keyFile); err != nil {
		t.Fatal(err)
	}

	resp2, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after mTLS client cert rotation, got %d", resp2.StatusCode)
	}
	mu.Lock()
	if gotCN != "assistant-client-2" {
		mu.Unlock()
		t.Fatalf("expected hot-reloaded client CN assistant-client-2, got %q", gotCN)
	}
	mu.Unlock()
}

func TestProxyCAHotReload(t *testing.T) {
	pki1 := generateTestPKI(t, "ca-rotation-1")
	pki2 := generateTestPKI(t, "ca-rotation-2")

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, pki1.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("ca-reload-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	var activeCert atomic.Pointer[tls.Certificate]
	activeCert.Store(&pki1.serverTLS)

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusOK)
	}))
	upstream.TLS = &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{
				Certificates: []tls.Certificate{*activeCert.Load()},
			}, nil
		},
	}
	upstream.StartTLS()
	defer upstream.Close()

	_, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:  "127.0.0.1:9100",
		UpstreamURL: upstream.URL + "/mcp",
		TokenFile:   tokenFile,
		CAFile:      caFile,
	})

	// Step 1: Server presents cert from CA 1, proxy trusts CA 1 -> 200.
	resp1, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with CA 1, got %d", resp1.StatusCode)
	}

	// Step 2: Server rotates to cert signed by CA 2 while proxy still trusts only CA 1 -> 502.
	activeCert.Store(&pki2.serverTLS)
	resp2, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 before CA bundle rotates, got %d", resp2.StatusCode)
	}

	// Step 3: Atomically rotate CA bundle to CA 2 -> proxy hot-reloads and succeeds!
	tmpCA := filepath.Join(dir, "ca.crt.new")
	if err := os.WriteFile(tmpCA, pki2.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpCA, caFile); err != nil {
		t.Fatal(err)
	}

	resp3, err := http.Post(proxyURL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after CA bundle hot-reload, got %d", resp3.StatusCode)
	}
}

func TestProxyStreamsSSEResponse(t *testing.T) {
	pki := generateTestPKI(t, "sse-upstream")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte("sse-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	releaseSecondChunk := make(chan struct{})
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: event-1\n\n"))
		flusher.Flush()

		select {
		case <-releaseSecondChunk:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("data: event-2\n\n"))
		flusher.Flush()
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{pki.serverTLS}}
	upstream.StartTLS()
	defer upstream.Close()

	_, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:  "127.0.0.1:9100",
		UpstreamURL: upstream.URL + "/mcp",
		TokenFile:   tokenFile,
		CAFile:      caFile,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxyURL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	line1, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("reading first SSE line before upstream closed: %v", err)
	}
	if line1 != "data: event-1\n" {
		t.Fatalf("unexpected first SSE line: %q", line1)
	}
	// Proves chunk 1 arrived immediately while upstream is still blocked on releaseSecondChunk.
	close(releaseSecondChunk)

	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rest), "data: event-2\n") {
		t.Fatalf("missing second SSE event in %q", string(rest))
	}
}

type staticVerifier struct {
	expectedToken string
	expectedAud   string
	subject       string
}

func (v staticVerifier) Verify(_ context.Context, token, audience string) (string, error) {
	if token == v.expectedToken && audience == v.expectedAud {
		return v.subject, nil
	}
	return "", os.ErrPermission
}

func TestProxyEndToEndWithGitOpsMCPServer(t *testing.T) {
	pki := generateTestPKI(t, "gitops-mcp-server")
	clientCert, clientKey := issueClientCert(t, pki, "openstackassistant-upgrade", 42)

	dir := t.TempDir()
	srvCertFile := filepath.Join(dir, "srv.crt")
	srvKeyFile := filepath.Join(dir, "srv.key")
	caFile := filepath.Join(dir, "ca.crt")
	cliCertFile := filepath.Join(dir, "cli.crt")
	cliKeyFile := filepath.Join(dir, "cli.key")
	tokenFile := filepath.Join(dir, "token")

	for path, data := range map[string][]byte{
		srvCertFile: pki.serverPEM,
		srvKeyFile:  pki.keyPEM,
		caFile:      pki.caPEM,
		cliCertFile: clientCert,
		cliKeyFile:  clientKey,
		tokenFile:   []byte("e2e-projected-token"),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const audience = "openstack-gitops-mcp.rhoso-gitops"
	const subject = "system:serviceaccount:openstack:openstackassistant-upgrade"

	pol := &policy.Policy{
		Repositories: map[string]*policy.RepositoryOverlay{
			"prod": {
				RepositoryPolicy: policy.RepositoryPolicy{
					Forge:        policy.ForgeStandalone,
					RepoURL:      "ssh://git@example.internal/rhoso-gitops.git",
					BaseBranch:   "main",
					BranchPrefix: "ai-proposed/",
				},
				AllowedPaths: []string{"clusters/prod/**"},
				EditProfile: &policy.PatchProfile{
					AllowedPaths:      []string{"clusters/prod/**"},
					AllowedGVKs:       []string{"core.openstack.org/v1beta1/OpenStackVersion"},
					AllowedFieldPaths: []string{"/spec/targetVersion"},
				},
			},
		},
		Auth: policy.AuthPolicy{
			TokenReviewAudience:    audience,
			AllowedServiceAccounts: []string{subject},
		},
		Limits: policy.LimitsPolicy{
			MaxDiffBytes:           8192,
			MaxRationaleChars:      2000,
			MaxArchiveBytes:        1 << 20,
			RequestsPerMinutePerSA: 100,
		},
	}

	var auditBuf bytes.Buffer
	auditLog := audit.NewLogger(&auditBuf)
	limiter := auth.NewRateLimiter(100)
	mcpServer := mcp.NewServer(pol, map[string]*mcp.OverlayRuntime{}, auditLog)
	verifier := staticVerifier{
		expectedToken: "e2e-projected-token",
		expectedAud:   audience,
		subject:       subject,
	}

	reloader, err := tlsconfig.NewReloader(tlsconfig.Options{
		CertFile:     srvCertFile,
		KeyFile:      srvKeyFile,
		ClientCAFile: caFile,
	})
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", auth.Middleware(verifier, pol.Auth, limiter, auditLog, mcpServer))

	mcpHTTPS := httptest.NewUnstartedServer(mux)
	mcpHTTPS.TLS = reloader.TLSConfig()
	mcpHTTPS.StartTLS()
	defer mcpHTTPS.Close()

	_, proxyURL := startLoopbackProxyServer(t, Config{
		ListenAddr:     "127.0.0.1:9100",
		UpstreamURL:    mcpHTTPS.URL + "/mcp",
		TokenFile:      tokenFile,
		CAFile:         caFile,
		ClientCertFile: cliCertFile,
		ClientKeyFile:  cliKeyFile,
	})

	// The proxy must forward the MCP 2026-07-28 headers the server validates.
	rpcReq := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcp.ProtocolVersion + `","io.modelcontextprotocol/clientCapabilities":{}}}}`
	listReq, err := http.NewRequest(http.MethodPost, proxyURL+"/mcp", strings.NewReader(rpcReq))
	if err != nil {
		t.Fatal(err)
	}
	listReq.Header.Set("Content-Type", "application/json")
	listReq.Header.Set("MCP-Protocol-Version", mcp.ProtocolVersion)
	listReq.Header.Set("Mcp-Method", "tools/list")
	resp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatalf("MCP tools/list through proxy failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 from gitops-mcp via proxy, got %d: %s", resp.StatusCode, string(body))
	}

	var rpcResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		t.Fatalf("decoding MCP tools/list response: %v", err)
	}
	if len(rpcResp.Result.Tools) == 0 {
		t.Fatal("expected non-empty MCP tool list from gitops-mcp server")
	}
}

func TestRewriteUpstreamPathCheckout(t *testing.T) {
	got := rewriteUpstreamPath("/mcp", "/checkout/foo.tgz")
	if got != "/checkout/foo.tgz" {
		t.Fatalf("got %q", got)
	}
}
