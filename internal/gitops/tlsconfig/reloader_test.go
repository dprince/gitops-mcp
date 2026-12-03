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

package tlsconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
}

func generateTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{
		cert:    parsed,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func issueLeafCert(t *testing.T, ca testCA, cn string, serial int64, isClient bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if isClient {
		extUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  extUsage,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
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

func TestReloaderLiveServerCertRotation(t *testing.T) {
	dir := t.TempDir()
	serverCA := generateTestCA(t, "test-server-ca")
	certV1, keyV1 := issueLeafCert(t, serverCA, "mcp-v1", 10, false)

	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, certV1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyV1, 0o600); err != nil {
		t.Fatal(err)
	}

	reloader, err := NewReloader(Options{CertFile: certPath, KeyFile: keyPath})
	if err != nil {
		t.Fatalf("NewReloader failed: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = reloader.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverCA.certPEM)

	fetchPeerCN := func() string {
		client := &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			},
		}
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("HTTPS request failed: %v", err)
		}
		defer resp.Body.Close()
		return resp.TLS.PeerCertificates[0].Subject.CommonName
	}

	if cn := fetchPeerCN(); cn != "mcp-v1" {
		t.Fatalf("expected initial cert CN mcp-v1, got %q", cn)
	}

	// Rotate server cert on disk without restarting server
	certV2, keyV2 := issueLeafCert(t, serverCA, "mcp-v2", 20, false)
	if err := os.WriteFile(certPath, certV2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyV2, 0o600); err != nil {
		t.Fatal(err)
	}

	if cn := fetchPeerCN(); cn != "mcp-v2" {
		t.Fatalf("expected hot-reloaded cert CN mcp-v2, got %q", cn)
	}

	// Corrupt cert mid-rotation: server must keep serving last known-good mcp-v2
	if err := os.WriteFile(certPath, []byte("corrupt-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cn := fetchPeerCN(); cn != "mcp-v2" {
		t.Fatalf("expected fallback to last good cert mcp-v2, got %q", cn)
	}
}

func TestReloaderMTLSAndClientCARotation(t *testing.T) {
	dir := t.TempDir()
	serverCA := generateTestCA(t, "server-ca")
	clientCA1 := generateTestCA(t, "client-ca-1")
	clientCA2 := generateTestCA(t, "client-ca-2")

	srvCert, srvKey := issueLeafCert(t, serverCA, "mcp-mtls", 100, false)
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	clientCAPath := filepath.Join(dir, "client-ca.crt")
	_ = os.WriteFile(certPath, srvCert, 0o600)
	_ = os.WriteFile(keyPath, srvKey, 0o600)
	_ = os.WriteFile(clientCAPath, clientCA1.certPEM, 0o600)

	reloader, err := NewReloader(Options{
		CertFile:     certPath,
		KeyFile:      keyPath,
		ClientCAFile: clientCAPath,
	})
	if err != nil {
		t.Fatalf("NewReloader with mTLS failed: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = reloader.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverCA.certPEM)

	tryCall := func(clientCert *tls.Certificate) error {
		tlsCfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		if clientCert != nil {
			tlsCfg.Certificates = []tls.Certificate{*clientCert}
		}
		client := &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   tlsCfg,
			},
		}
		resp, err := client.Get(srv.URL)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}

	c1CertPEM, c1KeyPEM := issueLeafCert(t, clientCA1, "assistant-1", 101, true)
	c1Pair, _ := tls.X509KeyPair(c1CertPEM, c1KeyPEM)

	c2CertPEM, c2KeyPEM := issueLeafCert(t, clientCA2, "assistant-2", 102, true)
	c2Pair, _ := tls.X509KeyPair(c2CertPEM, c2KeyPEM)

	// 1. Missing client cert MUST fail
	if err := tryCall(nil); err == nil {
		t.Fatal("expected mTLS server to reject client without certificate")
	}
	// 2. Untrusted client CA2 cert MUST fail
	if err := tryCall(&c2Pair); err == nil {
		t.Fatal("expected mTLS server to reject cert signed by untrusted CA2")
	}
	// 3. Trusted client CA1 cert MUST succeed
	if err := tryCall(&c1Pair); err != nil {
		t.Fatalf("expected mTLS server to accept cert signed by CA1, got: %v", err)
	}

	// 4. Hot-rotate client CA bundle from CA1 -> CA2 without restarting server
	if err := os.WriteFile(clientCAPath, clientCA2.certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tryCall(&c1Pair); err == nil {
		t.Fatal("expected old CA1 client cert to be rejected after client CA rotation")
	}
	if err := tryCall(&c2Pair); err != nil {
		t.Fatalf("expected new CA2 client cert to succeed after client CA rotation, got: %v", err)
	}
}

func TestReloaderFailClosedStartup(t *testing.T) {
	if _, err := NewReloader(Options{}); err == nil {
		t.Fatal("expected error when cert/key are omitted")
	}
	dir := t.TempDir()
	serverCA := generateTestCA(t, "ca")
	c, k := issueLeafCert(t, serverCA, "srv", 1, false)
	cp := filepath.Join(dir, "tls.crt")
	kp := filepath.Join(dir, "tls.key")
	badCA := filepath.Join(dir, "bad-ca.crt")
	_ = os.WriteFile(cp, c, 0o600)
	_ = os.WriteFile(kp, k, 0o600)
	_ = os.WriteFile(badCA, []byte("not-a-cert"), 0o600)

	if _, err := NewReloader(Options{CertFile: cp, KeyFile: kp, ClientCAFile: badCA}); err == nil {
		t.Fatal("expected fail-closed error when ClientCAFile contains invalid PEM")
	}
}
