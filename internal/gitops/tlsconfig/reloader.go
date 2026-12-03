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

// Package tlsconfig provides a hardened TLS 1.2+ server configuration with
// zero-downtime certificate hot-reloading and optional mTLS client certificate
// verification (also hot-reloaded on CA rotation).
package tlsconfig

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
)

// Options configures the hardened HTTPS server TLS stack.
type Options struct {
	// CertFile is the path to the PEM-encoded server TLS certificate (required).
	CertFile string
	// KeyFile is the path to the PEM-encoded server TLS private key (required).
	KeyFile string
	// ClientCAFile optionally enables mutual TLS (mTLS) by verifying incoming
	// client certificates against the PEM CA bundle at this path.
	ClientCAFile string
}

// Reloader maintains hot-reloadable server certificates and optional mTLS client CAs.
type Reloader struct {
	certFile     string
	keyFile      string
	clientCAFile string

	mu             sync.RWMutex
	cert           *tls.Certificate
	certDigest     [32]byte
	keyDigest      [32]byte
	clientCAs      *x509.CertPool
	clientCADigest [32]byte
}

// NewReloader loads and validates the initial server TLS keypair (and optional
// client CA bundle) fail-closed.
func NewReloader(opts Options) (*Reloader, error) {
	certFile := strings.TrimSpace(opts.CertFile)
	keyFile := strings.TrimSpace(opts.KeyFile)
	clientCAFile := strings.TrimSpace(opts.ClientCAFile)

	if certFile == "" || keyFile == "" {
		return nil, errors.New("TLS certificate and key (--tls-cert, --tls-key) are required")
	}

	r := &Reloader{
		certFile:     certFile,
		keyFile:      keyFile,
		clientCAFile: clientCAFile,
	}

	if err := r.reloadCert(true); err != nil {
		return nil, fmt.Errorf("loading initial TLS server keypair: %w", err)
	}
	if clientCAFile != "" {
		if err := r.reloadClientCA(true); err != nil {
			return nil, fmt.Errorf("loading initial mTLS client CA bundle: %w", err)
		}
	}
	return r, nil
}

// TLSConfig builds a hardened TLS 1.2+ *tls.Config wired to hot-reload server
// certificates (and mTLS client CAs when configured) on each handshake.
func (r *Reloader) TLSConfig() *tls.Config {
	base := r.newBaseTLSConfig()
	if r.clientCAFile != "" {
		r.mu.RLock()
		base.ClientCAs = r.clientCAs
		r.mu.RUnlock()
		base.ClientAuth = tls.RequireAndVerifyClientCert
	}
	base.GetCertificate = r.getCertificate
	base.GetConfigForClient = r.getConfigForClient
	return base
}

func (r *Reloader) newBaseTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

func (r *Reloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if err := r.reloadCert(false); err != nil {
		log.Printf("tlsconfig: keeping previous server certificate after reload failure: %v", err)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}

func (r *Reloader) getConfigForClient(_ *tls.ClientHelloInfo) (*tls.Config, error) {
	cfg := r.newBaseTLSConfig()
	cfg.GetCertificate = r.getCertificate
	if r.clientCAFile != "" {
		if err := r.reloadClientCA(false); err != nil {
			log.Printf("tlsconfig: keeping previous mTLS client CA bundle after reload failure: %v", err)
		}
		r.mu.RLock()
		cfg.ClientCAs = r.clientCAs
		r.mu.RUnlock()
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

func (r *Reloader) reloadCert(force bool) error {
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return err
	}
	cSum := sha256.Sum256(certPEM)
	kSum := sha256.Sum256(keyPEM)

	r.mu.RLock()
	unchanged := !force && r.cert != nil && bytes.Equal(r.certDigest[:], cSum[:]) && bytes.Equal(r.keyDigest[:], kSum[:])
	r.mu.RUnlock()
	if unchanged {
		return nil
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}

	r.mu.Lock()
	r.cert = &pair
	r.certDigest = cSum
	r.keyDigest = kSum
	r.mu.Unlock()
	if !force {
		log.Printf("tlsconfig: reloaded TLS server certificate from %s", r.certFile)
	}
	return nil
}

func (r *Reloader) reloadClientCA(force bool) error {
	caPEM, err := os.ReadFile(r.clientCAFile)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(caPEM)

	r.mu.RLock()
	unchanged := !force && r.clientCAs != nil && bytes.Equal(r.clientCADigest[:], sum[:])
	r.mu.RUnlock()
	if unchanged {
		return nil
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("client CA bundle %s contains no valid PEM certificates", r.clientCAFile)
	}

	r.mu.Lock()
	r.clientCAs = pool
	r.clientCADigest = sum
	r.mu.Unlock()
	if !force {
		log.Printf("tlsconfig: reloaded mTLS client CA bundle from %s", r.clientCAFile)
	}
	return nil
}
