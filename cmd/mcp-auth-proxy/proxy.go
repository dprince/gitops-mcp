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
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultListenAddr      = "127.0.0.1:9100"
	defaultTokenCacheTTL   = 5 * time.Second
	defaultUpstreamTimeout = 300 * time.Second
	tlsRecheckInterval     = 5 * time.Second
)

// Config configures the loopback auth-proxy sidecar.
type Config struct {
	ListenAddr      string
	UpstreamURL     string
	TokenFile       string
	CAFile          string
	ClientCertFile  string
	ClientKeyFile   string
	TokenCacheTTL   time.Duration
	UpstreamTimeout time.Duration
}

// ValidateLoopbackAddr enforces that listenAddr binds strictly to a loopback
// interface (127.0.0.0/8, ::1, or localhost) with an explicit port.
func ValidateLoopbackAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return errors.New("listen address must not be empty")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if strings.TrimSpace(port) == "" {
		return fmt.Errorf("listen address %q must include a port", addr)
	}
	if host == "" {
		return fmt.Errorf("refusing to bind wildcard listen address %q; loopback required", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to bind non-loopback address %q; only loopback addresses are permitted", addr)
	}
	return nil
}

func validateUpstreamURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("upstream URL (--upstream) is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parsing upstream URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("upstream URL %q must use https scheme", raw)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream URL %q must include host", raw)
	}
	if u.User != nil {
		return nil, errors.New("upstream URL must not embed credentials")
	}
	return u, nil
}

// tokenSource reads a rotating projected ServiceAccount token from disk with a
// short TTL cache while immediately detecting file deletion or atomic rotation.
type tokenSource struct {
	path string
	ttl  time.Duration
	now  func() time.Time

	mu        sync.Mutex
	token     string
	fetchedAt time.Time
	fileInfo  os.FileInfo
}

func newTokenSource(path string, ttl time.Duration) *tokenSource {
	return &tokenSource{
		path: path,
		ttl:  ttl,
		now:  time.Now,
	}
}

func (s *tokenSource) Get() (string, error) {
	info, err := os.Stat(s.path)
	if err != nil {
		s.mu.Lock()
		s.token = ""
		s.fileInfo = nil
		s.mu.Unlock()
		return "", fmt.Errorf("stat token file %s: %w", s.path, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("token path %s is a directory", s.path)
	}

	now := s.now()

	s.mu.Lock()
	if s.ttl > 0 && s.token != "" && s.fileInfo != nil &&
		os.SameFile(s.fileInfo, info) &&
		info.ModTime().Equal(s.fileInfo.ModTime()) &&
		info.Size() == s.fileInfo.Size() &&
		now.Sub(s.fetchedAt) < s.ttl {
		tok := s.token
		s.mu.Unlock()
		return tok, nil
	}
	s.mu.Unlock()

	raw, err := os.ReadFile(s.path)
	if err != nil {
		s.mu.Lock()
		s.token = ""
		s.fileInfo = nil
		s.mu.Unlock()
		return "", fmt.Errorf("reading token file %s: %w", s.path, err)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		s.mu.Lock()
		s.token = ""
		s.fileInfo = nil
		s.mu.Unlock()
		return "", fmt.Errorf("token file %s is empty", s.path)
	}
	if strings.ContainsAny(tok, "\r\n") {
		return "", fmt.Errorf("token file %s contains invalid newline characters", s.path)
	}

	s.mu.Lock()
	s.token = tok
	s.fetchedAt = now
	s.fileInfo = info
	s.mu.Unlock()
	return tok, nil
}

// reloadableTransport manages an upstream HTTPS *http.Transport whose RootCAs
// and optional mTLS client certificate hot-reload automatically on file change.
type reloadableTransport struct {
	caFile          string
	clientCertFile  string
	clientKeyFile   string
	upstreamTimeout time.Duration
	now             func() time.Time

	mu            sync.RWMutex
	transport     *http.Transport
	caPool        *x509.CertPool
	caDigest      [32]byte
	caInfo        os.FileInfo
	clientCert    *tls.Certificate
	certDigest    [32]byte
	keyDigest     [32]byte
	certInfo      os.FileInfo
	keyInfo       os.FileInfo
	lastChecked   time.Time
	initialLoaded bool
}

func newReloadableTransport(caFile, clientCertFile, clientKeyFile string, upstreamTimeout time.Duration) (*reloadableTransport, error) {
	if (clientCertFile == "") != (clientKeyFile == "") {
		return nil, errors.New("--client-cert and --client-key must either both be set or both be omitted")
	}
	if upstreamTimeout <= 0 {
		upstreamTimeout = defaultUpstreamTimeout
	}
	rt := &reloadableTransport{
		caFile:          caFile,
		clientCertFile:  clientCertFile,
		clientKeyFile:   clientKeyFile,
		upstreamTimeout: upstreamTimeout,
		now:             time.Now,
	}
	if err := rt.reload(true); err != nil {
		return nil, err
	}
	rt.mu.Lock()
	rt.initialLoaded = true
	rt.mu.Unlock()
	return rt, nil
}

func (rt *reloadableTransport) Healthy() bool {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.initialLoaded && rt.transport != nil
}

func (rt *reloadableTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := rt.maybeReload(); err != nil {
		log.Printf("mcp-auth-proxy: keeping previous upstream TLS config after reload failure: %v", err)
	}
	rt.mu.RLock()
	tr := rt.transport
	rt.mu.RUnlock()
	return tr.RoundTrip(req)
}

func (rt *reloadableTransport) Close() {
	rt.mu.RLock()
	tr := rt.transport
	rt.mu.RUnlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (rt *reloadableTransport) maybeReload() error {
	if rt.caFile == "" && rt.clientCertFile == "" {
		return nil
	}

	rt.mu.RLock()
	caInfo := rt.caInfo
	certInfo := rt.certInfo
	keyInfo := rt.keyInfo
	lastChecked := rt.lastChecked
	rt.mu.RUnlock()

	needsReload := rt.now().Sub(lastChecked) >= tlsRecheckInterval
	if !needsReload && rt.caFile != "" {
		if cur, err := os.Stat(rt.caFile); err != nil || fileChanged(caInfo, cur) {
			needsReload = true
		}
	}
	if !needsReload && rt.clientCertFile != "" {
		if cur, err := os.Stat(rt.clientCertFile); err != nil || fileChanged(certInfo, cur) {
			needsReload = true
		}
		if cur, err := os.Stat(rt.clientKeyFile); err != nil || fileChanged(keyInfo, cur) {
			needsReload = true
		}
	}
	if !needsReload {
		return nil
	}
	return rt.reload(false)
}

func fileChanged(prev, cur os.FileInfo) bool {
	if prev == nil || cur == nil {
		return true
	}
	return !os.SameFile(prev, cur) || !prev.ModTime().Equal(cur.ModTime()) || prev.Size() != cur.Size()
}

func (rt *reloadableTransport) reload(force bool) error {
	var (
		newCAPool   *x509.CertPool
		newCADigest [32]byte
		newCAInfo   os.FileInfo
		caChanged   bool

		newClientCert *tls.Certificate
		newCertDigest [32]byte
		newKeyDigest  [32]byte
		newCertInfo   os.FileInfo
		newKeyInfo    os.FileInfo
		certChanged   bool
	)

	rt.mu.RLock()
	curCADigest := rt.caDigest
	curCAPool := rt.caPool
	curCertDigest := rt.certDigest
	curKeyDigest := rt.keyDigest
	curClientCert := rt.clientCert
	rt.mu.RUnlock()

	if rt.caFile != "" {
		info, err := os.Stat(rt.caFile)
		if err != nil {
			return fmt.Errorf("stat CA file %s: %w", rt.caFile, err)
		}
		caPEM, err := os.ReadFile(rt.caFile)
		if err != nil {
			return fmt.Errorf("reading CA file %s: %w", rt.caFile, err)
		}
		sum := sha256.Sum256(caPEM)
		newCADigest = sum
		newCAInfo = info
		if force || curCAPool == nil || !bytes.Equal(curCADigest[:], sum[:]) {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return fmt.Errorf("CA file %s contains no valid PEM certificates", rt.caFile)
			}
			newCAPool = pool
			caChanged = true
		} else {
			newCAPool = curCAPool
		}
	}

	if rt.clientCertFile != "" {
		cInfo, err := os.Stat(rt.clientCertFile)
		if err != nil {
			return fmt.Errorf("stat client cert %s: %w", rt.clientCertFile, err)
		}
		kInfo, err := os.Stat(rt.clientKeyFile)
		if err != nil {
			return fmt.Errorf("stat client key %s: %w", rt.clientKeyFile, err)
		}
		certPEM, err := os.ReadFile(rt.clientCertFile)
		if err != nil {
			return fmt.Errorf("reading client cert %s: %w", rt.clientCertFile, err)
		}
		keyPEM, err := os.ReadFile(rt.clientKeyFile)
		if err != nil {
			return fmt.Errorf("reading client key %s: %w", rt.clientKeyFile, err)
		}
		cSum := sha256.Sum256(certPEM)
		kSum := sha256.Sum256(keyPEM)
		newCertDigest = cSum
		newKeyDigest = kSum
		newCertInfo = cInfo
		newKeyInfo = kInfo
		if force || curClientCert == nil || !bytes.Equal(curCertDigest[:], cSum[:]) || !bytes.Equal(curKeyDigest[:], kSum[:]) {
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return fmt.Errorf("loading mTLS client keypair: %w", err)
			}
			newClientCert = &pair
			certChanged = true
		} else {
			newClientCert = curClientCert
		}
	}

	now := rt.now()
	if !force && !caChanged && !certChanged {
		rt.mu.Lock()
		rt.lastChecked = now
		if newCAInfo != nil {
			rt.caInfo = newCAInfo
		}
		if newCertInfo != nil {
			rt.certInfo = newCertInfo
			rt.keyInfo = newKeyInfo
		}
		rt.mu.Unlock()
		return nil
	}

	tr := rt.buildHTTPTransport(newCAPool, newClientCert)

	rt.mu.Lock()
	oldTr := rt.transport
	rt.transport = tr
	rt.caPool = newCAPool
	rt.caDigest = newCADigest
	rt.caInfo = newCAInfo
	rt.clientCert = newClientCert
	rt.certDigest = newCertDigest
	rt.keyDigest = newKeyDigest
	rt.certInfo = newCertInfo
	rt.keyInfo = newKeyInfo
	rt.lastChecked = now
	rt.mu.Unlock()

	if oldTr != nil {
		oldTr.CloseIdleConnections()
		if caChanged {
			log.Printf("mcp-auth-proxy: reloaded upstream CA bundle from %s", rt.caFile)
		}
		if certChanged {
			log.Printf("mcp-auth-proxy: reloaded mTLS client certificate from %s", rt.clientCertFile)
		}
	}
	return nil
}

func (rt *reloadableTransport) buildHTTPTransport(rootCAs *x509.CertPool, clientCert *tls.Certificate) *http.Transport {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		RootCAs: rootCAs,
	}
	if clientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*clientCert}
	}

	dialTimeout := min(30*time.Second, rt.upstreamTimeout)
	tlsTimeout := min(10*time.Second, rt.upstreamTimeout)

	return &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: rt.upstreamTimeout,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
	}
}

type tokenCtxKey struct{}

// Proxy is the loopback bearer-injecting reverse proxy for MCP servers.
type Proxy struct {
	upstream  *url.URL
	tokens    *tokenSource
	transport *reloadableTransport
	revProxy  *httputil.ReverseProxy
	mux       *http.ServeMux
}

// NewProxy validates config, loads initial upstream TLS config, and builds the
// HTTP handler. It fails closed on non-loopback listen addresses, non-HTTPS
// upstreams, or invalid TLS configuration.
func NewProxy(cfg Config) (*Proxy, error) {
	if err := ValidateLoopbackAddr(cfg.ListenAddr); err != nil {
		return nil, err
	}
	upstream, err := validateUpstreamURL(cfg.UpstreamURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.TokenFile) == "" {
		return nil, errors.New("token file (--token-file) is required")
	}

	rt, err := newReloadableTransport(
		strings.TrimSpace(cfg.CAFile),
		strings.TrimSpace(cfg.ClientCertFile),
		strings.TrimSpace(cfg.ClientKeyFile),
		cfg.UpstreamTimeout,
	)
	if err != nil {
		return nil, err
	}

	p := &Proxy{
		upstream:  upstream,
		tokens:    newTokenSource(strings.TrimSpace(cfg.TokenFile), cfg.TokenCacheTTL),
		transport: rt,
	}

	p.revProxy = &httputil.ReverseProxy{
		Transport:     rt,
		FlushInterval: -1, // stream SSE / chunked MCP responses immediately
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = p.upstream.Scheme
			pr.Out.URL.Host = p.upstream.Host
			pr.Out.URL.Path = rewriteUpstreamPath(p.upstream.Path, pr.In.URL.Path)
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = mergeQuery(p.upstream.RawQuery, pr.In.URL.RawQuery)
			pr.Out.Host = p.upstream.Host

			// Strip any client-supplied Authorization header before injecting the
			// projected ServiceAccount bearer token.
			pr.Out.Header.Del("Authorization")
			if tok, ok := pr.In.Context().Value(tokenCtxKey{}).(string); ok && tok != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+tok)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			log.Printf("mcp-auth-proxy: upstream error for %s %s: %v", r.Method, r.URL.Path, err)
			if errors.Is(err, context.DeadlineExceeded) {
				http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
				return
			}
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", p.handleHealthz)
	mux.HandleFunc("/", p.handleProxy)
	p.mux = mux
	return p, nil
}

// ServeHTTP handles /healthz and proxies all other requests with a freshly read
// bearer token.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mux.ServeHTTP(w, r)
}

// Close releases idle upstream connections.
func (p *Proxy) Close() {
	if p.transport != nil {
		p.transport.Close()
	}
}

func (p *Proxy) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !p.transport.Healthy() {
		http.Error(w, "upstream TLS config unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := p.tokens.Get(); err != nil {
		http.Error(w, "auth token unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (p *Proxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	tok, err := p.tokens.Get()
	if err != nil {
		log.Printf("mcp-auth-proxy: failing closed, unable to read token: %v", err)
		http.Error(w, "service unavailable: auth token unreadable", http.StatusServiceUnavailable)
		return
	}
	ctx := context.WithValue(r.Context(), tokenCtxKey{}, tok)
	p.revProxy.ServeHTTP(w, r.WithContext(ctx))
}

// rewriteUpstreamPath maps the loopback proxy path (conventionally /mcp when
// wired by OpenStackAssistant) onto the configured upstream path without
// duplicating /mcp into /mcp/mcp.
func rewriteUpstreamPath(upstreamPath, reqPath string) string {
	if upstreamPath == "" || upstreamPath == "/" {
		if reqPath == "" {
			return "/"
		}
		return reqPath
	}
	cleanUp := strings.TrimRight(upstreamPath, "/")
	// Archive downloads are served at the upstream root (/checkout/...), not
	// under the MCP endpoint path.
	if strings.HasPrefix(reqPath, "/checkout/") {
		return reqPath
	}
	if reqPath == "" || reqPath == "/" || reqPath == "/mcp" || reqPath == cleanUp || reqPath == upstreamPath {
		return upstreamPath
	}
	if strings.HasPrefix(reqPath, "/mcp/") {
		return cleanUp + strings.TrimPrefix(reqPath, "/mcp")
	}
	if strings.HasPrefix(reqPath, cleanUp+"/") {
		return reqPath
	}
	return cleanUp + "/" + strings.TrimLeft(reqPath, "/")
}

func mergeQuery(upstreamQuery, reqQuery string) string {
	switch {
	case upstreamQuery == "":
		return reqQuery
	case reqQuery == "":
		return upstreamQuery
	default:
		return upstreamQuery + "&" + reqQuery
	}
}
