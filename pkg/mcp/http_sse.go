package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bonjoski/kit/redact"
	kitsafehttp "github.com/bonjoski/kit/safehttp"
)

var (
	// ErrNonLoopbackMCPBind refuses non-loopback HTTP/SSE MCP bind addresses fail-closed.
	ErrNonLoopbackMCPBind = errors.New("coppermind mcp http policy violation: non-loopback listen address refused fail-closed")
	// ErrInvalidHTTPTransportConfig refuses unsafe Origin, Host, or CORS configurations.
	ErrInvalidHTTPTransportConfig = errors.New("coppermind mcp http policy violation: invalid HTTP/SSE transport configuration")
)

const (
	maxHTTPMCPBodyBytes int64 = 10 * 1024 * 1024
	maxActiveSSEStreams int32 = 64
)

var canonicalLoopbackV4 = netip.MustParseAddr("127.0.0.1")

// HTTPTransportOptions configures Coppermind's fail-closed loopback HTTP/SSE MCP transport.
type HTTPTransportOptions struct {
	// ListenAddr defaults to "127.0.0.1:0". Must be strict loopback (127.0.0.1, ::1, or localhost).
	ListenAddr string
	// BoundHost pins the expected Host header when wrapping Handler directly without Start().
	BoundHost string
	// AllowedHosts optionally lists additional strictly loopback host:port values.
	AllowedHosts []string
	// AllowedOrigins lists explicit allowlisted Origin values (empty by default: all non-empty Origins return 403).
	AllowedOrigins []string
	// EnableDCR enables Dynamic Client Registration on /register ONLY when DCRAuthenticator also returns true.
	// False by default: POST /register always fails closed with 403 Forbidden.
	EnableDCR bool
	// DCRAuthenticator validates /register requests when EnableDCR is true (nil still fails closed 403).
	DCRAuthenticator func(*http.Request) bool
	// AuthToken sets an explicit bearer token; when empty on HTTPServer, a 256-bit CSPRNG token is auto-generated.
	AuthToken string
	// DisableAuthToken disables bearer token checks strictly for unauthenticated loopback unit tests.
	DisableAuthToken bool
}

// LogValue redacts AuthToken when logging HTTPTransportOptions via slog.
func (o HTTPTransportOptions) LogValue() slog.Value {
	tokAttr := slog.String("auth_token", "")
	if o.AuthToken != "" {
		tokAttr = slog.Any("auth_token", redact.NewSecret(o.AuthToken))
	}
	return slog.GroupValue(
		slog.String("listen_addr", o.ListenAddr),
		slog.String("bound_host", o.BoundHost),
		slog.Bool("enable_dcr", o.EnableDCR),
		slog.Bool("disable_auth_token", o.DisableAuthToken),
		tokAttr,
	)
}

// HTTPServer exposes Coppermind's MCP Server over strictly-loopback HTTP/SSE with anti-DNS-rebinding,
// Origin pinning, zero-wildcard CORS, and default-deny DCR (POST /register -> 403 Forbidden).
type HTTPServer struct {
	mcpServer      *Server
	opts           HTTPTransportOptions
	authToken      redact.Secret[string]
	mu             sync.RWMutex
	started        bool
	boundHost      string
	allowedHosts   map[string]struct{}
	allowedOrigins map[string]struct{}
	listener       net.Listener
	httpServer     *http.Server
	actualAddr     string
	handler        http.Handler
	done           chan struct{}
	doneOnce       sync.Once
	activeSSE      atomic.Int32
}

// NewHTTPServer constructs a hardened loopback-only HTTP/SSE MCP server around s.
func NewHTTPServer(s *Server, opts HTTPTransportOptions) (*HTTPServer, error) {
	if s == nil {
		return nil, fmt.Errorf("mcp server is required")
	}
	bindAddr, err := validateLoopbackBindAddr(opts.ListenAddr)
	if err != nil {
		return nil, err
	}
	opts.ListenAddr = bindAddr

	// Pin non-zero configured ListenAddr immediately so Handler() enforces exact port even before Start().
	if strings.TrimSpace(opts.BoundHost) == "" && len(opts.AllowedHosts) == 0 {
		if _, portStr, splitErr := net.SplitHostPort(bindAddr); splitErr == nil && portStr != "0" {
			opts.BoundHost = bindAddr
		}
	}

	allowedHosts := make(map[string]struct{})
	var boundNorm string
	if strings.TrimSpace(opts.BoundHost) != "" {
		norm, err := normalizeLoopbackHostPort(opts.BoundHost)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid BoundHost %q: %v", ErrInvalidHTTPTransportConfig, opts.BoundHost, err)
		}
		boundNorm = norm
		allowedHosts[norm] = struct{}{}
	}
	for _, h := range opts.AllowedHosts {
		norm, err := normalizeLoopbackHostPort(h)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid AllowedHosts entry %q: %v", ErrInvalidHTTPTransportConfig, h, err)
		}
		allowedHosts[norm] = struct{}{}
	}

	allowedOrigins := make(map[string]struct{})
	for _, orig := range opts.AllowedOrigins {
		norm, err := normalizeAllowedOrigin(orig)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid AllowedOrigins entry %q: %v", ErrInvalidHTTPTransportConfig, orig, err)
		}
		allowedOrigins[norm] = struct{}{}
	}

	authTok := strings.TrimSpace(opts.AuthToken)
	if !opts.DisableAuthToken && authTok == "" {
		tokBytes := make([]byte, 32)
		if _, err := rand.Read(tokBytes); err != nil {
			return nil, fmt.Errorf("generate CSPRNG MCP HTTP token: %w", err)
		}
		authTok = hex.EncodeToString(tokBytes)
	}

	authSecret := redact.NewSecret(authTok)
	opts.AuthToken = ""

	hs := &HTTPServer{
		mcpServer:      s,
		opts:           opts,
		authToken:      authSecret,
		boundHost:      boundNorm,
		allowedHosts:   allowedHosts,
		allowedOrigins: allowedOrigins,
		done:           make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/sse", hs.handleSSE)
	mux.HandleFunc("/message", hs.handleJSONRPC)
	mux.HandleFunc("/mcp", hs.handleJSONRPC)

	hs.handler = hs.securityMiddleware(mux)
	srv, err := kitsafehttp.NewHTTPServer(kitsafehttp.ServerConfig{
		Handler:           hs.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	})
	if err != nil {
		return nil, err
	}
	hs.httpServer = srv
	hs.httpServer.RegisterOnShutdown(func() {
		hs.doneOnce.Do(func() { close(hs.done) })
	})
	return hs, nil
}

// Start binds strictly to loopback and starts serving HTTP/SSE MCP requests.
func (h *HTTPServer) Start() (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.started {
		return "", errors.New("coppermind mcp http server already started")
	}

	ln, err := net.Listen("tcp", h.opts.ListenAddr)
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	norm, err := normalizeLoopbackHostPort(addr)
	if err != nil {
		_ = ln.Close()
		return "", fmt.Errorf("%w: %v", ErrNonLoopbackMCPBind, err)
	}

	h.started = true
	h.listener = ln
	h.actualAddr = addr
	h.boundHost = norm
	h.allowedHosts[norm] = struct{}{}
	if cfgHost, _, splitErr := net.SplitHostPort(h.opts.ListenAddr); splitErr == nil && strings.EqualFold(cfgHost, "localhost") {
		if _, actualPort, pErr := net.SplitHostPort(addr); pErr == nil {
			if lhNorm, nErr := normalizeLoopbackHostPort(net.JoinHostPort("localhost", actualPort)); nErr == nil {
				h.allowedHosts[lhNorm] = struct{}{}
			}
		}
	}

	srv := h.httpServer
	go func() {
		_ = srv.Serve(ln)
	}()
	return "http://" + addr, nil
}

// Close gracefully shuts down the HTTP/SSE MCP server, unblocking active SSE streams immediately.
func (h *HTTPServer) Close(ctx context.Context) error {
	h.doneOnce.Do(func() { close(h.done) })
	h.mu.RLock()
	srv := h.httpServer
	h.mu.RUnlock()
	if srv == nil {
		return nil
	}
	if err := srv.Shutdown(ctx); err != nil {
		_ = srv.Close()
		return err
	}
	return nil
}

// Handler returns the hardened HTTP/SSE handler.
func (h *HTTPServer) Handler() http.Handler {
	return h.handler
}

// AuthToken returns the active bearer token (empty when DisableAuthToken is true).
func (h *HTTPServer) AuthToken() string {
	return h.authToken.Reveal()
}

func (h *HTTPServer) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setHTTPSecurityHeaders(w.Header())

		// 1. Strict loopback Host header match (blocks DNS rebinding like attacker.example).
		if !h.isAllowedHostHeader(r) {
			writeHTTPError(w, http.StatusForbidden, "COPPERMIND_MCP_HOST_DENIED", "Forbidden: invalid Host header (DNS rebinding blocked)")
			return
		}

		// 2. Strict Origin header check (blocks cross-origin CSRF unless explicitly allowlisted).
		if !h.isAllowedOriginHeader(r) {
			writeHTTPError(w, http.StatusForbidden, "COPPERMIND_MCP_ORIGIN_DENIED", "Forbidden: cross-origin request blocked")
			return
		}

		// 3. Reject CORS preflight requests fail-closed (never emit Access-Control-Allow-Origin: *).
		if r.Method == http.MethodOptions {
			deleteCORSHeaders(w.Header())
			writeHTTPError(w, http.StatusForbidden, "COPPERMIND_MCP_CORS_DENIED", "Forbidden: CORS preflight denied")
			return
		}

		// 4. Default-deny unauthenticated Dynamic Client Registration (/register, subpaths, matrix params, encoded variants -> 403 Forbidden).
		if isDCRRegisterPath(r.URL.Path) || isDCRRegisterPath(r.URL.RawPath) {
			if !h.opts.EnableDCR || h.opts.DCRAuthenticator == nil || !h.opts.DCRAuthenticator(r) {
				writeHTTPError(w, http.StatusForbidden, "COPPERMIND_MCP_DCR_DISABLED", "Forbidden: dynamic client registration is disabled by default")
				return
			}
		}

		// 5. Constant-time Bearer token check when enabled.
		if !h.opts.DisableAuthToken {
			if !bearerTokenMatches(r.Header.Get("Authorization"), h.authToken.Reveal()) {
				writeHTTPError(w, http.StatusUnauthorized, "COPPERMIND_MCP_UNAUTHORIZED", "Unauthorized: valid Coppermind MCP bearer token required")
				return
			}
		}

		// 6. Strip any wildcard or non-allowlisted CORS headers downstream might emit.
		guarded := &noWildcardCORSWriter{
			ResponseWriter: w,
			allowedOrigins: h.allowedOrigins,
		}
		next.ServeHTTP(guarded, r)
	})
}

func (h *HTTPServer) isAllowedHostHeader(r *http.Request) bool {
	if r == nil {
		return false
	}
	hostHeaders := r.Header.Values("Host")
	if len(hostHeaders) > 1 {
		return false
	}
	if r.Host == "" || r.Host != strings.TrimSpace(r.Host) {
		return false
	}
	if len(hostHeaders) == 1 && !strings.EqualFold(hostHeaders[0], r.Host) {
		return false
	}
	norm, err := normalizeLoopbackHostPort(r.Host)
	if err != nil {
		return false
	}

	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.allowedHosts) == 0 {
		return true
	}
	_, ok := h.allowedHosts[norm]
	return ok
}

func (h *HTTPServer) isAllowedOriginHeader(r *http.Request) bool {
	if r == nil {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if len(origins) == 0 || origins[0] == "" {
		return true
	}
	norm, err := normalizeAllowedOrigin(origins[0])
	if err != nil {
		return false
	}
	_, ok := h.allowedOrigins[norm]
	return ok
}

func (h *HTTPServer) handleSSE(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeHTTPError(w, http.StatusMethodNotAllowed, "COPPERMIND_MCP_METHOD_NOT_ALLOWED", "GET required for SSE endpoint")
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		w.Header().Set("Connection", "close")
		writeHTTPError(w, http.StatusBadRequest, "COPPERMIND_MCP_BAD_REQUEST", "request body not permitted on SSE GET endpoint")
		return
	}
	if h.activeSSE.Add(1) > maxActiveSSEStreams {
		h.activeSSE.Add(-1)
		writeHTTPError(w, http.StatusServiceUnavailable, "COPPERMIND_MCP_SSE_LIMIT", "maximum concurrent SSE streams reached")
		return
	}
	defer h.activeSSE.Add(-1)

	sidBytes := make([]byte, 16)
	if _, err := rand.Read(sidBytes); err != nil {
		writeHTTPError(w, http.StatusInternalServerError, "COPPERMIND_MCP_SSE_ERROR", "failed initializing SSE session")
		return
	}
	sid := hex.EncodeToString(sidBytes)

	if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		writeHTTPError(w, http.StatusInternalServerError, "COPPERMIND_MCP_SSE_ERROR", "failed configuring SSE stream deadline")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /message?sessionId=%s\n\n", sid)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	select {
	case <-r.Context().Done():
	case <-h.done:
	}
}

func (h *HTTPServer) handleJSONRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeHTTPError(w, http.StatusMethodNotAllowed, "COPPERMIND_MCP_METHOD_NOT_ALLOWED", "POST required for JSON-RPC endpoint")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPMCPBodyBytes+1))
	if err != nil {
		writeHTTPError(w, http.StatusBadRequest, "COPPERMIND_MCP_READ_ERROR", "failed reading JSON-RPC request body")
		return
	}
	if int64(len(raw)) > maxHTTPMCPBodyBytes {
		writeHTTPError(w, http.StatusRequestEntityTooLarge, "COPPERMIND_MCP_PAYLOAD_TOO_LARGE", "JSON-RPC payload exceeded 10 MiB limit")
		return
	}

	msg, err := decodeStrictJSONRPCObject(raw)
	if err != nil {
		errResp := NewErrorResponse(nil, ErrCodeParseError, "Invalid JSON-RPC 2.0 payload")
		writeJSONRPCResult(w, http.StatusBadRequest, errResp)
		return
	}

	resp := h.mcpServer.handleMessage(r.Context(), msg)
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSONRPCResult(w, http.StatusOK, resp)
}

func decodeStrictJSONRPCObject(raw []byte) (*JSONRPCMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("expected single JSON object")
	}
	if hasDuplicateJSONKeys(trimmed) {
		return nil, errors.New("duplicate JSON keys rejected")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var msg JSONRPCMessage
	if err := dec.Decode(&msg); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing tokens after JSON object rejected")
	}
	return &msg, nil
}

func hasDuplicateJSONKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		isObj     bool
		expectKey bool
		seen      map[string]bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return true
		}
		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.isObj && top.expectKey {
				if delim, ok := tok.(json.Delim); ok && delim == '}' {
					stack = stack[:len(stack)-1]
					if len(stack) > 0 && stack[len(stack)-1].isObj {
						stack[len(stack)-1].expectKey = true
					}
					continue
				}
				keyStr, ok := tok.(string)
				if !ok || top.seen[keyStr] {
					return true
				}
				top.seen[keyStr] = true
				top.expectKey = false
				continue
			}
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, frame{isObj: true, expectKey: true, seen: make(map[string]bool)})
			case '[':
				stack = append(stack, frame{isObj: false})
			case ']', '}':
				if len(stack) == 0 {
					return true
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectKey = true
				}
			}
			continue
		}
		if len(stack) > 0 && stack[len(stack)-1].isObj {
			stack[len(stack)-1].expectKey = true
		}
	}
}

func writeJSONRPCResult(w http.ResponseWriter, status int, msg *JSONRPCMessage) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(msg)
}

func deleteCORSHeaders(h http.Header) {
	for k := range h {
		if strings.EqualFold(k, "Access-Control-Allow-Origin") || strings.EqualFold(k, "Access-Control-Allow-Credentials") {
			delete(h, k)
		}
	}
}

func writeHTTPError(w http.ResponseWriter, status int, code, message string) {
	deleteCORSHeaders(w.Header())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	setHTTPSecurityHeaders(w.Header())
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func setHTTPSecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
}

func validateLoopbackBindAddr(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "127.0.0.1:0", nil
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid listen address %q: %v", ErrNonLoopbackMCPBind, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", fmt.Errorf("%w: invalid port in listen address %q", ErrNonLoopbackMCPBind, addr)
	}
	if !isStrictLoopbackHostToken(host) {
		return "", fmt.Errorf("%w: host %q is not strict loopback (127.0.0.1, ::1, or localhost only)", ErrNonLoopbackMCPBind, host)
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("localhost", portStr), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !isExactLoopbackIP(ip) {
		return "", fmt.Errorf("%w: host %q rejected", ErrNonLoopbackMCPBind, host)
	}
	return net.JoinHostPort(ip.String(), portStr), nil
}

func normalizeLoopbackHostPort(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", errors.New("empty or whitespace-padded host")
	}
	if strings.ContainsAny(raw, "\r\n\x00@/\\?#") {
		return "", errors.New("prohibited delimiter or control character in host")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port %q", portStr)
	}
	if !isStrictLoopbackHostToken(host) {
		return "", fmt.Errorf("non-loopback host %q", host)
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("localhost", strconv.Itoa(port)), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !isExactLoopbackIP(ip) {
		return "", fmt.Errorf("invalid loopback IP %q", host)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func isExactLoopbackIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	if ip.Is4() {
		return ip == canonicalLoopbackV4
	}
	return ip.IsLoopback()
}

func isStrictLoopbackHostToken(host string) bool {
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		if host[i] > 0x7f {
			return false
		}
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return isExactLoopbackIP(ip)
}

func normalizeAllowedOrigin(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", errors.New("empty or whitespace-padded origin")
	}
	if strings.ContainsAny(raw, "\r\n\x00*") || strings.EqualFold(raw, "null") {
		return "", errors.New("wildcard, null, or control character prohibited in Origin")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported origin scheme %q", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("origin must not contain userinfo, path, query, or fragment")
	}
	hostname := u.Hostname()
	if !isStrictLoopbackHostToken(hostname) {
		return "", fmt.Errorf("origin host %q is not strict loopback", hostname)
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid origin port %q", port)
		}
		if strings.EqualFold(hostname, "localhost") {
			return fmt.Sprintf("%s://localhost:%d", scheme, p), nil
		}
		ip, _ := netip.ParseAddr(hostname)
		return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(ip.String(), strconv.Itoa(p))), nil
	}
	if strings.EqualFold(hostname, "localhost") {
		return fmt.Sprintf("%s://localhost", scheme), nil
	}
	ip, _ := netip.ParseAddr(hostname)
	if ip.Is6() {
		return fmt.Sprintf("%s://[%s]", scheme, ip.String()), nil
	}
	return fmt.Sprintf("%s://%s", scheme, ip.String()), nil
}

func isDCRRegisterPath(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] < 0x20 || rawPath[i] == 0x7f {
			return true
		}
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return strings.Contains(strings.ToLower(rawPath), "register")
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] < 0x20 || decoded[i] == 0x7f {
			return true
		}
	}
	clean := strings.ToLower(path.Clean("/" + strings.ReplaceAll(decoded, `\`, "/")))
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" {
			continue
		}
		seg, _, _ = strings.Cut(seg, ";")
		if seg == "register" {
			return true
		}
	}
	return false
}

func bearerTokenMatches(authHeader, expected string) bool {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if got == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

type noWildcardCORSWriter struct {
	http.ResponseWriter
	allowedOrigins map[string]struct{}
	wroteHeader    bool
}

func (rw *noWildcardCORSWriter) sanitizeCORS() {
	h := rw.Header()
	for k, vals := range h {
		if !strings.EqualFold(k, "Access-Control-Allow-Origin") {
			continue
		}
		for _, raw := range vals {
			for _, part := range strings.Split(raw, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed == "*" || strings.Contains(trimmed, "*") {
					deleteCORSHeaders(h)
					return
				}
				norm, err := normalizeAllowedOrigin(trimmed)
				if err != nil {
					deleteCORSHeaders(h)
					return
				}
				if _, ok := rw.allowedOrigins[norm]; !ok {
					deleteCORSHeaders(h)
					return
				}
			}
		}
	}
}

func (rw *noWildcardCORSWriter) WriteHeader(status int) {
	if !rw.wroteHeader {
		rw.sanitizeCORS()
		rw.wroteHeader = true
	}
	rw.ResponseWriter.WriteHeader(status)
}

func (rw *noWildcardCORSWriter) Write(p []byte) (int, error) {
	if !rw.wroteHeader {
		rw.sanitizeCORS()
		rw.wroteHeader = true
	}
	return rw.ResponseWriter.Write(p)
}

func (rw *noWildcardCORSWriter) Flush() {
	if !rw.wroteHeader {
		rw.sanitizeCORS()
		rw.wroteHeader = true
	}
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// SetWriteDeadline delegates write-deadline control (used by SSE streams) without exposing Unwrap/Hijack.
func (rw *noWildcardCORSWriter) SetWriteDeadline(deadline time.Time) error {
	return http.NewResponseController(rw.ResponseWriter).SetWriteDeadline(deadline)
}

// Hijack explicitly fails closed so ResponseController.Hijack() cannot bypass CORS header sanitization.
func (rw *noWildcardCORSWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, fmt.Errorf("coppermind mcp http guard: %w", http.ErrNotSupported)
}
