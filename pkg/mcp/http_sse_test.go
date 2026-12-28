package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func newHTTPTestMCPServer(t *testing.T) (*Server, func()) {
	t.Helper()
	store, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "mcp_http.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	srv := NewServer(mgr, io.Discard)
	return srv, func() {
		mgr.Close()
		_ = store.Close()
	}
}

func TestHTTPServer_RefusesNonLoopbackBindAndWildcardConfig(t *testing.T) {
	srv, cleanup := newHTTPTestMCPServer(t)
	defer cleanup()

	for _, addr := range []string{"0.0.0.0:8080", "[::]:8080", "192.168.1.10:8080", "127.0.0.2:8080", "attacker.example:8080", "[::ffff:127.0.0.1]:8080", "localhost.:8080"} {
		if _, err := NewHTTPServer(srv, HTTPTransportOptions{ListenAddr: addr}); !errors.Is(err, ErrNonLoopbackMCPBind) {
			t.Errorf("expected ErrNonLoopbackMCPBind for %q, got %v", addr, err)
		}
	}

	for _, opts := range []HTTPTransportOptions{
		{AllowedOrigins: []string{"*"}},
		{AllowedOrigins: []string{"null"}},
		{AllowedOrigins: []string{"https://evil.example"}},
		{BoundHost: "attacker.example:8080"},
	} {
		if _, err := NewHTTPServer(srv, opts); !errors.Is(err, ErrInvalidHTTPTransportConfig) {
			t.Errorf("expected ErrInvalidHTTPTransportConfig for %+v, got %v", opts, err)
		}
	}
}

func TestHTTPServer_EnforcesHostOriginNoWildcardCORSAndDCRDeny(t *testing.T) {
	srv, cleanup := newHTTPTestMCPServer(t)
	defer cleanup()

	hs, err := NewHTTPServer(srv, HTTPTransportOptions{
		ListenAddr: "127.0.0.1:0",
		BoundHost:  "127.0.0.1:8765",
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	if len(hs.AuthToken()) != 64 {
		t.Fatalf("expected 64-hex CSPRNG token, got len=%d", len(hs.AuthToken()))
	}
	h := hs.Handler()

	// 1. DNS rebinding Host header MUST fail with 403 even with valid bearer token.
	for _, badHost := range []string{"attacker.example", "attacker.example:8765", "127.0.0.1:9999", "localhost:8765", "127.0.0.1"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = badHost
		req.Header.Set("Authorization", "Bearer "+hs.AuthToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host=%q status=%d, want 403", badHost, rec.Code)
		}
		if acao := rec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
			t.Errorf("Host=%q leaked ACAO=%q", badHost, acao)
		}
	}

	// 2. Non-empty Origin header MUST fail with 403 even with valid bearer token.
	for _, badOrig := range []string{"https://attacker.example", "http://127.0.0.1:3000", "null", "*"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "127.0.0.1:8765"
		req.Header.Set("Origin", badOrig)
		req.Header.Set("Authorization", "Bearer "+hs.AuthToken())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin=%q status=%d, want 403", badOrig, rec.Code)
		}
		if acao := rec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
			t.Errorf("Origin=%q leaked ACAO=%q", badOrig, acao)
		}
	}

	// 3. Unauthenticated DCR (POST /register, subpaths, matrix params, encoded variants) MUST return 403 Forbidden (not 200/201/404).
	for _, regPath := range []string{"/register", "/register/", "//register", "/oauth/register", "/%72egister", "/register/clients", "/register;v=1", "/register%00"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765"+regPath, strings.NewReader(`{"client_name":"rogue"}`))
		req.Host = "127.0.0.1:8765"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s status=%d, want 403", regPath, rec.Code)
		}
	}

	// 4. Missing bearer token on /mcp MUST return 401 Unauthorized.
	unauthReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	unauthReq.Host = "127.0.0.1:8765"
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /mcp status=%d, want 401", unauthRec.Code)
	}

	// 5. Valid authenticated loopback ping returns 200 with zero wildcard CORS.
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8765/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	okReq.Host = "127.0.0.1:8765"
	okReq.Header.Set("Authorization", "Bearer "+hs.AuthToken())
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), `"status":"ok"`) {
		t.Fatalf("valid /mcp status=%d body=%s", okRec.Code, okRec.Body.String())
	}
	if acao := okRec.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("expected empty ACAO header, got %q", acao)
	}
}

func TestHTTPServer_LiveSSEAndMCPDispatch(t *testing.T) {
	srv, cleanup := newHTTPTestMCPServer(t)
	defer cleanup()

	hs, err := NewHTTPServer(srv, HTTPTransportOptions{
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	baseURL, err := hs.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hs.Close(ctx)
	}()

	// 1. Live SSE stream with valid bearer token.
	sseCtx, cancelSSE := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/sse", nil)
	sseReq.Header.Set("Authorization", "Bearer "+hs.AuthToken())
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sse status=%d, want 200", sseResp.StatusCode)
	}
	if acao := sseResp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("GET /sse leaked ACAO=%q", acao)
	}
	buf := make([]byte, 256)
	n, _ := sseResp.Body.Read(buf)
	if !bytes.Contains(buf[:n], []byte("event: endpoint")) || !bytes.Contains(buf[:n], []byte("/message?sessionId=")) {
		t.Fatalf("unexpected SSE body: %q", string(buf[:n]))
	}
	cancelSSE()

	// 2. Live POST /register returns 403 Forbidden.
	regResp, err := http.Post(baseURL+"/register", "application/json", strings.NewReader(`{"client_name":"rogue"}`))
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /register status=%d, want 403", regResp.StatusCode)
	}
}

func TestHTTPServer_PinnedUnstartedHostDuplicateJSONAndActiveSSEClose(t *testing.T) {
	srv, cleanup := newHTTPTestMCPServer(t)
	defer cleanup()

	// 1. Explicit ListenAddr port pins Host even before Start().
	pinnedHS, err := NewHTTPServer(srv, HTTPTransportOptions{
		ListenAddr: "127.0.0.1:9123",
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	wrongPortReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9999/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	wrongPortReq.Host = "127.0.0.1:9999"
	wrongPortReq.Header.Set("Authorization", "Bearer "+pinnedHS.AuthToken())
	wrongPortRec := httptest.NewRecorder()
	pinnedHS.Handler().ServeHTTP(wrongPortRec, wrongPortReq)
	if wrongPortRec.Code != http.StatusForbidden {
		t.Fatalf("expected unstarted pinned server to reject wrong port with 403, got %d", wrongPortRec.Code)
	}

	// 2. Duplicate JSON keys and concatenated JSON-RPC objects rejected with 400.
	for _, badBody := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"ping","method":"evil"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9123/mcp", strings.NewReader(badBody))
		req.Host = "127.0.0.1:9123"
		req.Header.Set("Authorization", "Bearer "+pinnedHS.AuthToken())
		rec := httptest.NewRecorder()
		pinnedHS.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for malformed JSON-RPC %q, got %d", badBody, rec.Code)
		}
	}

	// 3. localhost:0 binds cleanly, accepts Host: localhost:<port>, and Close(ctx) completes promptly while SSE stream is still open.
	lhHS, err := NewHTTPServer(srv, HTTPTransportOptions{
		ListenAddr: "localhost:0",
	})
	if err != nil {
		t.Fatalf("NewHTTPServer(localhost:0): %v", err)
	}
	baseURL, err := lhHS.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	port := baseURL[strings.LastIndex(baseURL, ":")+1:]
	sseReq, _ := http.NewRequest(http.MethodGet, "http://localhost:"+port+"/sse", nil)
	sseReq.Header.Set("Authorization", "Bearer "+lhHS.AuthToken())
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET localhost /sse: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET localhost /sse status=%d, want 200", sseResp.StatusCode)
	}

	closeCtx, cancelClose := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelClose()
	if err := lhHS.Close(closeCtx); err != nil {
		t.Fatalf("Close with open SSE stream failed: %v", err)
	}
}
