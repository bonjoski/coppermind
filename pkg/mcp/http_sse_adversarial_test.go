package mcp

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdversarial_HTTPServerTimeoutsAndSSEDeadline(t *testing.T) {
	srv, cleanup := newHTTPTestMCPServer(t)
	defer cleanup()

	hs, err := NewHTTPServer(srv, HTTPTransportOptions{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	s := hs.httpServer
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("incomplete http.Server hardening: ReadHeaderTimeout=%v ReadTimeout=%v WriteTimeout=%v IdleTimeout=%v MaxHeaderBytes=%d",
			s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}

	// Verify CORS wrapper still refuses Hijack even with SetWriteDeadline support.
	guard := &noWildcardCORSWriter{ResponseWriter: httptest.NewRecorder()}
	if _, _, err := guard.Hijack(); !errors.Is(err, http.ErrNotSupported) {
		t.Fatalf("expected Hijack to return ErrNotSupported, got %v", err)
	}

	// Verify live SSE stream stays alive beyond shortened ReadTimeout & WriteTimeout
	// because handleSSE clears write deadline via ResponseController and net/http clears
	// read deadline during background read.
	hs.httpServer.ReadTimeout = 80 * time.Millisecond
	hs.httpServer.WriteTimeout = 80 * time.Millisecond
	baseURL, err := hs.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hs.Close(ctx)
	}()

	sseCtx, cancelSSE := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelSSE()
	req, err := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/sse", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+hs.AuthToken())
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer resp.Body.Close()

	// Read initial endpoint event.
	buf := make([]byte, 256)
	if n, err := resp.Body.Read(buf); err != nil || n == 0 {
		t.Fatalf("failed reading initial SSE event: n=%d err=%v", n, err)
	}

	// Wait longer than WriteTimeout/ReadTimeout and verify server did not drop the SSE stream.
	readDone := make(chan error, 1)
	go func() {
		_, rErr := resp.Body.Read(buf)
		readDone <- rErr
	}()

	select {
	case rErr := <-readDone:
		t.Fatalf("SSE stream unexpectedly closed before timeout window elapsed: %v", rErr)
	case <-time.After(220 * time.Millisecond):
		// Stream stayed alive past 80ms ReadTimeout & WriteTimeout.
	}
	cancelSSE()
	<-readDone
}

func TestAdversarial_SSEDisconnectWithRequestBodyAndMaxHeader(t *testing.T) {
	srv, cleanup := newHTTPTestMCPServer(t)
	defer cleanup()

	hs, err := NewHTTPServer(srv, HTTPTransportOptions{ListenAddr: "127.0.0.1:0"})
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
	addr := strings.TrimPrefix(baseURL, "http://")

	// 1. GET /sse with Content-Length: 1 must be rejected with 400 so activeSSE never leaks.
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /sse HTTP/1.1\r\nHost: " + addr + "\r\nAuthorization: Bearer " + hs.AuthToken() + "\r\nContent-Length: 1\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "400") {
		t.Fatalf("expected HTTP 400 for GET /sse with body, got status=%q err=%v", statusLine, err)
	}
	if got := hs.activeSSE.Load(); got != 0 {
		t.Fatalf("expected activeSSE=0, got %d", got)
	}

	// 2. Oversized header (> 64 KiB MaxHeaderBytes) must receive HTTP 431.
	hConn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer hConn.Close()
	_, _ = hConn.Write([]byte("GET /mcp HTTP/1.1\r\nHost: " + addr + "\r\nX-Pad: " + strings.Repeat("B", 70*1024) + "\r\n\r\n"))
	_ = hConn.SetReadDeadline(time.Now().Add(time.Second))
	statusLine, err = bufio.NewReader(hConn).ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "431") {
		t.Fatalf("expected HTTP 431 for oversized header, got status=%q err=%v", statusLine, err)
	}
}
