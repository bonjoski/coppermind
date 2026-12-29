package explorer

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestAdversarial_ExplorerServerTimeoutsConfigured(t *testing.T) {
	store, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "timeouts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	ws, err := NewWebServer(mgr, WebOptions{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	s := ws.httpServer
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("incomplete http.Server hardening: ReadHeaderTimeout=%v ReadTimeout=%v WriteTimeout=%v IdleTimeout=%v MaxHeaderBytes=%d",
			s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}
}

func TestAdversarial_ExplorerServerSlowlorisAndMaxHeader(t *testing.T) {
	store, err := sqlite.NewSQLiteStore(filepath.Join(t.TempDir(), "slowloris.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	ws, err := NewWebServer(mgr, WebOptions{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ws.httpServer.ReadHeaderTimeout = 80 * time.Millisecond
	if _, err := ws.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ws.Close(ctx)
	}()

	// 1. Slowloris partial header must be closed promptly after ReadHeaderTimeout.
	conn, err := net.DialTimeout("tcp", ws.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /api/v1/health HTTP/1.1\r\nHost: " + ws.Addr() + "\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected stalled header connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("Slowloris connection was not dropped by ReadHeaderTimeout: %v", err)
	}

	// 2. Oversized headers (> 64 KiB MaxHeaderBytes) must receive HTTP 431.
	hConn, err := net.DialTimeout("tcp", ws.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer hConn.Close()
	bigHeader := "GET /api/v1/health HTTP/1.1\r\nHost: " + ws.Addr() + "\r\nX-Pad: " + strings.Repeat("A", 70*1024) + "\r\n\r\n"
	_, _ = hConn.Write([]byte(bigHeader))
	_ = hConn.SetReadDeadline(time.Now().Add(time.Second))
	statusLine, err := bufio.NewReader(hConn).ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "431") {
		t.Fatalf("expected HTTP 431 for oversized header, got status=%q err=%v", statusLine, err)
	}
}
