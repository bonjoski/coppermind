package daemon_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/daemon"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func newTestDaemonForBackpressure(t *testing.T, cfg daemon.Config) (*daemon.Daemon, func()) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "bp.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	d := daemon.NewDaemon(cfg, mgr, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	if err := d.Start(ctx); err != nil {
		cancel()
		_ = mgr.Close()
		_ = store.Close()
		t.Fatalf("daemon.Start: %v", err)
	}
	return d, func() {
		cancel()
		_ = d.Stop()
		_ = mgr.Close()
		_ = store.Close()
	}
}

func shortSockPath(t *testing.T) string {
	t.Helper()
	// Stay well under macOS's 104-byte sockaddr_un.sun_path limit.
	dir, err := os.MkdirTemp("/tmp", "cm-bp-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "bp.sock")
}

func TestDaemon_OverloadRejectionBurst(t *testing.T) {
	const (
		maxConns  = 4
		burstSize = 12
	)
	sockPath := shortSockPath(t)
	d, cleanup := newTestDaemonForBackpressure(t, daemon.Config{
		SocketPath:   sockPath,
		MaxConns:     maxConns,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	defer cleanup()

	// Saturate all semaphore slots with live UDS connections verified via ping.
	held := make([]net.Conn, 0, maxConns)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	pingReq := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	for i := 0; i < maxConns; i++ {
		c, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("dial held %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte(pingReq)); err != nil {
			_ = c.Close()
			t.Fatalf("write held %d: %v", i, err)
		}
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			_ = c.Close()
			t.Fatalf("read held %d: %v", i, err)
		}
		held = append(held, c)
	}

	// Burst N=12 extra concurrent clients (16 total >= N=8+): every excess connection must shed immediately.
	var wg sync.WaitGroup
	errCount := make(chan bool, burstSize)
	for i := 0; i < burstSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("unix", sockPath, time.Second)
			if err != nil {
				errCount <- true
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = c.Write([]byte(pingReq))
			_, rErr := bufio.NewReader(c).ReadString('\n')
			errCount <- (rErr != nil)
		}()
	}
	wg.Wait()
	close(errCount)

	shedClients := 0
	for rejected := range errCount {
		if rejected {
			shedClients++
		}
	}
	if shedClients != burstSize {
		t.Fatalf("expected all %d burst clients to be rejected, got %d", burstSize, shedClients)
	}
	if got := d.RejectedConns(); got < burstSize {
		t.Fatalf("expected RejectedConns >= %d, got %d", burstSize, got)
	}

	// Release held slots and verify the daemon immediately recovers.
	for _, c := range held {
		_ = c.Close()
	}
	held = nil

	waitForDaemonCondition(t, time.Second, "daemon to recover after releasing slots", func() bool {
		c, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("recovery dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte(pingReq))
		line, rErr := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		return rErr == nil && len(line) > 0
	})
}

func TestDaemon_TCPPerFrameReadDeadlineRefreshesAndExpires(t *testing.T) {
	const readTimeout = 150 * time.Millisecond
	d, cleanup := newTestDaemonForBackpressure(t, daemon.Config{
		TCPAddr:      "127.0.0.1:0",
		MaxConns:     8,
		ReadTimeout:  readTimeout,
		WriteTimeout: 500 * time.Millisecond,
	})
	defer cleanup()

	conn, err := net.DialTimeout("tcp", d.BoundTCPAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Authenticate with the generated CSPRNG token.
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("AUTH " + d.AuthToken() + "\n")); err != nil {
		t.Fatalf("write auth: %v", err)
	}

	reader := bufio.NewReader(conn)
	// Send 3 pings spaced 75ms apart (total ~225ms > 150ms readTimeout).
	// If SetReadDeadline were cleared or pinned to accept/auth time, either idle would never expire or ping 3 would fail.
	for i := 1; i <= 3; i++ {
		if i > 1 {
			// Real OS TCP socket SetReadDeadline requires real wall-clock spacing between frames.
			time.Sleep(75 * time.Millisecond)
		}
		req := mcp.JSONRPCMessage{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "ping"}
		raw, _ := json.Marshal(req)
		if _, err := conn.Write(append(raw, '\n')); err != nil {
			t.Fatalf("ping %d write failed: %v", i, err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("ping %d read failed (deadline should refresh per frame): %v", i, err)
		}
		var resp mcp.JSONRPCMessage
		if err := json.Unmarshal([]byte(line), &resp); err != nil || resp.Error != nil {
			t.Fatalf("ping %d invalid response: %q err=%v", i, line, err)
		}
	}

	// Remain idle longer than readTimeout: server must close the socket rather than leaving deadline cleared.
	_ = conn.SetReadDeadline(time.Now().Add(readTimeout + 500*time.Millisecond))
	if _, err := reader.ReadString('\n'); !errors.Is(err, io.EOF) {
		t.Fatalf("expected idle TCP connection to close with io.EOF after per-frame readTimeout, got %v", err)
	}
}

func TestDaemon_TCPAuthLineReadDeadline(t *testing.T) {
	const readTimeout = 120 * time.Millisecond
	d, cleanup := newTestDaemonForBackpressure(t, daemon.Config{
		TCPAddr:      "127.0.0.1:0",
		MaxConns:     4,
		ReadTimeout:  readTimeout,
		WriteTimeout: 500 * time.Millisecond,
	})
	defer cleanup()

	conn, err := net.DialTimeout("tcp", d.BoundTCPAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
		t.Fatalf("expected unauthenticated silent TCP client to be closed at auth deadline")
	}
}

func TestDaemon_StalledClientReadDeadlineReleasesPermit(t *testing.T) {
	const readTimeout = 120 * time.Millisecond
	sockPath := shortSockPath(t)
	_, cleanup := newTestDaemonForBackpressure(t, daemon.Config{
		SocketPath:   sockPath,
		MaxConns:     1,
		ReadTimeout:  readTimeout,
		WriteTimeout: 500 * time.Millisecond,
	})
	defer cleanup()

	stalled, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial stalled: %v", err)
	}
	defer func() { _ = stalled.Close() }()

	// Send partial JSON-RPC frame without trailing newline and stall.
	if _, err := stalled.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"`)); err != nil {
		t.Fatalf("write partial frame: %v", err)
	}

	// Verify server drops the stalled connection after readTimeout.
	_ = stalled.SetReadDeadline(time.Now().Add(time.Second))
	if gotLine, err := bufio.NewReader(stalled).ReadString('\n'); err == nil {
		t.Fatalf("expected stalled partial-frame client to be closed at readTimeout, got line=%q", gotLine)
	}

	// Verify the semaphore permit was released cleanly and a new client succeeds immediately.
	pingReq := `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"
	waitForDaemonCondition(t, time.Second, "permit to be released after stalled-client read timeout", func() bool {
		c, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("recovery dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte(pingReq))
		line, rErr := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		return rErr == nil && len(line) > 0
	})
}

func TestDaemon_TCPPreAuthBurstDoesNotStarveUDS(t *testing.T) {
	const maxConns = 4
	sockPath := shortSockPath(t)
	d, cleanup := newTestDaemonForBackpressure(t, daemon.Config{
		SocketPath:   sockPath,
		TCPAddr:      "127.0.0.1:0",
		MaxConns:     maxConns,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	defer cleanup()

	// Saturate all TCP slots with silent pre-auth connections.
	heldTCP := make([]net.Conn, 0, maxConns)
	defer func() {
		for _, c := range heldTCP {
			_ = c.Close()
		}
	}()
	for i := 0; i < maxConns; i++ {
		c, err := net.DialTimeout("tcp", d.BoundTCPAddr(), time.Second)
		if err != nil {
			t.Fatalf("dial silent tcp %d: %v", i, err)
		}
		heldTCP = append(heldTCP, c)
	}

	// Shed an extra TCP connection to confirm TCP pool is saturated.
	waitForDaemonCondition(t, time.Second, "extra TCP dial to be rejected under saturation", func() bool {
		if d.RejectedConns() > 0 {
			return true
		}
		extra, err := net.DialTimeout("tcp", d.BoundTCPAddr(), time.Second)
		if err == nil {
			_ = extra.Close()
		}
		return d.RejectedConns() > 0
	})

	// UDS CheckStatus and direct UDS ping must still succeed immediately without starvation.
	st, err := daemon.CheckStatus(sockPath, false)
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if !st.Running || !st.Healthy {
		t.Fatalf("expected healthy UDS daemon under TCP saturation, got %+v", st)
	}
}

func waitForDaemonCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	if cond() {
		return
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", desc)
		case <-ticker.C:
			if cond() {
				return
			}
		}
	}
}

func TestDaemon_StopPreemptsIdleClient(t *testing.T) {
	sockPath := shortSockPath(t)
	d, cleanup := newTestDaemonForBackpressure(t, daemon.Config{
		SocketPath:   sockPath,
		MaxConns:     4,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	defer cleanup()

	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
		t.Fatalf("read ping: %v", err)
	}

	start := time.Now()
	if err := d.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= time.Second {
		t.Fatalf("Stop blocked on idle client for %v (expected < 1s)", elapsed)
	}
}
