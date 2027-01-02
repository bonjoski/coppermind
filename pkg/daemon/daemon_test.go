package daemon_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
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

func TestDaemon_UnixDomainSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "daemon_test.db")
	sockPath := filepath.Join(tmpDir, "test.sock")

	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("failed to init store: %v", err)
	}
	defer func() { _ = store.Close() }()

	embedder := embedding.NewLocalHashEmbedder(128)
	sp := scratchpad.NewMemoryScratchpad()
	mgr := brain.NewManager(store, embedder, sp)
	defer func() { _ = mgr.Close() }()

	d := daemon.NewDaemon(daemon.Config{
		SocketPath: sockPath,
	}, mgr, nil, nil)

	if err := d.Start(ctx); err != nil {
		t.Fatalf("failed to start daemon: %v", err)
	}
	defer func() { _ = d.Stop() }()

	// Connect to Unix domain socket
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("failed to dial unix socket: %v", err)
	}
	defer conn.Close()

	scanner := bufio.NewScanner(conn)

	// 1. Send initialize
	initReq := mcp.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "initialize",
		Params:  json.RawMessage(`{"protocolVersion":"2024-11-05"}`),
	}
	data, _ := json.Marshal(initReq)
	_, _ = conn.Write(append(data, '\n'))

	if !scanner.Scan() {
		t.Fatalf("expected response from daemon, got none")
	}

	var initResp mcp.JSONRPCMessage
	if err := json.Unmarshal(scanner.Bytes(), &initResp); err != nil {
		t.Fatalf("failed to decode init response: %v", err)
	}
	if initResp.Error != nil {
		t.Fatalf("unexpected init error: %v", initResp.Error)
	}

	// 2. Call coppermind_remember over UDS socket
	callReq := mcp.JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"coppermind_remember","arguments":{"content":"UDS socket memory test","category":"architecture"}}`),
	}
	data, _ = json.Marshal(callReq)
	_, _ = conn.Write(append(data, '\n'))

	if !scanner.Scan() {
		t.Fatalf("expected response for tool call, got none")
	}

	var callResp mcp.JSONRPCMessage
	if err := json.Unmarshal(scanner.Bytes(), &callResp); err != nil {
		t.Fatalf("failed to decode tool call response: %v", err)
	}
	if callResp.Error != nil {
		t.Fatalf("tool call returned error: %v", callResp.Error)
	}

	// 3. Verify memory stored in SQLite
	count, err := mgr.Count(ctx, "")
	if err != nil || count != 1 {
		t.Errorf("expected 1 memory in database, got %d (err: %v)", count, err)
	}
}

func TestDaemon_TCPListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "tcp_daemon.db")

	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("failed to init store: %v", err)
	}
	defer func() { _ = store.Close() }()

	embedder := embedding.NewLocalHashEmbedder(128)
	sp := scratchpad.NewMemoryScratchpad()
	mgr := brain.NewManager(store, embedder, sp)
	defer func() { _ = mgr.Close() }()

	d := daemon.NewDaemon(daemon.Config{
		TCPAddr: "127.0.0.1:0", // ephemeral port
	}, mgr, nil, nil)

	if err := d.Start(ctx); err != nil {
		t.Fatalf("failed to start daemon: %v", err)
	}
	defer func() { _ = d.Stop() }()

	if d.BoundTCPAddr() == "" {
		t.Fatalf("expected non-empty bound TCP address after Start")
	}
}

func TestDaemon_StopStaleAndSymlinkRefusal(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "coppermind.sock")
	pidPath := sockPath + ".pid"

	// 1. Stale unheld PID file cleaned cleanly by StopDaemonProcess
	if err := os.WriteFile(pidPath, []byte("999999\n"), 0600); err != nil {
		t.Fatalf("write pid: %v", err)
	}
	info, err := daemon.StopDaemonProcess(sockPath, time.Second)
	if err != nil {
		t.Fatalf("StopDaemonProcess failed on stale files: %v", err)
	}
	if info.Running || !info.StaleCleaned {
		t.Errorf("expected Running=false StaleCleaned=true, got %+v", info)
	}
	if _, err := os.Lstat(pidPath); !os.IsNotExist(err) {
		t.Errorf("expected stale PID file removed")
	}

	// 2. Symlink in control path fails closed without touching target
	target := filepath.Join(t.TempDir(), "protected.txt")
	_ = os.WriteFile(target, []byte("keep"), 0600)
	if err := os.Symlink(target, pidPath); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	if _, err := daemon.StopDaemonProcess(sockPath, time.Second); err == nil {
		t.Fatalf("expected StopDaemonProcess to refuse symlinked pid path")
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Errorf("target modified through symlink: %q", string(got))
	}
}

func TestDaemonSetProjectStoreOpenerConcurrentSafe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "concurrent.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	d := daemon.NewDaemon(daemon.Config{TCPAddr: "127.0.0.1:0"}, mgr, nil, nil)
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = d.Stop() }()

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 20 {
				if (id+j)%2 == 0 {
					d.SetProjectStoreOpener(func(p string) (brain.MemoryStore, error) {
						return sqlite.NewSQLiteStore(p)
					})
					d.SetDefaultProject("github")
				} else {
					d.SetProjectStoreOpener(nil)
					d.SetDefaultProject("default")
				}
			}
		}(i)
	}

	// Open a few real connections concurrently with setter mutations.
	for range 4 {
		conn, err := net.DialTimeout("tcp", d.BoundTCPAddr(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_, _ = conn.Write([]byte("AUTH " + d.AuthToken() + "\n"))
		_ = conn.Close()
	}
	wg.Wait()
}

func TestDaemonPropagatesDefaultProjectToMCPServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "defproj.db")
	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	d := daemon.NewDaemon(daemon.Config{TCPAddr: "127.0.0.1:0"}, mgr, nil, nil)
	d.SetDefaultProject("github")
	// Deliberately leave projectStoreOpener nil: calls targeting the warm defaultProject must succeed,
	// while calls targeting a different project must fail closed with COPPERMIND_STORE_OPENER_MISSING.
	if err = d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = d.Stop() }()

	conn, err := net.DialTimeout("tcp", d.BoundTCPAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write([]byte("AUTH " + d.AuthToken() + "\n")); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	reader := bufio.NewReader(conn)

	send := func(req string) string {
		t.Helper()
		if _, err := conn.Write([]byte(req + "\n")); err != nil {
			t.Fatalf("write req: %v", err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		return line
	}

	_ = send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	sameResp := send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"coppermind_recall","arguments":{"project":"github","query":"test"}}}`)
	if strings.Contains(sameResp, "COPPERMIND_STORE_OPENER_MISSING") {
		t.Fatalf("expected warm defaultProject 'github' to bypass nil opener, got: %s", sameResp)
	}
	otherResp := send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"coppermind_recall","arguments":{"project":"other-vault","query":"test"}}}`)
	if !strings.Contains(otherResp, "COPPERMIND_STORE_OPENER_MISSING") {
		t.Fatalf("expected non-default project to fail closed with COPPERMIND_STORE_OPENER_MISSING, got: %s", otherResp)
	}
}
