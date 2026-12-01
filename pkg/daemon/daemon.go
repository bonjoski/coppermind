package daemon

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/worker"
)

var (
	// ErrUnsafeTCPBind is returned fail-closed when binding a non-loopback TCP listener without TLS + token/mTLS.
	ErrUnsafeTCPBind = errors.New("daemon security policy violation: non-loopback TCP bind requires --tls-cert, --tls-key, and (--auth-token or --tls-client-ca)")
	// ErrDaemonAlreadyRunning indicates another live daemon process already holds the socket flock.
	ErrDaemonAlreadyRunning = errors.New("daemon already running on target socket")
)

// Config defines network, TLS/auth, and file locations for the Coppermind daemon.
type Config struct {
	SocketPath      string
	TCPAddr         string
	AuthToken       string // Required for TCP; auto-generated CSPRNG hex token on loopback if omitted
	TLSCertFile     string // Required for non-loopback TCP binds
	TLSKeyFile      string // Required for non-loopback TCP binds
	TLSClientCAFile string // Optional mTLS client CA bundle
}

// StatusInfo describes the live or cleaned-up state of a Coppermind UDS daemon.
type StatusInfo struct {
	Running      bool   `json:"running"`
	Healthy      bool   `json:"healthy"`
	SocketPath   string `json:"socket_path"`
	PID          int    `json:"pid,omitempty"`
	StaleCleaned bool   `json:"stale_cleaned"`
	Message      string `json:"message"`
}

// Daemon manages background listeners accepting MCP connections over Unix Domain Sockets and TCP.
type Daemon struct {
	cfg         Config
	authToken   string
	manager     *brain.Manager
	broker      queue.Broker
	worker      *worker.CognitiveWorker
	udsListener net.Listener
	tcpListener net.Listener
	lockFile    *os.File
	stopCh      chan struct{}
	wg          sync.WaitGroup
	mu          sync.Mutex
	isClosed    bool
}

// NewDaemon initializes a new multi-tenant listener daemon.
func NewDaemon(cfg Config, mgr *brain.Manager, broker queue.Broker, w *worker.CognitiveWorker) *Daemon {
	return &Daemon{
		cfg:       cfg,
		authToken: strings.TrimSpace(cfg.AuthToken),
		manager:   mgr,
		broker:    broker,
		worker:    w,
		stopCh:    make(chan struct{}),
	}
}

// AuthToken returns the active TCP bearer token (auto-generated CSPRNG for loopback when not provided).
func (d *Daemon) AuthToken() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.authToken
}

// BoundTCPAddr returns the actual bound TCP address (useful when binding ephemeral port :0).
func (d *Daemon) BoundTCPAddr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tcpListener == nil {
		return ""
	}
	return d.tcpListener.Addr().String()
}

// IsLoopbackAddr reports whether addr resolves to a strict loopback host (127.0.0.1, ::1, or localhost).
func IsLoopbackAddr(addr string) (bool, error) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false, fmt.Errorf("invalid TCP address %q: %w", addr, err)
	}
	if host == "" {
		return false, nil
	}
	if strings.EqualFold(host, "localhost") {
		return true, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false, nil
	}
	return ip.IsLoopback(), nil
}

// Start opens the listeners and dispatches connection workers.
func (d *Daemon) Start(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Validate TCP security policy BEFORE binding any sockets (fail closed).
	var tlsCfg *tls.Config
	if d.cfg.TCPAddr != "" {
		loopback, err := IsLoopbackAddr(d.cfg.TCPAddr)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnsafeTCPBind, err)
		}
		hasTLS := strings.TrimSpace(d.cfg.TLSCertFile) != "" && strings.TrimSpace(d.cfg.TLSKeyFile) != ""
		hasClientCA := strings.TrimSpace(d.cfg.TLSClientCAFile) != ""
		if !loopback {
			if !hasTLS || (d.authToken == "" && !hasClientCA) {
				return fmt.Errorf("%w (listen=%s)", ErrUnsafeTCPBind, d.cfg.TCPAddr)
			}
		} else if d.authToken == "" {
			// Loopback TCP always gets a 256-bit CSPRNG token.
			tok, err := generateCSPRNGToken()
			if err != nil {
				return fmt.Errorf("failed generating CSPRNG TCP auth token: %w", err)
			}
			d.authToken = tok
		}

		if hasTLS {
			cert, err := tls.LoadX509KeyPair(d.cfg.TLSCertFile, d.cfg.TLSKeyFile)
			if err != nil {
				return fmt.Errorf("failed loading daemon TLS keypair: %w", err)
			}
			tlsCfg = &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{cert},
			}
			if hasClientCA {
				caPEM, err := os.ReadFile(d.cfg.TLSClientCAFile)
				if err != nil {
					return fmt.Errorf("failed reading mTLS client CA: %w", err)
				}
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(caPEM) {
					return fmt.Errorf("invalid mTLS client CA PEM")
				}
				tlsCfg.ClientCAs = pool
				tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
			}
		}
	}

	// 1. Unix Domain Socket Listener (guarded by non-blocking flock + PID file)
	if d.cfg.SocketPath != "" {
		_ = os.MkdirAll(filepath.Dir(d.cfg.SocketPath), 0700)
		lockPath := d.cfg.SocketPath + ".lock"
		lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return fmt.Errorf("failed opening daemon lock file %s: %w", lockPath, err)
		}
		if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = lf.Close()
			return fmt.Errorf("%w (%s)", ErrDaemonAlreadyRunning, d.cfg.SocketPath)
		}
		d.lockFile = lf

		// Lock acquired: safe to clean up any stale socket and record our PID.
		_ = os.Remove(d.cfg.SocketPath)
		_ = os.WriteFile(d.cfg.SocketPath+".pid", []byte(strconv.Itoa(os.Getpid())+"\n"), 0600)

		l, err := net.Listen("unix", d.cfg.SocketPath)
		if err != nil {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			_ = lf.Close()
			d.lockFile = nil
			return fmt.Errorf("failed to bind unix socket at %s: %w", d.cfg.SocketPath, err)
		}
		_ = os.Chmod(d.cfg.SocketPath, 0600)
		d.udsListener = l

		d.wg.Add(1)
		go d.acceptLoop(ctx, l, false)
	}

	// 2. Optional TCP Listener (with CSPRNG bearer token or mTLS)
	if d.cfg.TCPAddr != "" {
		rawL, err := net.Listen("tcp", d.cfg.TCPAddr)
		if err != nil {
			d.cleanupUDSLocked()
			return fmt.Errorf("failed to bind tcp listener at %s: %w", d.cfg.TCPAddr, err)
		}
		var l net.Listener = rawL
		if tlsCfg != nil {
			l = tls.NewListener(rawL, tlsCfg)
		}
		d.tcpListener = l

		d.wg.Add(1)
		go d.acceptLoop(ctx, l, d.authToken != "")
	}

	return nil
}

func (d *Daemon) cleanupUDSLocked() {
	if d.udsListener != nil {
		_ = d.udsListener.Close()
		d.udsListener = nil
	}
	if d.cfg.SocketPath != "" {
		_ = os.Remove(d.cfg.SocketPath)
		_ = os.Remove(d.cfg.SocketPath + ".pid")
	}
	if d.lockFile != nil {
		_ = syscall.Flock(int(d.lockFile.Fd()), syscall.LOCK_UN)
		_ = d.lockFile.Close()
		d.lockFile = nil
	}
}

func (d *Daemon) acceptLoop(ctx context.Context, l net.Listener, requireToken bool) {
	defer d.wg.Done()

	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-d.stopCh:
				return
			default:
				time.Sleep(10 * time.Millisecond)
				continue
			}
		}

		d.wg.Add(1)
		go func(c net.Conn) {
			defer d.wg.Done()
			defer c.Close()

			if requireToken {
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				line, err := readBoundedAuthLine(c, 512)
				if err != nil {
					return
				}
				_ = c.SetReadDeadline(time.Time{})
				provided := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "AUTH "))
				if subtle.ConstantTimeCompare([]byte(provided), []byte(d.authToken)) != 1 {
					_, _ = c.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized: valid bearer token required"}}` + "\n"))
					return
				}
			}

			server := mcp.NewServer(d.manager, c)
			if d.broker != nil && d.worker != nil {
				server.SetWorker(d.broker, d.worker)
			}
			_ = server.ServeStream(ctx, c, c)
		}(conn)
	}
}

// Stop gracefully shuts down listeners and removes the unix socket, PID, and lock files.
func (d *Daemon) Stop() error {
	d.mu.Lock()
	if d.isClosed {
		d.mu.Unlock()
		return nil
	}
	d.isClosed = true
	close(d.stopCh)

	if d.udsListener != nil {
		_ = d.udsListener.Close()
	}
	if d.tcpListener != nil {
		_ = d.tcpListener.Close()
	}
	d.mu.Unlock()

	d.wg.Wait()

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg.SocketPath != "" {
		_ = os.Remove(d.cfg.SocketPath)
		_ = os.Remove(d.cfg.SocketPath + ".pid")
	}
	if d.lockFile != nil {
		_ = syscall.Flock(int(d.lockFile.Fd()), syscall.LOCK_UN)
		_ = d.lockFile.Close()
		d.lockFile = nil
	}

	return nil
}

// CheckStatus probes a Coppermind UDS daemon using non-blocking flock and JSON-RPC ping,
// optionally cleaning up stale UDS/PID files when no live daemon holds the lock.
func CheckStatus(socketPath string, cleanupStale bool) (*StatusInfo, error) {
	info := &StatusInfo{
		SocketPath: socketPath,
	}
	if strings.TrimSpace(socketPath) == "" {
		return info, fmt.Errorf("socket path is required")
	}

	pidPath := socketPath + ".pid"
	lockPath := socketPath + ".lock"

	if rawPID, err := os.ReadFile(pidPath); err == nil {
		if p, pErr := strconv.Atoi(strings.TrimSpace(string(rawPID))); pErr == nil && p > 0 {
			info.PID = p
		}
	}

	// Probe flock non-blockingly if lock file exists
	lockHeld := false
	if lf, err := os.OpenFile(lockPath, os.O_RDWR, 0600); err == nil {
		if flockErr := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); flockErr != nil {
			lockHeld = true
		} else {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		}
		_ = lf.Close()
	}

	if lockHeld {
		info.Running = true
		if pingUnixSocket(socketPath) {
			info.Healthy = true
			info.Message = fmt.Sprintf("Coppermind daemon running and healthy (pid=%d, socket=%s)", info.PID, socketPath)
		} else {
			info.Healthy = false
			info.Message = fmt.Sprintf("Coppermind daemon lock held (pid=%d) but socket ping failed (%s)", info.PID, socketPath)
		}
		return info, nil
	}

	// No flock held — probe socket directly in case legacy daemon started without lock
	if pingUnixSocket(socketPath) {
		info.Running = true
		info.Healthy = true
		info.Message = fmt.Sprintf("Coppermind daemon responding on %s", socketPath)
		return info, nil
	}

	// Not running: clean up stale socket / PID files if present
	staleFound := false
	if _, err := os.Lstat(socketPath); err == nil {
		staleFound = true
		if cleanupStale {
			_ = os.Remove(socketPath)
		}
	}
	if _, err := os.Lstat(pidPath); err == nil {
		staleFound = true
		if cleanupStale {
			_ = os.Remove(pidPath)
		}
	}
	if staleFound && cleanupStale {
		info.StaleCleaned = true
		info.PID = 0
		info.Message = fmt.Sprintf("Coppermind daemon is stopped (cleaned stale socket/PID at %s)", socketPath)
	} else {
		info.Message = fmt.Sprintf("Coppermind daemon is stopped (%s)", socketPath)
	}
	return info, nil
}

func pingUnixSocket(socketPath string) bool {
	conn, err := net.DialTimeout("unix", socketPath, 500*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))

	req := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return false
	}
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return false
	}
	var resp struct {
		Result map[string]any `json:"result"`
		Error  any            `json:"error"`
	}
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return false
	}
	return resp.Error == nil && resp.Result != nil
}

func readBoundedAuthLine(r io.Reader, maxBytes int) (string, error) {
	buf := make([]byte, 0, 128)
	var b [1]byte
	for len(buf) < maxBytes {
		n, err := r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				return string(buf), nil
			}
			buf = append(buf, b[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("auth header exceeded %d byte limit", maxBytes)
}

func generateCSPRNGToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
