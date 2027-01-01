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
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/worker"
	"github.com/bonjoski/kit/redact"
)

var (
	// ErrUnsafeTCPBind is returned fail-closed when binding a non-loopback TCP listener without TLS + token/mTLS.
	ErrUnsafeTCPBind = errors.New("daemon security policy violation: non-loopback TCP bind requires --tls-cert, --tls-key, and (--auth-token or --tls-client-ca)")
	// ErrDaemonAlreadyRunning indicates another live daemon process already holds the socket flock.
	ErrDaemonAlreadyRunning = errors.New("daemon already running on target socket")
)

const (
	// DefaultMaxConns caps concurrent UDS + TCP connections accepted by Daemon.
	DefaultMaxConns = 64
	// DefaultReadTimeout bounds each auth line and JSON-RPC frame read.
	DefaultReadTimeout = 30 * time.Second
	// DefaultWriteTimeout bounds each JSON-RPC frame write.
	DefaultWriteTimeout = 15 * time.Second
)

// Config defines network, TLS/auth, and file locations for the Coppermind daemon.
type Config struct {
	SocketPath      string
	TCPAddr         string
	AuthToken       string // Required for TCP; auto-generated CSPRNG hex token on loopback if omitted
	TLSCertFile     string // Required for non-loopback TCP binds
	TLSKeyFile      string // Required for non-loopback TCP binds
	TLSClientCAFile string // Optional mTLS client CA bundle
	MaxConns        int    // Max concurrent UDS + TCP connections (default DefaultMaxConns)
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
}

// LogValue redacts AuthToken when logging Config via slog.
func (c Config) LogValue() slog.Value {
	tokAttr := slog.String("auth_token", "")
	if c.AuthToken != "" {
		tokAttr = slog.Any("auth_token", redact.NewSecret(c.AuthToken))
	}
	return slog.GroupValue(
		slog.String("socket_path", c.SocketPath),
		slog.String("tcp_addr", c.TCPAddr),
		slog.Bool("tls_enabled", c.TLSCertFile != "" && c.TLSKeyFile != ""),
		tokAttr,
	)
}

// StatusInfo describes the live or cleaned-up state of a Coppermind UDS daemon.
type StatusInfo struct {
	Running      bool   `json:"running"`
	Healthy      bool   `json:"healthy"`
	LockHeld     bool   `json:"lock_held,omitempty"`
	SocketPath   string `json:"socket_path"`
	PID          int    `json:"pid,omitempty"`
	StaleCleaned bool   `json:"stale_cleaned"`
	Message      string `json:"message"`
}

// Daemon manages background listeners accepting MCP connections over Unix Domain Sockets and TCP.
type Daemon struct {
	cfg                Config
	authToken          redact.Secret[string]
	manager            *brain.Manager
	broker             queue.Broker
	worker             *worker.CognitiveWorker
	projectStoreOpener mcp.ProjectStoreOpener
	defaultProject     string
	udsListener        net.Listener
	tcpListener        net.Listener
	lockFile           *os.File
	stopCh             chan struct{}
	udsSem             *semaphore.Weighted
	tcpSem             *semaphore.Weighted
	activeConns        map[net.Conn]struct{}
	readTimeout        time.Duration
	writeTimeout       time.Duration
	rejectedConns      atomic.Int64
	wg                 sync.WaitGroup
	mu                 sync.Mutex
	isClosed           bool
}

// NewDaemon initializes a new multi-tenant listener daemon.
func NewDaemon(cfg Config, mgr *brain.Manager, broker queue.Broker, w *worker.CognitiveWorker) *Daemon {
	maxConns := cfg.MaxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxConns
	}
	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultReadTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultWriteTimeout
	}
	authSecret := redact.NewSecret(strings.TrimSpace(cfg.AuthToken))
	cfg.AuthToken = ""
	return &Daemon{
		cfg:          cfg,
		authToken:    authSecret,
		manager:      mgr,
		broker:       broker,
		worker:       w,
		stopCh:       make(chan struct{}),
		udsSem:       semaphore.NewWeighted(int64(maxConns)),
		tcpSem:       semaphore.NewWeighted(int64(maxConns)),
		activeConns:  make(map[net.Conn]struct{}),
		readTimeout:  readTimeout,
		writeTimeout: writeTimeout,
	}
}

// SetProjectStoreOpener configures the backend store opener passed to MCP servers
// when switching to a non-default project vault.
func (d *Daemon) SetProjectStoreOpener(fn mcp.ProjectStoreOpener) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.projectStoreOpener = fn
}

// SetDefaultProject configures the active vault name propagated to per-connection MCP servers
// so explicit tool calls targeting the active vault reuse the warm manager.
func (d *Daemon) SetDefaultProject(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.defaultProject = strings.TrimSpace(name)
}

// RejectedConns returns the total number of connections shed at the concurrency cap.
func (d *Daemon) RejectedConns() int64 {
	return d.rejectedConns.Load()
}

// AuthToken returns the active TCP bearer token (auto-generated CSPRNG for loopback when not provided).
func (d *Daemon) AuthToken() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.authToken.Reveal()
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
			if !hasTLS || (d.authToken.IsEmpty() && !hasClientCA) {
				return fmt.Errorf("%w (listen=%s)", ErrUnsafeTCPBind, d.cfg.TCPAddr)
			}
		} else if d.authToken.IsEmpty() {
			// Loopback TCP always gets a 256-bit CSPRNG token.
			tok, err := generateCSPRNGToken()
			if err != nil {
				return fmt.Errorf("failed generating CSPRNG TCP auth token: %w", err)
			}
			d.authToken = redact.NewSecret(tok)
		}

		if hasTLS {
			cert, err := tls.LoadX509KeyPair(d.cfg.TLSCertFile, d.cfg.TLSKeyFile)
			if err != nil {
				return fmt.Errorf("failed loading daemon TLS keypair: %w", err)
			}
			var clientPool *x509.CertPool
			if hasClientCA {
				caPEM, err := os.ReadFile(d.cfg.TLSClientCAFile)
				if err != nil {
					return fmt.Errorf("failed reading mTLS client CA: %w", err)
				}
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(caPEM) {
					return fmt.Errorf("invalid mTLS client CA PEM")
				}
				clientPool = pool
			}
			tlsCfg = pqc.CNSA2TLSConfig([]tls.Certificate{cert}, clientPool, pqc.IsCNSA2Strict())
		}
	}

	// 1. Unix Domain Socket Listener (guarded by non-blocking flock + PID file)
	if d.cfg.SocketPath != "" {
		_ = os.MkdirAll(filepath.Dir(d.cfg.SocketPath), 0700)
		lockPath := d.cfg.SocketPath + ".lock"
		pidPath := d.cfg.SocketPath + ".pid"
		if err := ensureNoSymlinks(d.cfg.SocketPath, pidPath, lockPath); err != nil {
			return err
		}
		lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return fmt.Errorf("failed opening daemon lock file %s: %w", lockPath, err)
		}
		if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = lf.Close()
			return fmt.Errorf("%w (%s)", ErrDaemonAlreadyRunning, d.cfg.SocketPath)
		}
		d.lockFile = lf

		// Lock acquired: safe to clean up any stale socket and record our PID without following symlinks.
		_ = os.Remove(d.cfg.SocketPath)
		if pf, pErr := os.OpenFile(pidPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0600); pErr == nil {
			_, _ = pf.WriteString(strconv.Itoa(os.Getpid()) + "\n")
			_ = pf.Close()
		}

		l, err := net.Listen("unix", d.cfg.SocketPath)
		if err != nil {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			_ = lf.Close()
			d.lockFile = nil
			return fmt.Errorf("failed to bind unix socket at %s: %w", d.cfg.SocketPath, err)
		}
		if sfi, lErr := os.Lstat(d.cfg.SocketPath); lErr == nil && sfi.Mode()&os.ModeSymlink == 0 {
			_ = os.Chmod(d.cfg.SocketPath, 0600)
		}
		d.udsListener = l

		d.wg.Add(1)
		go d.acceptLoop(ctx, l, false, d.udsSem)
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
		go d.acceptLoop(ctx, l, !d.authToken.IsEmpty(), d.tcpSem)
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

func (d *Daemon) acceptLoop(ctx context.Context, l net.Listener, requireToken bool, sem *semaphore.Weighted) {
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

		if !sem.TryAcquire(1) {
			d.rejectedConns.Add(1)
			_ = conn.Close()
			continue
		}

		d.mu.Lock()
		if d.isClosed {
			d.mu.Unlock()
			sem.Release(1)
			_ = conn.Close()
			return
		}
		d.activeConns[conn] = struct{}{}
		d.wg.Add(1)
		d.mu.Unlock()

		go func(c net.Conn) {
			defer func() {
				d.mu.Lock()
				delete(d.activeConns, c)
				d.mu.Unlock()
				_ = c.Close()
				sem.Release(1)
				d.wg.Done()
			}()

			if requireToken {
				authTimeout := 5 * time.Second
				if d.readTimeout < authTimeout {
					authTimeout = d.readTimeout
				}
				_ = c.SetReadDeadline(time.Now().Add(authTimeout))
				line, err := readBoundedAuthLine(c, 512)
				if err != nil {
					return
				}
				// Refresh deadline for the first MCP frame rather than clearing it indefinitely.
				_ = c.SetReadDeadline(time.Now().Add(d.readTimeout))
				provided := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "AUTH "))
				if subtle.ConstantTimeCompare([]byte(provided), []byte(d.authToken.Reveal())) != 1 {
					_ = c.SetWriteDeadline(time.Now().Add(d.writeTimeout))
					_, _ = c.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized: valid bearer token required"}}` + "\n"))
					return
				}
			}

			server := mcp.NewServer(d.manager, c)
			server.SetStreamDeadlines(d.readTimeout, d.writeTimeout)
			d.mu.Lock()
			opener := d.projectStoreOpener
			defProj := d.defaultProject
			d.mu.Unlock()
			if defProj != "" {
				server.SetDefaultProject(defProj)
			}
			if opener != nil {
				server.SetProjectStoreOpener(opener)
			}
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

	udsLn := d.udsListener
	tcpLn := d.tcpListener
	conns := make([]net.Conn, 0, len(d.activeConns))
	for c := range d.activeConns {
		conns = append(conns, c)
	}
	clear(d.activeConns)
	d.mu.Unlock()

	if udsLn != nil {
		_ = udsLn.Close()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}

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

func ensureNoSymlinks(paths ...string) error {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("security policy violation: refusing symlink in daemon control path %s", p)
		}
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
	if err := ensureNoSymlinks(socketPath, pidPath, lockPath); err != nil {
		return info, err
	}

	if pid, uidOK := readSafePIDFile(pidPath); uidOK && pid > 0 {
		info.PID = pid
	}

	// Probe flock non-blockingly if lock file exists
	lockHeld := false
	if lf, err := os.OpenFile(lockPath, os.O_RDWR|syscall.O_NOFOLLOW, 0600); err == nil {
		if flockErr := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); flockErr != nil {
			lockHeld = true
		} else {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		}
		_ = lf.Close()
	}

	if lockHeld {
		info.LockHeld = true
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
	if fi, err := os.Lstat(socketPath); err == nil && fi.Mode()&os.ModeSymlink == 0 {
		staleFound = true
		if cleanupStale {
			_ = os.Remove(socketPath)
		}
	}
	if fi, err := os.Lstat(pidPath); err == nil && fi.Mode()&os.ModeSymlink == 0 {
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

// StopDaemonProcess signals a running flock-backed UDS daemon with SIGTERM, waits up to timeout
// for the flock to release, and cleans up non-symlink stale socket/PID files.
func StopDaemonProcess(socketPath string, timeout time.Duration) (*StatusInfo, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	st, err := CheckStatus(socketPath, true)
	if err != nil {
		return st, err
	}
	if !st.Running {
		return st, nil
	}
	if !st.LockHeld {
		return st, fmt.Errorf("daemon socket %s has no held flock; refusing unverified SIGTERM", socketPath)
	}
	if st.PID <= 1 {
		return st, fmt.Errorf("daemon lock held at %s but valid PID missing in %s.pid", socketPath, socketPath)
	}
	if st.PID == os.Getpid() {
		return st, fmt.Errorf("refusing to SIGTERM current process (pid=%d)", st.PID)
	}
	if err := ensureNoSymlinks(socketPath, socketPath+".pid", socketPath+".lock"); err != nil {
		return st, err
	}
	if err := syscall.Kill(st.PID, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return st, fmt.Errorf("failed signaling daemon pid %d: %w", st.PID, err)
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		after, err := CheckStatus(socketPath, true)
		if err != nil {
			return after, err
		}
		if !after.Running {
			after.PID = st.PID
			after.StaleCleaned = true
			after.Message = fmt.Sprintf("Stopped Coppermind daemon (pid=%d, socket=%s)", st.PID, socketPath)
			return after, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return st, fmt.Errorf("timed out waiting %v for daemon pid %d to release %s", timeout, st.PID, socketPath)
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

func readSafePIDFile(pidPath string) (int, bool) {
	f, err := os.OpenFile(pidPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return 0, false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Getuid()) {
		return 0, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, 32))
	if err != nil {
		return 0, false
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || p <= 0 {
		return 0, false
	}
	return p, true
}
