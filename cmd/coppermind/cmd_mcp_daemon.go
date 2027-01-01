package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/coppermind/internal/cli"
	"github.com/bonjoski/coppermind/pkg/daemon"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/coppermind/pkg/worker"
	"github.com/bonjoski/kit/logging"
)

func runMCP(args []string) int {
	fs := newFlagSet("mcp")
	dataDir := fs.String("data-dir", "", "Data directory for database files")
	projectFlag := fs.String("project", "", "Target project vault (e.g. github, personal, work)")
	logFormat := fs.String("log-format", "json", "Structured log format on stderr (json|text)")
	logLevel := fs.String("log-level", "info", "Structured log level (debug|info|warn|error)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind mcp [--project <vault>] [--data-dir <dir>] [--log-format json|text] [--log-level debug|info|warn|error]\n\nStart the Model Context Protocol (MCP) JSON-RPC 2.0 server over STDIO."); code >= 0 {
		return code
	}

	logger, logErr := newCoppermindLogger(*logFormat, *logLevel, true)
	if logErr != nil {
		return exitError(ExitUsage, "INVALID_LOG_FLAG", logErr.Error(), "Use --log-format=json|text and --log-level=debug|info|warn|error.", false)
	}
	slog.SetDefault(logger)

	mgr, activeProj, err := initManager(*dataDir, *projectFlag)
	if err != nil {
		return exitForError(err, "", false)
	}
	defer func() { _ = mgr.Close() }()

	broker, err := initBroker()
	if err != nil {
		logger.Warn("failed to initialize RabbitMQ broker, using embedded broker", slog.String("error", err.Error()))
		broker = queue.NewEmbeddedBroker(256)
	}
	defer func() { _ = broker.Close() }()

	rtr := initRouter()
	cw := worker.NewCognitiveWorker(broker, mgr, rtr)
	ctx := context.Background()

	lensCfg, _ := lenses.LoadConfig("")
	if lensCfg == nil {
		lensCfg = lenses.DefaultConfig()
	}
	lensEngine := lenses.NewEngine(lensCfg, broker, mgr, rtr, activeProj, nil)
	_ = lensEngine.Start(ctx)
	defer lensEngine.Stop()
	cw.SetLensEngine(lensEngine)

	if err := cw.Start(ctx); err != nil {
		logger.WarnContext(ctx, "failed to start cognitive worker", slog.String("error", err.Error()))
	}
	defer cw.Stop()

	if mgr != nil {
		topObs, err := mgr.ListObservations(ctx, "", "", "open", "high", 3)
		if err == nil && len(topObs) > 0 {
			var sb strings.Builder
			fmt.Fprintf(&sb, "Active High-Priority Observations for %q (%d):\n", activeProj, len(topObs))
			for i, obs := range topObs {
				fmt.Fprintf(&sb, "%d. [%s] (%s): %s\n", i+1, strings.ToUpper(obs.Severity), obs.SourceLens, obs.Content)
			}
			_ = mgr.Scratchpad().Set(ctx, "active_observations", sb.String(), 24*time.Hour)
		}
		if inboxStore, ok := mgr.Store().(storage.InboxStore); ok {
			if tkts, tErr := inboxStore.ListPendingTickets(ctx, "", "pending", 10); tErr == nil && len(tkts) > 0 {
				summary := fmt.Sprintf("%d pending zero-key commit lens ticket(s) — oldest [%s]: %s. Run /coppermind:security-audit or coppermind_lens_prepare(from_inbox=true).",
					len(tkts), tkts[0].LensName, tkts[0].Summary)
				_ = mgr.Scratchpad().Set(ctx, "pending_inbox", summary, 24*time.Hour)
			}
		}
	}

	server := mcp.NewServer(mgr, os.Stdout)
	server.SetLogger(logger)
	server.SetWorker(broker, cw)
	server.SetDefaultProject(activeProj)
	server.SetProjectStoreOpener(cli.OpenSQLiteMemoryStore)

	logger.InfoContext(ctx, "starting coppermind stdio mcp server", slog.String("project", activeProj))
	if err := server.ServeSTDIO(ctx, os.Stdin); err != nil {
		return exitForError(err, "", false)
	}
	return ExitOK
}

func newCoppermindLogger(rawFormat, rawLevel string, stdioMCP bool) (*slog.Logger, error) {
	format := strings.ToLower(strings.TrimSpace(rawFormat))
	if format != "json" && format != "text" {
		return nil, fmt.Errorf("invalid --log-format %q (allowed: json, text)", rawFormat)
	}
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(rawLevel)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q (allowed: debug, info, warn, error)", rawLevel)
	}
	if stdioMCP && format == "json" {
		return logging.NewStdioMCPLogger(lvl), nil
	}
	return logging.NewLogger(logging.Config{
		Format: format,
		Level:  lvl,
		Writer: os.Stderr,
	}), nil
}

func runDaemon(args []string) int {
	const helpText = `Usage: coppermind daemon [start|status|health|stop|restart] [flags]

Manage the background Coppermind UDS/TCP daemon.

Actions:
  start     Start the background daemon on UDS and optional authenticated TCP (default)
  status    Inspect daemon liveness via flock + JSON-RPC ping and clean stale UDS/PID files
  health    Verify daemon health (exits 0 when healthy, 1 otherwise)
  stop      Send SIGTERM to the running flock-backed daemon and clean UDS/PID files
  restart   Stop any running daemon on the target socket and start a fresh instance`

	if isActionHelp(args) {
		return printSubcommandHelp(helpText, nil)
	}

	action := "start"
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		flagArgs = args[1:]
	}

	defaultSock := func(dataDir string) string {
		if strings.TrimSpace(dataDir) != "" {
			return filepath.Join(dataDir, "coppermind.sock")
		}
		if envDir := strings.TrimSpace(os.Getenv("COPPERMIND_DATA_DIR")); envDir != "" {
			return filepath.Join(envDir, "coppermind.sock")
		}
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".coppermind", "coppermind.sock")
	}

	switch action {
	case "status", "health":
		fs := newFlagSet("daemon " + action)
		dataDir := fs.String("data-dir", "", "Data directory")
		socketPath := fs.String("socket", "", "Unix Domain Socket path (default: ~/.coppermind/coppermind.sock)")
		cleanup := fs.Bool("cleanup", true, "Remove stale UDS/PID files when no live daemon holds the flock")
		asJSON := fs.Bool("json", false, "Emit daemon status as JSON")
		quiet := fs.Bool("quiet", false, "Suppress output (exit code only)")
		fs.BoolVar(quiet, "q", false, "Suppress output (alias)")
		if code := parseFlagsOrExit(fs, flagArgs, fmt.Sprintf("Usage: coppermind daemon %s [--socket <path>] [--cleanup=true] [--json] [-q]", action)); code >= 0 {
			return code
		}

		sock := *socketPath
		if sock == "" {
			sock = defaultSock(*dataDir)
		}
		info, err := daemon.CheckStatus(sock, *cleanup)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(info)
		} else if !*quiet {
			icon := "•"
			if info.Healthy {
				icon = "✓"
			} else if info.Running {
				icon = "⚠️"
			}
			fmt.Printf("%s %s\n", icon, info.Message)
		}
		if action == "health" && !info.Healthy {
			return ExitRuntime
		}
		return ExitOK

	case "stop":
		fs := newFlagSet("daemon stop")
		dataDir := fs.String("data-dir", "", "Data directory")
		socketPath := fs.String("socket", "", "Unix Domain Socket path (default: ~/.coppermind/coppermind.sock)")
		timeout := fs.Duration("timeout", 3*time.Second, "Graceful shutdown wait timeout")
		asJSON := fs.Bool("json", false, "Emit daemon stop result as JSON")
		quiet := fs.Bool("quiet", false, "Suppress output")
		fs.BoolVar(quiet, "q", false, "Suppress output (alias)")
		if code := parseFlagsOrExit(fs, flagArgs, "Usage: coppermind daemon stop [--socket <path>] [--timeout 3s] [--json] [-q]"); code >= 0 {
			return code
		}

		sock := *socketPath
		if sock == "" {
			sock = defaultSock(*dataDir)
		}
		info, err := daemon.StopDaemonProcess(sock, *timeout)
		if err != nil {
			return exitForError(err, "", *asJSON)
		}
		if *asJSON {
			printJSON(info)
		} else if !*quiet {
			fmt.Printf("✓ %s\n", info.Message)
		}
		return ExitOK

	case "start", "restart":
		fs := newFlagSet("daemon " + action)
		dataDir := fs.String("data-dir", "", "Data directory")
		projectFlag := fs.String("project", "", "Target project vault")
		socketPath := fs.String("socket", "", "Unix Domain Socket path (default: ~/.coppermind/coppermind.sock)")
		tcpAddr := fs.String("listen", "", "Optional TCP listen address (loopback auto-generates CSPRNG token; non-loopback requires TLS+token/mTLS)")
		authToken := fs.String("auth-token", "", "Bearer token for TCP authentication (env: COPPERMIND_DAEMON_TOKEN)")
		tlsCert := fs.String("tls-cert", "", "Path to TLS server certificate PEM (required for non-loopback TCP)")
		tlsKey := fs.String("tls-key", "", "Path to TLS server private key PEM (required for non-loopback TCP)")
		tlsClientCA := fs.String("tls-client-ca", "", "Optional mTLS client CA certificate bundle PEM")
		logFormat := fs.String("log-format", "json", "Structured log format on stderr (json|text)")
		logLevel := fs.String("log-level", "info", "Structured log level (debug|info|warn|error)")
		if code := parseFlagsOrExit(fs, flagArgs, helpText); code >= 0 {
			return code
		}

		logger, logErr := newCoppermindLogger(*logFormat, *logLevel, false)
		if logErr != nil {
			return exitError(ExitUsage, "INVALID_LOG_FLAG", logErr.Error(), "Use --log-format=json|text and --log-level=debug|info|warn|error.", hasJSONFlag(flagArgs))
		}
		slog.SetDefault(logger)

		sock := *socketPath
		if sock == "" {
			sock = defaultSock(*dataDir)
		}
		if action == "restart" {
			if _, sErr := daemon.StopDaemonProcess(sock, 3*time.Second); sErr != nil {
				return exitForError(sErr, "", hasJSONFlag(flagArgs))
			}
		}

		tok := strings.TrimSpace(*authToken)
		if tok == "" {
			tok = strings.TrimSpace(os.Getenv("COPPERMIND_DAEMON_TOKEN"))
		}

		// Fail fast on unsafe non-loopback TCP bind BEFORE initializing DB or worker.
		if strings.TrimSpace(*tcpAddr) != "" {
			loopback, lErr := daemon.IsLoopbackAddr(*tcpAddr)
			hasTLS := strings.TrimSpace(*tlsCert) != "" && strings.TrimSpace(*tlsKey) != ""
			hasClientCA := strings.TrimSpace(*tlsClientCA) != ""
			if lErr != nil || (!loopback && (!hasTLS || (tok == "" && !hasClientCA))) {
				return exitError(
					ExitPolicyBlocked,
					"UNSAFE_TCP_BIND",
					fmt.Sprintf("%v (listen=%s)", daemon.ErrUnsafeTCPBind, *tcpAddr),
					"Bind strictly to 127.0.0.1:<port> or supply --tls-cert, --tls-key, and (--auth-token or --tls-client-ca).",
					hasJSONFlag(flagArgs),
				)
			}
		}

		mgr, activeProj, err := initManager(*dataDir, *projectFlag)
		if err != nil {
			return exitForError(err, "", false)
		}
		defer func() { _ = mgr.Close() }()

		broker, err := initBroker()
		if err != nil {
			return exitForError(err, "", false)
		}
		defer func() { _ = broker.Close() }()

		modelRouter := initRouter()
		cognitiveWorker := worker.NewCognitiveWorker(broker, mgr, modelRouter)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := cognitiveWorker.Start(ctx); err != nil {
			logger.WarnContext(ctx, "worker start failed", slog.String("error", err.Error()))
		}

		d := daemon.NewDaemon(daemon.Config{
			SocketPath:      sock,
			TCPAddr:         *tcpAddr,
			AuthToken:       tok,
			TLSCertFile:     *tlsCert,
			TLSKeyFile:      *tlsKey,
			TLSClientCAFile: *tlsClientCA,
		}, mgr, broker, cognitiveWorker)

		d.SetDefaultProject(activeProj)
		d.SetProjectStoreOpener(cli.OpenSQLiteMemoryStore)

		if err := d.Start(ctx); err != nil {
			return exitForError(err, "", false)
		}

		fmt.Printf("🤖 Coppermind daemon active (vault %q) and listening for MCP connections:\n", activeProj)
		if sock != "" {
			fmt.Printf("• Unix Domain Socket: %s\n", sock)
		}
		if *tcpAddr != "" {
			fmt.Printf("• TCP Address: %s (authenticated)\n", d.BoundTCPAddr())
		}
		fmt.Println("Press Ctrl+C to terminate.")

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh

		fmt.Println("\nShutting down Coppermind daemon...")
		_ = d.Stop()

	default:
		return exitError(ExitUsage, "UNKNOWN_ACTION", fmt.Sprintf("Unknown daemon action %q (expected start, status, health, stop, or restart)", action), "Run 'coppermind daemon --help' for usage.", hasJSONFlag(args))
	}
	return ExitOK
}
