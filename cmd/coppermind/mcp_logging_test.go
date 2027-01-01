package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/kit/logging"
)

func TestMCPStdoutPurity(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
	})

	logger := logging.NewStdioMCPLogger(slog.LevelDebug)
	slog.SetDefault(logger)

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var outBuf bytes.Buffer
	srv := mcp.NewServer(nil, &outBuf)
	if err := srv.ServeSTDIO(context.Background(), strings.NewReader(requests)); err != nil {
		t.Fatalf("ServeSTDIO failed: %v", err)
	}

	rawOut := strings.TrimSpace(outBuf.String())
	if rawOut == "" {
		t.Fatal("expected JSON-RPC lines on stdout, got empty")
	}
	lines := strings.Split(rawOut, "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC response lines, got %d: %q", len(lines), rawOut)
	}
	for i, line := range lines {
		var env struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("line %d is not valid JSON (%v): %q", i+1, err, line)
		}
		if env.JSONRPC != "2.0" {
			t.Fatalf("line %d missing jsonrpc 2.0: %q", i+1, line)
		}
	}
}

func TestMCPLogFlagValidation(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
	})

	for _, tc := range []struct {
		format string
		level  string
		stdio  bool
	}{
		{"json", "debug", true},
		{"JSON", "INFO", true},
		{"text", "warn", false},
		{"Text", "Error", false},
	} {
		logger, err := newCoppermindLogger(tc.format, tc.level, tc.stdio)
		if err != nil {
			t.Fatalf("expected valid (%s, %s), got error: %v", tc.format, tc.level, err)
		}
		if logger == nil {
			t.Fatalf("expected non-nil logger for (%s, %s)", tc.format, tc.level)
		}
	}

	if code := runMCP([]string{"--log-format", "xml"}); code != ExitUsage {
		t.Fatalf("expected ExitUsage (%d) for invalid mcp --log-format, got %d", ExitUsage, code)
	}
	if code := runMCP([]string{"--log-level", "trace"}); code != ExitUsage {
		t.Fatalf("expected ExitUsage (%d) for invalid mcp --log-level, got %d", ExitUsage, code)
	}
	if code := runMCP([]string{"--log-level", "info+2"}); code != ExitUsage {
		t.Fatalf("expected ExitUsage (%d) for offset mcp --log-level=info+2, got %d", ExitUsage, code)
	}
	if code := runDaemon([]string{"start", "--log-format", "xml"}); code != ExitUsage {
		t.Fatalf("expected ExitUsage (%d) for invalid daemon --log-format, got %d", ExitUsage, code)
	}
	if code := runDaemon([]string{"start", "--log-level", "verbose"}); code != ExitUsage {
		t.Fatalf("expected ExitUsage (%d) for invalid daemon --log-level, got %d", ExitUsage, code)
	}
}

func TestRunMCPCommandStdoutPurity(t *testing.T) {
	prevLogger := slog.Default()
	prevStdin := os.Stdin
	prevStdout := os.Stdout
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
		os.Stdin = prevStdin
		os.Stdout = prevStdout
	})

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin os.Pipe: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout os.Pipe: %v", err)
	}
	os.Stdin = inR
	os.Stdout = outW

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	go func() {
		_, _ = io.WriteString(inW, requests)
		_ = inW.Close()
	}()

	var outBuf bytes.Buffer
	readDone := make(chan error, 1)
	go func() {
		_, rErr := io.Copy(&outBuf, outR)
		_ = outR.Close()
		readDone <- rErr
	}()

	tmpDir := t.TempDir()
	code := runMCP([]string{"--data-dir", tmpDir, "--project", "default", "--log-format", "json", "--log-level", "debug"})
	_ = outW.Close()
	_ = inR.Close()
	if rErr := <-readDone; rErr != nil {
		t.Fatalf("reading stdout pipe: %v", rErr)
	}
	if code != ExitOK {
		t.Fatalf("expected ExitOK (%d), got %d", ExitOK, code)
	}

	rawOut := strings.TrimSpace(outBuf.String())
	if rawOut == "" {
		t.Fatal("expected JSON-RPC lines on stdout from runMCP, got empty")
	}
	lines := strings.Split(rawOut, "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC response lines from runMCP, got %d: %q", len(lines), rawOut)
	}
	for i, line := range lines {
		var env struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("line %d is not valid JSON (%v): %q", i+1, err, line)
		}
		if env.JSONRPC != "2.0" {
			t.Fatalf("line %d missing jsonrpc 2.0: %q", i+1, line)
		}
	}
}
