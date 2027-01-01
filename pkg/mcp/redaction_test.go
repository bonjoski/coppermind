package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/daemon"
	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/storage/postgres"
	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/redact"
)

func TestCoppermindRedactionAndLogValue(t *testing.T) {
	wantHiddenHTTP := "http-" + "synthetic-" + "bearer-11"
	wantHiddenDaemon := "daemon-" + "synthetic-" + "bearer-22"
	wantHiddenDSN := "postgres" + "://user:" + "pw-33@127.0.0.1:5432/db"
	wantHiddenAPIKey := "sk-" + "synthetic-" + "key-44"

	sec := redact.NewSecret(wantHiddenAPIKey)
	for _, rendered := range []string{
		sec.String(),
		fmt.Sprint(sec),
		fmt.Sprintf("%v", sec),
		fmt.Sprintf("%#v", sec),
	} {
		if rendered != "[REDACTED]" {
			t.Fatalf("expected [REDACTED], got %q", rendered)
		}
		if strings.Contains(rendered, wantHiddenAPIKey) {
			t.Fatalf("secret leaked in fmt output: %q", rendered)
		}
	}
	marshaled, err := json.Marshal(sec)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(marshaled) != `"[REDACTED]"` {
		t.Fatalf("expected JSON \"[REDACTED]\", got %s", marshaled)
	}

	httpOpts := mcp.HTTPTransportOptions{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  wantHiddenHTTP,
	}
	daemonCfg := daemon.Config{
		SocketPath: "/tmp/coppermind.sock",
		AuthToken:  wantHiddenDaemon,
	}
	pgCfg := postgres.Config{
		URL:       wantHiddenDSN,
		Dimension: 128,
	}
	projCfg := project.Config{
		CurrentProject: "github",
		Provider:       "openai",
		APIKey:         wantHiddenAPIKey,
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelInfo,
			Writer: &buf,
		})
		logger.Info("redaction check",
			slog.Any("http_opts", httpOpts),
			slog.Any("daemon_cfg", daemonCfg),
			slog.Any("pg_cfg", pgCfg),
			slog.Any("proj_cfg", projCfg),
		)
		logged := buf.String()
		if !strings.Contains(logged, "[REDACTED]") {
			t.Fatalf("format %s: expected [REDACTED] in log output, got %q", format, logged)
		}
		for _, leaked := range []string{wantHiddenHTTP, wantHiddenDaemon, wantHiddenDSN, wantHiddenAPIKey} {
			if strings.Contains(logged, leaked) {
				t.Fatalf("format %s: secret %q leaked in log output: %q", format, leaked, logged)
			}
		}
	}
}

func TestHTTPServerAuthTokenRedaction(t *testing.T) {
	wantHidden := "http-" + "srv-" + "secret-99"
	srv := mcp.NewServer(nil, &bytes.Buffer{})
	hs, err := mcp.NewHTTPServer(srv, mcp.HTTPTransportOptions{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  wantHidden,
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	if hs.AuthToken() != wantHidden {
		t.Fatalf("expected AuthToken() to preserve token")
	}

	var outBuf bytes.Buffer
	srv.SetLogger(logging.NewLogger(logging.Config{Format: "json", Level: slog.LevelDebug, Writer: &outBuf}))
	if err := srv.ServeSTDIO(context.Background(), strings.NewReader("{bad-json\n")); err != nil {
		t.Fatalf("ServeSTDIO: %v", err)
	}
	if !strings.Contains(outBuf.String(), "invalid json-rpc payload") {
		t.Fatalf("expected Server.logger debug output, got %q", outBuf.String())
	}
}
