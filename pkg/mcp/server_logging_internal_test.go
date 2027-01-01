package mcp

import (
	"bytes"
	"log/slog"
	"testing"
)

func TestHTTPServerClearsPlaintextOptsAndServerDefaultLogger(t *testing.T) {
	wantHidden := "http-" + "opts-" + "clear-77"
	srv := NewServer(nil, &bytes.Buffer{})
	if srv.logger == nil {
		t.Fatal("expected NewServer to initialize default logger")
	}

	hs, err := NewHTTPServer(srv, HTTPTransportOptions{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  wantHidden,
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	if hs.opts.AuthToken != "" {
		t.Fatalf("expected hs.opts.AuthToken to be cleared, got %q", hs.opts.AuthToken)
	}
	if hs.AuthToken() != wantHidden {
		t.Fatalf("expected hs.AuthToken() to return wrapped secret")
	}

	custom := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	srv.SetLogger(custom)
	if srv.logger != custom {
		t.Fatal("expected SetLogger to update srv.logger")
	}
}
