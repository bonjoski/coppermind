package daemon

import (
	"testing"
)

func TestDaemonNewClearsPlaintextConfigAuthToken(t *testing.T) {
	wantHidden := "daemon-" + "cfg-" + "clear-88"
	d := NewDaemon(Config{
		SocketPath: "/tmp/test-coppermind.sock",
		AuthToken:  wantHidden,
	}, nil, nil, nil)
	if d.cfg.AuthToken != "" {
		t.Fatalf("expected d.cfg.AuthToken to be cleared, got %q", d.cfg.AuthToken)
	}
	if d.AuthToken() != wantHidden {
		t.Fatalf("expected d.AuthToken() to return wrapped secret")
	}
}
