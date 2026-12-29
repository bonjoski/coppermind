package embedding

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdversarial_OpenAIEmbedderOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("A"), 64*1024)
		remaining := maxOpenAIResponseBytes + 1024
		for remaining > 0 {
			n := int64(len(chunk))
			if remaining < n {
				n = remaining
			}
			_, _ = w.Write(chunk[:n])
			remaining -= n
		}
	}))
	defer srv.Close()

	emb := NewOpenAIEmbedder(srv.URL, "sk-" + "proj-" + "testkey12345678901234567890", "text-embedding-3-small", 1536)
	_, err := emb.Embed(context.Background(), "hello")
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestAdversarial_OpenAIEmbedderErrorBodyBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("key=" + "sk-" + "proj-" + "1234567890abcdef1234567890abcdef" + "\x1b[31m\n" + strings.Repeat("E", 2*1024*1024)))
	}))
	defer srv.Close()

	emb := NewOpenAIEmbedder(srv.URL, "sk-" + "proj-" + "testkey12345678901234567890", "text-embedding-3-small", 1536)
	_, err := emb.Embed(context.Background(), "hello")
	if err == nil {
		t.Fatal("expected error for HTTP 500")
	}
	msg := err.Error()
	if strings.Contains(msg, "sk-" + "proj-" + "1234567890abcdef1234567890abcdef") {
		t.Fatalf("API key leaked in error: %s", msg)
	}
	if strings.ContainsRune(msg, '\x1b') {
		t.Fatalf("ANSI escape byte leaked in error: %q", msg)
	}
	if len(msg) > 320 {
		t.Fatalf("error excerpt exceeded bound: len=%d", len(msg))
	}
}
