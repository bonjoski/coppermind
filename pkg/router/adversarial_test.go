package router

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdversarial_LiteLLMRouterOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("B"), 64*1024)
		remaining := maxRouterResponseBytes + 1024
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

	r := NewLiteLLMRouter(srv.URL, "")
	_, err := r.Complete(context.Background(), &CompletionRequest{
		Model:    "gpt-4o",
		Messages: []Message{{Role: "user", Content: "hi"}},
	})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestAdversarial_LiteLLMRouterErrorBodyBounded(t *testing.T) {
	echoedKey := "sk-" + "proj-" + "1234567890abcdef1234567890abcdef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("key=" + echoedKey + "\x1b[31m\n" + strings.Repeat("R", 2*1024*1024)))
	}))
	defer srv.Close()

	r := NewLiteLLMRouter(srv.URL, "")
	_, err := r.Complete(context.Background(), &CompletionRequest{
		Model:    "gpt-4o",
		Messages: []Message{{Role: "user", Content: "hi"}},
	})
	if err == nil {
		t.Fatal("expected error for HTTP 500")
	}
	msg := err.Error()
	if strings.Contains(msg, echoedKey) || strings.ContainsRune(msg, '\x1b') || len(msg) > 320 {
		t.Fatalf("error not properly scrubbed/bounded: len=%d msg=%q", len(msg), msg)
	}
}
