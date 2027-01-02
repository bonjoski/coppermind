package queue

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestEmbeddedBrokerWithContextPropagatesCancellation(t *testing.T) {
	parentCtx, cancel := context.WithCancel(context.Background())
	broker := NewEmbeddedBrokerWithContext(parentCtx, 8)
	defer func() {
		if err := broker.Close(); err != nil {
			t.Fatalf("broker.Close: %v", err)
		}
	}()

	started := make(chan struct{})
	handlerDone := make(chan error, 1)

	if err := broker.Subscribe(parentCtx, "ctx.test", func(ctx context.Context, task *TaskEnvelope) error {
		close(started)
		<-ctx.Done()
		handlerDone <- ctx.Err()
		return nil
	}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	if err := broker.Publish(parentCtx, "ctx.test", &TaskEnvelope{Type: TaskSummarizeSession}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}

	cancel()

	select {
	case err := <-handlerDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled in handler, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not observe parent context cancellation")
	}
}

func TestEmbeddedBrokerPublishNilContext(t *testing.T) {
	// Zero-value broker with closed stopCh must not panic on nil ctx.
	stoppedCh := make(chan struct{})
	close(stoppedCh)
	zeroBroker := &EmbeddedBroker{stopCh: stoppedCh}
	//nolint:staticcheck // SA1012: intentionally testing nil-ctx fallback
	if err := zeroBroker.Publish(nil, "ctx.nil", &TaskEnvelope{Type: TaskSummarizeSession}); err == nil {
		t.Fatal("expected error publishing to stopped zero-value broker")
	}

	// Nil ctx on an active broker with a full buffer must NOT be treated as re-entrant (ErrQueueFull);
	// instead it blocks until Close() stops the broker.
	synctest.Test(t, func(t *testing.T) {
		broker := NewEmbeddedBroker(1)
		// Fill the 1-slot buffer before any subscriber or before dispatcher drains it, or use a blocked handler.
		blockCh := make(chan struct{})
		if err := broker.Subscribe(context.Background(), "ctx.nil", func(ctx context.Context, task *TaskEnvelope) error {
			<-blockCh
			return nil
		}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		// Publish with nil ctx must not return ErrQueueFull even if buffer is full; closing broker unblocks it.
		pubDone := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func() {
				//nolint:staticcheck // SA1012: intentionally testing nil-ctx fallback
				pubDone <- broker.Publish(nil, "ctx.nil", &TaskEnvelope{Type: TaskSummarizeSession})
			}()
		}
		synctest.Wait()
		close(blockCh)
		if err := broker.Close(); err != nil {
			t.Fatalf("broker.Close: %v", err)
		}
		for i := 0; i < 2; i++ {
			if err := <-pubDone; errors.Is(err, ErrQueueFull) {
				t.Fatalf("nil-ctx Publish must not be treated as re-entrant ErrQueueFull: %v", err)
			}
		}
	})
}

func TestNewEmbeddedBrokerWithContextNilSafe(t *testing.T) {
	//nolint:staticcheck // SA1012: intentionally testing nil-ctx safety
	broker := NewEmbeddedBrokerWithContext(nil, 4)
	defer func() {
		if err := broker.Close(); err != nil {
			t.Fatalf("broker.Close: %v", err)
		}
	}()

	done := make(chan struct{})
	if err := broker.Subscribe(context.Background(), "ctx.nilsafe", func(ctx context.Context, task *TaskEnvelope) error {
		close(done)
		return nil
	}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if err := broker.Publish(context.Background(), "ctx.nilsafe", &TaskEnvelope{Type: TaskSummarizeSession}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not run on nil-ctx-initialized broker")
	}
}
