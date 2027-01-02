package queue

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestEmbeddedBroker_PublishAndSubscribe(t *testing.T) {
	ctx := context.Background()
	broker := NewEmbeddedBroker(64)
	defer broker.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	var receivedTasks []*TaskEnvelope
	var mu sync.Mutex

	err := broker.Subscribe(ctx, "tasks.reflection", func(_ context.Context, task *TaskEnvelope) error {
		mu.Lock()
		receivedTasks = append(receivedTasks, task)
		mu.Unlock()
		wg.Done()
		return nil
	})
	if err != nil {
		t.Fatalf("subscribe error: %v", err)
	}

	// Publish two tasks
	task1 := &TaskEnvelope{
		SessionID: "sess-1",
		Type:      TaskDeepReflect,
		Payload:   map[string]interface{}{"focus": "auth refactoring"},
	}
	task2 := &TaskEnvelope{
		SessionID: "sess-1",
		Type:      TaskSummarizeSession,
		Payload:   map[string]interface{}{"steps": 5},
	}

	if err := broker.Publish(ctx, "tasks.reflection", task1); err != nil {
		t.Fatalf("publish error: %v", err)
	}
	if err := broker.Publish(ctx, "tasks.reflection", task2); err != nil {
		t.Fatalf("publish error: %v", err)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// success
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for task handlers to fire")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(receivedTasks) != 2 {
		t.Fatalf("expected 2 received tasks, got %d", len(receivedTasks))
	}
	hasReflect := false
	hasSummarize := false
	for _, task := range receivedTasks {
		if task.Type == TaskDeepReflect {
			hasReflect = true
		}
		if task.Type == TaskSummarizeSession {
			hasSummarize = true
		}
	}
	if !hasReflect || !hasSummarize {
		t.Errorf("expected both TaskDeepReflect and TaskSummarizeSession, got: %v and %v", receivedTasks[0].Type, receivedTasks[1].Type)
	}
}

func TestEmbeddedBroker_TopicWildcards(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		broker := NewEmbeddedBroker(64)
		defer func() { _ = broker.Close() }()

		var starCount, hashCount int
		var mu sync.Mutex

		// Subscribe with wildcard patterns
		_ = broker.Subscribe(ctx, "ingest.*", func(_ context.Context, task *TaskEnvelope) error {
			mu.Lock()
			starCount++
			mu.Unlock()
			return nil
		})
		_ = broker.Subscribe(ctx, "events.#", func(_ context.Context, task *TaskEnvelope) error {
			mu.Lock()
			hashCount++
			mu.Unlock()
			return nil
		})

		_ = broker.Publish(ctx, "ingest.code", &TaskEnvelope{ID: "t1"})
		_ = broker.Publish(ctx, "ingest.architecture", &TaskEnvelope{ID: "t2"})
		_ = broker.Publish(ctx, "ingest.sub.category", &TaskEnvelope{ID: "t3"})          // Should NOT match ingest.*
		_ = broker.Publish(ctx, "events.user.signup.confirmed", &TaskEnvelope{ID: "t4"}) // Should match events.#

		synctest.Wait()

		mu.Lock()
		defer mu.Unlock()
		if starCount != 2 {
			t.Errorf("expected 2 tasks for ingest.*, got %d", starCount)
		}
		if hashCount != 1 {
			t.Errorf("expected 1 task for events.#, got %d", hashCount)
		}
	})
}

func TestEmbeddedBroker_CloseWaitsForHandlersAndCapturesErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		broker := NewEmbeddedBroker(8)
		started := make(chan struct{})
		release := make(chan struct{})
		wantErr := errors.New("handler boom")

		if err := broker.Subscribe(context.Background(), "jobs.run", func(_ context.Context, _ *TaskEnvelope) error {
			close(started)
			<-release
			return wantErr
		}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}

		if err := broker.Publish(context.Background(), "jobs.run", &TaskEnvelope{ID: "job-1"}); err != nil {
			t.Fatalf("Publish: %v", err)
		}
		<-started

		closed := make(chan struct{})
		go func() {
			_ = broker.Close()
			close(closed)
		}()

		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("Close() returned while task handler goroutine was still running")
		default:
		}

		close(release)
		<-closed

		select {
		case gotErr := <-broker.Errors():
			if !errors.Is(gotErr, wantErr) && gotErr.Error() != wantErr.Error() {
				t.Fatalf("expected %v, got %v", wantErr, gotErr)
			}
		default:
			t.Fatal("expected handler error to be reported on broker.Errors()")
		}
	})
}

func TestEmbeddedBroker_CancelContextPanicRecoverySanitizeAndOverflow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		broker := NewEmbeddedBroker(128)
		started := make(chan struct{})
		if err := broker.Subscribe(context.Background(), "jobs.block", func(ctx context.Context, _ *TaskEnvelope) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}); err != nil {
			t.Fatalf("Subscribe block: %v", err)
		}
		if err := broker.Subscribe(context.Background(), "jobs.panic", func(_ context.Context, _ *TaskEnvelope) error {
			panic("boom-secret-" + "sk-" + "1234567890" + "abcdefghij")
		}); err != nil {
			t.Fatalf("Subscribe panic: %v", err)
		}
		if err := broker.Subscribe(context.Background(), "jobs.secret", func(_ context.Context, _ *TaskEnvelope) error {
			return errors.New("upstream failed " + "AIza" + "SyDummyExample" + "Key1234567890123\x1b[31m")
		}); err != nil {
			t.Fatalf("Subscribe secret: %v", err)
		}

		_ = broker.Publish(context.Background(), "jobs.block", &TaskEnvelope{ID: "b1"})
		_ = broker.Publish(context.Background(), "jobs.panic", &TaskEnvelope{ID: "p1"})
		_ = broker.Publish(context.Background(), "jobs.secret", &TaskEnvelope{ID: "s1"})
		<-started
		synctest.Wait()

		// Concurrent Close() must be idempotent, cancel handler ctx, and close Errors().
		var closeWG sync.WaitGroup
		for i := 0; i < 4; i++ {
			closeWG.Add(1)
			go func() {
				defer closeWG.Done()
				_ = broker.Close()
			}()
		}
		closeWG.Wait()

		if err := broker.Publish(context.Background(), "jobs.block", &TaskEnvelope{ID: "after-close"}); err == nil {
			t.Fatal("expected Publish after Close to return error")
		}

		var got []string
		for err := range broker.Errors() {
			msg := err.Error()
			if strings.Contains(msg, "AIza"+"SyDummyExample") || strings.Contains(msg, "sk-"+"1234567890") || strings.Contains(msg, "\x1b") {
				t.Fatalf("unredacted or control-char error leaked on Errors(): %q", msg)
			}
			got = append(got, msg)
		}
		if len(got) < 3 {
			t.Fatalf("expected >=3 errors (ctx cancel, panic, sanitized), got %d: %v", len(got), got)
		}
	})

	// Overflow tracking when >64 errors occur without draining Errors().
	overflowBroker := NewEmbeddedBroker(128)
	var doneWG sync.WaitGroup
	_ = overflowBroker.Subscribe(context.Background(), "jobs.fail", func(_ context.Context, _ *TaskEnvelope) error {
		defer doneWG.Done()
		return errors.New("fail")
	})
	for i := 0; i < 75; i++ {
		doneWG.Add(1)
		_ = overflowBroker.Publish(context.Background(), "jobs.fail", &TaskEnvelope{ID: fmt.Sprintf("f-%d", i)})
	}
	doneWG.Wait()
	_ = overflowBroker.Close()
	if overflowBroker.DroppedErrors() == 0 {
		t.Fatal("expected DroppedErrors() > 0 after 75 undrained errors")
	}
}

func TestEmbeddedBroker_SanitizeExtendedSecretsAndSizeBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		broker := NewEmbeddedBroker(16)
		cases := []struct {
			name   string
			errMsg string
			forbid string
		}{
			{
				name:   "truncated_pem",
				errMsg: "bad key -----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIE" + "owIBAAKCAQEA",
				forbid: "MIIE" + "owIBAAKCAQEA",
			},
			{
				name:   "amqp_password",
				errMsg: "dial amqp://svc:" + "s3cr3t" + "Pass99@mq.local:5672/vhost failed",
				forbid: "s3cr3t" + "Pass99",
			},
			{
				name:   "underscore_prefixed_key",
				errMsg: "failed with api_" + "sk-" + "1234567890" + "abcdefghij",
				forbid: "1234567890" + "abcdefghij",
			},
			{
				name:   "oversized_1mib",
				errMsg: "err " + "sk-" + "9876543210" + "zyxwvutsrq " + strings.Repeat("x", 1<<20),
				forbid: "9876543210" + "zyxwvutsrq",
			},
		}

		for _, tc := range cases {
			tc := tc
			topic := "sanitize." + tc.name
			if err := broker.Subscribe(context.Background(), topic, func(_ context.Context, _ *TaskEnvelope) error {
				return errors.New(tc.errMsg)
			}); err != nil {
				t.Fatalf("Subscribe %s: %v", tc.name, err)
			}
			if err := broker.Publish(context.Background(), topic, &TaskEnvelope{ID: tc.name}); err != nil {
				t.Fatalf("Publish %s: %v", tc.name, err)
			}
		}

		synctest.Wait()
		if err := broker.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		var got []string
		for err := range broker.Errors() {
			msg := err.Error()
			if len([]rune(msg)) > maxBrokerErrRunes {
				t.Fatalf("sanitized error exceeded %d runes: got %d", maxBrokerErrRunes, len([]rune(msg)))
			}
			for _, tc := range cases {
				if strings.Contains(msg, tc.forbid) {
					t.Fatalf("case %s leaked secret substring %q in %q", tc.name, tc.forbid, msg)
				}
			}
			got = append(got, msg)
		}
		if len(got) != len(cases) {
			t.Fatalf("expected %d sanitized errors, got %d: %v", len(cases), len(got), got)
		}
	})
}

func TestEmbeddedBroker_ReentrantPublishUnderFullHandlersNoDeadlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		broker := NewEmbeddedBroker(1)
		allStarted := make(chan struct{})
		release := make(chan struct{})
		var mu sync.Mutex
		started := 0
		gotFull := 0

		if err := broker.Subscribe(context.Background(), "jobs.reentrant", func(ctx context.Context, task *TaskEnvelope) error {
			if task.ID == "nested" {
				return nil
			}
			mu.Lock()
			started++
			if started == defaultEmbeddedMaxHandlers {
				close(allStarted)
			}
			mu.Unlock()
			<-release
			// Re-entrant publish with handler ctx while all 64 handler slots are occupied
			// and bufferSize=1 is saturated must return ErrQueueFull instead of deadlocking.
			if err := broker.Publish(ctx, "jobs.reentrant", &TaskEnvelope{ID: "nested"}); errors.Is(err, ErrQueueFull) {
				mu.Lock()
				gotFull++
				mu.Unlock()
			} else if err != nil {
				return err
			}
			return nil
		}); err != nil {
			t.Fatalf("Subscribe: %v", err)
		}

		for i := 0; i < defaultEmbeddedMaxHandlers; i++ {
			if err := broker.Publish(context.Background(), "jobs.reentrant", &TaskEnvelope{ID: fmt.Sprintf("init-%d", i)}); err != nil {
				t.Fatalf("Publish init-%d: %v", i, err)
			}
		}
		<-allStarted
		// First blocker is dequeued by dispatcher, which then blocks on handlerSem.
		if err := broker.Publish(context.Background(), "jobs.reentrant", &TaskEnvelope{ID: "blocker"}); err != nil {
			t.Fatalf("Publish blocker: %v", err)
		}
		synctest.Wait()
		// Second blocker actually saturates taskCh (cap=1) while dispatcher is blocked.
		if err := broker.Publish(context.Background(), "jobs.reentrant", &TaskEnvelope{ID: "blocker-2"}); err != nil {
			t.Fatalf("Publish blocker-2: %v", err)
		}

		synctest.Wait()
		close(release)
		synctest.Wait()

		if err := broker.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		for err := range broker.Errors() {
			t.Fatalf("unexpected handler error: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if gotFull == 0 {
			t.Fatal("expected at least one re-entrant Publish to return ErrQueueFull under saturation")
		}
	})
}
