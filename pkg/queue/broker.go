package queue

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bonjoski/coppermind/pkg/security"
	amqp "github.com/rabbitmq/amqp091-go"
)

const (
	defaultEmbeddedMaxHandlers = 64
	maxBrokerErrRunes          = 256
	maxBrokerErrRawBytes       = 4096
)

// ErrQueueFull is returned when a re-entrant Publish from inside an active
// EmbeddedBroker handler encounters a full buffer, preventing circular self-deadlock.
var ErrQueueFull = errors.New("broker queue is full")

type inHandlerContextKey struct{}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func sanitizeBrokerError(err error) error {
	if err == nil {
		return nil
	}
	raw := truncateUTF8Bytes(err.Error(), maxBrokerErrRawBytes)
	res, sErr := security.SanitizeMemory(raw)
	var msg string
	if sErr != nil {
		msg = security.RedactionLabel(sErr)
	} else if res != nil {
		msg = res.SanitizedText
	}
	growCap := len(msg)
	if growCap > maxBrokerErrRunes*4 {
		growCap = maxBrokerErrRunes * 4
	}
	var b strings.Builder
	b.Grow(growCap)
	count := 0
	for _, r := range msg {
		if count >= maxBrokerErrRunes {
			break
		}
		if unicode.IsControl(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		count++
	}
	return errors.New(strings.TrimSpace(b.String()))
}

// TaskType represents standard background cognitive jobs.
type TaskType string

const (
	TaskSummarizeSession TaskType = "summarize_session"
	TaskDeepReflect      TaskType = "deep_reflect"
	TaskIndexGitTree     TaskType = "index_git_tree"
	TaskDefragMemory     TaskType = "defrag_memory"
	TaskExtractDecisions TaskType = "extract_decisions"
	TaskReflectLens      TaskType = "reflect"
)

// TaskEnvelope carries metadata, payload, and traceability for background execution.
type TaskEnvelope struct {
	ID        string                 `json:"id"`
	SessionID string                 `json:"session_id"`
	Type      TaskType               `json:"type"`
	Payload   map[string]interface{} `json:"payload"`
	CreatedAt time.Time              `json:"created_at"`
}

// TaskHandler is the worker callback function for processing an incoming task.
type TaskHandler func(ctx context.Context, task *TaskEnvelope) error

// Broker defines the contract for task queue messaging across embedded and RabbitMQ backends.
type Broker interface {
	Publish(ctx context.Context, topic string, task *TaskEnvelope) error
	Subscribe(ctx context.Context, topic string, handler TaskHandler) error
	Close() error
}

// EmbeddedBroker provides a zero-dependency in-memory asynchronous topic bus.
type EmbeddedBroker struct {
	mu          sync.RWMutex
	subscribers map[string][]TaskHandler
	taskCh      chan struct {
		topic string
		task  *TaskEnvelope
	}
	ctx           context.Context
	cancel        context.CancelFunc
	stopCh        chan struct{}
	closeOnce     sync.Once
	errCloseOnce  sync.Once
	wg            sync.WaitGroup
	errCh         chan error
	droppedErrors atomic.Int64
	handlerSem    chan struct{}
}

// NewEmbeddedBroker creates an in-memory queue broker.
func NewEmbeddedBroker(bufferSize int) *EmbeddedBroker {
	return NewEmbeddedBrokerWithContext(context.Background(), bufferSize)
}

// NewEmbeddedBrokerWithContext creates an in-memory queue broker whose handler
// lifecycle context is derived from ctx so caller cancellation propagates cleanly.
//
//nolint:contextcheck // defensive nil-ctx guard before context.WithCancel
func NewEmbeddedBrokerWithContext(ctx context.Context, bufferSize int) *EmbeddedBroker {
	if bufferSize <= 0 {
		bufferSize = 256
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	ctx = context.WithValue(ctx, inHandlerContextKey{}, true)
	b := &EmbeddedBroker{
		subscribers: make(map[string][]TaskHandler),
		taskCh: make(chan struct {
			topic string
			task  *TaskEnvelope
		}, bufferSize),
		ctx:        ctx,
		cancel:     cancel,
		stopCh:     make(chan struct{}),
		errCh:      make(chan error, 64),
		handlerSem: make(chan struct{}, defaultEmbeddedMaxHandlers),
	}

	b.wg.Add(1)
	go b.dispatcher()
	return b
}

// Errors returns a buffered channel receiving sanitized task handler errors.
// Wrapped error identity is stripped during sanitization and truncation.
// The channel is closed after Close() waits for all in-flight handlers to exit.
func (b *EmbeddedBroker) Errors() <-chan error {
	return b.errCh
}

// DroppedErrors returns the number of handler errors dropped because errCh was full.
func (b *EmbeddedBroker) DroppedErrors() int64 {
	return b.droppedErrors.Load()
}

func (b *EmbeddedBroker) recordError(err error) {
	if err == nil {
		return
	}
	sanitized := sanitizeBrokerError(err)
	select {
	case b.errCh <- sanitized:
	default:
		b.droppedErrors.Add(1)
	}
}

func (b *EmbeddedBroker) dispatcher() {
	defer b.wg.Done()
	for {
		// Prioritize shutdown before dequeuing additional buffered tasks.
		select {
		case <-b.stopCh:
			return
		default:
		}

		select {
		case <-b.stopCh:
			return
		case item := <-b.taskCh:
			b.mu.RLock()
			var matchedHandlers []TaskHandler
			for subPattern, handlers := range b.subscribers {
				if matchTopic(subPattern, item.topic) {
					matchedHandlers = append(matchedHandlers, handlers...)
				}
			}
			b.mu.RUnlock()

			for _, h := range matchedHandlers {
				select {
				case <-b.stopCh:
					return
				case b.handlerSem <- struct{}{}:
				}
				b.wg.Add(1)
				go func(handler TaskHandler, task *TaskEnvelope) {
					defer b.wg.Done()
					defer func() { <-b.handlerSem }()
					defer func() {
						if r := recover(); r != nil {
							b.recordError(fmt.Errorf("task handler panicked: %v", r))
						}
					}()
					if err := handler(b.ctx, task); err != nil {
						b.recordError(err)
					}
				}(h, item.task)
			}
		}
	}
}

// matchTopic implements AMQP 0-9-1 topic pattern matching:
// '*' matches exactly one word; '#' matches zero or more words.
func matchTopic(pattern, topic string) bool {
	if pattern == "#" || pattern == topic {
		return true
	}
	pParts := strings.Split(pattern, ".")
	tParts := strings.Split(topic, ".")
	return matchTopicParts(pParts, tParts)
}

func matchTopicParts(pattern, topic []string) bool {
	for len(pattern) > 0 {
		switch pattern[0] {
		case "#":
			if len(pattern) == 1 {
				return true
			}
			for i := 0; i <= len(topic); i++ {
				if matchTopicParts(pattern[1:], topic[i:]) {
					return true
				}
			}
			return false
		case "*":
			if len(topic) == 0 {
				return false
			}
			pattern = pattern[1:]
			topic = topic[1:]
		default:
			if len(topic) == 0 || pattern[0] != topic[0] {
				return false
			}
			pattern = pattern[1:]
			topic = topic[1:]
		}
	}
	return len(topic) == 0
}

// Publish queues a task onto the topic.
// When called re-entrantly from an active handler context and the buffer is full,
// Publish returns ErrQueueFull instead of blocking to avoid circular self-deadlock
// with the bounded handler semaphore.
func (b *EmbeddedBroker) Publish(ctx context.Context, topic string, task *TaskEnvelope) error {
	select {
	case <-b.stopCh:
		return fmt.Errorf("broker is stopped")
	default:
	}

	if ctx == nil {
		ctx = context.Background()
	}

	if task.ID == "" {
		task.ID = generateTaskID()
	}
	if task.CreatedAt.IsZero() {
		task.CreatedAt = time.Now()
	}

	item := struct {
		topic string
		task  *TaskEnvelope
	}{topic: topic, task: task}

	if ctx.Value(inHandlerContextKey{}) != nil {
		select {
		case <-b.stopCh:
			return fmt.Errorf("broker is stopped")
		case b.taskCh <- item:
			return nil
		default:
			return ErrQueueFull
		}
	}

	select {
	case <-b.stopCh:
		return fmt.Errorf("broker is stopped")
	case b.taskCh <- item:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Subscribe registers a task handler for the topic.
func (b *EmbeddedBroker) Subscribe(_ context.Context, topic string, handler TaskHandler) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.subscribers[topic] = append(b.subscribers[topic], handler)
	return nil
}

// Close cancels the broker context, shuts down the dispatcher, waits for all
// in-flight task handlers to exit, and closes Errors().
func (b *EmbeddedBroker) Close() error {
	b.closeOnce.Do(func() {
		b.cancel()
		close(b.stopCh)
	})
	b.wg.Wait()
	b.errCloseOnce.Do(func() {
		close(b.errCh)
	})
	return nil
}

// RabbitMQBroker implements Broker backed by an external AMQP 0-9-1 RabbitMQ cluster.
type RabbitMQBroker struct {
	conn     *amqp.Connection
	ch       *amqp.Channel
	exchange string
	closeMu  sync.Mutex
	isClosed bool
}

// NewRabbitMQBroker connects to a RabbitMQ server.
func NewRabbitMQBroker(amqpURL, exchange string) (*RabbitMQBroker, error) {
	if exchange == "" {
		exchange = "coppermind.tasks"
	}

	conn, err := amqp.Dial(amqpURL)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to rabbitmq: %w", err)
	}

	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("failed to open rabbitmq channel: %w", err)
	}

	// Declare topic exchange
	err = ch.ExchangeDeclare(
		exchange,
		"topic",
		true,  // durable
		false, // auto-deleted
		false, // internal
		false, // no-wait
		nil,   // arguments
	)
	if err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("failed to declare exchange: %w", err)
	}

	return &RabbitMQBroker{
		conn:     conn,
		ch:       ch,
		exchange: exchange,
	}, nil
}

// Publish sends a task onto the RabbitMQ exchange with the given routing key (topic).
func (r *RabbitMQBroker) Publish(ctx context.Context, topic string, task *TaskEnvelope) error {
	if task.ID == "" {
		task.ID = generateTaskID()
	}
	if task.CreatedAt.IsZero() {
		task.CreatedAt = time.Now()
	}

	body, err := json.Marshal(task)
	if err != nil {
		return fmt.Errorf("failed to serialize task envelope: %w", err)
	}

	return r.ch.PublishWithContext(ctx,
		r.exchange,
		topic,
		false, // mandatory
		false, // immediate
		amqp.Publishing{
			ContentType:  "application/json",
			DeliveryMode: amqp.Persistent,
			MessageId:    task.ID,
			Timestamp:    task.CreatedAt,
			Type:         string(task.Type),
			Body:         body,
		},
	)
}

// Subscribe binds a queue to the topic routing key and invokes handler for delivered messages.
func (r *RabbitMQBroker) Subscribe(ctx context.Context, topic string, handler TaskHandler) error {
	// Declare an exclusive or durable queue for this subscriber
	q, err := r.ch.QueueDeclare(
		"",    // random name
		false, // durable
		true,  // delete when unused
		true,  // exclusive
		false, // no-wait
		nil,
	)
	if err != nil {
		return fmt.Errorf("failed to declare queue: %w", err)
	}

	err = r.ch.QueueBind(
		q.Name,
		topic,
		r.exchange,
		false,
		nil,
	)
	if err != nil {
		return fmt.Errorf("failed to bind queue to topic: %w", err)
	}

	msgs, err := r.ch.Consume(
		q.Name,
		"",    // consumer tag
		true,  // auto-ack
		false, // exclusive
		false, // no-local
		false, // no-wait
		nil,
	)
	if err != nil {
		return fmt.Errorf("failed to register consumer: %w", err)
	}

	go func() {
		for {
			select {
			case d, ok := <-msgs:
				if !ok {
					return
				}
				var task TaskEnvelope
				if err := json.Unmarshal(d.Body, &task); err == nil {
					_ = handler(ctx, &task)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	return nil
}

// Close shuts down the RabbitMQ channel and connection.
func (r *RabbitMQBroker) Close() error {
	r.closeMu.Lock()
	defer r.closeMu.Unlock()
	if r.isClosed {
		return nil
	}
	r.isClosed = true
	_ = r.ch.Close()
	return r.conn.Close()
}

func generateTaskID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "task_" + hex.EncodeToString(b)
}
