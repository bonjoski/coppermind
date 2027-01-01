package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/version"
	"github.com/bonjoski/coppermind/pkg/worker"
	"github.com/bonjoski/kit/logging"
)

// ProjectStoreOpener opens a persistent MemoryStore for a non-default project vault path.
type ProjectStoreOpener func(dbPath string) (brain.MemoryStore, error)

// Server implements a native Model Context Protocol (MCP) server over STDIO or arbitrary streams.
type Server struct {
	manager            *brain.Manager
	defaultProject     string
	projectMgr         *project.Manager
	projectStoreOpener ProjectStoreOpener
	mentorLens         *lenses.SQLiteMentorLens
	requirementsLens   *lenses.SQLiteRequirementsLens
	lensConfig         *lenses.LensesConfig
	hostEval           *lenses.DefaultHostEvaluator
	digestEval         *digest.HostDigestEvaluator
	broker             queue.Broker
	worker             *worker.CognitiveWorker
	writer             io.Writer
	logger             *slog.Logger
	startTime          time.Time

	streamReadTimeout  time.Duration
	streamWriteTimeout time.Duration
}

// NewServer creates a new MCP server wrapping the brain manager.
func NewServer(manager *brain.Manager, out io.Writer) *Server {
	if out == nil {
		out = os.Stdout
	}
	var ml *lenses.SQLiteMentorLens
	var rl *lenses.SQLiteRequirementsLens
	if manager != nil {
		embedder := embedding.NewLocalHashEmbedder(128)
		ml = lenses.NewSQLiteMentorLens(manager.Store(), embedder)
		rl = lenses.NewSQLiteRequirementsLens(manager.Store(), embedder)
	} else {
		embedder := embedding.NewLocalHashEmbedder(128)
		ml = lenses.NewSQLiteMentorLens(nil, embedder)
		rl = lenses.NewSQLiteRequirementsLens(nil, embedder)
	}
	lensCfg := lenses.DefaultConfig()
	hostEv, _ := lenses.NewDefaultHostEvaluator(manager, "default", lensCfg)
	digestEv, _ := digest.NewHostDigestEvaluator("default")
	return &Server{
		manager:          manager,
		projectMgr:       project.NewManager(""),
		mentorLens:       ml,
		requirementsLens: rl,
		lensConfig:       lensCfg,
		hostEval:         hostEv,
		digestEval:       digestEv,
		writer:           out,
		logger:           logging.NewStdioMCPLogger(slog.LevelInfo),
		startTime:        time.Now(),
	}
}

// SetLogger sets the structured logger used by the MCP server.
func (s *Server) SetLogger(l *slog.Logger) {
	if l != nil {
		s.logger = l
	}
}

// SetProjectStoreOpener configures the storage opener used when switching to a non-default project vault.
func (s *Server) SetProjectStoreOpener(fn ProjectStoreOpener) {
	s.projectStoreOpener = fn
}

// SetWorker binds the message broker and background worker.
func (s *Server) SetWorker(broker queue.Broker, w *worker.CognitiveWorker) {
	s.broker = broker
	s.worker = w
}

// SetStreamDeadlines configures per-frame read and write deadlines applied by ServeStream
// whenever in/out implement SetReadDeadline/SetWriteDeadline (e.g., net.Conn). Zero leaves
// deadlines untouched so interactive stdio sessions can idle safely.
func (s *Server) SetStreamDeadlines(readTimeout, writeTimeout time.Duration) {
	s.streamReadTimeout = readTimeout
	s.streamWriteTimeout = writeTimeout
}

// SetDefaultProject records the active vault name bound to s.manager so repeated
// MCP tool calls targeting the exact same project reuse the warm lock-free vector slab
// instead of reopening SQLiteStore on every call. Preserves exact trimmed case to avoid
// aliasing distinct vault directories on case-sensitive Linux filesystems.
func (s *Server) SetDefaultProject(projectName string) {
	trimmed := strings.TrimSpace(projectName)
	s.defaultProject = trimmed
	if s.hostEval != nil && trimmed != "" {
		s.hostEval.SetDefaultProject(trimmed)
	}
	if s.digestEval != nil && trimmed != "" {
		s.digestEval.SetDefaultProject(trimmed)
	}
}

func (s *Server) effectiveProjectName(raw string) string {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed
	}
	if s.defaultProject != "" {
		return s.defaultProject
	}
	return "default"
}

// ServeSTDIO starts reading JSON-RPC 2.0 messages from in and writing responses to the configured output.
func (s *Server) ServeSTDIO(ctx context.Context, in io.Reader) error {
	return s.ServeStream(ctx, in, s.writer)
}

// ServeStream reads JSON-RPC 2.0 messages from in and writes responses to out.
func (s *Server) ServeStream(ctx context.Context, in io.Reader, out io.Writer) error {
	tr := &deadlineTrackingReader{r: in}
	scanner := bufio.NewScanner(tr)
	// Buffer size for handling large tool call payloads
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, dropStreamCR(data[:i]), nil
		}
		if atEOF && len(data) > 0 {
			// Never flush an un-terminated partial frame when Read failed (e.g., deadline exceeded).
			if tr.lastErr != nil && !errors.Is(tr.lastErr, io.EOF) {
				return len(data), nil, tr.lastErr
			}
			return len(data), dropStreamCR(data), nil
		}
		return 0, nil, nil
	})

	type readDeadlineSetter interface {
		SetReadDeadline(time.Time) error
	}
	type writeDeadlineSetter interface {
		SetWriteDeadline(time.Time) error
	}
	rds, hasRDS := in.(readDeadlineSetter)
	wds, hasWDS := out.(writeDeadlineSetter)
	refreshRead := func() {
		if hasRDS && s.streamReadTimeout > 0 {
			_ = rds.SetReadDeadline(time.Now().Add(s.streamReadTimeout))
		}
	}
	refreshWrite := func() {
		if hasWDS && s.streamWriteTimeout > 0 {
			_ = wds.SetWriteDeadline(time.Now().Add(s.streamWriteTimeout))
		}
	}

	var writeMu sync.Mutex
	for {
		refreshRead()
		if !scanner.Scan() {
			break
		}
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}

		var msg JSONRPCMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			if s.logger != nil {
				s.logger.DebugContext(ctx, "invalid json-rpc payload", slog.String("error", err.Error()))
			}
			errResp := NewErrorResponse(nil, ErrCodeParseError, "Invalid JSON-RPC 2.0 payload")
			data, _ := json.Marshal(errResp)
			writeMu.Lock()
			refreshWrite()
			_, wErr := out.Write(append(data, '\n'))
			writeMu.Unlock()
			if wErr != nil {
				return wErr
			}
			continue
		}

		resp := s.handleMessage(ctx, &msg)
		if resp != nil {
			data, err := json.Marshal(resp)
			if err != nil {
				return err
			}
			writeMu.Lock()
			refreshWrite()
			_, err = out.Write(append(data, '\n'))
			writeMu.Unlock()
			if err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

type deadlineTrackingReader struct {
	r       io.Reader
	lastErr error
}

func (tr *deadlineTrackingReader) Read(p []byte) (int, error) {
	n, err := tr.r.Read(p)
	if err != nil {
		tr.lastErr = err
	}
	return n, err
}

func dropStreamCR(data []byte) []byte {
	if len(data) > 0 && data[len(data)-1] == '\r' {
		return data[:len(data)-1]
	}
	return data
}

func (s *Server) handleMessage(ctx context.Context, msg *JSONRPCMessage) *JSONRPCMessage {
	switch msg.Method {
	case "initialize":
		return s.handleInitialize(msg)
	case "notifications/initialized":
		// Per MCP spec, notifications do not return a response
		return nil
	case "tools/list":
		return s.handleToolsList(msg)
	case "tools/call":
		return s.handleToolsCall(ctx, msg)
	case "prompts/list":
		return s.handlePromptsList(msg)
	case "prompts/get":
		return s.handlePromptsGet(ctx, msg)
	case "resources/list":
		return s.handleResourcesList(msg)
	case "resources/read":
		return s.handleResourcesRead(ctx, msg)
	case "ping":
		resp, _ := NewSuccessResponse(msg.ID, map[string]string{"status": "ok"})
		return resp
	default:
		// If ID is null or missing, it's a notification
		if len(msg.ID) == 0 {
			return nil
		}
		return NewErrorResponse(msg.ID, ErrCodeMethodNotFound, fmt.Sprintf("Method %q not supported", msg.Method))
	}
}

func (s *Server) handleInitialize(msg *JSONRPCMessage) *JSONRPCMessage {
	result := map[string]interface{}{
		"protocolVersion": "2024-11-05",
		"serverInfo": map[string]string{
			"name":    "coppermind",
			"version": version.Version,
		},
		"capabilities": map[string]interface{}{
			"tools": map[string]bool{
				"listChanged": false,
			},
			"prompts": map[string]bool{
				"listChanged": false,
			},
			"resources": map[string]bool{
				"subscribe":   false,
				"listChanged": false,
			},
		},
	}
	resp, _ := NewSuccessResponse(msg.ID, result)
	return resp
}

// ToolNames returns the canonical ordered list of registered MCP tool names from the live server registry.
func ToolNames() []string {
	defs := registeredToolDefs()
	names := make([]string, len(defs))
	for i, d := range defs {
		names[i] = d.Name
	}
	return names
}

func (s *Server) handleToolsList(msg *JSONRPCMessage) *JSONRPCMessage {
	resp, _ := NewSuccessResponse(msg.ID, map[string]interface{}{"tools": registeredToolDefs()})
	return resp
}

func (s *Server) handleToolsCall(ctx context.Context, msg *JSONRPCMessage) *JSONRPCMessage {
	var params ToolCallParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return NewErrorResponse(msg.ID, ErrCodeInvalidParams, "Invalid tool call parameters")
	}

	var result *ToolCallResult
	var err error

	switch params.Name {
	case "coppermind_remember":
		result, err = s.callRemember(ctx, params.Arguments)
	case "coppermind_recall":
		result, err = s.callRecall(ctx, params.Arguments, params.Meta)
	case "coppermind_project":
		result, err = s.callProject(ctx, params.Arguments)
	case "coppermind_scratchpad":
		result, err = s.callScratchpad(ctx, params.Arguments)
	case "coppermind_dispatch_task":
		result, err = s.callDispatchTask(ctx, params.Arguments)
	case "coppermind_status":
		result, err = s.callStatus(ctx, params.Arguments)
	case "coppermind_brief":
		result, err = s.callBrief(ctx, params.Arguments)
	case "coppermind_lens_prepare":
		result, err = s.callLensPrepare(ctx, params.Arguments, params.Meta)
	case "coppermind_lens_submit":
		result, err = s.callLensSubmit(ctx, params.Arguments, params.Meta)
	case "coppermind_consolidate_prepare":
		result, err = s.callConsolidatePrepare(ctx, params.Arguments, params.Meta)
	case "coppermind_consolidate_submit":
		result, err = s.callConsolidateSubmit(ctx, params.Arguments, params.Meta)
	case "coppermind_digest_prepare":
		result, err = s.callDigestPrepare(ctx, params.Arguments, params.Meta)
	case "coppermind_digest_submit":
		result, err = s.callDigestSubmit(ctx, params.Arguments, params.Meta)
	case "coppermind_mentor_distill":
		result, err = s.callMentorDistill(ctx, params.Arguments)
	case "coppermind_coverage_summary":
		result, err = s.callCoverageSummary(ctx, params.Arguments)
	default:
		return NewErrorResponse(msg.ID, ErrCodeMethodNotFound, fmt.Sprintf("Tool %q not found", params.Name))
	}

	if err != nil {
		result = classifyCoppermindError(params.Name, err)
	}

	resp, _ := NewSuccessResponse(msg.ID, result)
	return resp
}

// ErrProjectStoreOpenerNotConfigured is returned fail-closed when switching project vaults
// without a configured ProjectStoreOpener.
var ErrProjectStoreOpenerNotConfigured = errors.New("project store opener is not configured")

func (s *Server) getManagerForProject(projectName string) (*brain.Manager, func(), error) {
	return s.getManagerForProjectContext(context.Background(), projectName)
}

func (s *Server) getManagerForProjectContext(ctx context.Context, projectName string) (*brain.Manager, func(), error) {
	trimmed := strings.TrimSpace(projectName)
	if trimmed == "" || s.projectMgr == nil {
		return s.manager, func() {}, nil
	}
	if s.defaultProject != "" && trimmed == s.defaultProject {
		return s.manager, func() {}, nil
	}
	if s.projectStoreOpener == nil {
		return nil, nil, fmt.Errorf("%w; cannot open project vault %q", ErrProjectStoreOpenerNotConfigured, trimmed)
	}

	_, dir, err := s.projectMgr.ResolveProjectContext(ctx, projectName)
	if err != nil {
		return nil, nil, err
	}

	dbPath := filepath.Join(dir, "coppermind.db")
	store, err := s.projectStoreOpener(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open project database: %w", err)
	}
	if store == nil {
		return nil, nil, fmt.Errorf("project store opener returned nil store for vault %q", trimmed)
	}

	embedder := embedding.NewEmbedderFromEnv()
	sp := scratchpad.NewMemoryScratchpad()
	mgr := brain.NewManager(store, embedder, sp)
	if s.manager != nil {
		if pol, ok := s.manager.Policy(); ok {
			mgr.SetPolicy(pol)
		}
	}

	cleanup := func() {
		_ = mgr.Close()
	}
	return mgr, cleanup, nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}
