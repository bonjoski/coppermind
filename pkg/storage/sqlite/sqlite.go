package sqlite

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
	_ "modernc.org/sqlite"
)

// CurrentSchemaVersion is persisted in SQLite PRAGMA user_version.
const CurrentSchemaVersion = 13

const sqliteMemoryColumns = "id, session_id, category, content, vector_blob, provenance, taint_score, metadata_json, created_at, updated_at, prev_hash, hash, expires_at, derived, source_lens, parent_ids_json, severity, status, dedup_hash, authority_tier, lifecycle_status, author_identity, author_role, superseded_by_id, supersedes_id, rationale, advisory_ref, embedding_model, embedding_dim, access_count, last_accessed_at, content_sha256, scope"

type writeOpType int

const (
	opStore writeOpType = iota
	opDelete
	opSupersede
	opCustomWrite
)

type supersedeReq struct {
	node           *brain.MemoryNode
	targetID       string
	rationale      string
	advisoryRef    string
	authorIdentity string
	authorRole     string
}

type writeRequest struct {
	op           writeOpType
	node         *brain.MemoryNode
	nodeID       string
	supersedeReq *supersedeReq
	customFn     func(tx *sql.Tx) error
	errCh        chan error
}

// SQLiteStore implements brain.MemoryStore backed by pure-Go SQLite with WAL mode and a non-blocking write worker.
type SQLiteStore struct {
	db             *sql.DB
	dbPath         string
	readOnly       bool
	writeCh        chan writeRequest
	stopCh         chan struct{}
	workerWg       sync.WaitGroup
	closeOnce      sync.Once
	preWriteHookMu sync.RWMutex
	preWriteHook   func(ctx context.Context, node *brain.MemoryNode) error
	vecCache       *vectorCache
	epochKeyMu     sync.Mutex
	epochPriv      *mldsa.PrivateKey
}

// SetPreWriteHook registers an in-process integrity verification hook invoked before any
// MemoryNode is enqueued into the SQLite WAL single-writer ring channel (zero WAL lock contention).
func (s *SQLiteStore) SetPreWriteHook(fn func(ctx context.Context, node *brain.MemoryNode) error) {
	s.preWriteHookMu.Lock()
	defer s.preWriteHookMu.Unlock()
	s.preWriteHook = fn
}

func (s *SQLiteStore) runPreWriteHook(ctx context.Context, node *brain.MemoryNode) error {
	s.preWriteHookMu.RLock()
	fn := s.preWriteHook
	s.preWriteHookMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx, node)
}

// NewSQLiteStore opens or initializes a SQLite database at dbPath.
func NewSQLiteStore(dbPath string) (*SQLiteStore, error) {
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}

	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(1 * time.Hour)

	if err := initSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}
	if dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		_ = os.Chmod(dbPath, 0600)
	}

	store := &SQLiteStore{
		db:       db,
		dbPath:   dbPath,
		writeCh:  make(chan writeRequest, 512),
		stopCh:   make(chan struct{}),
		vecCache: newVectorCache(),
	}

	store.workerWg.Add(1)
	go store.writeWorker()

	return store, nil
}

// NewReadOnlySQLiteStoreFromURI opens an existing SQLite vault strictly via a read-only URI
// (without initializing schema, modifying permissions, or starting a write worker).
func NewReadOnlySQLiteStoreFromURI(roDSN string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", roDSN)
	if err != nil {
		return nil, fmt.Errorf("failed to open read-only sqlite database: %w", err)
	}
	db.SetMaxOpenConns(2)
	return &SQLiteStore{
		db:       db,
		dbPath:   roDSN,
		readOnly: true,
		vecCache: newVectorCache(),
	}, nil
}

func isMissingTableErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "no such table:")
}

func initSchema(db *sql.DB) error {
	// Guarantee WAL concurrency mode immediately on clean vault initialization.
	_, _ = db.Exec("PRAGMA journal_mode=WAL;")
	_, _ = db.Exec("PRAGMA synchronous=NORMAL;")
	_, _ = db.Exec("PRAGMA busy_timeout=5000;")

	schema := `
	CREATE TABLE IF NOT EXISTS memory_nodes (
		id TEXT PRIMARY KEY,
		session_id TEXT NOT NULL,
		category TEXT NOT NULL,
		content TEXT NOT NULL,
		vector_blob BLOB,
		provenance TEXT NOT NULL,
		taint_score REAL NOT NULL DEFAULT 0.0,
		metadata_json TEXT,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		prev_hash TEXT NOT NULL DEFAULT '',
		hash TEXT NOT NULL DEFAULT '',
		expires_at INTEGER DEFAULT NULL,
		derived INTEGER NOT NULL DEFAULT 0,
		source_lens TEXT NOT NULL DEFAULT '',
		parent_ids_json TEXT NOT NULL DEFAULT '[]',
		severity TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		dedup_hash TEXT NOT NULL DEFAULT '',
		authority_tier TEXT NOT NULL DEFAULT 'TIER_3_EPISODIC',
		lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE',
		author_identity TEXT NOT NULL DEFAULT '',
		author_role TEXT NOT NULL DEFAULT '',
		superseded_by_id TEXT NOT NULL DEFAULT '',
		supersedes_id TEXT NOT NULL DEFAULT '',
		rationale TEXT NOT NULL DEFAULT '',
		advisory_ref TEXT NOT NULL DEFAULT '',
		embedding_model TEXT NOT NULL DEFAULT 'local-hash-128',
		embedding_dim INTEGER NOT NULL DEFAULT 128,
		access_count INTEGER NOT NULL DEFAULT 0,
		last_accessed_at INTEGER NOT NULL DEFAULT 0,
		content_sha256 TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_memory_session ON memory_nodes(session_id);
	CREATE INDEX IF NOT EXISTS idx_memory_category ON memory_nodes(category);
	CREATE INDEX IF NOT EXISTS idx_memory_created_at ON memory_nodes(created_at);

	CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
		id UNINDEXED,
		session_id,
		category,
		content,
		tokenize = 'porter unicode61'
	);

	CREATE TABLE IF NOT EXISTS memory_supersessions (
		id TEXT PRIMARY KEY,
		superseding_id TEXT NOT NULL,
		superseded_id TEXT NOT NULL,
		rationale TEXT NOT NULL,
		advisory_ref TEXT NOT NULL DEFAULT '',
		author_identity TEXT NOT NULL DEFAULT '',
		author_role TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_supersessions_superseded ON memory_supersessions(superseded_id);
	CREATE INDEX IF NOT EXISTS idx_supersessions_superseding ON memory_supersessions(superseding_id);

	CREATE TABLE IF NOT EXISTS mentor_capsules (
		name TEXT PRIMARY KEY,
		version TEXT NOT NULL,
		schema_version TEXT NOT NULL,
		author TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		imported_at INTEGER NOT NULL,
		authority_tier TEXT NOT NULL DEFAULT 'TIER_2_MENTOR_CAPSULE',
		provenance TEXT NOT NULL,
		merkle_root TEXT NOT NULL,
		signature TEXT NOT NULL DEFAULT '',
		public_key TEXT NOT NULL DEFAULT '',
		card_count INTEGER NOT NULL DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS mentor_cards (
		id TEXT PRIMARY KEY,
		capsule_name TEXT NOT NULL,
		capsule_version TEXT NOT NULL,
		capsule_merkle_prefix TEXT NOT NULL,
		domain TEXT NOT NULL,
		triggers_json TEXT NOT NULL,
		title TEXT NOT NULL,
		deterministic_analogy TEXT NOT NULL DEFAULT '',
		secure_default TEXT NOT NULL,
		why_one_liner TEXT NOT NULL,
		code_snippet TEXT NOT NULL DEFAULT '',
		kata_ref TEXT NOT NULL DEFAULT '',
		cwe_or_owasp TEXT NOT NULL DEFAULT '',
		authority_tier TEXT NOT NULL DEFAULT 'TIER_2_MENTOR_CAPSULE',
		provenance TEXT NOT NULL,
		vector_blob BLOB,
		FOREIGN KEY (capsule_name) REFERENCES mentor_capsules(name) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_mentor_cards_capsule ON mentor_cards(capsule_name);
	CREATE INDEX IF NOT EXISTS idx_mentor_cards_domain ON mentor_cards(domain);

	CREATE TABLE IF NOT EXISTS requirements_criteria (
		id TEXT PRIMARY KEY,
		capsule_name TEXT NOT NULL,
		capsule_version TEXT NOT NULL,
		capsule_merkle_prefix TEXT NOT NULL,
		triggers_json TEXT NOT NULL,
		keywords_json TEXT NOT NULL,
		plain_title TEXT NOT NULL,
		given_clause TEXT NOT NULL,
		when_clause TEXT NOT NULL,
		then_clause TEXT NOT NULL,
		why_one_liner TEXT NOT NULL,
		verify_cmd TEXT NOT NULL,
		kata_ref TEXT NOT NULL DEFAULT '',
		authority_tier TEXT NOT NULL DEFAULT 'TIER_2_MENTOR_CAPSULE',
		provenance TEXT NOT NULL,
		vector_blob BLOB,
		FOREIGN KEY (capsule_name) REFERENCES mentor_capsules(name) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_requirements_criteria_capsule ON requirements_criteria(capsule_name);

	CREATE TABLE IF NOT EXISTS memory_edges (
		id TEXT PRIMARY KEY,
		source_id TEXT NOT NULL,
		target_id TEXT NOT NULL DEFAULT '',
		target_entity TEXT NOT NULL DEFAULT '',
		relation TEXT NOT NULL,
		weight REAL NOT NULL DEFAULT 1.0,
		derived INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		FOREIGN KEY (source_id) REFERENCES memory_nodes(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_edges_source ON memory_edges(source_id);
	CREATE INDEX IF NOT EXISTS idx_edges_target_id ON memory_edges(target_id);
	CREATE INDEX IF NOT EXISTS idx_edges_entity_rel ON memory_edges(target_entity, relation);

	CREATE TABLE IF NOT EXISTS indexed_files (
		repo_root TEXT NOT NULL,
		rel_path TEXT NOT NULL,
		content_sha256 TEXT NOT NULL,
		chunk_ids_json TEXT NOT NULL DEFAULT '[]',
		indexed_at INTEGER NOT NULL,
		PRIMARY KEY (repo_root, rel_path)
	);
	CREATE INDEX IF NOT EXISTS idx_indexed_files_repo ON indexed_files(repo_root);

	CREATE TABLE IF NOT EXISTS pending_lens_tickets (
		id TEXT PRIMARY KEY,
		lens_name TEXT NOT NULL,
		commit_sha TEXT NOT NULL DEFAULT '',
		memory_id TEXT NOT NULL,
		repo_name TEXT NOT NULL DEFAULT '',
		branch_name TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL,
		scope TEXT NOT NULL DEFAULT '',
		matched_sinks_json TEXT NOT NULL DEFAULT '[]',
		status TEXT NOT NULL DEFAULT 'pending',
		created_at INTEGER NOT NULL,
		resolved_at INTEGER DEFAULT NULL
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_lens_dedup
		ON pending_lens_tickets(lens_name, memory_id) WHERE status = 'pending';
	CREATE INDEX IF NOT EXISTS idx_pending_lens_status ON pending_lens_tickets(status, created_at);

	CREATE TABLE IF NOT EXISTS vault_metadata (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS merkle_epochs (
		session_id TEXT PRIMARY KEY,
		epoch INTEGER NOT NULL,
		prev_v2_head_hash TEXT NOT NULL DEFAULT '',
		prev_v2_head_node_id TEXT NOT NULL DEFAULT '',
		prev_v2_head_created_at INTEGER NOT NULL DEFAULT 0,
		anchor_hash TEXT NOT NULL,
		signature TEXT NOT NULL DEFAULT '',
		public_key TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);

	CREATE TABLE IF NOT EXISTS coverage_snapshots (
		id TEXT PRIMARY KEY,
		scope TEXT NOT NULL DEFAULT '',
		repo_root_sha256 TEXT NOT NULL,
		commit_sha TEXT NOT NULL DEFAULT '',
		base_ref TEXT NOT NULL DEFAULT '',
		format TEXT NOT NULL,
		is_baseline INTEGER NOT NULL DEFAULT 0,
		total_lines_hit INTEGER NOT NULL DEFAULT 0,
		total_lines_total INTEGER NOT NULL DEFAULT 0,
		total_line_pct REAL NOT NULL DEFAULT 0,
		diff_lines_total INTEGER NOT NULL DEFAULT 0,
		diff_lines_covered INTEGER NOT NULL DEFAULT 0,
		diff_line_pct REAL DEFAULT NULL,
		content_sha256 TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_coverage_snapshots_dedup
		ON coverage_snapshots(scope, repo_root_sha256, commit_sha, format);
	CREATE UNIQUE INDEX IF NOT EXISTS idx_coverage_snapshots_single_baseline
		ON coverage_snapshots(scope, repo_root_sha256) WHERE is_baseline = 1;
	CREATE INDEX IF NOT EXISTS idx_coverage_snapshots_scope_created
		ON coverage_snapshots(scope, created_at DESC);

	CREATE TABLE IF NOT EXISTS coverage_file_metrics (
		snapshot_id TEXT NOT NULL,
		rel_path TEXT NOT NULL,
		lines_hit INTEGER NOT NULL DEFAULT 0,
		lines_total INTEGER NOT NULL DEFAULT 0,
		uncovered_json TEXT NOT NULL DEFAULT '[]',
		PRIMARY KEY (snapshot_id, rel_path),
		FOREIGN KEY (snapshot_id) REFERENCES coverage_snapshots(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_coverage_file_metrics_snapshot_path
		ON coverage_file_metrics(snapshot_id, rel_path);

	CREATE TABLE IF NOT EXISTS finding_test_proofs (
		observation_id TEXT PRIMARY KEY,
		scope TEXT NOT NULL DEFAULT '',
		repo_root_sha256 TEXT NOT NULL DEFAULT '',
		test_ref TEXT NOT NULL DEFAULT '',
		waiver_reason TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'missing',
		reason TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_finding_test_proofs_scope_status
		ON finding_test_proofs(scope, status, updated_at DESC);
	`
	if _, err := db.Exec(schema); err != nil {
		return err
	}

	// Migrations for existing databases
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN hash TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN expires_at INTEGER DEFAULT NULL")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN derived INTEGER NOT NULL DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN source_lens TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN parent_ids_json TEXT NOT NULL DEFAULT '[]'")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN severity TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN status TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN dedup_hash TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN authority_tier TEXT NOT NULL DEFAULT 'TIER_3_EPISODIC'")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE'")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN author_identity TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN author_role TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN superseded_by_id TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN supersedes_id TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN rationale TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN advisory_ref TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN embedding_model TEXT NOT NULL DEFAULT 'local-hash-128'")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN embedding_dim INTEGER NOT NULL DEFAULT 128")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN last_accessed_at INTEGER NOT NULL DEFAULT 0")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN content_sha256 TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("ALTER TABLE memory_nodes ADD COLUMN scope TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_scope ON memory_nodes(scope)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_expires_at ON memory_nodes(expires_at)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_derived ON memory_nodes(derived)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_source_lens ON memory_nodes(source_lens)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_dedup_hash ON memory_nodes(dedup_hash)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_severity_status ON memory_nodes(severity, status)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_authority_tier ON memory_nodes(authority_tier)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_lifecycle_status ON memory_nodes(lifecycle_status)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_content_sha256 ON memory_nodes(content_sha256)")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_memory_embedding_model ON memory_nodes(embedding_model)")
	_, _ = db.Exec("ALTER TABLE pending_lens_tickets ADD COLUMN scope TEXT NOT NULL DEFAULT ''")
	_, _ = db.Exec("CREATE INDEX IF NOT EXISTS idx_pending_lens_scope ON pending_lens_tickets(scope)")

	var userVer int
	_ = db.QueryRow("PRAGMA user_version").Scan(&userVer)
	if userVer < CurrentSchemaVersion {
		_, _ = db.Exec(fmt.Sprintf("PRAGMA user_version = %d", CurrentSchemaVersion))
	}

	// Backfill FTS5 index if empty
	var ftsCount int
	_ = db.QueryRow("SELECT COUNT(*) FROM memory_fts").Scan(&ftsCount)
	if ftsCount == 0 {
		_, _ = db.Exec("INSERT OR IGNORE INTO memory_fts(id, session_id, category, content) SELECT id, session_id, category, content FROM memory_nodes")
	}

	// Backfill authority_tier from CategoryToDefaultTier for existing rows with default tier
	archCategories := []string{"architecture", "convention", "tech_stack", "api_schema", "decision", "accepted-rfc", "ecosystem-architecture", "rfc", "adr", "learning", "architectural-learning", "lesson", "learnings"}
	for _, cat := range archCategories {
		_, _ = db.Exec("UPDATE memory_nodes SET authority_tier = 'TIER_1_ARCHITECTURE' WHERE category = ? AND authority_tier = 'TIER_3_EPISODIC'", cat)
	}
	sovereignCategories := []string{"security_policy", "sandbox_rule", "crypto_root", "sovereign_invariant"}
	for _, cat := range sovereignCategories {
		_, _ = db.Exec("UPDATE memory_nodes SET authority_tier = 'TIER_0_SOVEREIGN' WHERE category = ? AND authority_tier = 'TIER_3_EPISODIC'", cat)
	}
	productCategories := []string{"product", "user_story", "acceptance_criteria", "spec", "business_logic"}
	for _, cat := range productCategories {
		_, _ = db.Exec("UPDATE memory_nodes SET authority_tier = 'TIER_2_PRODUCT' WHERE category = ? AND authority_tier = 'TIER_3_EPISODIC'", cat)
	}

	return nil
}

func computeNodeHash(prevHash, id, sessionID, category, content string, createdAtNano int64) string {
	// cbom:ignore-non-crypto reason="read-only legacy Merkle v1 SHA-256 verification before MERKLE_EPOCH_V3"
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte(":"))
	h.Write([]byte(id))
	h.Write([]byte(":"))
	h.Write([]byte(sessionID))
	h.Write([]byte(":"))
	h.Write([]byte(category))
	h.Write([]byte(":"))
	h.Write([]byte(content))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatInt(createdAtNano, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

// computeNodeHashScoped preserves exact v1 Merkle hashes for legacy/global nodes (scope == "")
// and binds canonical scope into domain-separated v2 hashes for read-only verification of
// pre-MERKLE_EPOCH_V3 historical records.
func computeNodeHashScoped(prevHash, id, sessionID, nodeScope, category, content string, createdAtNano int64) string {
	if nodeScope == "" {
		return computeNodeHash(prevHash, id, sessionID, category, content, createdAtNano)
	}
	// cbom:ignore-non-crypto reason="read-only legacy Merkle v2 SHA-256 verification before MERKLE_EPOCH_V3"
	h := sha256.New()
	h.Write([]byte("cm-v2:"))
	h.Write([]byte(prevHash))
	h.Write([]byte(":"))
	h.Write([]byte(id))
	h.Write([]byte(":"))
	h.Write([]byte(sessionID))
	h.Write([]byte(":"))
	h.Write([]byte(nodeScope))
	h.Write([]byte(":"))
	h.Write([]byte(category))
	h.Write([]byte(":"))
	h.Write([]byte(content))
	h.Write([]byte(":"))
	h.Write([]byte(strconv.FormatInt(createdAtNano, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *SQLiteStore) writeWorker() {
	defer s.workerWg.Done()
	for {
		select {
		case req := <-s.writeCh:
			var err error
			switch req.op {
			case opStore:
				err = s.execStore(req.node)
			case opDelete:
				err = s.execDelete(req.nodeID)
			case opSupersede:
				err = s.execSupersede(req.supersedeReq)
			case opCustomWrite:
				err = s.execCustomWrite(req.customFn)
			}
			req.errCh <- err
		case <-s.stopCh:
			for len(s.writeCh) > 0 {
				req := <-s.writeCh
				var err error
				switch req.op {
				case opStore:
					err = s.execStore(req.node)
				case opDelete:
					err = s.execDelete(req.nodeID)
				case opSupersede:
					err = s.execSupersede(req.supersedeReq)
				case opCustomWrite:
					err = s.execCustomWrite(req.customFn)
				}
				req.errCh <- err
			}
			return
		}
	}
}

func (s *SQLiteStore) execCustomWrite(fn func(tx *sql.Tx) error) error {
	if fn == nil {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.vecCache.invalidate()
	return nil
}

// DB returns the underlying WAL-enabled *sql.DB for lock-free concurrent reads.
func (s *SQLiteStore) DB() *sql.DB {
	return s.db
}

// RunWriteTx executes fn inside a transaction serialized through the single-writer ring channel.
func (s *SQLiteStore) RunWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s.readOnly {
		return fmt.Errorf("sqlite store is read-only")
	}
	errCh := make(chan error, 1)
	req := writeRequest{
		op:       opCustomWrite,
		customFn: fn,
		errCh:    errCh,
	}

	select {
	case s.writeCh <- req:
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopCh:
		return fmt.Errorf("store is closed")
	}
}

func (s *SQLiteStore) storeNodeTx(tx *sql.Tx, node *brain.MemoryNode) error {
	vecBlob := encodeVector(node.Vector)
	metaJSON, _ := json.Marshal(node.Metadata)

	// Ensure Merkle v3 (SHA-512) hash chaining with strictly monotonic created_at per session
	// and non-destructive MERKLE_EPOCH_V3 anchor creation when transitioning from v1/v2 chains.
	if node.Hash == "" {
		var prevID, prevHash string
		var lastCreatedNano int64
		row := tx.QueryRow("SELECT id, hash, created_at FROM memory_nodes WHERE session_id = ? AND hash != '' ORDER BY created_at DESC, rowid DESC LIMIT 1", node.SessionID)
		if err := row.Scan(&prevID, &prevHash, &lastCreatedNano); err == nil {
			if node.CreatedAt.UnixNano() <= lastCreatedNano {
				node.CreatedAt = time.Unix(0, lastCreatedNano+1)
			}
		}

		anchor, err := queryMerkleEpochTx(tx, node.SessionID)
		if err != nil {
			return fmt.Errorf("query merkle epoch: %w", err)
		}
		if anchor == nil {
			if len(prevHash) == 128 {
				return fmt.Errorf("merkle epoch anomaly: session %q has v3 records without MERKLE_EPOCH_V3 anchor", node.SessionID)
			}
			anchor, err = s.createMerkleEpochV3AnchorTx(tx, node.SessionID, prevID, prevHash, lastCreatedNano)
			if err != nil {
				return err
			}
			prevHash = anchor.AnchorHash
		} else {
			switch {
			case prevHash == "" && anchor.PrevV2HeadNodeID == "":
				prevHash = anchor.AnchorHash
			case anchor.PrevV2HeadNodeID != "" && prevID == anchor.PrevV2HeadNodeID && prevHash == anchor.PrevV2HeadHash:
				prevHash = anchor.AnchorHash
			case len(prevHash) == 128:
				// Normal continuation in epoch v3
			case isMutableIndexSession(node.SessionID):
				// Mutable index:/vault: sessions legitimately prune/replace chunks during re-indexing;
				// re-anchor cleanly at the current state so writes never brick after pruning.
				anchor, err = s.createMerkleEpochV3AnchorTx(tx, node.SessionID, prevID, prevHash, lastCreatedNano)
				if err != nil {
					return err
				}
				prevHash = anchor.AnchorHash
			default:
				return fmt.Errorf("merkle epoch integrity failure: unexpected prev_hash state for session %q at epoch %d", node.SessionID, anchor.Epoch)
			}
		}

		node.PrevHash = prevHash
		node.Hash = computeNodeHashV3(node.PrevHash, node.ID, node.SessionID, node.Scope, node.Category, node.Content, node.CreatedAt.UnixNano())
	}

	var expiresAtVal *int64
	if node.ExpiresAt != nil {
		exp := node.ExpiresAt.UnixNano()
		expiresAtVal = &exp
	}

	derivedInt := 0
	if node.Derived {
		derivedInt = 1
	}
	parentsJSON, _ := json.Marshal(node.ParentIDs)
	if node.ParentIDs == nil {
		parentsJSON = []byte("[]")
	}

	authorityTier := node.AuthorityTier
	if authorityTier == "" {
		authorityTier = authz.TierToString(authz.CategoryToDefaultTier(node.Category))
	}
	lifecycleStatus := node.LifecycleStatus
	if lifecycleStatus == "" {
		lifecycleStatus = string(authz.StatusActive)
	}
	node.AuthorityTier = authorityTier
	node.LifecycleStatus = lifecycleStatus

	embModel := node.EmbeddingModel
	if embModel == "" {
		embModel = fmt.Sprintf("local-hash-%d", len(node.Vector))
		if len(node.Vector) == 0 {
			embModel = "local-hash-128"
		}
	}
	embDim := node.EmbeddingDim
	if embDim == 0 {
		embDim = len(node.Vector)
	}
	contentSHA := node.ContentSHA256
	if contentSHA == "" {
		sum := sha512.Sum512([]byte(node.Content))
		contentSHA = hex.EncodeToString(sum[:])
	}
	var lastAccessedNano int64
	if !node.LastAccessedAt.IsZero() {
		lastAccessedNano = node.LastAccessedAt.UnixNano()
	}
	node.EmbeddingModel = embModel
	node.EmbeddingDim = embDim
	node.ContentSHA256 = contentSHA

	query := `
	INSERT INTO memory_nodes (
		id, session_id, category, content, vector_blob, provenance, taint_score, metadata_json, created_at, updated_at, prev_hash, hash, expires_at,
		derived, source_lens, parent_ids_json, severity, status, dedup_hash,
		authority_tier, lifecycle_status, author_identity, author_role, superseded_by_id, supersedes_id, rationale, advisory_ref,
		embedding_model, embedding_dim, access_count, last_accessed_at, content_sha256, scope
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		category=excluded.category,
		content=excluded.content,
		vector_blob=excluded.vector_blob,
		provenance=excluded.provenance,
		taint_score=excluded.taint_score,
		metadata_json=excluded.metadata_json,
		updated_at=excluded.updated_at,
		prev_hash=excluded.prev_hash,
		hash=excluded.hash,
		expires_at=excluded.expires_at,
		derived=excluded.derived,
		source_lens=excluded.source_lens,
		parent_ids_json=excluded.parent_ids_json,
		severity=excluded.severity,
		status=excluded.status,
		dedup_hash=excluded.dedup_hash,
		authority_tier=excluded.authority_tier,
		lifecycle_status=excluded.lifecycle_status,
		author_identity=excluded.author_identity,
		author_role=excluded.author_role,
		superseded_by_id=excluded.superseded_by_id,
		supersedes_id=excluded.supersedes_id,
		rationale=excluded.rationale,
		advisory_ref=excluded.advisory_ref,
		embedding_model=excluded.embedding_model,
		embedding_dim=excluded.embedding_dim,
		content_sha256=excluded.content_sha256,
		scope=excluded.scope;
	`
	_, err := tx.Exec(query,
		node.ID,
		node.SessionID,
		node.Category,
		node.Content,
		vecBlob,
		string(node.Provenance),
		node.TaintScore,
		string(metaJSON),
		node.CreatedAt.UnixNano(),
		node.UpdatedAt.UnixNano(),
		node.PrevHash,
		node.Hash,
		expiresAtVal,
		derivedInt,
		node.SourceLens,
		string(parentsJSON),
		node.Severity,
		node.Status,
		node.DedupHash,
		authorityTier,
		lifecycleStatus,
		node.AuthorIdentity,
		node.AuthorRole,
		node.SupersededByID,
		node.SupersedesID,
		node.Rationale,
		node.AdvisoryRef,
		embModel,
		embDim,
		node.AccessCount,
		lastAccessedNano,
		contentSHA,
		node.Scope,
	)
	if err != nil {
		return err
	}

	// Synchronize FTS5 virtual table
	_, _ = tx.Exec("DELETE FROM memory_fts WHERE id = ?", node.ID)
	if _, err = tx.Exec("INSERT INTO memory_fts(id, session_id, category, content) VALUES (?, ?, ?, ?)",
		node.ID, node.SessionID, node.Category, node.Content); err != nil {
		return err
	}

	// Synchronize deterministic knowledge graph entity edges atomically
	return insertEdgesTx(tx, node)
}

func (s *SQLiteStore) execStore(node *brain.MemoryNode) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	if err := s.storeNodeTx(tx, node); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.vecCache.upsert(node)
	return nil
}

func (s *SQLiteStore) execSupersede(req *supersedeReq) error {
	if req.targetID == "" {
		return fmt.Errorf("target node ID cannot be empty")
	}
	if req.rationale == "" {
		return authz.ErrMissingRationale
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	var targetTier, targetStatus string
	var targetSupBy, targetScope sql.NullString
	row := tx.QueryRow("SELECT authority_tier, lifecycle_status, superseded_by_id, scope FROM memory_nodes WHERE id = ?", req.targetID)
	if err := row.Scan(&targetTier, &targetStatus, &targetSupBy, &targetScope); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("target memory node %q not found: %w", req.targetID, err)
		}
		return fmt.Errorf("failed to query target memory node: %w", err)
	}
	if strings.EqualFold(targetStatus, string(authz.StatusSuperseded)) {
		return fmt.Errorf("target memory node %q is already superseded by %q: %w", req.targetID, targetSupBy.String, authz.ErrInvalidSupersession)
	}
	if targetScope.String != req.node.Scope {
		return fmt.Errorf("%w: cannot supersede memory %q in scope %q from scope %q", scope.ErrCrossScopeSupersession, req.targetID, targetScope.String, req.node.Scope)
	}

	targetTierParsed := authz.ParseAuthorityTier(targetTier)
	nodeTier := req.node.AuthorityTier
	if nodeTier == "" {
		nodeTier = authz.TierToString(authz.CategoryToDefaultTier(req.node.Category))
	}
	nodeTierParsed := authz.ParseAuthorityTier(nodeTier)
	if nodeTierParsed < targetTierParsed {
		return authz.ErrInvalidSupersession
	}

	nowNano := time.Now().UnixNano()
	_, err = tx.Exec(`
		UPDATE memory_nodes
		SET lifecycle_status = ?, superseded_by_id = ?, updated_at = ?
		WHERE id = ?
	`, string(authz.StatusSuperseded), req.node.ID, nowNano, req.targetID)
	if err != nil {
		return fmt.Errorf("failed to update target memory node: %w", err)
	}

	req.node.SupersedesID = req.targetID
	req.node.Rationale = req.rationale
	req.node.AdvisoryRef = req.advisoryRef
	req.node.AuthorIdentity = req.authorIdentity
	req.node.AuthorRole = req.authorRole
	req.node.LifecycleStatus = string(authz.StatusActive)
	if req.node.AuthorityTier == "" {
		req.node.AuthorityTier = targetTier
	}

	if err := s.storeNodeTx(tx, req.node); err != nil {
		return fmt.Errorf("failed to store superseding memory node: %w", err)
	}

	supersessionID := fmt.Sprintf("sup-%s-%s", req.node.ID, req.targetID)
	if len(supersessionID) > 64 {
		supersessionID = supersessionID[:64]
	}
	_, err = tx.Exec(`
		INSERT INTO memory_supersessions (
			id, superseding_id, superseded_id, rationale, advisory_ref, author_identity, author_role, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO NOTHING
	`, supersessionID, req.node.ID, req.targetID, req.rationale, req.advisoryRef, req.authorIdentity, req.authorRole, nowNano)
	if err != nil {
		return fmt.Errorf("failed to record memory supersession audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	s.vecCache.invalidate()
	return nil
}

func scanNode(scanner interface {
	Scan(dest ...interface{}) error
}) (*brain.MemoryNode, error) {
	var (
		id, sessionID, category, content, provStr, metaJSON, prevHash, hash string
		vecBlob                                                             []byte
		taintScore                                                          float64
		createdAtNano, updatedAtNano                                        int64
		expiresAtNano                                                       sql.NullInt64
		derivedInt                                                          int
		sourceLens, parentIDsJSON, severity, status, dedupHash              string
		authorityTier, lifecycleStatus                                      sql.NullString
		authorIdentity, authorRole                                          sql.NullString
		supersededByID, supersedesID                                        sql.NullString
		rationale, advisoryRef                                              sql.NullString
		embeddingModel, contentSHA256, nodeScope                            sql.NullString
		embeddingDim, accessCount                                           sql.NullInt64
		lastAccessedNano                                                    sql.NullInt64
	)

	err := scanner.Scan(
		&id, &sessionID, &category, &content, &vecBlob, &provStr, &taintScore, &metaJSON,
		&createdAtNano, &updatedAtNano, &prevHash, &hash, &expiresAtNano,
		&derivedInt, &sourceLens, &parentIDsJSON, &severity, &status, &dedupHash,
		&authorityTier, &lifecycleStatus, &authorIdentity, &authorRole,
		&supersededByID, &supersedesID, &rationale, &advisoryRef,
		&embeddingModel, &embeddingDim, &accessCount, &lastAccessedNano, &contentSHA256, &nodeScope,
	)
	if err != nil {
		return nil, err
	}

	var metadata map[string]string
	if len(metaJSON) > 0 {
		_ = json.Unmarshal([]byte(metaJSON), &metadata)
	}

	var parentIDs []string
	if len(parentIDsJSON) > 0 {
		_ = json.Unmarshal([]byte(parentIDsJSON), &parentIDs)
	}

	var expiresAt *time.Time
	if expiresAtNano.Valid {
		exp := time.Unix(0, expiresAtNano.Int64)
		expiresAt = &exp
	}

	var lastAccessed time.Time
	if lastAccessedNano.Valid && lastAccessedNano.Int64 > 0 {
		lastAccessed = time.Unix(0, lastAccessedNano.Int64)
	}

	tierVal := authorityTier.String
	if tierVal == "" {
		tierVal = authz.TierToString(authz.CategoryToDefaultTier(category))
	}
	statusVal := lifecycleStatus.String
	if statusVal == "" {
		statusVal = string(authz.StatusActive)
	}

	vec := decodeVector(vecBlob)
	embDimVal := int(embeddingDim.Int64)
	if embDimVal == 0 {
		embDimVal = len(vec)
	}
	embModelVal := embeddingModel.String
	if embModelVal == "" {
		embModelVal = fmt.Sprintf("local-hash-%d", embDimVal)
	}

	return &brain.MemoryNode{
		ID:              id,
		SessionID:       sessionID,
		Category:        category,
		Content:         content,
		Vector:          vec,
		Provenance:      brain.ProvenanceTier(provStr),
		TaintScore:      taintScore,
		Metadata:        metadata,
		PrevHash:        prevHash,
		Hash:            hash,
		CreatedAt:       time.Unix(0, createdAtNano),
		UpdatedAt:       time.Unix(0, updatedAtNano),
		ExpiresAt:       expiresAt,
		Derived:         derivedInt == 1,
		SourceLens:      sourceLens,
		ParentIDs:       parentIDs,
		Severity:        severity,
		Status:          status,
		DedupHash:       dedupHash,
		AuthorityTier:   tierVal,
		LifecycleStatus: statusVal,
		AuthorIdentity:  authorIdentity.String,
		AuthorRole:      authorRole.String,
		SupersededByID:  supersededByID.String,
		SupersedesID:    supersedesID.String,
		Rationale:       rationale.String,
		AdvisoryRef:     advisoryRef.String,
		EmbeddingModel:  embModelVal,
		EmbeddingDim:    embDimVal,
		AccessCount:     int(accessCount.Int64),
		LastAccessedAt:  lastAccessed,
		ContentSHA256:   contentSHA256.String,
		Scope:           nodeScope.String,
	}, nil
}

func (s *SQLiteStore) execDelete(nodeID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var sessionID string
	_ = tx.QueryRow("SELECT session_id FROM memory_nodes WHERE id = ?", nodeID).Scan(&sessionID)
	_, _ = tx.Exec("DELETE FROM memory_edges WHERE source_id = ? OR target_id = ?", nodeID, nodeID)
	_, _ = tx.Exec("DELETE FROM memory_fts WHERE id = ?", nodeID)
	if _, err := tx.Exec("DELETE FROM memory_nodes WHERE id = ?", nodeID); err != nil {
		return err
	}
	s.reconcileAnchorAfterDeleteTx(tx, sessionID, nodeID)
	if err := tx.Commit(); err != nil {
		return err
	}
	s.vecCache.delete(nodeID)
	return nil
}

// Store queues a node for serialized write without blocking readers.
// Runs any registered pre-write integrity hook (e.g. embedded memguard MemoryValidator)
// BEFORE acquiring the single-writer WAL ring channel to eliminate lock contention under N=8 concurrency.
func (s *SQLiteStore) Store(ctx context.Context, node *brain.MemoryNode) error {
	if s.readOnly {
		return fmt.Errorf("sqlite store is read-only")
	}
	if node == nil {
		return fmt.Errorf("node cannot be nil")
	}
	if node.ID == "" {
		return fmt.Errorf("node ID cannot be empty")
	}
	if err := s.runPreWriteHook(ctx, node); err != nil {
		return err
	}
	if node.CreatedAt.IsZero() {
		node.CreatedAt = time.Now()
	}
	if node.UpdatedAt.IsZero() {
		node.UpdatedAt = time.Now()
	}

	errCh := make(chan error, 1)
	req := writeRequest{
		op:    opStore,
		node:  node,
		errCh: errCh,
	}

	select {
	case s.writeCh <- req:
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopCh:
		return fmt.Errorf("store is closed")
	}
}

// Delete removes a node by ID.
func (s *SQLiteStore) Delete(ctx context.Context, id string) error {
	if s.readOnly {
		return fmt.Errorf("sqlite store is read-only")
	}
	errCh := make(chan error, 1)
	req := writeRequest{
		op:     opDelete,
		nodeID: id,
		errCh:  errCh,
	}

	select {
	case s.writeCh <- req:
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopCh:
		return fmt.Errorf("store is closed")
	}
}

// SupersessionRecord models an immutable audit entry when a memory node is superseded.
type SupersessionRecord struct {
	ID             string    `json:"id"`
	SupersedingID  string    `json:"superseding_id"`
	SupersededID   string    `json:"superseded_id"`
	Rationale      string    `json:"rationale"`
	AdvisoryRef    string    `json:"advisory_ref"`
	AuthorIdentity string    `json:"author_identity"`
	AuthorRole     string    `json:"author_role"`
	CreatedAt      time.Time `json:"created_at"`
}

// Supersede atomically persists a new memory node that supersedes an existing node in SQLite.
func (s *SQLiteStore) Supersede(
	ctx context.Context,
	supersedingNode *brain.MemoryNode,
	targetID string,
	rationale, advisoryRef string,
	authorIdentity, authorRole string,
) error {
	if s.readOnly {
		return fmt.Errorf("sqlite store is read-only")
	}
	if supersedingNode == nil {
		return fmt.Errorf("superseding node cannot be nil")
	}
	if supersedingNode.ID == "" {
		return fmt.Errorf("node ID cannot be empty")
	}
	if err := s.runPreWriteHook(ctx, supersedingNode); err != nil {
		return err
	}
	if supersedingNode.CreatedAt.IsZero() {
		supersedingNode.CreatedAt = time.Now()
	}
	if supersedingNode.UpdatedAt.IsZero() {
		supersedingNode.UpdatedAt = time.Now()
	}

	errCh := make(chan error, 1)
	req := writeRequest{
		op: opSupersede,
		supersedeReq: &supersedeReq{
			node:           supersedingNode,
			targetID:       targetID,
			rationale:      rationale,
			advisoryRef:    advisoryRef,
			authorIdentity: authorIdentity,
			authorRole:     authorRole,
		},
		errCh: errCh,
	}

	select {
	case s.writeCh <- req:
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopCh:
		return fmt.Errorf("store is closed")
	}
}

// GetAncestors traverses the supersession DAG backwards from startID.
func (s *SQLiteStore) GetAncestors(ctx context.Context, startID string) ([]*brain.MemoryNode, error) {
	var ancestors []*brain.MemoryNode
	currentID := startID
	visited := make(map[string]struct{})

	for currentID != "" {
		if _, seen := visited[currentID]; seen {
			break
		}
		visited[currentID] = struct{}{}

		node, err := s.getNodeByID(ctx, currentID)
		if err != nil {
			if err == sql.ErrNoRows {
				break
			}
			return nil, err
		}
		ancestors = append(ancestors, node)
		currentID = node.SupersedesID
	}

	return ancestors, nil
}

// GetAuditTrail retrieves all supersession events involving a given memory node ID.
func (s *SQLiteStore) GetAuditTrail(ctx context.Context, nodeID string) ([]*SupersessionRecord, error) {
	query := `
		SELECT id, superseding_id, superseded_id, rationale, advisory_ref, author_identity, author_role, created_at
		FROM memory_supersessions
		WHERE superseding_id = ? OR superseded_id = ?
		ORDER BY created_at ASC
	`
	rows, err := s.db.QueryContext(ctx, query, nodeID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []*SupersessionRecord
	for rows.Next() {
		var (
			id, supersedingID, supersededID, rationale, advisoryRef, authorIdent, authorRole string
			createdAtNano                                                                    int64
		)
		if err := rows.Scan(&id, &supersedingID, &supersededID, &rationale, &advisoryRef, &authorIdent, &authorRole, &createdAtNano); err != nil {
			return nil, err
		}
		records = append(records, &SupersessionRecord{
			ID:             id,
			SupersedingID:  supersedingID,
			SupersededID:   supersededID,
			Rationale:      rationale,
			AdvisoryRef:    advisoryRef,
			AuthorIdentity: authorIdent,
			AuthorRole:     authorRole,
			CreatedAt:      time.Unix(0, createdAtNano),
		})
	}
	return records, rows.Err()
}

// RecallSemantic performs lock-free in-memory vector similarity search over stored memory nodes.
func (s *SQLiteStore) RecallSemantic(ctx context.Context, queryVector []float32, filter brain.MemoryFilter) ([]*brain.SearchResult, error) {
	snap, err := s.loadVectorSnapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("semantic search snapshot failed: %w", err)
	}

	nowNano := time.Now().UnixNano()
	var scored []scoredEntry
	for _, entry := range snap.entries {
		if !entryMatchesFilter(entry, filter, nowNano) {
			continue
		}
		if len(entry.Vector) != len(queryVector) || len(queryVector) == 0 {
			continue
		}
		score := embedding.CosineSimilarity(queryVector, entry.Vector)
		if filter.MinScore > 0 && score < filter.MinScore {
			continue
		}
		scored = append(scored, scoredEntry{id: entry.ID, score: score})
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = 10
	}
	top := topKScored(scored, limit)
	results := make([]*brain.SearchResult, 0, len(top))
	for _, item := range top {
		node, err := s.getNodeByID(ctx, item.id)
		if err != nil || node == nil {
			continue
		}
		results = append(results, &brain.SearchResult{
			Node:  node,
			Score: item.score,
		})
	}
	return results, nil
}

// RecallEpisodic retrieves chronological memories for a session.
func (s *SQLiteStore) RecallEpisodic(ctx context.Context, sessionID string, limit int) ([]*brain.MemoryNode, error) {
	if limit <= 0 {
		limit = 20
	}
	query := "SELECT " + sqliteMemoryColumns + " FROM memory_nodes WHERE session_id = ? ORDER BY created_at ASC LIMIT ?;"
	rows, err := s.db.QueryContext(ctx, query, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nowNano := time.Now().UnixNano()
	var nodes []*brain.MemoryNode
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		if node.ExpiresAt != nil && node.ExpiresAt.UnixNano() < nowNano {
			continue
		}
		nodes = append(nodes, node)
	}

	return nodes, rows.Err()
}

// RecallHybrid combines SQLite FTS5 BM25 keyword retrieval with vector cosine similarity via Reciprocal Rank Fusion (RRF).
func (s *SQLiteStore) RecallHybrid(ctx context.Context, query string, queryVector []float32, filter brain.MemoryFilter) ([]*brain.SearchResult, error) {
	// 1. Vector candidates (skip MinScore on pre-fusion candidate pull so BM25 can rescue mixed-dim rows)
	vecFilter := filter
	vecFilter.MinScore = 0
	vecFilter.Limit = 60
	vecResults, err := s.RecallSemantic(ctx, queryVector, vecFilter)
	if err != nil {
		return nil, err
	}

	vecRanks := make(map[string]int, len(vecResults))
	vecCosine := make(map[string]float32, len(vecResults))
	nodesByID := make(map[string]*brain.MemoryNode, len(vecResults))
	for i, r := range vecResults {
		vecRanks[r.Node.ID] = i
		vecCosine[r.Node.ID] = r.Score
		nodesByID[r.Node.ID] = r.Node
	}

	// 2. FTS5 BM25 search (explicit bm25() ordering for genuine lexical ranking, bounded by timeout).
	// Collect IDs and close the FTS5 cursor BEFORE calling getNodeByID so concurrent hybrid recalls
	// never hold 1 pooled DB connection while waiting on a 2nd connection (avoiding pool deadlock).
	ftsQuery := sanitizeFTS5Query(query)
	bm25Ranks := make(map[string]int)
	if ftsQuery != "" {
		ftsCtx, ftsCancel := context.WithTimeout(ctx, MaxFTS5QueryTimeout)
		ftsSQL := "SELECT id FROM memory_fts WHERE memory_fts MATCH ? ORDER BY bm25(memory_fts) LIMIT 60"
		var bm25IDs []string
		rows, err := s.db.QueryContext(ftsCtx, ftsSQL, ftsQuery)
		if err == nil {
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err == nil {
					bm25IDs = append(bm25IDs, id)
				}
			}
			rows.Close()
		}
		for rankIdx, id := range bm25IDs {
			bm25Ranks[id] = rankIdx
			if _, exists := nodesByID[id]; !exists {
				node, err := s.getNodeByID(ftsCtx, id)
				if err == nil && node != nil {
					nodesByID[id] = node
				}
			}
		}
		ftsCancel()
	}

	// 3. Normalized Reciprocal Rank Fusion (RRF) blended with cosine similarity
	const k = 60.0
	maxRRF := float32(2.0 / k)
	nowNano := time.Now().UnixNano()
	var fusedResults []*brain.SearchResult

	for id, node := range nodesByID {
		// Filter out expired memories
		if node.ExpiresAt != nil && node.ExpiresAt.UnixNano() < nowNano {
			continue
		}
		// Temporal bounds
		if filter.CreatedAfter != nil && node.CreatedAt.Before(*filter.CreatedAfter) {
			continue
		}
		if filter.CreatedBefore != nil && node.CreatedAt.After(*filter.CreatedBefore) {
			continue
		}
		// Metadata and session filters
		if filter.SessionID != "" && node.SessionID != filter.SessionID {
			continue
		}
		if filter.Category != "" && node.Category != filter.Category {
			continue
		}
		if filter.Provenance != "" && node.Provenance != filter.Provenance {
			continue
		}
		if filter.GitRepo != "" && (node.Metadata == nil || node.Metadata["git_repo"] != filter.GitRepo) {
			continue
		}
		if filter.GitBranch != "" && (node.Metadata == nil || node.Metadata["git_branch"] != filter.GitBranch) {
			continue
		}
		if filter.Derived != nil && node.Derived != *filter.Derived {
			continue
		}
		if filter.SourceLens != "" && node.SourceLens != filter.SourceLens {
			continue
		}
		if filter.Severity != "" && !strings.EqualFold(node.Severity, filter.Severity) {
			continue
		}
		if filter.Status != "" && !strings.EqualFold(node.Status, filter.Status) {
			continue
		}
		if filter.ParentID != "" {
			matches := false
			for _, pid := range node.ParentIDs {
				if pid == filter.ParentID {
					matches = true
					break
				}
			}
			if !matches {
				continue
			}
		}

		// Epistemic Authority and Lifecycle Filters
		if !filter.IncludeSuperseded {
			if filter.LifecycleStatus != "" {
				if node.LifecycleStatus != filter.LifecycleStatus {
					continue
				}
			} else {
				if node.LifecycleStatus != "ACTIVE" && node.LifecycleStatus != "" {
					continue
				}
			}
		} else if filter.LifecycleStatus != "" {
			if node.LifecycleStatus != filter.LifecycleStatus {
				continue
			}
		}
		if filter.AuthorityTier != "" && node.AuthorityTier != filter.AuthorityTier {
			continue
		}
		if (filter.Scope != "" || filter.ScopeMode == scope.ModeExact) && !scope.Matches(node.Scope, filter.Scope, filter.ScopeMode) {
			continue
		}

		var rrf float32
		if rank, ok := vecRanks[id]; ok {
			rrf += float32(1.0 / (k + float64(rank)))
		}
		if rank, ok := bm25Ranks[id]; ok {
			rrf += float32(1.0 / (k + float64(rank)))
		}
		rrfNorm := rrf / maxRRF
		if rrfNorm > 1.0 {
			rrfNorm = 1.0
		}

		score := rrfNorm
		if cos, ok := vecCosine[id]; ok && cos > 0 {
			score = 0.65*rrfNorm + 0.35*cos
		}

		fusedResults = append(fusedResults, &brain.SearchResult{
			Node:  node,
			Score: score,
		})
	}

	sort.Slice(fusedResults, func(i, j int) bool {
		return fusedResults[i].Score > fusedResults[j].Score
	})

	limit := filter.Limit
	if limit <= 0 {
		limit = 10
	}
	if len(fusedResults) > limit {
		fusedResults = fusedResults[:limit]
	}

	return fusedResults, nil
}

func (s *SQLiteStore) getNodeByID(ctx context.Context, id string) (*brain.MemoryNode, error) {
	query := "SELECT " + sqliteMemoryColumns + " FROM memory_nodes WHERE id = ?"
	return scanNode(s.db.QueryRowContext(ctx, query, id))
}

// GetByID retrieves a memory node by its ID.
func (s *SQLiteStore) GetByID(ctx context.Context, id string) (*brain.MemoryNode, error) {
	return s.getNodeByID(ctx, id)
}

// GetByDedupHash retrieves an unresolved observation by its deterministic dedup hash.
func (s *SQLiteStore) GetByDedupHash(ctx context.Context, dedupHash string) (*brain.MemoryNode, error) {
	if dedupHash == "" {
		return nil, sql.ErrNoRows
	}
	query := "SELECT " + sqliteMemoryColumns + " FROM memory_nodes WHERE dedup_hash = ? AND status != 'resolved' LIMIT 1"
	return scanNode(s.db.QueryRowContext(ctx, query, dedupHash))
}

// GetObservationsForParents retrieves all active observations linked to the given parent memory IDs.
func (s *SQLiteStore) GetObservationsForParents(ctx context.Context, parentIDs []string) ([]*brain.MemoryNode, error) {
	if len(parentIDs) == 0 {
		return nil, nil
	}
	query := "SELECT " + sqliteMemoryColumns + " FROM memory_nodes WHERE derived = 1 AND (status != 'resolved' OR source_lens = 'synthesizer') ORDER BY created_at DESC"
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	parentSet := make(map[string]struct{}, len(parentIDs))
	for _, pid := range parentIDs {
		parentSet[pid] = struct{}{}
	}

	var results []*brain.MemoryNode
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		matches := false
		for _, pid := range node.ParentIDs {
			if _, ok := parentSet[pid]; ok {
				matches = true
				break
			}
		}
		if matches {
			results = append(results, node)
		}
	}
	return results, rows.Err()
}

// ResolveObservation marks an observation as resolved.
func (s *SQLiteStore) ResolveObservation(ctx context.Context, id string) error {
	if s.readOnly {
		return fmt.Errorf("sqlite store is read-only")
	}
	query := `UPDATE memory_nodes SET status = 'resolved', updated_at = ? WHERE id = ? AND derived = 1`
	_, err := s.db.ExecContext(ctx, query, time.Now().UnixNano(), id)
	return err
}

func validateWorkingResolveFilter(filter storage.WorkingResolveFilter) (normScope string, normLenses []string, normStages []string, err error) {
	if strings.TrimSpace(filter.RepoRootSHA256) == "" {
		return "", nil, nil, fmt.Errorf("repo_root_sha256 is required for working observation resolution")
	}
	if strings.TrimSpace(filter.Scope) != "" {
		normScope, err = scope.Normalize(filter.Scope)
		if err != nil {
			return "", nil, nil, err
		}
	}
	seenLens := make(map[string]bool, len(filter.Lenses))
	for _, l := range filter.Lenses {
		nl := strings.ToLower(strings.TrimSpace(l))
		if nl != "" && !seenLens[nl] {
			seenLens[nl] = true
			normLenses = append(normLenses, nl)
		}
	}
	if len(normLenses) == 0 {
		return "", nil, nil, fmt.Errorf("at least one lens is required for working observation resolution")
	}
	seenStage := make(map[string]bool, len(filter.AuditStages))
	for _, st := range filter.AuditStages {
		ns := strings.ToLower(strings.TrimSpace(st))
		if ns != "pre_commit_working" && ns != "pre_commit_staged" {
			return "", nil, nil, fmt.Errorf("invalid audit_stage %q for working observation resolution", st)
		}
		if !seenStage[ns] {
			seenStage[ns] = true
			normStages = append(normStages, ns)
		}
	}
	if len(normStages) == 0 {
		return "", nil, nil, fmt.Errorf("at least one audit_stage is required for working observation resolution")
	}
	return normScope, normLenses, normStages, nil
}

var _ storage.WorkingObservationResolver = (*SQLiteStore)(nil)

func buildSQLiteWorkingWhereClause(filter storage.WorkingResolveFilter) (string, []interface{}, bool, error) {
	normScope, normLenses, normStages, err := validateWorkingResolveFilter(filter)
	if err != nil {
		return "", nil, false, err
	}
	if filter.RestrictToIDs && len(filter.AllowedIDs) == 0 {
		return "", nil, true, nil
	}

	where := ` WHERE derived = 1 AND status = 'open' AND scope = ? AND json_valid(metadata_json) = 1 AND json_extract(metadata_json, '$.repo_root_sha256') = ?`
	args := []interface{}{normScope, strings.TrimSpace(filter.RepoRootSHA256)}

	stagePH := make([]string, len(normStages))
	for i, st := range normStages {
		stagePH[i] = "?"
		args = append(args, st)
	}
	where += " AND json_extract(metadata_json, '$.audit_stage') IN (" + strings.Join(stagePH, ",") + ")"

	lensPH := make([]string, len(normLenses))
	for i, l := range normLenses {
		lensPH[i] = "?"
		args = append(args, l)
	}
	where += " AND LOWER(source_lens) IN (" + strings.Join(lensPH, ",") + ")"

	if sess := strings.TrimSpace(filter.SessionID); sess != "" {
		where += " AND session_id = ?"
		args = append(args, sess)
	}
	if excl := strings.TrimSpace(filter.ExcludeDiffSHA); excl != "" {
		where += " AND COALESCE(json_extract(metadata_json, '$.diff_sha256'), json_extract(metadata_json, '$.target_sha256'), '') != ?"
		args = append(args, excl)
	}
	if filter.RestrictToIDs {
		idPH := make([]string, 0, len(filter.AllowedIDs))
		for _, id := range filter.AllowedIDs {
			cleanID := strings.TrimSpace(id)
			if cleanID == "" {
				continue
			}
			idPH = append(idPH, "?")
			args = append(args, cleanID)
		}
		if len(idPH) == 0 {
			return "", nil, true, nil
		}
		where += " AND id IN (" + strings.Join(idPH, ",") + ")"
	}
	return where, args, false, nil
}

// ListWorkingObservations queries open pre-commit working/staged observations with SQL-level
// worktree, scope, audit_stage, lens, and diff_sha256 filtering (eliminating subtree starvation).
func (s *SQLiteStore) ListWorkingObservations(ctx context.Context, filter storage.WorkingResolveFilter) ([]*brain.MemoryNode, error) {
	where, args, empty, err := buildSQLiteWorkingWhereClause(filter)
	if err != nil || empty {
		return nil, err
	}
	query := "SELECT " + sqliteMemoryColumns + " FROM memory_nodes" + where + " ORDER BY created_at DESC"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []*brain.MemoryNode
	for rows.Next() {
		node, sErr := scanNode(rows)
		if sErr != nil {
			return nil, sErr
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

// ResolveWorkingObservations atomically marks superseded open pre-commit working/staged observations
// as resolved inside RunWriteTx (invalidating vecCache on commit) while isolating peer worktrees via
// repo_root_sha256 and guarding json_extract with json_valid(metadata_json) = 1.
func (s *SQLiteStore) ResolveWorkingObservations(ctx context.Context, filter storage.WorkingResolveFilter) (int64, error) {
	where, whereArgs, empty, err := buildSQLiteWorkingWhereClause(filter)
	if err != nil || empty {
		return 0, err
	}

	args := append([]interface{}{time.Now().UnixNano()}, whereArgs...)
	query := "UPDATE memory_nodes SET status = 'resolved', updated_at = ?" + where

	var affected atomic.Int64
	err = s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		res, execErr := tx.ExecContext(ctx, query, args...)
		if execErr != nil {
			return execErr
		}
		n, rErr := res.RowsAffected()
		if rErr != nil {
			return rErr
		}
		affected.Store(n)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return affected.Load(), nil
}

// ResolveObservationsByScope resolves (or counts when dryRun=true) open derived observations
// within targetScope's subtree, optionally bounded to created_at < before.
func (s *SQLiteStore) ResolveObservationsByScope(ctx context.Context, targetScope string, before time.Time, dryRun bool) (int64, error) {
	normScope, err := scope.Normalize(targetScope)
	if err != nil {
		return 0, err
	}
	if normScope == "" {
		return 0, fmt.Errorf("scope is required for bulk observation resolution")
	}

	whereClause := " WHERE derived = 1 AND status = 'open'"
	var whereArgs []interface{}
	whereClause, whereArgs = appendSQLiteScopePredicate(whereClause, whereArgs, normScope, scope.ModeSubtree)
	if !before.IsZero() {
		whereClause += " AND created_at < ?"
		whereArgs = append(whereArgs, before.UnixNano())
	}

	if dryRun {
		var count int64
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_nodes"+whereClause, whereArgs...).Scan(&count); err != nil {
			return 0, err
		}
		return count, nil
	}

	args := append([]interface{}{time.Now().UnixNano()}, whereArgs...)
	var affected atomic.Int64
	err = s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		res, execErr := tx.ExecContext(ctx, "UPDATE memory_nodes SET status = 'resolved', updated_at = ?"+whereClause, args...)
		if execErr != nil {
			return execErr
		}
		n, rErr := res.RowsAffected()
		if rErr != nil {
			return rErr
		}
		affected.Store(n)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return affected.Load(), nil
}

// ListObservations retrieves observations filtered by session, lens, status, and minSeverity.
// minSeverity is enforced directly in SQL BEFORE ORDER BY / LIMIT so high/critical findings
// are never masked behind newer info/low observations.
func (s *SQLiteStore) ListObservations(ctx context.Context, sessionID string, lensName string, status string, minSeverity string, limit int) ([]*brain.MemoryNode, error) {
	return s.ListObservationsScoped(ctx, sessionID, "", lensName, status, minSeverity, limit)
}

// ListObservationsScoped retrieves observations with SQL-level scope (exact/subtree) and severity
// filtering applied strictly BEFORE ORDER BY / LIMIT.
func (s *SQLiteStore) ListObservationsScoped(ctx context.Context, sessionID, targetScope, lensName, status, minSeverity string, limit int) ([]*brain.MemoryNode, error) {
	return s.ListObservationsByScopeMode(ctx, sessionID, targetScope, scope.ModeSubtree, lensName, status, minSeverity, limit)
}

// ListObservationsByScopeMode retrieves observations with explicit SQL-level (targetScope, mode)
// and severity filtering applied strictly BEFORE ORDER BY / LIMIT.
func (s *SQLiteStore) ListObservationsByScopeMode(ctx context.Context, sessionID, targetScope string, mode scope.Mode, lensName, status, minSeverity string, limit int) ([]*brain.MemoryNode, error) {
	if limit <= 0 {
		limit = 50
	}
	normScope, err := scope.Normalize(targetScope)
	if err != nil {
		return nil, err
	}
	parsedMode, err := scope.ParseMode(string(mode))
	if err != nil {
		return nil, err
	}
	if normScope == "" && parsedMode == scope.ModeAncestors {
		parsedMode = scope.ModeExact
	}
	query := "SELECT " + sqliteMemoryColumns + " FROM memory_nodes WHERE derived = 1"
	var args []interface{}
	if sessionID != "" {
		query += " AND session_id = ?"
		args = append(args, sessionID)
	}
	query, args = appendSQLiteScopePredicate(query, args, normScope, parsedMode)
	if lensName != "" && lensName != "all" {
		query += " AND source_lens = ?"
		args = append(args, lensName)
	}
	if status != "" {
		query += " AND status = ?"
		args = append(args, status)
	}
	if sevs := severitiesAtLeast(minSeverity); len(sevs) > 0 {
		placeholders := make([]string, len(sevs))
		for i, sv := range sevs {
			placeholders[i] = "?"
			args = append(args, sv)
		}
		query += " AND LOWER(severity) IN (" + strings.Join(placeholders, ",") + ")"
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []*brain.MemoryNode
	for rows.Next() {
		node, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		if minSeverity != "" && !severityGTE(node.Severity, minSeverity) {
			continue
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

func severitiesAtLeast(minSeverity string) []string {
	switch strings.ToLower(strings.TrimSpace(minSeverity)) {
	case "critical":
		return []string{"critical"}
	case "high":
		return []string{"high", "critical"}
	case "medium":
		return []string{"medium", "high", "critical"}
	case "low":
		return []string{"low", "medium", "high", "critical"}
	default:
		return nil
	}
}

func severityGTE(a, b string) bool {
	rank := map[string]int{
		"info":     1,
		"low":      2,
		"medium":   3,
		"high":     4,
		"critical": 5,
	}
	ra := rank[strings.ToLower(a)]
	rb := rank[strings.ToLower(b)]
	return ra >= rb
}

// PurgeExpired removes memories that have exceeded their designated TTL.
func (s *SQLiteStore) PurgeExpired(ctx context.Context) (int, error) {
	nowNano := time.Now().UnixNano()
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM memory_nodes WHERE expires_at IS NOT NULL AND expires_at < ?", nowNano)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}

	for _, id := range ids {
		_ = s.Delete(ctx, id)
	}

	return len(ids), nil
}

// Vacuum compacts storage, checkpoints WAL, and reclaims disk space.
func (s *SQLiteStore) Vacuum(ctx context.Context) error {
	if s.readOnly {
		return fmt.Errorf("sqlite store is read-only")
	}
	_, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE); VACUUM;")
	return err
}

const (
	// MaxFTS5InputBytes caps how many UTF-8 bytes of a recall query are scanned for FTS5 tokens.
	MaxFTS5InputBytes = 4096
	// MaxFTS5QueryTerms caps unique OR terms emitted into SQLite FTS5 MATCH to prevent
	// prefix-wildcard CPU storms on large diffs or code blocks.
	MaxFTS5QueryTerms = 24
	// MaxFTS5QueryTimeout bounds wall-clock execution of a single FTS5 BM25 query.
	MaxFTS5QueryTimeout = 5 * time.Second
)

type ftsTokenCandidate struct {
	word    string
	runeLen int
	order   int
}

func sanitizeFTS5Query(q string) string {
	var letterTokens []ftsTokenCandidate
	var numericTokens []ftsTokenCandidate
	seen := make(map[string]bool)

	var cur strings.Builder
	curHasLetter := false
	curRunes := 0
	order := 0

	flush := func() {
		if cur.Len() == 0 {
			return
		}
		w := strings.ToLower(cur.String())
		rLen := curRunes
		hasLetter := curHasLetter
		cur.Reset()
		curHasLetter = false
		curRunes = 0

		if rLen < 2 || seen[w] {
			return
		}
		seen[w] = true
		cand := ftsTokenCandidate{word: w, runeLen: rLen, order: order}
		order++
		if hasLetter {
			letterTokens = append(letterTokens, cand)
		} else {
			numericTokens = append(numericTokens, cand)
		}
	}

	scanned := 0
	for _, r := range q {
		rLen := len(string(r))
		if scanned+rLen > MaxFTS5InputBytes {
			break
		}
		scanned += rLen
		if unicode.IsLetter(r) {
			cur.WriteRune(r)
			curHasLetter = true
			curRunes++
		} else if unicode.IsDigit(r) {
			cur.WriteRune(r)
			curRunes++
		} else {
			flush()
		}
	}
	flush()

	candidates := letterTokens
	if len(candidates) == 0 {
		candidates = numericTokens
	}
	if len(candidates) == 0 {
		return ""
	}

	if len(candidates) > MaxFTS5QueryTerms {
		// Prioritize longer, higher-signal identifier tokens with deterministic tie-breaking.
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].runeLen != candidates[j].runeLen {
				return candidates[i].runeLen > candidates[j].runeLen
			}
			return candidates[i].order < candidates[j].order
		})
		candidates = candidates[:MaxFTS5QueryTerms]
		// Restore original query order for predictable query construction.
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].order < candidates[j].order
		})
	}

	formatted := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c.runeLen >= 3 {
			formatted = append(formatted, fmt.Sprintf("%q*", c.word))
		} else {
			formatted = append(formatted, fmt.Sprintf("%q", c.word))
		}
	}
	return strings.Join(formatted, " OR ")
}

// VerifySessionChain audits the cryptographic Merkle chain for a given session,
// verifying historical v1/v2 SHA-256 rows up to any signed MERKLE_EPOCH_V3 anchor
// and enforcing SHA-512 verification (plus anti-rollback/truncation checks) thereafter.
func (s *SQLiteStore) VerifySessionChain(ctx context.Context, sessionID string) (bool, int, string, error) {
	anchor, err := s.GetMerkleEpoch(ctx, sessionID)
	if err != nil {
		return false, 0, "", fmt.Errorf("load merkle epoch anchor: %w", err)
	}
	metaVer, hasMetaVer, mvErr := s.lookupMetaEpochVersion(ctx)
	if mvErr != nil {
		return false, 0, "", mvErr
	}
	if _, diskErr := s.loadExistingDiskEpochPubHex(); diskErr != nil {
		return false, 0, "", diskErr
	}
	metaAnchor := s.lookupMetaSessionAnchor(ctx, sessionID)
	if anchor == nil && metaAnchor != "" {
		return false, 0, "", fmt.Errorf("merkle epoch rollback detected: MERKLE_EPOCH_V3 anchor missing for session %q", sessionID)
	}
	if anchor != nil {
		if hasMetaVer && metaVer < MerkleEpochV3 {
			return false, 0, "", fmt.Errorf("merkle epoch rollback detected: vault_metadata.%s=%d < %d", metaEpochVersionKey, metaVer, MerkleEpochV3)
		}
		if metaAnchor != "" && metaAnchor != anchor.AnchorHash {
			return false, 0, "", fmt.Errorf("merkle epoch rollback detected: anchor hash mismatch against vault_metadata for session %q", sessionID)
		}
		if err := s.verifyEpochAnchor(ctx, anchor); err != nil {
			return false, 0, "", err
		}
	}

	query := `
	SELECT id, session_id, category, content, created_at, prev_hash, hash, scope
	FROM memory_nodes
	WHERE session_id = ?
	ORDER BY created_at ASC, rowid ASC;
	`
	rows, err := s.db.QueryContext(ctx, query, sessionID)
	if err != nil {
		return false, 0, "", err
	}
	defer rows.Close()

	expectedPrevHash := legacyGenesisHash
	inV3 := false
	sawAnchorHead := anchor == nil
	if anchor != nil && anchor.PrevV2HeadNodeID == "" {
		inV3 = true
		sawAnchorHead = true
		expectedPrevHash = anchor.AnchorHash
	}

	verifiedCount := 0
	for rows.Next() {
		var (
			id, sid, category, content, prevHash, storedHash string
			createdAtNano                                    int64
			nodeScope                                        sql.NullString
		)
		if err := rows.Scan(&id, &sid, &category, &content, &createdAtNano, &prevHash, &storedHash, &nodeScope); err != nil {
			return false, verifiedCount, "", err
		}

		// Backward compatibility for pre-existing records prior to hashing is ONLY allowed
		// in unmigrated pre-anchor chains before any hashed row appears and outside CNSA 2.0 strict mode;
		// never allow unhashed row injection (including backdated created_at rows) once MERKLE_EPOCH_V3
		// is anchored, after hashed rows exist, or under COPPERMIND_CNSA2_STRICT=1.
		if prevHash == "" && storedHash == "" {
			if anchor != nil || verifiedCount > 0 || pqc.IsCNSA2Strict() {
				return false, verifiedCount, id, fmt.Errorf("merkle integrity violation at node %s: unhashed row rejected in anchored/strict chain", id)
			}
			continue
		}

		if anchor == nil {
			if len(storedHash) == 128 {
				return false, verifiedCount, id, fmt.Errorf("merkle epoch rollback detected at node %s: v3 SHA-512 record present without MERKLE_EPOCH_V3 anchor", id)
			}
			if prevHash != expectedPrevHash {
				return false, verifiedCount, id, fmt.Errorf("cryptographic chain break at node %s: expected prev_hash %s, got %s", id, expectedPrevHash, prevHash)
			}
			computedHash := computeNodeHashScoped(prevHash, id, sid, nodeScope.String, category, content, createdAtNano)
			if computedHash != storedHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, computedHash, storedHash)
			}
			expectedPrevHash = storedHash
			verifiedCount++
			continue
		}

		if !inV3 {
			if len(storedHash) != 64 {
				return false, verifiedCount, id, fmt.Errorf("merkle epoch violation at node %s: expected legacy v1/v2 SHA-256 hash prior to MERKLE_EPOCH_V3 anchor", id)
			}
			if prevHash != expectedPrevHash {
				return false, verifiedCount, id, fmt.Errorf("cryptographic chain break at node %s: expected prev_hash %s, got %s", id, expectedPrevHash, prevHash)
			}
			computedHash := computeNodeHashScoped(prevHash, id, sid, nodeScope.String, category, content, createdAtNano)
			if computedHash != storedHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, computedHash, storedHash)
			}
			verifiedCount++
			if id == anchor.PrevV2HeadNodeID {
				if storedHash != anchor.PrevV2HeadHash || createdAtNano != anchor.PrevV2HeadCreated {
					return false, verifiedCount, id, fmt.Errorf("merkle epoch tamper detected at v2 head node %s: does not match signed MERKLE_EPOCH_V3 anchor", id)
				}
				sawAnchorHead = true
				inV3 = true
				expectedPrevHash = anchor.AnchorHash
			} else {
				expectedPrevHash = storedHash
			}
			continue
		}

		// Epoch v3 (SHA-512): reject any rollback to legacy 64-hex rows
		if len(storedHash) != 128 {
			return false, verifiedCount, id, fmt.Errorf("merkle epoch rollback detected at node %s: non-v3 hash after MERKLE_EPOCH_V3 anchor", id)
		}
		if prevHash != expectedPrevHash {
			return false, verifiedCount, id, fmt.Errorf("cryptographic chain break at node %s: expected prev_hash %s, got %s", id, expectedPrevHash, prevHash)
		}
		computedHash := computeNodeHashV3(prevHash, id, sid, nodeScope.String, category, content, createdAtNano)
		if computedHash != storedHash {
			return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, computedHash, storedHash)
		}
		expectedPrevHash = storedHash
		verifiedCount++
	}
	if err := rows.Err(); err != nil {
		return false, verifiedCount, "", err
	}
	if anchor != nil && !sawAnchorHead {
		return false, verifiedCount, anchor.PrevV2HeadNodeID, fmt.Errorf("merkle epoch truncation detected: v2 head node %s referenced by MERKLE_EPOCH_V3 anchor is missing", anchor.PrevV2HeadNodeID)
	}
	if anchor == nil && verifiedCount > 0 && pqc.IsCNSA2Strict() {
		return false, verifiedCount, "", fmt.Errorf("legacy v2 SHA-256 chain (%d records) requires MERKLE_EPOCH_V3 migration under %s=1", verifiedCount, pqc.CNSA2StrictEnv)
	}

	return true, verifiedCount, "", nil
}

// Count returns the count of memory nodes.
func (s *SQLiteStore) Count(ctx context.Context, sessionPrefix string) (int, error) {
	query := "SELECT COUNT(*) FROM memory_nodes WHERE 1=1"
	var args []interface{}
	if sessionPrefix != "" {
		query += " AND session_id LIKE ?"
		args = append(args, sessionPrefix+"%")
	}

	var count int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&count)
	return count, err
}

// Close gracefully stops the write worker and closes the database (idempotent).
func (s *SQLiteStore) Close() error {
	var err error
	s.closeOnce.Do(func() {
		if !s.readOnly && s.stopCh != nil {
			close(s.stopCh)
			s.workerWg.Wait()
		}
		if s.db != nil {
			err = s.db.Close()
		}
	})
	return err
}

func encodeVector(vec []float32) []byte {
	if len(vec) == 0 {
		return nil
	}
	buf := new(bytes.Buffer)
	for _, v := range vec {
		bits := math.Float32bits(v)
		_ = binary.Write(buf, binary.LittleEndian, bits)
	}
	return buf.Bytes()
}

func decodeVector(b []byte) []float32 {
	if len(b) == 0 || len(b)%4 != 0 {
		return nil
	}
	count := len(b) / 4
	vec := make([]float32, count)
	for i := 0; i < count; i++ {
		bits := binary.LittleEndian.Uint32(b[i*4 : (i+1)*4])
		vec[i] = math.Float32frombits(bits)
	}
	return vec
}
