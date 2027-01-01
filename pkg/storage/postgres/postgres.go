package postgres

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/graph"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
	"github.com/bonjoski/kit/redact"
	"github.com/lib/pq"
)

const postgresMemoryColumns = `id, session_id, category, content, vector_data::text, provenance, taint_score, metadata_json, created_at, updated_at, prev_hash, hash, expires_at, derived, source_lens, parent_ids_json, severity, status, dedup_hash, authority_tier, lifecycle_status, author_identity, author_role, superseded_by_id, supersedes_id, rationale, advisory_ref, embedding_model, embedding_dim, access_count, last_accessed_at, content_sha256, scope`

// PostgresStore implements brain.MemoryStore and all storage capability interfaces backed by PostgreSQL 17 + pgvector.
type PostgresStore struct {
	db           *sql.DB
	dimension    int
	hookMu       sync.RWMutex
	preWriteHook func(ctx context.Context, node *brain.MemoryNode) error
	epochKeyMu   sync.Mutex
	epochPriv    *mldsa.PrivateKey
}

// SetPreWriteHook registers a mandatory pre-write integrity validator (e.g. embedded memguard)
// invoked before persisting any MemoryNode into PostgreSQL.
func (s *PostgresStore) SetPreWriteHook(fn func(ctx context.Context, node *brain.MemoryNode) error) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	s.preWriteHook = fn
}

func (s *PostgresStore) runPreWriteHook(ctx context.Context, node *brain.MemoryNode) error {
	s.hookMu.RLock()
	fn := s.preWriteHook
	s.hookMu.RUnlock()
	if fn != nil {
		return fn(ctx, node)
	}
	return nil
}

// Config provides connection settings for PostgreSQL.
type Config struct {
	URL       string
	Dimension int
}

// LogValue redacts the PostgreSQL DSN URL when logging Config via slog.
func (c Config) LogValue() slog.Value {
	urlAttr := slog.String("url", "")
	if c.URL != "" {
		urlAttr = slog.Any("url", redact.NewSecret(c.URL))
	}
	return slog.GroupValue(
		urlAttr,
		slog.Int("dimension", c.Dimension),
	)
}

// NewPostgresStore creates and initializes a PostgreSQL memory store.
func NewPostgresStore(ctx context.Context, cfg Config) (*PostgresStore, error) {
	if cfg.Dimension <= 0 {
		cfg.Dimension = 128
	}

	db, err := sql.Open("postgres", cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("failed to open postgres connection: %w", err)
	}

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to connect to postgres: %w", err)
	}

	store := &PostgresStore{
		db:        db,
		dimension: cfg.Dimension,
	}

	if err := store.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to run postgres migrations: %w", err)
	}

	return store, nil
}

func (s *PostgresStore) migrate(ctx context.Context) error {
	schema := fmt.Sprintf(`
	CREATE EXTENSION IF NOT EXISTS vector;

	CREATE TABLE IF NOT EXISTS memory_nodes (
		id VARCHAR(64) PRIMARY KEY,
		session_id VARCHAR(128) NOT NULL,
		category VARCHAR(64) NOT NULL,
		content TEXT NOT NULL,
		vector_data vector(%d),
		provenance VARCHAR(64) NOT NULL,
		taint_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
		metadata_json JSONB,
		created_at BIGINT NOT NULL,
		updated_at BIGINT NOT NULL,
		prev_hash VARCHAR(128) NOT NULL,
		hash VARCHAR(128) NOT NULL,
		expires_at BIGINT,
		derived BOOLEAN NOT NULL DEFAULT FALSE,
		source_lens VARCHAR(64) DEFAULT '',
		parent_ids_json JSONB DEFAULT '[]'::jsonb,
		severity VARCHAR(32) DEFAULT '',
		status VARCHAR(32) DEFAULT '',
		dedup_hash VARCHAR(128) DEFAULT '',
		authority_tier VARCHAR(32) DEFAULT 'TIER_3_EPISODIC',
		lifecycle_status VARCHAR(32) DEFAULT 'ACTIVE',
		author_identity VARCHAR(256) DEFAULT '',
		author_role VARCHAR(64) DEFAULT '',
		superseded_by_id VARCHAR(64) DEFAULT '',
		supersedes_id VARCHAR(64) DEFAULT '',
		rationale TEXT DEFAULT '',
		advisory_ref VARCHAR(128) DEFAULT '',
		embedding_model VARCHAR(64) DEFAULT '',
		embedding_dim INTEGER DEFAULT 0,
		access_count INTEGER DEFAULT 0,
		last_accessed_at BIGINT DEFAULT 0,
		content_sha256 VARCHAR(128) DEFAULT '',
		scope TEXT COLLATE "C" NOT NULL DEFAULT ''
	);

	-- Run ALTER TABLE statements FIRST so that missing columns on existing tables are added before indices
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS derived BOOLEAN NOT NULL DEFAULT FALSE;
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS source_lens VARCHAR(64) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS parent_ids_json JSONB DEFAULT '[]'::jsonb;
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS severity VARCHAR(32) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS status VARCHAR(32) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS dedup_hash VARCHAR(64) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS authority_tier VARCHAR(32) DEFAULT 'TIER_3_EPISODIC';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS lifecycle_status VARCHAR(32) DEFAULT 'ACTIVE';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS author_identity VARCHAR(256) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS author_role VARCHAR(64) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS superseded_by_id VARCHAR(64) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS supersedes_id VARCHAR(64) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS rationale TEXT DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS advisory_ref VARCHAR(128) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS embedding_model VARCHAR(64) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS embedding_dim INTEGER DEFAULT 0;
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS access_count INTEGER DEFAULT 0;
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS last_accessed_at BIGINT DEFAULT 0;
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS content_sha256 VARCHAR(128) DEFAULT '';
	ALTER TABLE memory_nodes ADD COLUMN IF NOT EXISTS scope TEXT COLLATE "C" NOT NULL DEFAULT '';
	ALTER TABLE memory_nodes ALTER COLUMN prev_hash TYPE VARCHAR(128);
	ALTER TABLE memory_nodes ALTER COLUMN hash TYPE VARCHAR(128);
	ALTER TABLE memory_nodes ALTER COLUMN dedup_hash TYPE VARCHAR(128);
	ALTER TABLE memory_nodes ALTER COLUMN content_sha256 TYPE VARCHAR(128);

	CREATE INDEX IF NOT EXISTS idx_pg_session_id ON memory_nodes(session_id);
	CREATE INDEX IF NOT EXISTS idx_pg_scope ON memory_nodes(scope);
	CREATE INDEX IF NOT EXISTS idx_pg_category ON memory_nodes(category);
	CREATE INDEX IF NOT EXISTS idx_pg_created_at ON memory_nodes(created_at);
	CREATE INDEX IF NOT EXISTS idx_pg_expires_at ON memory_nodes(expires_at);
	CREATE INDEX IF NOT EXISTS idx_pg_derived ON memory_nodes(derived);
	CREATE INDEX IF NOT EXISTS idx_pg_source_lens ON memory_nodes(source_lens);
	CREATE INDEX IF NOT EXISTS idx_pg_dedup_hash ON memory_nodes(dedup_hash);
	CREATE INDEX IF NOT EXISTS idx_pg_severity_status ON memory_nodes(severity, status);
	CREATE INDEX IF NOT EXISTS idx_pg_authority_tier ON memory_nodes(authority_tier);
	CREATE INDEX IF NOT EXISTS idx_pg_lifecycle_status ON memory_nodes(lifecycle_status);
	CREATE INDEX IF NOT EXISTS idx_pg_superseded_by ON memory_nodes(superseded_by_id);
	CREATE INDEX IF NOT EXISTS idx_pg_embedding_model ON memory_nodes(embedding_model);
	CREATE INDEX IF NOT EXISTS idx_pg_content_sha256 ON memory_nodes(content_sha256);
	CREATE INDEX IF NOT EXISTS idx_pg_content_fts ON memory_nodes USING gin(to_tsvector('english', content));

	CREATE TABLE IF NOT EXISTS memory_supersessions (
		id VARCHAR(64) PRIMARY KEY,
		superseding_id VARCHAR(64) NOT NULL,
		superseded_id VARCHAR(64) NOT NULL,
		rationale TEXT NOT NULL,
		advisory_ref VARCHAR(128) DEFAULT '',
		author_identity VARCHAR(256) DEFAULT '',
		author_role VARCHAR(64) DEFAULT '',
		created_at BIGINT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_pg_supersessions_superseded ON memory_supersessions(superseded_id);
	CREATE INDEX IF NOT EXISTS idx_pg_supersessions_superseding ON memory_supersessions(superseding_id);

	CREATE TABLE IF NOT EXISTS memory_edges (
		id VARCHAR(64) PRIMARY KEY,
		source_id VARCHAR(64) NOT NULL,
		target_id VARCHAR(64) DEFAULT '',
		target_entity VARCHAR(256) DEFAULT '',
		relation VARCHAR(64) NOT NULL,
		weight DOUBLE PRECISION NOT NULL DEFAULT 1.0,
		derived BOOLEAN NOT NULL DEFAULT FALSE,
		created_at BIGINT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_pg_edges_source ON memory_edges(source_id);
	CREATE INDEX IF NOT EXISTS idx_pg_edges_target ON memory_edges(target_id);
	CREATE INDEX IF NOT EXISTS idx_pg_edges_entity ON memory_edges(target_entity);
	CREATE INDEX IF NOT EXISTS idx_pg_edges_relation ON memory_edges(relation);

	CREATE TABLE IF NOT EXISTS indexed_files (
		repo_root TEXT NOT NULL,
		rel_path TEXT NOT NULL,
		content_sha256 VARCHAR(128) NOT NULL,
		chunk_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
		indexed_at BIGINT NOT NULL,
		PRIMARY KEY (repo_root, rel_path)
	);
	ALTER TABLE indexed_files ALTER COLUMN content_sha256 TYPE VARCHAR(128);

	CREATE TABLE IF NOT EXISTS vault_metadata (
		key VARCHAR(256) PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS merkle_epochs (
		session_id VARCHAR(128) PRIMARY KEY,
		epoch INTEGER NOT NULL,
		prev_v2_head_hash VARCHAR(128) NOT NULL DEFAULT '',
		prev_v2_head_node_id VARCHAR(64) NOT NULL DEFAULT '',
		prev_v2_head_created_at BIGINT NOT NULL DEFAULT 0,
		anchor_hash VARCHAR(128) NOT NULL,
		signature TEXT NOT NULL DEFAULT '',
		public_key TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL
	);
	ALTER TABLE merkle_epochs ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';
	ALTER TABLE merkle_epochs ADD COLUMN IF NOT EXISTS public_key TEXT NOT NULL DEFAULT '';

	CREATE TABLE IF NOT EXISTS pending_lens_tickets (
		id VARCHAR(64) PRIMARY KEY,
		lens_name VARCHAR(64) NOT NULL,
		commit_sha VARCHAR(64) DEFAULT '',
		memory_id VARCHAR(64) NOT NULL,
		repo_name VARCHAR(128) DEFAULT '',
		branch_name VARCHAR(128) DEFAULT '',
		summary TEXT NOT NULL,
		scope TEXT COLLATE "C" NOT NULL DEFAULT '',
		matched_sinks_json JSONB DEFAULT '[]'::jsonb,
		status VARCHAR(32) NOT NULL DEFAULT 'pending',
		created_at BIGINT NOT NULL,
		resolved_at BIGINT,
		UNIQUE (lens_name, memory_id)
	);
	ALTER TABLE pending_lens_tickets ADD COLUMN IF NOT EXISTS scope TEXT COLLATE "C" NOT NULL DEFAULT '';
	CREATE INDEX IF NOT EXISTS idx_pg_pending_tickets_status ON pending_lens_tickets(status, lens_name, created_at);
	CREATE INDEX IF NOT EXISTS idx_pg_pending_tickets_scope ON pending_lens_tickets(scope);
	`, s.dimension)

	_, err := s.db.ExecContext(ctx, schema)
	if err != nil {
		return err
	}

	// Backfill authority_tier from CategoryToDefaultTier for existing rows with default tier
	archCategories := []string{"architecture", "convention", "tech_stack", "api_schema", "decision", "accepted-rfc", "ecosystem-architecture", "rfc", "adr", "learning", "architectural-learning", "lesson", "learnings"}
	for _, cat := range archCategories {
		_, _ = s.db.ExecContext(ctx, "UPDATE memory_nodes SET authority_tier = 'TIER_1_ARCHITECTURE' WHERE category = $1 AND authority_tier = 'TIER_3_EPISODIC'", cat)
	}
	sovereignCategories := []string{"security_policy", "sandbox_rule", "crypto_root", "sovereign_invariant"}
	for _, cat := range sovereignCategories {
		_, _ = s.db.ExecContext(ctx, "UPDATE memory_nodes SET authority_tier = 'TIER_0_SOVEREIGN' WHERE category = $1 AND authority_tier = 'TIER_3_EPISODIC'", cat)
	}
	productCategories := []string{"product", "user_story", "acceptance_criteria", "spec", "business_logic"}
	for _, cat := range productCategories {
		_, _ = s.db.ExecContext(ctx, "UPDATE memory_nodes SET authority_tier = 'TIER_2_PRODUCT' WHERE category = $1 AND authority_tier = 'TIER_3_EPISODIC'", cat)
	}

	return nil
}

// FormatVector converts a float32 slice into pgvector text representation: "[0.1,0.2,...]"
func FormatVector(vec []float32) string {
	if len(vec) == 0 {
		return "[]"
	}
	var sb strings.Builder
	sb.WriteByte('[')
	for i, v := range vec {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.FormatFloat(float64(v), 'f', 6, 32))
	}
	sb.WriteByte(']')
	return sb.String()
}

// ParseVector parses a pgvector string "[0.1,0.2,...]" back into []float32.
func ParseVector(str string) ([]float32, error) {
	str = strings.Trim(strings.TrimSpace(str), "[]")
	if str == "" {
		return nil, nil
	}
	parts := strings.Split(str, ",")
	vec := make([]float32, len(parts))
	for i, p := range parts {
		val, err := strconv.ParseFloat(strings.TrimSpace(p), 32)
		if err != nil {
			return nil, err
		}
		vec[i] = float32(val)
	}
	return vec, nil
}

// ComputeNodeHash computes the legacy SHA-256 Merkle chain hash (v1 legacy/global verification).
func ComputeNodeHash(prevHash, id, sessionID, category, content string, createdAtNano int64) string {
	// cbom:ignore-non-crypto reason="read-only legacy Merkle v1 SHA-256 verification before MERKLE_EPOCH_V3"
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte(id))
	h.Write([]byte(sessionID))
	h.Write([]byte(category))
	h.Write([]byte(content))
	h.Write([]byte(strconv.FormatInt(createdAtNano, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeNodeHashScoped preserves v1 hashes for unscoped/global nodes (scope == "")
// and binds canonical scope into domain-separated v2 hashes for read-only verification of
// pre-MERKLE_EPOCH_V3 historical records.
func ComputeNodeHashScoped(prevHash, id, sessionID, nodeScope, category, content string, createdAtNano int64) string {
	if nodeScope == "" {
		return ComputeNodeHash(prevHash, id, sessionID, category, content, createdAtNano)
	}
	// cbom:ignore-non-crypto reason="read-only legacy Merkle v2 SHA-256 verification before MERKLE_EPOCH_V3"
	h := sha256.New()
	h.Write([]byte("cm-v2|"))
	h.Write([]byte(prevHash))
	h.Write([]byte("|"))
	h.Write([]byte(id))
	h.Write([]byte("|"))
	h.Write([]byte(sessionID))
	h.Write([]byte("|"))
	h.Write([]byte(nodeScope))
	h.Write([]byte("|"))
	h.Write([]byte(category))
	h.Write([]byte("|"))
	h.Write([]byte(content))
	h.Write([]byte("|"))
	h.Write([]byte(strconv.FormatInt(createdAtNano, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeNodeHashV3 computes the CNSA 2.0 SHA-512 domain-separated Merkle v3 chain hash.
func ComputeNodeHashV3(prevHash, id, sessionID, nodeScope, category, content string, createdAtNano int64) string {
	h := sha512.New()
	writeLP := func(s string) {
		_, _ = h.Write([]byte(strconv.Itoa(len(s))))
		_, _ = h.Write([]byte(":"))
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte("|"))
	}
	_, _ = h.Write([]byte("cm-v3|"))
	writeLP(prevHash)
	writeLP(id)
	writeLP(sessionID)
	writeLP(nodeScope)
	writeLP(category)
	writeLP(content)
	_, _ = h.Write([]byte(strconv.FormatInt(createdAtNano, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

func computePgEpochV3AnchorHash(sessionID, prevV2NodeID, prevV2Hash string, prevV2Created int64) string {
	h := sha512.New()
	writeLP := func(s string) {
		_, _ = h.Write([]byte(strconv.Itoa(len(s))))
		_, _ = h.Write([]byte(":"))
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte("|"))
	}
	_, _ = h.Write([]byte("MERKLE_EPOCH_V3|"))
	writeLP(sessionID)
	writeLP(prevV2NodeID)
	writeLP(prevV2Hash)
	_, _ = h.Write([]byte(strconv.FormatInt(prevV2Created, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

func pgEpochV3SigningPayload(epoch int, sessionID, prevV2NodeID, prevV2Hash string, prevV2Created int64, anchorHash string) []byte {
	var sb strings.Builder
	writeLP := func(s string) {
		sb.WriteString(strconv.Itoa(len(s)))
		sb.WriteByte(':')
		sb.WriteString(s)
		sb.WriteByte('|')
	}
	sb.WriteString("coppermind:merkle-epoch-v3:")
	sb.WriteString(strconv.Itoa(epoch))
	sb.WriteByte('|')
	writeLP(sessionID)
	writeLP(prevV2NodeID)
	writeLP(prevV2Hash)
	sb.WriteString(strconv.FormatInt(prevV2Created, 10))
	sb.WriteByte('|')
	writeLP(anchorHash)
	return []byte(sb.String())
}

func (s *PostgresStore) getOrCreateEpochKey() (*mldsa.PrivateKey, error) {
	s.epochKeyMu.Lock()
	defer s.epochKeyMu.Unlock()
	if s.epochPriv != nil {
		return s.epochPriv, nil
	}
	keyDir := strings.TrimSpace(os.Getenv("COPPERMIND_EPOCH_KEY_DIR"))
	if keyDir == "" {
		if dataDir := strings.TrimSpace(os.Getenv("COPPERMIND_DATA_DIR")); dataDir != "" {
			keyDir = dataDir
		} else if home, err := os.UserHomeDir(); err == nil && home != "" {
			keyDir = filepath.Join(home, ".coppermind")
		}
	}
	var (
		priv *mldsa.PrivateKey
		err  error
	)
	if keyDir != "" {
		priv, err = pqc.LoadOrCreateMLDSA87SeedKey(keyDir, ".merkle_epoch_mldsa87.key")
	} else {
		priv, err = pqc.GenerateMLDSA87()
	}
	if err != nil {
		return nil, err
	}
	s.epochPriv = priv
	return priv, nil
}

func (s *PostgresStore) insertPgEpochV3AnchorTx(ctx context.Context, tx *sql.Tx, sessionID, prevID, prevHash string, lastCreatedNano int64) (string, error) {
	priv, err := s.getOrCreateEpochKey()
	if err != nil {
		return "", fmt.Errorf("load postgres merkle epoch ML-DSA-87 key: %w", err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())
	var existingMetaPub string
	if mErr := tx.QueryRowContext(ctx, "SELECT value FROM vault_metadata WHERE key = 'merkle_epoch_pubkey'").Scan(&existingMetaPub); mErr == nil && existingMetaPub != "" {
		if !strings.EqualFold(existingMetaPub, pubHex) {
			return "", fmt.Errorf("merkle epoch key mismatch: vault_metadata pins a different ML-DSA-87 key")
		}
	}
	anchorHash := computePgEpochV3AnchorHash(sessionID, prevID, prevHash, lastCreatedNano)
	sig, err := pqc.SignMLDSA87(priv, pgEpochV3SigningPayload(3, sessionID, prevID, prevHash, lastCreatedNano, anchorHash))
	if err != nil {
		return "", fmt.Errorf("sign postgres MERKLE_EPOCH_V3 anchor: %w", err)
	}
	sigHex := hex.EncodeToString(sig)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO merkle_epochs (session_id, epoch, prev_v2_head_hash, prev_v2_head_node_id, prev_v2_head_created_at, anchor_hash, signature, public_key, created_at)
		VALUES ($1, 3, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (session_id) DO UPDATE SET
			epoch = EXCLUDED.epoch,
			prev_v2_head_hash = EXCLUDED.prev_v2_head_hash,
			prev_v2_head_node_id = EXCLUDED.prev_v2_head_node_id,
			prev_v2_head_created_at = EXCLUDED.prev_v2_head_created_at,
			anchor_hash = EXCLUDED.anchor_hash,
			signature = EXCLUDED.signature,
			public_key = EXCLUDED.public_key,
			created_at = EXCLUDED.created_at
	`, sessionID, prevHash, prevID, lastCreatedNano, anchorHash, sigHex, pubHex, time.Now().UTC().UnixNano())
	if err != nil {
		return "", fmt.Errorf("failed to insert MERKLE_EPOCH_V3 anchor: %w", err)
	}
	_, _ = tx.ExecContext(ctx, `INSERT INTO vault_metadata (key, value) VALUES ('merkle_epoch_version', '3') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
	_, _ = tx.ExecContext(ctx, `INSERT INTO vault_metadata (key, value) VALUES ('merkle_epoch_pubkey', $1) ON CONFLICT (key) DO NOTHING`, pubHex)
	_, _ = tx.ExecContext(ctx, `INSERT INTO vault_metadata (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, "merkle_epoch_session:"+sessionID, anchorHash)
	return anchorHash, nil
}

func appendPostgresScopePredicate(query string, args []any, idx int, targetScope string, mode scope.Mode) (string, []any, int) {
	return appendPostgresScopeExprPredicate(query, args, idx, "scope", targetScope, mode)
}

func appendPostgresScopeExprPredicate(query string, args []any, idx int, expr, targetScope string, mode scope.Mode) (string, []any, int) {
	if targetScope == "" && mode != scope.ModeExact {
		return query, args, idx
	}
	if mode == "" {
		mode = scope.ModeAncestors
	}
	if mode == scope.ModeAll {
		return query, args, idx
	}
	switch mode {
	case scope.ModeExact:
		query += fmt.Sprintf(" AND %s = $%d", expr, idx)
		args = append(args, targetScope)
		return query, args, idx + 1
	case scope.ModeAncestors:
		query += fmt.Sprintf(" AND %s = ANY($%d)", expr, idx)
		args = append(args, pq.Array(scope.Ancestors(targetScope)))
		return query, args, idx + 1
	case scope.ModeSubtree:
		if targetScope == "" {
			return query, args, idx
		}
		query += fmt.Sprintf(" AND (%s = $%d OR starts_with(%s, $%d))", expr, idx, expr, idx+1)
		args = append(args, targetScope, targetScope+"/")
		return query, args, idx + 2
	case scope.ModeLineage:
		if targetScope == "" {
			return query, args, idx
		}
		query += fmt.Sprintf(" AND (%s = ANY($%d) OR starts_with(%s, $%d))", expr, idx, expr, idx+1)
		args = append(args, pq.Array(scope.Ancestors(targetScope)), targetScope+"/")
		return query, args, idx + 2
	default:
		return query, args, idx
	}
}

// Store persists a memory node into PostgreSQL inside a per-session advisory-locked transaction,
// preventing Merkle hash chain forks under N=8+ distributed concurrent writers.
func (s *PostgresStore) Store(ctx context.Context, node *brain.MemoryNode) error {
	if node == nil {
		return fmt.Errorf("node cannot be nil")
	}
	if node.ID == "" {
		return fmt.Errorf("node ID cannot be empty")
	}
	if err := s.runPreWriteHook(ctx, node); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin store transaction: %w", err)
	}
	defer tx.Rollback()

	if err := s.storeNodeTx(ctx, tx, node); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) storeNodeTx(ctx context.Context, tx *sql.Tx, node *brain.MemoryNode) error {
	if node.CreatedAt.IsZero() {
		node.CreatedAt = time.Now()
	}
	if node.UpdatedAt.IsZero() {
		node.UpdatedAt = time.Now()
	}

	// Serialize writes per session_id across distributed agents so Merkle prev_hash never forks
	// and created_at stays strictly monotonic within each session chain.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", node.SessionID); err != nil {
		return fmt.Errorf("failed acquiring session advisory lock: %w", err)
	}

	// Compute Merkle v3 (SHA-512) prev_hash if not populated, creating a MERKLE_EPOCH_V3 anchor
	// non-destructively when transitioning from historical v1/v2 chains.
	if node.Hash == "" {
		var prevID, prevHash string
		var lastCreatedNano int64
		err := tx.QueryRowContext(ctx, "SELECT id, hash, created_at FROM memory_nodes WHERE session_id = $1 AND hash != '' ORDER BY created_at DESC LIMIT 1", node.SessionID).Scan(&prevID, &prevHash, &lastCreatedNano)
		if err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("failed to fetch prev_hash: %w", err)
		}
		if err == nil && node.CreatedAt.UnixNano() <= lastCreatedNano {
			node.CreatedAt = time.Unix(0, lastCreatedNano+1)
		}
		var anchorHash, anchorPrevID, anchorPrevHash string
		aErr := tx.QueryRowContext(ctx, "SELECT anchor_hash, prev_v2_head_node_id, prev_v2_head_hash FROM merkle_epochs WHERE session_id = $1", node.SessionID).Scan(&anchorHash, &anchorPrevID, &anchorPrevHash)
		if aErr == sql.ErrNoRows {
			if len(prevHash) == 128 {
				return fmt.Errorf("merkle epoch anomaly: session %q has v3 records without MERKLE_EPOCH_V3 anchor", node.SessionID)
			}
			var insErr error
			anchorHash, insErr = s.insertPgEpochV3AnchorTx(ctx, tx, node.SessionID, prevID, prevHash, lastCreatedNano)
			if insErr != nil {
				return insErr
			}
			prevHash = anchorHash
		} else if aErr != nil {
			return fmt.Errorf("failed to query merkle_epochs: %w", aErr)
		} else {
			switch {
			case prevHash == "" && anchorPrevID == "":
				prevHash = anchorHash
			case anchorPrevID != "" && prevID == anchorPrevID && prevHash == anchorPrevHash:
				prevHash = anchorHash
			case len(prevHash) == 128:
				// Normal continuation in epoch v3
			case strings.HasPrefix(node.SessionID, "index:") || strings.HasPrefix(node.SessionID, "vault:"):
				var insErr error
				anchorHash, insErr = s.insertPgEpochV3AnchorTx(ctx, tx, node.SessionID, prevID, prevHash, lastCreatedNano)
				if insErr != nil {
					return insErr
				}
				prevHash = anchorHash
			default:
				return fmt.Errorf("merkle epoch integrity failure: unexpected prev_hash state for session %q", node.SessionID)
			}
		}
		node.PrevHash = prevHash
		node.Hash = ComputeNodeHashV3(prevHash, node.ID, node.SessionID, node.Scope, node.Category, node.Content, node.CreatedAt.UnixNano())
	}

	var metaJSON []byte
	if len(node.Metadata) > 0 {
		metaJSON, _ = json.Marshal(node.Metadata)
	}

	var expiresAtNano *int64
	if node.ExpiresAt != nil {
		exp := node.ExpiresAt.UnixNano()
		expiresAtNano = &exp
	}

	var vecArg interface{}
	if len(node.Vector) > 0 {
		vecArg = FormatVector(node.Vector)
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

	embDim := node.EmbeddingDim
	if embDim == 0 {
		embDim = len(node.Vector)
	}
	embModel := node.EmbeddingModel
	if embModel == "" && embDim > 0 {
		embModel = fmt.Sprintf("local-hash-%d", embDim)
	}
	node.EmbeddingDim = embDim
	node.EmbeddingModel = embModel

	if node.ContentSHA256 == "" {
		sum := sha512.Sum512([]byte(node.Content))
		node.ContentSHA256 = hex.EncodeToString(sum[:])
	}
	var lastAccessedNano int64
	if !node.LastAccessedAt.IsZero() {
		lastAccessedNano = node.LastAccessedAt.UnixNano()
	}

	query := `
	INSERT INTO memory_nodes (
		id, session_id, category, content, vector_data, provenance, taint_score, metadata_json, created_at, updated_at, prev_hash, hash, expires_at,
		derived, source_lens, parent_ids_json, severity, status, dedup_hash,
		authority_tier, lifecycle_status, author_identity, author_role, superseded_by_id, supersedes_id, rationale, advisory_ref,
		embedding_model, embedding_dim, access_count, last_accessed_at, content_sha256, scope
	) VALUES (
		$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19,
		$20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33
	)
	ON CONFLICT (id) DO UPDATE SET
		category = EXCLUDED.category,
		content = EXCLUDED.content,
		vector_data = EXCLUDED.vector_data,
		provenance = EXCLUDED.provenance,
		taint_score = EXCLUDED.taint_score,
		metadata_json = EXCLUDED.metadata_json,
		updated_at = EXCLUDED.updated_at,
		expires_at = EXCLUDED.expires_at,
		derived = EXCLUDED.derived,
		source_lens = EXCLUDED.source_lens,
		parent_ids_json = EXCLUDED.parent_ids_json,
		severity = EXCLUDED.severity,
		status = EXCLUDED.status,
		dedup_hash = EXCLUDED.dedup_hash,
		authority_tier = EXCLUDED.authority_tier,
		lifecycle_status = EXCLUDED.lifecycle_status,
		author_identity = EXCLUDED.author_identity,
		author_role = EXCLUDED.author_role,
		superseded_by_id = EXCLUDED.superseded_by_id,
		supersedes_id = EXCLUDED.supersedes_id,
		rationale = EXCLUDED.rationale,
		advisory_ref = EXCLUDED.advisory_ref,
		embedding_model = EXCLUDED.embedding_model,
		embedding_dim = EXCLUDED.embedding_dim,
		access_count = EXCLUDED.access_count,
		last_accessed_at = EXCLUDED.last_accessed_at,
		content_sha256 = EXCLUDED.content_sha256,
		scope = EXCLUDED.scope;
	`

	_, err := tx.ExecContext(ctx, query,
		node.ID,
		node.SessionID,
		node.Category,
		node.Content,
		vecArg,
		string(node.Provenance),
		node.TaintScore,
		metaJSON,
		node.CreatedAt.UnixNano(),
		node.UpdatedAt.UnixNano(),
		node.PrevHash,
		node.Hash,
		expiresAtNano,
		node.Derived,
		node.SourceLens,
		parentsJSON,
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
		node.ContentSHA256,
		node.Scope,
	)
	if err != nil {
		return err
	}

	// Deterministically extract and persist knowledge graph edges atomically inside the same tx
	if edges := graph.ExtractEdges(node); len(edges) > 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM memory_edges WHERE source_id = $1", node.ID); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO memory_edges (id, source_id, target_id, target_entity, relation, weight, derived, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (id) DO NOTHING
		`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, e := range edges {
			ts := e.CreatedAt
			if ts.IsZero() {
				ts = time.Now()
			}
			if _, err := stmt.ExecContext(ctx, e.ID, e.SourceID, e.TargetID, e.TargetEntity, string(e.Relation), e.Weight, e.Derived, ts.UnixNano()); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanPostgresNode(scanner interface {
	Scan(dest ...interface{}) error
}, scoreDest *float32) (*brain.MemoryNode, error) {
	var (
		id, sid, category, content, provStr, prevHash, hash string
		vecText                                             sql.NullString
		metaJSON, parentIDsJSON                             []byte
		taintScore                                          float64
		createdAtNano, updatedAtNano                        int64
		expiresAtNano                                       sql.NullInt64
		derived                                             bool
		sourceLens, severity, status, dedupHash             string
		authorityTier, lifecycleStatus                      sql.NullString
		authorIdentity, authorRole                          sql.NullString
		supersededByID, supersedesID                        sql.NullString
		rationale, advisoryRef                              sql.NullString
		embeddingModel, contentSHA256, nodeScope            sql.NullString
		embeddingDim, accessCount                           sql.NullInt64
		lastAccessedNano                                    sql.NullInt64
	)

	dests := []interface{}{
		&id, &sid, &category, &content, &vecText, &provStr, &taintScore, &metaJSON,
		&createdAtNano, &updatedAtNano, &prevHash, &hash, &expiresAtNano,
		&derived, &sourceLens, &parentIDsJSON, &severity, &status, &dedupHash,
		&authorityTier, &lifecycleStatus, &authorIdentity, &authorRole,
		&supersededByID, &supersedesID, &rationale, &advisoryRef,
		&embeddingModel, &embeddingDim, &accessCount, &lastAccessedNano, &contentSHA256, &nodeScope,
	}
	if scoreDest != nil {
		dests = append(dests, scoreDest)
	}

	err := scanner.Scan(dests...)
	if err != nil {
		return nil, err
	}

	var metadata map[string]string
	if len(metaJSON) > 0 {
		_ = json.Unmarshal(metaJSON, &metadata)
	}

	var parentIDs []string
	if len(parentIDsJSON) > 0 {
		_ = json.Unmarshal(parentIDsJSON, &parentIDs)
	}

	var expiresAt *time.Time
	if expiresAtNano.Valid {
		exp := time.Unix(0, expiresAtNano.Int64)
		expiresAt = &exp
	}

	var parsedVec []float32
	if vecText.Valid {
		parsedVec, _ = ParseVector(vecText.String)
	}

	tierVal := authorityTier.String
	if tierVal == "" {
		tierVal = authz.TierToString(authz.CategoryToDefaultTier(category))
	}
	statusVal := lifecycleStatus.String
	if statusVal == "" {
		statusVal = string(authz.StatusActive)
	}
	var lastAccessed time.Time
	if lastAccessedNano.Valid && lastAccessedNano.Int64 > 0 {
		lastAccessed = time.Unix(0, lastAccessedNano.Int64)
	}

	return &brain.MemoryNode{
		ID:              id,
		SessionID:       sid,
		Category:        category,
		Content:         content,
		Vector:          parsedVec,
		Provenance:      brain.ProvenanceTier(provStr),
		TaintScore:      taintScore,
		Metadata:        metadata,
		PrevHash:        prevHash,
		Hash:            hash,
		CreatedAt:       time.Unix(0, createdAtNano),
		UpdatedAt:       time.Unix(0, updatedAtNano),
		ExpiresAt:       expiresAt,
		Derived:         derived,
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
		EmbeddingModel:  embeddingModel.String,
		EmbeddingDim:    int(embeddingDim.Int64),
		AccessCount:     int(accessCount.Int64),
		LastAccessedAt:  lastAccessed,
		ContentSHA256:   contentSHA256.String,
		Scope:           nodeScope.String,
	}, nil
}

// RecallSemantic searches memories via cosine similarity against a query vector.
func (s *PostgresStore) RecallSemantic(ctx context.Context, queryVector []float32, filter brain.MemoryFilter) ([]*brain.SearchResult, error) {
	vecStr := FormatVector(queryVector)
	nowNano := time.Now().UnixNano()

	query := fmt.Sprintf(`
	SELECT %s,
	       1.0 - (vector_data <=> $1) AS score
	FROM memory_nodes
	WHERE vector_data IS NOT NULL AND (expires_at IS NULL OR expires_at > $2)
	`, postgresMemoryColumns)
	args := []interface{}{vecStr, nowNano}
	idx := 3

	if filter.SessionID != "" {
		query += fmt.Sprintf(" AND session_id = $%d", idx)
		args = append(args, filter.SessionID)
		idx++
	}
	if filter.Category != "" {
		query += fmt.Sprintf(" AND category = $%d", idx)
		args = append(args, filter.Category)
		idx++
	}
	if filter.Provenance != "" {
		query += fmt.Sprintf(" AND provenance = $%d", idx)
		args = append(args, string(filter.Provenance))
		idx++
	}
	if filter.Derived != nil {
		query += fmt.Sprintf(" AND derived = $%d", idx)
		args = append(args, *filter.Derived)
		idx++
	}
	if filter.SourceLens != "" {
		query += fmt.Sprintf(" AND source_lens = $%d", idx)
		args = append(args, filter.SourceLens)
		idx++
	}
	if filter.Severity != "" {
		query += fmt.Sprintf(" AND severity = $%d", idx)
		args = append(args, filter.Severity)
		idx++
	}
	if filter.Status != "" {
		query += fmt.Sprintf(" AND status = $%d", idx)
		args = append(args, filter.Status)
		idx++
	}

	if !filter.IncludeSuperseded {
		if filter.LifecycleStatus != "" {
			query += fmt.Sprintf(" AND lifecycle_status = $%d", idx)
			args = append(args, filter.LifecycleStatus)
			idx++
		} else {
			query += " AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)"
		}
	} else if filter.LifecycleStatus != "" {
		query += fmt.Sprintf(" AND lifecycle_status = $%d", idx)
		args = append(args, filter.LifecycleStatus)
		idx++
	}

	if filter.AuthorityTier != "" {
		query += fmt.Sprintf(" AND authority_tier = $%d", idx)
		args = append(args, filter.AuthorityTier)
		idx++
	}
	if filter.CreatedAfter != nil {
		query += fmt.Sprintf(" AND created_at >= $%d", idx)
		args = append(args, filter.CreatedAfter.UnixNano())
		idx++
	}
	if filter.CreatedBefore != nil {
		query += fmt.Sprintf(" AND created_at <= $%d", idx)
		args = append(args, filter.CreatedBefore.UnixNano())
		idx++
	}
	query, args, idx = appendPostgresScopePredicate(query, args, idx, filter.Scope, filter.ScopeMode)

	query += fmt.Sprintf(" ORDER BY vector_data <=> $1 ASC LIMIT $%d", idx)
	limit := filter.Limit
	if limit <= 0 {
		limit = 10
	}
	args = append(args, limit)

	var rows *sql.Rows
	var err error
	var readTx *sql.Tx
	// Selective-scope HNSW guard (pgvector 0.8+): prevent post-filter candidate starvation
	// on narrow leaf scopes with graceful SAVEPOINT fallback on older pgvector servers.
	if (filter.Scope != "" || filter.ScopeMode == scope.ModeExact) && filter.ScopeMode != scope.ModeAll {
		readTx, err = s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err == nil {
			defer readTx.Rollback()
			if _, spErr := readTx.ExecContext(ctx, "SAVEPOINT cm_hnsw"); spErr == nil {
				if _, setErr := readTx.ExecContext(ctx, "SET LOCAL hnsw.iterative_scan = relaxed_order"); setErr != nil {
					_, _ = readTx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT cm_hnsw")
				} else {
					_, _ = readTx.ExecContext(ctx, "RELEASE SAVEPOINT cm_hnsw")
				}
			}
			rows, err = readTx.QueryContext(ctx, query, args...)
		} else {
			rows, err = s.db.QueryContext(ctx, query, args...)
		}
	} else {
		rows, err = s.db.QueryContext(ctx, query, args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*brain.SearchResult
	for rows.Next() {
		var score float32
		node, err := scanPostgresNode(rows, &score)
		if err != nil {
			return nil, err
		}

		if score < filter.MinScore {
			continue
		}

		// Git repository and branch filtering if requested
		if filter.GitRepo != "" && (node.Metadata == nil || node.Metadata["git_repo"] != filter.GitRepo) {
			continue
		}
		if filter.GitBranch != "" && (node.Metadata == nil || node.Metadata["git_branch"] != filter.GitBranch) {
			continue
		}

		// Filter by parent ID if requested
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

		if !filter.IncludeSuperseded {
			if filter.LifecycleStatus != "" {
				if !strings.EqualFold(node.LifecycleStatus, filter.LifecycleStatus) {
					continue
				}
			} else if node.LifecycleStatus != "" && !strings.EqualFold(node.LifecycleStatus, "ACTIVE") {
				continue
			}
		} else if filter.LifecycleStatus != "" && !strings.EqualFold(node.LifecycleStatus, filter.LifecycleStatus) {
			continue
		}

		if filter.AuthorityTier != "" && !strings.EqualFold(node.AuthorityTier, filter.AuthorityTier) {
			continue
		}
		if filter.CreatedAfter != nil && node.CreatedAt.UnixNano() < filter.CreatedAfter.UnixNano() {
			continue
		}
		if filter.CreatedBefore != nil && node.CreatedAt.UnixNano() > filter.CreatedBefore.UnixNano() {
			continue
		}
		if (filter.Scope != "" || filter.ScopeMode == scope.ModeExact) && !scope.Matches(node.Scope, filter.Scope, filter.ScopeMode) {
			continue
		}

		results = append(results, &brain.SearchResult{
			Node:  node,
			Score: score,
		})
	}

	return results, rows.Err()
}

// RecallHybrid searches memories using combined PostgreSQL Full Text Search (tsvector) and vector similarity via RRF.
func (s *PostgresStore) RecallHybrid(ctx context.Context, query string, queryVector []float32, filter brain.MemoryFilter) ([]*brain.SearchResult, error) {
	// 1. Vector candidates
	vecFilter := filter
	vecFilter.Limit = 50
	vecResults, err := s.RecallSemantic(ctx, queryVector, vecFilter)
	if err != nil {
		return nil, err
	}

	vecRanks := make(map[string]int)
	nodesByID := make(map[string]*brain.MemoryNode)
	for i, r := range vecResults {
		vecRanks[r.Node.ID] = i
		nodesByID[r.Node.ID] = r.Node
	}

	// 2. Full text search (scope-filtered, bounded query length & timeout for DoS resilience)
	boundedQuery := query
	if len(boundedQuery) > 4096 {
		cut := 4096
		for cut > 0 && (boundedQuery[cut]&0xC0) == 0x80 {
			cut--
		}
		boundedQuery = boundedQuery[:cut]
	}
	ftsQuery := fmt.Sprintf(`
	SELECT %s
	FROM memory_nodes
	WHERE to_tsvector('english', content) @@ plainto_tsquery('english', $1)`, postgresMemoryColumns)
	ftsArgs := []any{boundedQuery}
	ftsIdx := 2
	ftsQuery, ftsArgs, _ = appendPostgresScopePredicate(ftsQuery, ftsArgs, ftsIdx, filter.Scope, filter.ScopeMode)
	ftsQuery += " LIMIT 50;"
	ftsRanks := make(map[string]int)
	ftsCtx, ftsCancel := context.WithTimeout(ctx, 5*time.Second)
	rows, err := s.db.QueryContext(ftsCtx, ftsQuery, ftsArgs...)
	if err == nil {
		rankIdx := 0
		for rows.Next() {
			node, err := scanPostgresNode(rows, nil)
			if err == nil {
				ftsRanks[node.ID] = rankIdx
				rankIdx++
				if _, exists := nodesByID[node.ID]; !exists {
					nodesByID[node.ID] = node
				}
			}
		}
		rows.Close()
	}
	ftsCancel()

	// 3. Reciprocal Rank Fusion
	const k = 60.0
	nowNano := time.Now().UnixNano()
	var fusedResults []*brain.SearchResult

	for id, node := range nodesByID {
		if node.ExpiresAt != nil && node.ExpiresAt.UnixNano() < nowNano {
			continue
		}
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

		if !filter.IncludeSuperseded {
			if filter.LifecycleStatus != "" {
				if !strings.EqualFold(node.LifecycleStatus, filter.LifecycleStatus) {
					continue
				}
			} else if node.LifecycleStatus != "" && !strings.EqualFold(node.LifecycleStatus, "ACTIVE") {
				continue
			}
		} else if filter.LifecycleStatus != "" && !strings.EqualFold(node.LifecycleStatus, filter.LifecycleStatus) {
			continue
		}

		if filter.AuthorityTier != "" && !strings.EqualFold(node.AuthorityTier, filter.AuthorityTier) {
			continue
		}
		if filter.CreatedAfter != nil && node.CreatedAt.UnixNano() < filter.CreatedAfter.UnixNano() {
			continue
		}
		if filter.CreatedBefore != nil && node.CreatedAt.UnixNano() > filter.CreatedBefore.UnixNano() {
			continue
		}
		if (filter.Scope != "" || filter.ScopeMode == scope.ModeExact) && !scope.Matches(node.Scope, filter.Scope, filter.ScopeMode) {
			continue
		}

		var score float32
		if rank, ok := vecRanks[id]; ok {
			score += float32(1.0 / (k + float64(rank)))
		}
		if rank, ok := ftsRanks[id]; ok {
			score += float32(1.0 / (k + float64(rank)))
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

// RecallEpisodic retrieves chronological memories for a session.
func (s *PostgresStore) RecallEpisodic(ctx context.Context, sessionID string, limit int) ([]*brain.MemoryNode, error) {
	if limit <= 0 {
		limit = 20
	}
	query := fmt.Sprintf(`
	SELECT %s
	FROM memory_nodes
	WHERE session_id = $1
	ORDER BY created_at ASC
	LIMIT $2;
	`, postgresMemoryColumns)
	rows, err := s.db.QueryContext(ctx, query, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nowNano := time.Now().UnixNano()
	var nodes []*brain.MemoryNode
	for rows.Next() {
		node, err := scanPostgresNode(rows, nil)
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

// GetByID retrieves a memory node by its ID.
func (s *PostgresStore) GetByID(ctx context.Context, id string) (*brain.MemoryNode, error) {
	query := fmt.Sprintf(`
	SELECT %s
	FROM memory_nodes WHERE id = $1
	`, postgresMemoryColumns)
	return scanPostgresNode(s.db.QueryRowContext(ctx, query, id), nil)
}

// GetByDedupHash retrieves an unresolved observation by its deterministic dedup hash.
func (s *PostgresStore) GetByDedupHash(ctx context.Context, dedupHash string) (*brain.MemoryNode, error) {
	if dedupHash == "" {
		return nil, sql.ErrNoRows
	}
	query := fmt.Sprintf(`
	SELECT %s
	FROM memory_nodes
	WHERE dedup_hash = $1 AND status != 'resolved'
	LIMIT 1
	`, postgresMemoryColumns)
	return scanPostgresNode(s.db.QueryRowContext(ctx, query, dedupHash), nil)
}

// GetObservationsForParents retrieves all active observations linked to the given parent memory IDs.
func (s *PostgresStore) GetObservationsForParents(ctx context.Context, parentIDs []string) ([]*brain.MemoryNode, error) {
	if len(parentIDs) == 0 {
		return nil, nil
	}
	query := fmt.Sprintf(`
	SELECT %s
	FROM memory_nodes
	WHERE derived = TRUE AND (status != 'resolved' OR source_lens = 'synthesizer')
	ORDER BY created_at DESC
	`, postgresMemoryColumns)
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
		node, err := scanPostgresNode(rows, nil)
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
func (s *PostgresStore) ResolveObservation(ctx context.Context, id string) error {
	query := `UPDATE memory_nodes SET status = 'resolved', updated_at = $1 WHERE id = $2 AND derived = TRUE`
	_, err := s.db.ExecContext(ctx, query, time.Now().UnixNano(), id)
	return err
}

func validatePGWorkingResolveFilter(filter storage.WorkingResolveFilter) (normScope string, normLenses []string, normStages []string, err error) {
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

var _ storage.WorkingObservationResolver = (*PostgresStore)(nil)

func buildPGWorkingWhereClause(filter storage.WorkingResolveFilter, startIdx int) (string, []interface{}, bool, error) {
	normScope, normLenses, normStages, err := validatePGWorkingResolveFilter(filter)
	if err != nil {
		return "", nil, false, err
	}
	if filter.RestrictToIDs && len(filter.AllowedIDs) == 0 {
		return "", nil, true, nil
	}

	where := fmt.Sprintf(` WHERE derived = TRUE AND status = 'open' AND scope = $%d AND metadata_json IS NOT NULL AND metadata_json->>'repo_root_sha256' = $%d`, startIdx, startIdx+1)
	args := []interface{}{normScope, strings.TrimSpace(filter.RepoRootSHA256)}
	idx := startIdx + 2

	stagePH := make([]string, len(normStages))
	for i, st := range normStages {
		stagePH[i] = fmt.Sprintf("$%d", idx)
		args = append(args, st)
		idx++
	}
	where += " AND metadata_json->>'audit_stage' IN (" + strings.Join(stagePH, ",") + ")"

	lensPH := make([]string, len(normLenses))
	for i, l := range normLenses {
		lensPH[i] = fmt.Sprintf("$%d", idx)
		args = append(args, l)
		idx++
	}
	where += " AND LOWER(source_lens) IN (" + strings.Join(lensPH, ",") + ")"

	if sess := strings.TrimSpace(filter.SessionID); sess != "" {
		where += fmt.Sprintf(" AND session_id = $%d", idx)
		args = append(args, sess)
		idx++
	}
	if excl := strings.TrimSpace(filter.ExcludeDiffSHA); excl != "" {
		where += fmt.Sprintf(" AND COALESCE(metadata_json->>'diff_sha256', metadata_json->>'target_sha256', '') != $%d", idx)
		args = append(args, excl)
		idx++
	}
	if filter.RestrictToIDs {
		idPH := make([]string, 0, len(filter.AllowedIDs))
		for _, id := range filter.AllowedIDs {
			cleanID := strings.TrimSpace(id)
			if cleanID == "" {
				continue
			}
			idPH = append(idPH, fmt.Sprintf("$%d", idx))
			args = append(args, cleanID)
			idx++
		}
		if len(idPH) == 0 {
			return "", nil, true, nil
		}
		where += " AND id IN (" + strings.Join(idPH, ",") + ")"
	}
	return where, args, false, nil
}

// ListWorkingObservations queries open pre-commit working/staged observations with SQL-level
// worktree, scope, audit_stage, lens, and diff_sha256 filtering.
func (s *PostgresStore) ListWorkingObservations(ctx context.Context, filter storage.WorkingResolveFilter) ([]*brain.MemoryNode, error) {
	where, args, empty, err := buildPGWorkingWhereClause(filter, 1)
	if err != nil || empty {
		return nil, err
	}
	query := "SELECT " + postgresMemoryColumns + " FROM memory_nodes" + where + " ORDER BY created_at DESC"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []*brain.MemoryNode
	for rows.Next() {
		node, sErr := scanPostgresNode(rows, nil)
		if sErr != nil {
			return nil, sErr
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

// ResolveWorkingObservations atomically marks superseded open pre-commit working/staged observations
// as resolved inside a Postgres transaction scoped strictly by repo_root_sha256, scope, and audit_stage.
func (s *PostgresStore) ResolveWorkingObservations(ctx context.Context, filter storage.WorkingResolveFilter) (int64, error) {
	where, whereArgs, empty, err := buildPGWorkingWhereClause(filter, 2)
	if err != nil || empty {
		return 0, err
	}

	args := append([]interface{}{time.Now().UnixNano()}, whereArgs...)
	query := "UPDATE memory_nodes SET status = 'resolved', updated_at = $1" + where

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return affected, nil
}

// ResolveObservationsByScope resolves (or counts when dryRun=true) open derived observations
// within targetScope's subtree, optionally bounded to created_at < before.
func (s *PostgresStore) ResolveObservationsByScope(ctx context.Context, targetScope string, before time.Time, dryRun bool) (int64, error) {
	normScope, err := scope.Normalize(targetScope)
	if err != nil {
		return 0, err
	}
	if normScope == "" {
		return 0, fmt.Errorf("scope is required for bulk observation resolution")
	}

	startIdx := 1
	if !dryRun {
		startIdx = 2
	}
	whereClause := " WHERE derived = TRUE AND status = 'open'"
	var whereArgs []interface{}
	whereClause, whereArgs, idx := appendPostgresScopePredicate(whereClause, whereArgs, startIdx, normScope, scope.ModeSubtree)
	if !before.IsZero() {
		whereClause += fmt.Sprintf(" AND created_at < $%d", idx)
		whereArgs = append(whereArgs, before.UnixNano())
	}

	if dryRun {
		var count int64
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_nodes"+whereClause, whereArgs...).Scan(&count); err != nil {
			return 0, err
		}
		return count, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	args := append([]interface{}{time.Now().UnixNano()}, whereArgs...)
	res, err := tx.ExecContext(ctx, "UPDATE memory_nodes SET status = 'resolved', updated_at = $1"+whereClause, args...)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return affected, nil
}

// ListObservations retrieves observations filtered by session, lens, status, and minSeverity.
// minSeverity is enforced directly in SQL BEFORE ORDER BY / LIMIT so high/critical findings
// are never masked behind newer info/low observations.
func (s *PostgresStore) ListObservations(ctx context.Context, sessionID string, lensName string, status string, minSeverity string, limit int) ([]*brain.MemoryNode, error) {
	return s.ListObservationsScoped(ctx, sessionID, "", lensName, status, minSeverity, limit)
}

// ListObservationsScoped retrieves observations with SQL-level scope (exact/subtree) and severity
// filtering applied strictly BEFORE ORDER BY / LIMIT.
func (s *PostgresStore) ListObservationsScoped(ctx context.Context, sessionID, targetScope, lensName, status, minSeverity string, limit int) ([]*brain.MemoryNode, error) {
	return s.ListObservationsByScopeMode(ctx, sessionID, targetScope, scope.ModeSubtree, lensName, status, minSeverity, limit)
}

// ListObservationsByScopeMode retrieves observations with explicit SQL-level (targetScope, mode)
// and severity filtering applied strictly BEFORE ORDER BY / LIMIT.
func (s *PostgresStore) ListObservationsByScopeMode(ctx context.Context, sessionID, targetScope string, mode scope.Mode, lensName, status, minSeverity string, limit int) ([]*brain.MemoryNode, error) {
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
	query := fmt.Sprintf(`
	SELECT %s
	FROM memory_nodes
	WHERE derived = TRUE
	`, postgresMemoryColumns)
	var args []interface{}
	idx := 1
	if sessionID != "" {
		query += fmt.Sprintf(" AND session_id = $%d", idx)
		args = append(args, sessionID)
		idx++
	}
	query, args, idx = appendPostgresScopePredicate(query, args, idx, normScope, parsedMode)
	if lensName != "" && lensName != "all" {
		query += fmt.Sprintf(" AND source_lens = $%d", idx)
		args = append(args, lensName)
		idx++
	}
	if status != "" {
		query += fmt.Sprintf(" AND status = $%d", idx)
		args = append(args, status)
		idx++
	}
	if sevs := pgSeveritiesAtLeast(minSeverity); len(sevs) > 0 {
		placeholders := make([]string, len(sevs))
		for i, sv := range sevs {
			placeholders[i] = fmt.Sprintf("$%d", idx)
			args = append(args, sv)
			idx++
		}
		query += " AND LOWER(severity) IN (" + strings.Join(placeholders, ",") + ")"
	}
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", idx)
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []*brain.MemoryNode
	for rows.Next() {
		node, err := scanPostgresNode(rows, nil)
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

func pgSeveritiesAtLeast(minSeverity string) []string {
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

func (s *PostgresStore) reconcilePgAnchorAfterDeleteTx(ctx context.Context, tx *sql.Tx, sessionID string) {
	if sessionID == "" {
		return
	}
	var existing string
	if err := tx.QueryRowContext(ctx, "SELECT anchor_hash FROM merkle_epochs WHERE session_id = $1", sessionID).Scan(&existing); err != nil {
		return
	}
	var remaining int
	_ = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_nodes WHERE session_id = $1", sessionID).Scan(&remaining)
	if remaining == 0 {
		_, _ = s.insertPgEpochV3AnchorTx(ctx, tx, sessionID, "", "", 0)
	}
}

// Delete removes a node and its incident graph edges by ID, reconciling empty-session MERKLE_EPOCH_V3 anchors.
func (s *PostgresStore) Delete(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var sessionID string
	_ = tx.QueryRowContext(ctx, "SELECT session_id FROM memory_nodes WHERE id = $1", id).Scan(&sessionID)
	_, _ = tx.ExecContext(ctx, "DELETE FROM memory_edges WHERE source_id = $1 OR target_id = $1", id)
	if _, err := tx.ExecContext(ctx, "DELETE FROM memory_nodes WHERE id = $1", id); err != nil {
		return err
	}
	s.reconcilePgAnchorAfterDeleteTx(ctx, tx, sessionID)
	return tx.Commit()
}

// Count returns the count of memory nodes.
func (s *PostgresStore) Count(ctx context.Context, sessionPrefix string) (int, error) {
	var count int
	var err error
	if sessionPrefix == "" {
		err = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_nodes").Scan(&count)
	} else {
		err = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM memory_nodes WHERE session_id LIKE $1", sessionPrefix+"%").Scan(&count)
	}
	return count, err
}

// PurgeExpired removes memories that have exceeded their designated TTL and reconciles any emptied MERKLE_EPOCH_V3 sessions.
func (s *PostgresStore) PurgeExpired(ctx context.Context) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	nowNano := time.Now().UnixNano()
	rows, err := tx.QueryContext(ctx, "SELECT DISTINCT session_id FROM memory_nodes WHERE expires_at IS NOT NULL AND expires_at < $1", nowNano)
	if err != nil {
		return 0, err
	}
	var sessions []string
	for rows.Next() {
		var sid string
		if rows.Scan(&sid) == nil && sid != "" {
			sessions = append(sessions, sid)
		}
	}
	_ = rows.Close()

	res, err := tx.ExecContext(ctx, "DELETE FROM memory_nodes WHERE expires_at IS NOT NULL AND expires_at < $1", nowNano)
	if err != nil {
		return 0, err
	}
	for _, sid := range sessions {
		s.reconcilePgAnchorAfterDeleteTx(ctx, tx, sid)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	affected, _ := res.RowsAffected()
	return int(affected), nil
}

// Vacuum compacts tables and refreshes statistics.
func (s *PostgresStore) Vacuum(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "VACUUM ANALYZE memory_nodes;")
	return err
}

// MigrateSessionToEpochV3 non-destructively seals a legacy PostgreSQL v1/v2 session into MERKLE_EPOCH_V3
// after verifying its historical chain intact.
func (s *PostgresStore) MigrateSessionToEpochV3(ctx context.Context, sessionID string) error {
	if intact, _, badID, err := s.VerifySessionChain(ctx, sessionID); err != nil || !intact {
		return fmt.Errorf("cannot migrate tampered session %q to epoch v3 (node=%s): %v", sessionID, badID, err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", sessionID); err != nil {
		return err
	}
	var existing string
	if err := tx.QueryRowContext(ctx, "SELECT anchor_hash FROM merkle_epochs WHERE session_id = $1", sessionID).Scan(&existing); err == nil {
		return nil // Already migrated
	} else if err != sql.ErrNoRows {
		return err
	}
	var prevID, prevHash string
	var lastCreated int64
	if err := tx.QueryRowContext(ctx, "SELECT id, hash, created_at FROM memory_nodes WHERE session_id = $1 AND hash != '' ORDER BY created_at DESC LIMIT 1", sessionID).Scan(&prevID, &prevHash, &lastCreated); err != nil && err != sql.ErrNoRows {
		return err
	}
	if len(prevHash) == 128 {
		return fmt.Errorf("merkle epoch anomaly: session %q contains v3 hashes without an epoch anchor", sessionID)
	}
	if _, err := s.insertPgEpochV3AnchorTx(ctx, tx, sessionID, prevID, prevHash, lastCreated); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifySessionChain audits the full cryptographic Merkle chain directly from memory_nodes
// (without TTL filtering or 10k row caps), enforcing ML-DSA-87 signed MERKLE_EPOCH_V3 anchors
// and COPPERMIND_CNSA2_STRICT parity with SQLiteStore.
func (s *PostgresStore) VerifySessionChain(ctx context.Context, sessionID string) (bool, int, string, error) {
	var (
		hasAnchor    bool
		anchorEpoch  int
		anchorHash   string
		anchorPrevID string
		anchorPrevH  string
		anchorPrevAt int64
		anchorSig    string
		anchorPub    string
	)
	aErr := s.db.QueryRowContext(ctx, `
		SELECT epoch, anchor_hash, prev_v2_head_node_id, prev_v2_head_hash, prev_v2_head_created_at, signature, public_key
		FROM merkle_epochs
		WHERE session_id = $1
	`, sessionID).Scan(&anchorEpoch, &anchorHash, &anchorPrevID, &anchorPrevH, &anchorPrevAt, &anchorSig, &anchorPub)

	var metaAnchor, metaPub string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = $1`, "merkle_epoch_session:"+sessionID).Scan(&metaAnchor)
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = 'merkle_epoch_pubkey'`).Scan(&metaPub)

	if aErr == nil {
		hasAnchor = true
		if anchorEpoch < 3 {
			return false, 0, "", fmt.Errorf("unsupported merkle epoch %d for session %q", anchorEpoch, sessionID)
		}
		expectedAnchor := computePgEpochV3AnchorHash(sessionID, anchorPrevID, anchorPrevH, anchorPrevAt)
		if anchorHash != expectedAnchor {
			return false, 0, "", fmt.Errorf("MERKLE_EPOCH_V3 anchor hash mismatch for session %q", sessionID)
		}
		if metaAnchor != "" && metaAnchor != anchorHash {
			return false, 0, "", fmt.Errorf("merkle epoch rollback detected: anchor mismatch against vault_metadata for session %q", sessionID)
		}
		if metaPub != "" && !strings.EqualFold(metaPub, anchorPub) {
			return false, 0, "", fmt.Errorf("MERKLE_EPOCH_V3 public key mismatch against vault_metadata pin")
		}
		pubBytes, pErr := hex.DecodeString(strings.TrimSpace(anchorPub))
		sigBytes, sErr := hex.DecodeString(strings.TrimSpace(anchorSig))
		if pErr != nil || sErr != nil || !pqc.VerifyMLDSA87(pubBytes, pgEpochV3SigningPayload(anchorEpoch, sessionID, anchorPrevID, anchorPrevH, anchorPrevAt, anchorHash), sigBytes) {
			return false, 0, "", fmt.Errorf("MERKLE_EPOCH_V3 ML-DSA-87 signature verification failed for session %q", sessionID)
		}
	} else if aErr == sql.ErrNoRows {
		if metaAnchor != "" {
			return false, 0, "", fmt.Errorf("merkle epoch rollback detected: MERKLE_EPOCH_V3 anchor missing for session %q", sessionID)
		}
	} else {
		return false, 0, "", fmt.Errorf("failed to query merkle_epochs: %w", aErr)
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, session_id, category, content, created_at, prev_hash, hash, scope
		FROM memory_nodes
		WHERE session_id = $1
		ORDER BY created_at ASC
	`, sessionID)
	if err != nil {
		return false, 0, "", err
	}
	defer rows.Close()

	var prevHash string
	inV3 := false
	sawAnchorHead := !hasAnchor
	if hasAnchor && anchorPrevID == "" {
		inV3 = true
		sawAnchorHead = true
		prevHash = anchorHash
	}

	verifiedCount := 0
	for rows.Next() {
		var (
			id, sid, category, content, nPrevHash, nHash string
			createdAtNano                                int64
			nodeScope                                    sql.NullString
		)
		if err := rows.Scan(&id, &sid, &category, &content, &createdAtNano, &nPrevHash, &nHash, &nodeScope); err != nil {
			return false, verifiedCount, "", err
		}

		if nPrevHash == "" && nHash == "" {
			if hasAnchor || verifiedCount > 0 || pqc.IsCNSA2Strict() {
				return false, verifiedCount, id, fmt.Errorf("merkle integrity violation at node %s: unhashed row rejected in anchored/strict chain", id)
			}
			continue
		}

		if !hasAnchor {
			if len(nHash) == 128 {
				return false, verifiedCount, id, fmt.Errorf("merkle epoch rollback at node %s: v3 record without MERKLE_EPOCH_V3 anchor", id)
			}
			if nPrevHash != prevHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected prev_hash %s, got %s", id, prevHash, nPrevHash)
			}
			expectedHash := ComputeNodeHashScoped(nPrevHash, id, sid, nodeScope.String, category, content, createdAtNano)
			if nHash != expectedHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, expectedHash, nHash)
			}
			prevHash = nHash
			verifiedCount++
			continue
		}

		if !inV3 {
			if len(nHash) != 64 {
				return false, verifiedCount, id, fmt.Errorf("merkle epoch violation at node %s: expected legacy v1/v2 hash prior to anchor", id)
			}
			if nPrevHash != prevHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected prev_hash %s, got %s", id, prevHash, nPrevHash)
			}
			expectedHash := ComputeNodeHashScoped(nPrevHash, id, sid, nodeScope.String, category, content, createdAtNano)
			if nHash != expectedHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, expectedHash, nHash)
			}
			verifiedCount++
			if id == anchorPrevID {
				if nHash != anchorPrevH || createdAtNano != anchorPrevAt {
					return false, verifiedCount, id, fmt.Errorf("merkle epoch tamper at v2 head node %s", id)
				}
				sawAnchorHead = true
				inV3 = true
				prevHash = anchorHash
			} else {
				prevHash = nHash
			}
			continue
		}

		if len(nHash) != 128 {
			return false, verifiedCount, id, fmt.Errorf("merkle epoch rollback at node %s: non-v3 record after MERKLE_EPOCH_V3 anchor", id)
		}
		if nPrevHash != prevHash {
			return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected prev_hash %s, got %s", id, prevHash, nPrevHash)
		}
		expectedHash := ComputeNodeHashV3(nPrevHash, id, sid, nodeScope.String, category, content, createdAtNano)
		if nHash != expectedHash {
			return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, expectedHash, nHash)
		}
		prevHash = nHash
		verifiedCount++
	}
	if err := rows.Err(); err != nil {
		return false, verifiedCount, "", err
	}
	if hasAnchor && !sawAnchorHead {
		return false, verifiedCount, anchorPrevID, fmt.Errorf("merkle epoch truncation: missing v2 head node %s", anchorPrevID)
	}
	if !hasAnchor && verifiedCount > 0 && pqc.IsCNSA2Strict() {
		return false, verifiedCount, "", fmt.Errorf("legacy v2 SHA-256 chain (%d records) requires MERKLE_EPOCH_V3 migration under %s=1", verifiedCount, pqc.CNSA2StrictEnv)
	}

	return true, verifiedCount, "", nil
}

// Close releases the database connection pool.
func (s *PostgresStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
