package sqlite

import (
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/pqc"
)

const (
	// MerkleEpochV3 identifies the CNSA 2.0 SHA-512 + ML-DSA-87 anchored Merkle chain epoch.
	MerkleEpochV3 = 3

	legacyGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

	merkleEpochKeyFilename = ".merkle_epoch_mldsa87.key"
	metaEpochVersionKey    = "merkle_epoch_version"
	metaEpochPubKeyKey     = "merkle_epoch_pubkey"
	metaSessionAnchorPref  = "merkle_epoch_session:"
)

// MerkleEpochAnchor records a signed MERKLE_EPOCH_V3 transition binding a session's
// historical v1/v2 SHA-256 chain head (or empty genesis) into the v3 SHA-512 chain.
type MerkleEpochAnchor struct {
	SessionID         string `json:"session_id"`
	Epoch             int    `json:"epoch"`
	PrevV2HeadHash    string `json:"prev_v2_head_hash"`
	PrevV2HeadNodeID  string `json:"prev_v2_head_node_id"`
	PrevV2HeadCreated int64  `json:"prev_v2_head_created_at"`
	AnchorHash        string `json:"anchor_hash"`
	Signature         string `json:"signature"`
	PublicKey         string `json:"public_key"`
	CreatedAt         int64  `json:"created_at"`
}

func isMutableIndexSession(sessionID string) bool {
	return strings.HasPrefix(sessionID, "index:") || strings.HasPrefix(sessionID, "vault:")
}

func writeLenPrefixed(w interface{ Write([]byte) (int, error) }, s string) {
	_, _ = w.Write([]byte(strconv.Itoa(len(s))))
	_, _ = w.Write([]byte(":"))
	_, _ = w.Write([]byte(s))
	_, _ = w.Write([]byte("|"))
}

// computeNodeHashV3 computes the CNSA 2.0 SHA-512 domain-separated Merkle v3 chain hash
// with unambiguous length-prefixed framing over all integrity-critical node fields.
func computeNodeHashV3(prevHash, id, sessionID, nodeScope, category, content string, createdAtNano int64) string {
	h := sha512.New()
	_, _ = h.Write([]byte("cm-v3|"))
	writeLenPrefixed(h, prevHash)
	writeLenPrefixed(h, id)
	writeLenPrefixed(h, sessionID)
	writeLenPrefixed(h, nodeScope)
	writeLenPrefixed(h, category)
	writeLenPrefixed(h, content)
	_, _ = h.Write([]byte(strconv.FormatInt(createdAtNano, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

func computeEpochV3AnchorHash(sessionID, prevV2NodeID, prevV2Hash string, prevV2Created int64) string {
	h := sha512.New()
	_, _ = h.Write([]byte("MERKLE_EPOCH_V3|"))
	writeLenPrefixed(h, sessionID)
	writeLenPrefixed(h, prevV2NodeID)
	writeLenPrefixed(h, prevV2Hash)
	_, _ = h.Write([]byte(strconv.FormatInt(prevV2Created, 10)))
	return hex.EncodeToString(h.Sum(nil))
}

func epochV3SigningPayload(a *MerkleEpochAnchor) []byte {
	var sb strings.Builder
	sb.WriteString("coppermind:merkle-epoch-v3:")
	sb.WriteString(strconv.Itoa(a.Epoch))
	sb.WriteByte('|')
	writeLenPrefixed(&sb, a.SessionID)
	writeLenPrefixed(&sb, a.PrevV2HeadNodeID)
	writeLenPrefixed(&sb, a.PrevV2HeadHash)
	sb.WriteString(strconv.FormatInt(a.PrevV2HeadCreated, 10))
	sb.WriteByte('|')
	writeLenPrefixed(&sb, a.AnchorHash)
	return []byte(sb.String())
}

func (s *SQLiteStore) getOrCreateEpochKey() (*mldsa.PrivateKey, error) {
	s.epochKeyMu.Lock()
	defer s.epochKeyMu.Unlock()
	if s.epochPriv != nil {
		return s.epochPriv, nil
	}
	if s.dbPath == "" || s.dbPath == ":memory:" || strings.HasPrefix(s.dbPath, "file:") {
		priv, err := pqc.GenerateMLDSA87()
		if err != nil {
			return nil, err
		}
		s.epochPriv = priv
		return priv, nil
	}
	priv, err := pqc.LoadOrCreateMLDSA87SeedKey(filepath.Dir(s.dbPath), merkleEpochKeyFilename)
	if err != nil {
		return nil, err
	}
	s.epochPriv = priv
	return priv, nil
}

func isFileBackedDBPath(dbPath string) bool {
	return dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:")
}

// loadExistingDiskEpochKeyAt validates permissions and loads an existing on-disk ML-DSA-87 epoch
// key without ever creating a new key file. Returns (nil, "", nil) ONLY when dbPath is non-file-backed
// or the key file does not exist on disk.
func loadExistingDiskEpochKeyAt(dbPath string) (*mldsa.PrivateKey, string, error) {
	if !isFileBackedDBPath(dbPath) {
		return nil, "", nil
	}
	keyPath := filepath.Join(filepath.Dir(dbPath), merkleEpochKeyFilename)
	fi, err := os.Lstat(keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", nil
		}
		return nil, "", fmt.Errorf("stat merkle epoch disk key: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("merkle epoch disk key %s is a symlink (refused fail-closed)", keyPath)
	}
	// Re-validate permissions and integrity on disk rather than relying solely on a cached key,
	// so runtime chmod/tampering of .merkle_epoch_mldsa87.key is caught fail-closed.
	priv, err := pqc.LoadOrCreateMLDSA87SeedKey(filepath.Dir(dbPath), merkleEpochKeyFilename)
	if err != nil {
		return nil, "", fmt.Errorf("merkle epoch disk key verification failed: %w", err)
	}
	return priv, hex.EncodeToString(priv.PublicKey().Bytes()), nil
}

// loadExistingDiskEpochPubHex returns the on-disk vault ML-DSA-87 epoch public key hex if the key file exists.
// Returns ("", nil) ONLY when no key file exists on disk (or for :memory: DBs).
// Fails closed on any permission violation (e.g., 0644), symlink swap, or unreadable/corrupt key file.
func (s *SQLiteStore) loadExistingDiskEpochPubHex() (string, error) {
	if !isFileBackedDBPath(s.dbPath) {
		s.epochKeyMu.Lock()
		defer s.epochKeyMu.Unlock()
		if s.epochPriv != nil {
			return hex.EncodeToString(s.epochPriv.PublicKey().Bytes()), nil
		}
		return "", nil
	}
	priv, pubHex, err := loadExistingDiskEpochKeyAt(s.dbPath)
	if err != nil || priv == nil {
		return pubHex, err
	}
	s.epochKeyMu.Lock()
	s.epochPriv = priv
	s.epochKeyMu.Unlock()
	return pubHex, nil
}

func queryMerkleEpochTx(tx *sql.Tx, sessionID string) (*MerkleEpochAnchor, error) {
	var a MerkleEpochAnchor
	err := tx.QueryRow(`
		SELECT session_id, epoch, prev_v2_head_hash, prev_v2_head_node_id, prev_v2_head_created_at,
		       anchor_hash, signature, public_key, created_at
		FROM merkle_epochs
		WHERE session_id = ?
	`, sessionID).Scan(
		&a.SessionID, &a.Epoch, &a.PrevV2HeadHash, &a.PrevV2HeadNodeID, &a.PrevV2HeadCreated,
		&a.AnchorHash, &a.Signature, &a.PublicKey, &a.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// GetMerkleEpoch returns the persisted MERKLE_EPOCH_V3 anchor for sessionID, or nil if unmigrated.
func (s *SQLiteStore) GetMerkleEpoch(ctx context.Context, sessionID string) (*MerkleEpochAnchor, error) {
	var a MerkleEpochAnchor
	err := s.db.QueryRowContext(ctx, `
		SELECT session_id, epoch, prev_v2_head_hash, prev_v2_head_node_id, prev_v2_head_created_at,
		       anchor_hash, signature, public_key, created_at
		FROM merkle_epochs
		WHERE session_id = ?
	`, sessionID).Scan(
		&a.SessionID, &a.Epoch, &a.PrevV2HeadHash, &a.PrevV2HeadNodeID, &a.PrevV2HeadCreated,
		&a.AnchorHash, &a.Signature, &a.PublicKey, &a.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *SQLiteStore) createMerkleEpochV3AnchorTx(tx *sql.Tx, sessionID, prevV2NodeID, prevV2Hash string, prevV2Created int64) (*MerkleEpochAnchor, error) {
	priv, err := s.getOrCreateEpochKey()
	if err != nil {
		return nil, fmt.Errorf("load merkle epoch ML-DSA-87 key: %w", err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())

	// Fail closed if vault_metadata is already pinned to a different ML-DSA-87 key
	// (e.g., raw DB file copied manually without using `coppermind import`).
	var existingMetaPub string
	if mErr := tx.QueryRow(`SELECT value FROM vault_metadata WHERE key = ?`, metaEpochPubKeyKey).Scan(&existingMetaPub); mErr == nil && existingMetaPub != "" {
		if !strings.EqualFold(existingMetaPub, pubHex) {
			return nil, fmt.Errorf("merkle epoch key mismatch: vault_metadata pins a different ML-DSA-87 key than local %s (restore matching key or use 'coppermind import')", merkleEpochKeyFilename)
		}
	}

	anchorHash := computeEpochV3AnchorHash(sessionID, prevV2NodeID, prevV2Hash, prevV2Created)
	anchor := &MerkleEpochAnchor{
		SessionID:         sessionID,
		Epoch:             MerkleEpochV3,
		PrevV2HeadHash:    prevV2Hash,
		PrevV2HeadNodeID:  prevV2NodeID,
		PrevV2HeadCreated: prevV2Created,
		AnchorHash:        anchorHash,
		PublicKey:         pubHex,
		CreatedAt:         time.Now().UTC().UnixNano(),
	}
	sig, err := pqc.SignMLDSA87(priv, epochV3SigningPayload(anchor))
	if err != nil {
		return nil, fmt.Errorf("sign MERKLE_EPOCH_V3 anchor: %w", err)
	}
	anchor.Signature = hex.EncodeToString(sig)

	_, err = tx.Exec(`
		INSERT OR REPLACE INTO merkle_epochs (
			session_id, epoch, prev_v2_head_hash, prev_v2_head_node_id, prev_v2_head_created_at,
			anchor_hash, signature, public_key, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, anchor.SessionID, anchor.Epoch, anchor.PrevV2HeadHash, anchor.PrevV2HeadNodeID, anchor.PrevV2HeadCreated,
		anchor.AnchorHash, anchor.Signature, anchor.PublicKey, anchor.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("persist MERKLE_EPOCH_V3 anchor: %w", err)
	}

	_, err = tx.Exec(`INSERT OR REPLACE INTO vault_metadata (key, value) VALUES (?, ?)`, metaEpochVersionKey, strconv.Itoa(MerkleEpochV3))
	if err != nil {
		return nil, fmt.Errorf("update vault_metadata epoch version: %w", err)
	}
	_, err = tx.Exec(`INSERT OR IGNORE INTO vault_metadata (key, value) VALUES (?, ?)`, metaEpochPubKeyKey, pubHex)
	if err != nil {
		return nil, fmt.Errorf("persist vault_metadata epoch pubkey: %w", err)
	}
	_, err = tx.Exec(`INSERT OR REPLACE INTO vault_metadata (key, value) VALUES (?, ?)`, metaSessionAnchorPref+sessionID, anchorHash)
	if err != nil {
		return nil, fmt.Errorf("persist vault_metadata session anchor: %w", err)
	}
	return anchor, nil
}

// reconcileAnchorAfterDeleteTx keeps MERKLE_EPOCH_V3 state coherent when legitimate API
// delete/purge/prune operations empty a session completely.
// Note: when 128-hex v3 rows remain in a mutable index:/vault: session after pruning a legacy v2 chunk,
// the existing MERKLE_EPOCH_V3 anchor MUST be preserved so subsequent v3 appends stay valid.
func (s *SQLiteStore) reconcileAnchorAfterDeleteTx(tx *sql.Tx, sessionID, _ string) {
	if sessionID == "" {
		return
	}
	anchor, err := queryMerkleEpochTx(tx, sessionID)
	if err != nil || anchor == nil {
		return
	}
	var remaining int
	_ = tx.QueryRow(`SELECT COUNT(*) FROM memory_nodes WHERE session_id = ?`, sessionID).Scan(&remaining)
	if remaining == 0 {
		// Session is now completely empty after legitimate Delete/PurgeExpired/Prune:
		// re-anchor cleanly at genesis v3 so future writes never fail with a dangling anchor.
		_, _ = s.createMerkleEpochV3AnchorTx(tx, sessionID, "", "", 0)
	}
}

// MigrateSessionToEpochV3 non-destructively seals an existing v1/v2 session into MERKLE_EPOCH_V3
// by verifying its historical SHA-256 chain first and anchoring its final v2 head hash under
// an ML-DSA-87 signed SHA-512 epoch record. Idempotent if the session is already at epoch 3.
func (s *SQLiteStore) MigrateSessionToEpochV3(ctx context.Context, sessionID string) (*MerkleEpochAnchor, error) {
	if existing, err := s.GetMerkleEpoch(ctx, sessionID); err != nil {
		return nil, err
	} else if existing != nil {
		return existing, nil
	}

	// Fail closed: never seal an already-tampered historical v1/v2 chain.
	if intact, _, badID, err := s.VerifySessionChain(ctx, sessionID); err != nil || !intact {
		return nil, fmt.Errorf("cannot migrate tampered session %q to epoch v3 (node=%s): %v", sessionID, badID, err)
	}

	var created *MerkleEpochAnchor
	err := s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		if existing, err := queryMerkleEpochTx(tx, sessionID); err != nil {
			return err
		} else if existing != nil {
			created = existing
			return nil
		}

		var prevID, prevHash string
		var lastCreated int64
		err := tx.QueryRow(`
			SELECT id, hash, created_at
			FROM memory_nodes
			WHERE session_id = ? AND hash != ''
			ORDER BY created_at DESC, rowid DESC
			LIMIT 1
		`, sessionID).Scan(&prevID, &prevHash, &lastCreated)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if len(prevHash) == 128 {
			return fmt.Errorf("merkle epoch anomaly: session %q contains v3 hashes without an epoch anchor", sessionID)
		}
		anchor, err := s.createMerkleEpochV3AnchorTx(tx, sessionID, prevID, prevHash, lastCreated)
		if err != nil {
			return err
		}
		created = anchor
		return nil
	})
	return created, err
}

func verifyAnchorSignatureOnly(anchor *MerkleEpochAnchor, expectedMetaPub string) error {
	if anchor == nil {
		return errors.New("nil MERKLE_EPOCH_V3 anchor")
	}
	if anchor.Epoch < MerkleEpochV3 {
		return fmt.Errorf("unsupported merkle epoch %d (expected >= %d)", anchor.Epoch, MerkleEpochV3)
	}
	expectedAnchorHash := computeEpochV3AnchorHash(
		anchor.SessionID,
		anchor.PrevV2HeadNodeID,
		anchor.PrevV2HeadHash,
		anchor.PrevV2HeadCreated,
	)
	if anchor.AnchorHash != expectedAnchorHash {
		return fmt.Errorf("MERKLE_EPOCH_V3 anchor hash mismatch for session %q", anchor.SessionID)
	}
	pubBytes, err := hex.DecodeString(strings.TrimSpace(anchor.PublicKey))
	if err != nil || len(pubBytes) != pqc.MLDSA87PublicKeySize {
		return fmt.Errorf("MERKLE_EPOCH_V3 invalid ML-DSA-87 public key for session %q", anchor.SessionID)
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(anchor.Signature))
	if err != nil || len(sigBytes) != pqc.MLDSA87SignatureSize {
		return fmt.Errorf("MERKLE_EPOCH_V3 invalid ML-DSA-87 signature length for session %q", anchor.SessionID)
	}
	if expectedMetaPub != "" && !strings.EqualFold(expectedMetaPub, anchor.PublicKey) {
		return fmt.Errorf("MERKLE_EPOCH_V3 public key mismatch against vault_metadata pin")
	}
	if !pqc.VerifyMLDSA87(pubBytes, epochV3SigningPayload(anchor), sigBytes) {
		return fmt.Errorf("MERKLE_EPOCH_V3 ML-DSA-87 signature verification failed for session %q", anchor.SessionID)
	}
	return nil
}

func (s *SQLiteStore) verifyEpochAnchor(ctx context.Context, anchor *MerkleEpochAnchor) error {
	var metaPub string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = ?`, metaEpochPubKeyKey).Scan(&metaPub)

	if err := verifyAnchorSignatureOnly(anchor, metaPub); err != nil {
		return err
	}

	diskPub, err := s.loadExistingDiskEpochPubHex()
	if err != nil {
		return err
	}
	if diskPub != "" && !strings.EqualFold(diskPub, anchor.PublicKey) {
		return fmt.Errorf("MERKLE_EPOCH_V3 public key mismatch against vault disk key")
	}
	return nil
}

func (s *SQLiteStore) lookupMetaSessionAnchor(ctx context.Context, sessionID string) string {
	var val string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = ?`, metaSessionAnchorPref+sessionID).Scan(&val)
	return strings.TrimSpace(val)
}

func (s *SQLiteStore) lookupMetaEpochVersion(ctx context.Context) (int, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = ?`, metaEpochVersionKey).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	parsed, pErr := strconv.Atoi(strings.TrimSpace(val))
	if pErr != nil {
		return 0, true, fmt.Errorf("tampered vault_metadata.%s value %q", metaEpochVersionKey, val)
	}
	return parsed, true, nil
}

// VerifyAndResealImportedMerkleEpochs verifies every MERKLE_EPOCH_V3 anchor inside an imported
// snapshot SQLite DB (fail-closed if any anchor or signature is invalid) and re-signs them under
// targetVaultDir's local ML-DSA-87 epoch key so cross-machine and existing-directory restores
// maintain strict single-key pinning for both imported and newly created sessions.
func VerifyAndResealImportedMerkleEpochs(ctx context.Context, tempDBPath, targetVaultDir string) error {
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(DELETE)", tempDBPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open imported snapshot DB: %w", err)
	}
	defer func() {
		_ = db.Close()
		_ = os.Remove(tempDBPath + "-wal")
		_ = os.Remove(tempDBPath + "-shm")
	}()

	var tblName string
	if err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='merkle_epochs'`).Scan(&tblName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil // Pre-v0.13.0 snapshot without merkle_epochs table
		}
		return fmt.Errorf("inspect snapshot schema: %w", err)
	}

	var snapMetaPub string
	_ = db.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = ?`, metaEpochPubKeyKey).Scan(&snapMetaPub)

	rows, err := db.QueryContext(ctx, `
		SELECT session_id, epoch, prev_v2_head_hash, prev_v2_head_node_id, prev_v2_head_created_at,
		       anchor_hash, signature, public_key, created_at
		FROM merkle_epochs
	`)
	if err != nil {
		return fmt.Errorf("read imported merkle_epochs: %w", err)
	}
	var anchors []MerkleEpochAnchor
	for rows.Next() {
		var a MerkleEpochAnchor
		if err := rows.Scan(
			&a.SessionID, &a.Epoch, &a.PrevV2HeadHash, &a.PrevV2HeadNodeID, &a.PrevV2HeadCreated,
			&a.AnchorHash, &a.Signature, &a.PublicKey, &a.CreatedAt,
		); err != nil {
			rows.Close()
			return fmt.Errorf("scan imported merkle_epoch: %w", err)
		}
		if err := verifyAnchorSignatureOnly(&a, snapMetaPub); err != nil {
			rows.Close()
			return fmt.Errorf("imported snapshot contains invalid MERKLE_EPOCH_V3 anchor: %w", err)
		}
		anchors = append(anchors, a)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(anchors) == 0 && snapMetaPub == "" {
		return nil
	}

	localPriv, err := pqc.LoadOrCreateMLDSA87SeedKey(targetVaultDir, merkleEpochKeyFilename)
	if err != nil {
		return fmt.Errorf("load/create target vault ML-DSA-87 epoch key: %w", err)
	}
	localPubHex := hex.EncodeToString(localPriv.PublicKey().Bytes())

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reseal tx: %w", err)
	}
	defer tx.Rollback()

	for i := range anchors {
		a := &anchors[i]
		a.PublicKey = localPubHex
		sig, sErr := pqc.SignMLDSA87(localPriv, epochV3SigningPayload(a))
		if sErr != nil {
			return fmt.Errorf("reseal MERKLE_EPOCH_V3 anchor for session %q: %w", a.SessionID, sErr)
		}
		a.Signature = hex.EncodeToString(sig)
		if _, err := tx.ExecContext(ctx, `
			UPDATE merkle_epochs SET signature = ?, public_key = ? WHERE session_id = ?
		`, a.Signature, a.PublicKey, a.SessionID); err != nil {
			return fmt.Errorf("update resealed anchor for %q: %w", a.SessionID, err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT OR REPLACE INTO vault_metadata (key, value) VALUES (?, ?)
		`, metaSessionAnchorPref+a.SessionID, a.AnchorHash); err != nil {
			return fmt.Errorf("update resealed session pin for %q: %w", a.SessionID, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO vault_metadata (key, value) VALUES (?, ?)`, metaEpochVersionKey, strconv.Itoa(MerkleEpochV3)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO vault_metadata (key, value) VALUES (?, ?)`, metaEpochPubKeyKey, localPubHex); err != nil {
		return err
	}
	return tx.Commit()
}
