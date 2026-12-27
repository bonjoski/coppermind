package sqlite

import (
	"context"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

// ScopeUpdate describes a deterministic scope backfill mutation for a single node.
type ScopeUpdate struct {
	ID        string
	SessionID string
	NewScope  string
}

// LegacySealPreview describes one session with contiguous leading pre-v1 unhashed rows
// eligible to be sealed into the session's Merkle chain.
type LegacySealPreview struct {
	SessionID    string `json:"session_id"`
	UnhashedRows int    `json:"unhashed_rows"`
	HasV3Anchor  bool   `json:"has_v3_anchor"`
}

// DBPath returns the filesystem path (or :memory:) backing this SQLiteStore.
func (s *SQLiteStore) DBPath() string {
	return s.dbPath
}

// QueryDistinctSessions returns all distinct session_id values present in memory_nodes.
func QueryDistinctSessions(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT session_id FROM memory_nodes ORDER BY session_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []string
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		if sid != "" {
			sessions = append(sessions, sid)
		}
	}
	return sessions, rows.Err()
}

// ListDistinctSessions returns all distinct session_id values in memory_nodes.
func (s *SQLiteStore) ListDistinctSessions(ctx context.Context) ([]string, error) {
	return QueryDistinctSessions(ctx, s.db)
}

// QueryScopeInferenceMaps gathers deterministic scope inference hints from existing
// scoped memory_nodes and indexed_files without mutating the database.
func QueryScopeInferenceMaps(ctx context.Context, db *sql.DB) (orgCounts map[string]int, repoToScope map[string]string, indexedRoots []string, err error) {
	orgCounts = make(map[string]int)
	repoToScope = make(map[string]string)

	rows, err := db.QueryContext(ctx, `
		SELECT scope, metadata_json
		FROM memory_nodes
		WHERE scope != ''
		  AND category != 'quarantined_observations'
		  AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var sc string
		var metaRaw sql.NullString
		if scanErr := rows.Scan(&sc, &metaRaw); scanErr != nil {
			return nil, nil, nil, scanErr
		}
		norm, nErr := scope.Normalize(sc)
		if nErr != nil || norm == "" {
			continue
		}
		if norm != "unscoped" && !strings.HasPrefix(norm, "unscoped/") {
			firstSeg := strings.SplitN(norm, "/", 2)[0]
			if firstSeg != "" {
				orgCounts[firstSeg]++
			}
		}
		if metaRaw.Valid && strings.TrimSpace(metaRaw.String) != "" {
			var meta map[string]string
			if json.Unmarshal([]byte(metaRaw.String), &meta) == nil {
				if repo := strings.ToLower(strings.TrimSpace(meta["git_repo"])); repo != "" {
					if !strings.HasPrefix(norm, "unscoped/") {
						// Prefer canonical depth-2 <org>/<repo> scopes over deeper sub-scopes.
						existing, ok := repoToScope[repo]
						if !ok || (scope.Depth(norm) == 2 && scope.Depth(existing) != 2) {
							repoToScope[repo] = norm
						}
					}
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, err
	}

	var idxTable string
	if tblErr := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='indexed_files'`).Scan(&idxTable); tblErr == nil && idxTable == "indexed_files" {
		idxRows, idxErr := db.QueryContext(ctx, `SELECT DISTINCT repo_root FROM indexed_files WHERE repo_root != ''`)
		if idxErr == nil {
			defer idxRows.Close()
			for idxRows.Next() {
				var root string
				if sErr := idxRows.Scan(&root); sErr == nil && strings.TrimSpace(root) != "" {
					indexedRoots = append(indexedRoots, root)
				}
			}
		}
	}

	return orgCounts, repoToScope, indexedRoots, nil
}

// QueryScopeBackfillCandidates returns all memory_nodes currently carrying scope = ''.
func QueryScopeBackfillCandidates(ctx context.Context, db *sql.DB) ([]*brain.MemoryNode, error) {
	query := "SELECT " + sqliteMemoryColumns + " FROM memory_nodes WHERE scope = '' ORDER BY created_at ASC, rowid ASC"
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []*brain.MemoryNode
	for rows.Next() {
		n, sErr := scanNode(rows)
		if sErr != nil {
			return nil, sErr
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// QueryMemoryScopesByID resolves existing non-empty scopes for parent lookup.
func QueryMemoryScopesByID(ctx context.Context, db *sql.DB, ids []string) (map[string]string, error) {
	out := make(map[string]string)
	if len(ids) == 0 {
		return out, nil
	}
	const batchSize = 400
	for i := 0; i < len(ids); i += batchSize {
		end := i + batchSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[i:end]
		ph := strings.TrimRight(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for j, id := range chunk {
			args[j] = id
		}
		rows, err := db.QueryContext(ctx, "SELECT id, scope FROM memory_nodes WHERE scope != '' AND id IN ("+ph+")", args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, sc string
			if sErr := rows.Scan(&id, &sc); sErr == nil {
				out[id] = sc
			}
		}
		_ = rows.Close()
	}
	return out, nil
}

// QueryPendingInboxTickets returns all pending_lens_tickets with status = 'pending'.
func QueryPendingInboxTickets(ctx context.Context, db *sql.DB) ([]storage.PendingLensTicket, error) {
	var tbl string
	if err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='pending_lens_tickets'`).Scan(&tbl); err != nil {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id, lens_name, commit_sha, memory_id, repo_name, branch_name, summary, scope, matched_sinks_json, status, created_at, resolved_at
		FROM pending_lens_tickets
		WHERE status = 'pending'
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []storage.PendingLensTicket
	for rows.Next() {
		var t storage.PendingLensTicket
		var sinksJSON string
		var createdNano int64
		var resolvedNano sql.NullInt64
		if err := rows.Scan(&t.ID, &t.LensName, &t.CommitSHA, &t.MemoryID, &t.RepoName, &t.BranchName, &t.Summary, &t.Scope, &sinksJSON, &t.Status, &createdNano, &resolvedNano); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(sinksJSON), &t.MatchedSinks)
		t.CreatedAt = time.Unix(0, createdNano)
		if resolvedNano.Valid {
			rt := time.Unix(0, resolvedNano.Int64)
			t.ResolvedAt = &rt
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// QueryConsolidatableCommits returns untouched (access_count == 0) active trusted local git_commit
// nodes older than cutoffTime whose authority_tier is strictly below TIER_2 (TIER_3_EPISODIC / TIER_4_SCRATCHPAD).
func QueryConsolidatableCommits(ctx context.Context, db *sql.DB, cutoffTime time.Time) ([]*brain.MemoryNode, error) {
	query := "SELECT " + sqliteMemoryColumns + `
		FROM memory_nodes
		WHERE category = 'git_commit'
		  AND derived = 0
		  AND access_count = 0
		  AND provenance = 'TRUST_LOCAL_WORKSPACE'
		  AND created_at < ?
		  AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)
		  AND authority_tier IN ('TIER_3_EPISODIC', 'TIER_4_SCRATCHPAD')
		ORDER BY scope ASC, created_at ASC, rowid ASC`
	rows, err := db.QueryContext(ctx, query, cutoffTime.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*brain.MemoryNode
	for rows.Next() {
		n, sErr := scanNode(rows)
		if sErr != nil {
			return nil, sErr
		}
		if n.Metadata != nil && n.Metadata["consolidated_into"] != "" {
			continue
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// QueryQuarantinedObservations returns all memory_nodes currently partitioned as quarantined_observations.
func QueryQuarantinedObservations(ctx context.Context, db *sql.DB) ([]*brain.MemoryNode, error) {
	query := "SELECT " + sqliteMemoryColumns + `
		FROM memory_nodes
		WHERE category = 'quarantined_observations'
		ORDER BY created_at ASC, rowid ASC`
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*brain.MemoryNode
	for rows.Next() {
		n, sErr := scanNode(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ApplyScopeBackfillTx atomically verifies and applies scope updates per session inside RunWriteTx,
// failing closed if any target session already has a broken Merkle chain and re-chaining
// affected sessions so VerifySessionChain remains intact.
func (s *SQLiteStore) ApplyScopeBackfillTx(ctx context.Context, updatesBySession map[string][]ScopeUpdate) (int, error) {
	diskPub, diskErr := s.loadExistingDiskEpochPubHex()
	if diskErr != nil {
		return 0, fmt.Errorf("merkle disk key verification failed: %w", diskErr)
	}
	total := 0
	nowNano := time.Now().UTC().UnixNano()
	for sessionID, updates := range updatesBySession {
		if len(updates) == 0 {
			continue
		}

		updatedInSess := 0
		err := s.RunWriteTx(ctx, func(tx *sql.Tx) error {
			if intact, _, badID, vErr := s.verifySessionChainTx(tx, sessionID, diskPub); vErr != nil || !intact {
				return fmt.Errorf("refusing scope backfill on session %q with invalid Merkle chain (node=%s): %v", sessionID, badID, vErr)
			}
			for _, u := range updates {
				norm, nErr := scope.Normalize(u.NewScope)
				if nErr != nil || norm == "" {
					continue
				}
				res, execErr := tx.Exec(`
					UPDATE memory_nodes
					SET scope = ?, updated_at = ?
					WHERE id = ? AND session_id = ? AND scope = ''
				`, norm, nowNano, u.ID, sessionID)
				if execErr != nil {
					return execErr
				}
				n, _ := res.RowsAffected()
				updatedInSess += int(n)
			}
			if updatedInSess == 0 {
				return nil
			}
			return s.rechainSessionTx(tx, sessionID)
		})
		if err != nil {
			return total, err
		}
		total += updatedInSess
	}
	return total, nil
}

// DismissPendingInboxTickets bulk-dismisses specific pending inbox ticket IDs inside RunWriteTx.
func (s *SQLiteStore) DismissPendingInboxTickets(ctx context.Context, ids []string) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	nowNano := time.Now().UTC().UnixNano()
	total := 0
	const batchSize = 400
	err := s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		for i := 0; i < len(ids); i += batchSize {
			end := i + batchSize
			if end > len(ids) {
				end = len(ids)
			}
			chunk := ids[i:end]
			ph := strings.TrimRight(strings.Repeat("?,", len(chunk)), ",")
			args := make([]any, 0, len(chunk)+1)
			args = append(args, nowNano)
			for _, id := range chunk {
				args = append(args, id)
			}
			res, execErr := tx.Exec(`
				UPDATE pending_lens_tickets
				SET status = 'dismissed', resolved_at = ?
				WHERE status = 'pending' AND id IN (`+ph+`)
			`, args...)
			if execErr != nil {
				return execErr
			}
			n, _ := res.RowsAffected()
			total += int(n)
		}
		return nil
	})
	return total, err
}

// ApplyCommitConsolidationCluster atomically stores a compact TIER_3_DERIVED summary node,
// marks eligible untouched TIER_3_EPISODIC/TIER_4_SCRATCHPAD git_commit targets SUPERSEDED
// (preserving TIER_0/TIER_1/TIER_2 immutability and existing Merkle fields), and inserts
// append-only memory_supersessions audit records inside RunWriteTx.
func (s *SQLiteStore) ApplyCommitConsolidationCluster(
	ctx context.Context,
	summary *brain.MemoryNode,
	targetIDs []string,
	rationale, advisoryRef, authorIdentity, authorRole string,
) (int, error) {
	if summary == nil || len(targetIDs) == 0 {
		return 0, nil
	}
	if summary.CreatedAt.IsZero() {
		summary.CreatedAt = time.Now().UTC()
	}
	if summary.UpdatedAt.IsZero() {
		summary.UpdatedAt = time.Now().UTC()
	}

	supersededCount := 0
	nowNano := time.Now().UTC().UnixNano()
	err := s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		if err := s.storeNodeTx(tx, summary); err != nil {
			return err
		}

		for _, targetID := range targetIDs {
		res, execErr := tx.Exec(`
				UPDATE memory_nodes
				SET lifecycle_status = ?, superseded_by_id = ?, updated_at = ?
				WHERE id = ?
				  AND category = 'git_commit'
				  AND derived = 0
				  AND access_count = 0
				  AND provenance = 'TRUST_LOCAL_WORKSPACE'
				  AND scope = ?
				  AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)
				  AND authority_tier IN ('TIER_3_EPISODIC', 'TIER_4_SCRATCHPAD')
			`, string(authz.StatusSuperseded), summary.ID, nowNano, targetID, summary.Scope)
			if execErr != nil {
				return execErr
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				continue
			}
			supersededCount += int(n)

			sum := sha512.Sum512([]byte("sup:" + summary.ID + ":" + targetID))
			supID := "sup-" + hex.EncodeToString(sum[:12])
			if _, supErr := tx.Exec(`
				INSERT INTO memory_supersessions (
					id, superseding_id, superseded_id, rationale, advisory_ref, author_identity, author_role, created_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (id) DO NOTHING
			`, supID, summary.ID, targetID, rationale, advisoryRef, authorIdentity, authorRole, nowNano); supErr != nil {
				return supErr
			}
		}

		if supersededCount == 0 {
			return fmt.Errorf("no eligible untouched episodic commits remained for cluster (%s)", summary.Scope)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return supersededCount, nil
}

// ApplyUnquarantineBySession verifies Merkle integrity inside RunWriteTx and restores
// verified clean signed-commit nodes from quarantined_observations back to ACTIVE,
// preserving audit metadata and re-chaining each affected session's Merkle v2/v3 hashes.
func (s *SQLiteStore) ApplyUnquarantineBySession(ctx context.Context, updatesBySession map[string][]*brain.MemoryNode) (int, error) {
	diskPub, diskErr := s.loadExistingDiskEpochPubHex()
	if diskErr != nil {
		return 0, fmt.Errorf("merkle disk key verification failed: %w", diskErr)
	}
	total := 0
	nowNano := time.Now().UTC().UnixNano()
	for sessionID, nodes := range updatesBySession {
		if len(nodes) == 0 {
			continue
		}

		restoredInSess := 0
		err := s.RunWriteTx(ctx, func(tx *sql.Tx) error {
			if intact, _, badID, vErr := s.verifySessionChainTx(tx, sessionID, diskPub); vErr != nil || !intact {
				return fmt.Errorf("refusing unquarantine on session %q with invalid Merkle chain (node=%s): %v", sessionID, badID, vErr)
			}
			for _, n := range nodes {
				metaJSON, mErr := json.Marshal(n.Metadata)
				if mErr != nil {
					return mErr
				}
				derivedInt := 0
				if n.Derived {
					derivedInt = 1
				}
				res, execErr := tx.Exec(`
					UPDATE memory_nodes
					SET category = ?,
					    lifecycle_status = ?,
					    authority_tier = ?,
					    derived = ?,
					    provenance = ?,
					    metadata_json = ?,
					    updated_at = ?
					WHERE id = ? AND session_id = ? AND category = 'quarantined_observations'
				`, n.Category, n.LifecycleStatus, n.AuthorityTier, derivedInt, string(n.Provenance), string(metaJSON), nowNano, n.ID, sessionID)
				if execErr != nil {
					return execErr
				}
				cnt, _ := res.RowsAffected()
				if cnt == 0 {
					continue
				}
				restoredInSess += int(cnt)
				_, _ = tx.Exec(`DELETE FROM memory_fts WHERE id = ?`, n.ID)
				if _, ftsErr := tx.Exec(`INSERT INTO memory_fts(id, session_id, category, content) VALUES (?, ?, ?, ?)`,
					n.ID, n.SessionID, n.Category, n.Content); ftsErr != nil {
					return ftsErr
				}
			}
			if restoredInSess == 0 {
				return nil
			}
			return s.rechainSessionTx(tx, sessionID)
		})
		if err != nil {
			return total, err
		}
		total += restoredInSess
	}
	return total, nil
}

// verifySessionChainTx audits the cryptographic Merkle chain for sessionID inside an active
// write transaction (preventing TOCTOU tampering between verification and maintenance updates).
func (s *SQLiteStore) verifySessionChainTx(tx *sql.Tx, sessionID, diskPub string) (bool, int, string, error) {
	anchor, err := queryMerkleEpochTx(tx, sessionID)
	if err != nil {
		return false, 0, "", fmt.Errorf("load merkle epoch anchor: %w", err)
	}

	var metaVerVal string
	hasMetaVer := false
	metaVer := 0
	if mErr := tx.QueryRow(`SELECT value FROM vault_metadata WHERE key = ?`, metaEpochVersionKey).Scan(&metaVerVal); mErr == nil {
		hasMetaVer = true
		parsed, pErr := parseIntStrict(metaVerVal)
		if pErr != nil {
			return false, 0, "", fmt.Errorf("tampered vault_metadata.%s value %q", metaEpochVersionKey, metaVerVal)
		}
		metaVer = parsed
	}
	var metaAnchor string
	_ = tx.QueryRow(`SELECT value FROM vault_metadata WHERE key = ?`, metaSessionAnchorPref+sessionID).Scan(&metaAnchor)
	metaAnchor = strings.TrimSpace(metaAnchor)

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
		var metaPub string
		_ = tx.QueryRow(`SELECT value FROM vault_metadata WHERE key = ?`, metaEpochPubKeyKey).Scan(&metaPub)
		if err := verifyAnchorSignatureOnly(anchor, metaPub); err != nil {
			return false, 0, "", err
		}
		if diskPub != "" && !strings.EqualFold(diskPub, anchor.PublicKey) {
			return false, 0, "", fmt.Errorf("MERKLE_EPOCH_V3 public key mismatch against vault disk key")
		}
	}

	rows, err := tx.Query(`
		SELECT id, session_id, category, content, created_at, prev_hash, hash, scope
		FROM memory_nodes
		WHERE session_id = ?
		ORDER BY created_at ASC, rowid ASC
	`, sessionID)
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
			computed := computeNodeHashScoped(prevHash, id, sid, nodeScope.String, category, content, createdAtNano)
			if computed != storedHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, computed, storedHash)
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
			computed := computeNodeHashScoped(prevHash, id, sid, nodeScope.String, category, content, createdAtNano)
			if computed != storedHash {
				return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, computed, storedHash)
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
		if len(storedHash) != 128 {
			return false, verifiedCount, id, fmt.Errorf("merkle epoch rollback detected at node %s: non-v3 hash after MERKLE_EPOCH_V3 anchor", id)
		}
		if prevHash != expectedPrevHash {
			return false, verifiedCount, id, fmt.Errorf("cryptographic chain break at node %s: expected prev_hash %s, got %s", id, expectedPrevHash, prevHash)
		}
		computed := computeNodeHashV3(prevHash, id, sid, nodeScope.String, category, content, createdAtNano)
		if computed != storedHash {
			return false, verifiedCount, id, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", id, computed, storedHash)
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

func parseIntStrict(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	var v int
	if _, err := fmt.Sscanf(trimmed, "%d", &v); err != nil {
		return 0, err
	}
	if fmt.Sprintf("%d", v) != trimmed {
		return 0, fmt.Errorf("non-canonical integer %q", raw)
	}
	return v, nil
}

// rechainSessionTx deterministically recomputes Merkle v2/v3 chain hashes (and re-signs
// MERKLE_EPOCH_V3 anchor if a legacy v2 prefix changed) for an already-verified session.
func (s *SQLiteStore) rechainSessionTx(tx *sql.Tx, sessionID string) error {
	anchor, err := queryMerkleEpochTx(tx, sessionID)
	if err != nil {
		return fmt.Errorf("query merkle epoch for session %q: %w", sessionID, err)
	}

	rows, err := tx.Query(`
		SELECT id, session_id, category, content, created_at, prev_hash, hash, scope
		FROM memory_nodes
		WHERE session_id = ?
		ORDER BY created_at ASC, rowid ASC
	`, sessionID)
	if err != nil {
		return err
	}

	type rowData struct {
		id, sid, category, content, prevHash, storedHash, nodeScope string
		createdAtNano                                               int64
	}
	var list []rowData
	for rows.Next() {
		var r rowData
		var ns sql.NullString
		if err := rows.Scan(&r.id, &r.sid, &r.category, &r.content, &r.createdAtNano, &r.prevHash, &r.storedHash, &ns); err != nil {
			rows.Close()
			return err
		}
		r.nodeScope = ns.String
		list = append(list, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	expectedPrevHash := legacyGenesisHash
	inV3 := false
	sawAnchorHead := anchor == nil
	if anchor != nil && anchor.PrevV2HeadNodeID == "" {
		inV3 = true
		sawAnchorHead = true
		expectedPrevHash = anchor.AnchorHash
	}

	seenHashed := false
	for _, r := range list {
		if r.prevHash == "" && r.storedHash == "" {
			if anchor != nil || seenHashed || pqc.IsCNSA2Strict() {
				return fmt.Errorf("merkle integrity violation at node %s: unhashed row rejected in anchored/strict chain", r.id)
			}
			continue
		}
		seenHashed = true

		var newPrev, newHash string
		if anchor == nil {
			newPrev = expectedPrevHash
			newHash = computeNodeHashScoped(newPrev, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
			expectedPrevHash = newHash
		} else if !inV3 {
			newPrev = expectedPrevHash
			newHash = computeNodeHashScoped(newPrev, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
			if r.id == anchor.PrevV2HeadNodeID {
				sawAnchorHead = true
				inV3 = true
				if newHash != anchor.PrevV2HeadHash {
					newAnchor, aErr := s.createMerkleEpochV3AnchorTx(tx, sessionID, r.id, newHash, r.createdAtNano)
					if aErr != nil {
						return aErr
					}
					expectedPrevHash = newAnchor.AnchorHash
				} else {
					expectedPrevHash = anchor.AnchorHash
				}
			} else {
				expectedPrevHash = newHash
			}
		} else {
			newPrev = expectedPrevHash
			newHash = computeNodeHashV3(newPrev, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
			expectedPrevHash = newHash
		}

		if newPrev != r.prevHash || newHash != r.storedHash {
			if _, err := tx.Exec(`UPDATE memory_nodes SET prev_hash = ?, hash = ? WHERE id = ?`, newPrev, newHash, r.id); err != nil {
				return err
			}
		}
	}

	if anchor != nil && !sawAnchorHead {
		return fmt.Errorf("merkle epoch truncation detected: v2 head node %s referenced by MERKLE_EPOCH_V3 anchor is missing in session %q", anchor.PrevV2HeadNodeID, sessionID)
	}
	return nil
}

type legacyRowData struct {
	id, sid, category, content, prevHash, storedHash, nodeScope string
	createdAtNano                                               int64
}

type sqlQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func queryMerkleEpochQ(ctx context.Context, q sqlQuerier, sessionID string) (*MerkleEpochAnchor, error) {
	var a MerkleEpochAnchor
	err := q.QueryRowContext(ctx, `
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

func validateLegacySession(ctx context.Context, q sqlQuerier, sessionID, diskPub string, fileBacked bool) (*MerkleEpochAnchor, []legacyRowData, int, error) {
	anchor, err := queryMerkleEpochQ(ctx, q, sessionID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("load merkle epoch anchor for session %q: %w", sessionID, err)
	}

	var metaVerVal string
	hasMetaVer := false
	metaVer := 0
	if mErr := q.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = ?`, metaEpochVersionKey).Scan(&metaVerVal); mErr == nil {
		hasMetaVer = true
		parsed, pErr := parseIntStrict(metaVerVal)
		if pErr != nil {
			return nil, nil, 0, fmt.Errorf("tampered vault_metadata.%s value %q", metaEpochVersionKey, metaVerVal)
		}
		metaVer = parsed
	} else if !errors.Is(mErr, sql.ErrNoRows) {
		return nil, nil, 0, fmt.Errorf("query vault_metadata.%s: %w", metaEpochVersionKey, mErr)
	}
	var metaAnchor string
	if mErr := q.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = ?`, metaSessionAnchorPref+sessionID).Scan(&metaAnchor); mErr != nil && !errors.Is(mErr, sql.ErrNoRows) {
		return nil, nil, 0, fmt.Errorf("query vault_metadata anchor for session %q: %w", sessionID, mErr)
	}
	metaAnchor = strings.TrimSpace(metaAnchor)

	if anchor == nil && metaAnchor != "" {
		return nil, nil, 0, fmt.Errorf("merkle epoch rollback detected: MERKLE_EPOCH_V3 anchor missing for session %q", sessionID)
	}
	if anchor == nil && pqc.IsCNSA2Strict() {
		return nil, nil, 0, fmt.Errorf("legacy unanchored session %q requires MERKLE_EPOCH_V3 migration under %s=1", sessionID, pqc.CNSA2StrictEnv)
	}
	if anchor != nil {
		if hasMetaVer && metaVer < MerkleEpochV3 {
			return nil, nil, 0, fmt.Errorf("merkle epoch rollback detected: vault_metadata.%s=%d < %d", metaEpochVersionKey, metaVer, MerkleEpochV3)
		}
		if metaAnchor != "" && metaAnchor != anchor.AnchorHash {
			return nil, nil, 0, fmt.Errorf("merkle epoch rollback detected: anchor hash mismatch against vault_metadata for session %q", sessionID)
		}
		var metaPub string
		if mErr := q.QueryRowContext(ctx, `SELECT value FROM vault_metadata WHERE key = ?`, metaEpochPubKeyKey).Scan(&metaPub); mErr != nil && !errors.Is(mErr, sql.ErrNoRows) {
			return nil, nil, 0, fmt.Errorf("query vault_metadata.%s: %w", metaEpochPubKeyKey, mErr)
		}
		if err := verifyAnchorSignatureOnly(anchor, metaPub); err != nil {
			return nil, nil, 0, err
		}
		if fileBacked && diskPub == "" {
			return nil, nil, 0, fmt.Errorf("refusing to seal/re-sign MERKLE_EPOCH_V3 anchor for session %q: vault epoch key %s is missing", sessionID, merkleEpochKeyFilename)
		}
		if diskPub != "" && !strings.EqualFold(diskPub, anchor.PublicKey) {
			return nil, nil, 0, fmt.Errorf("MERKLE_EPOCH_V3 public key mismatch against vault disk key for session %q", sessionID)
		}
		if anchor.PrevV2HeadNodeID == "" {
			return nil, nil, 0, fmt.Errorf("merkle integrity violation in pure-v3 session %q: refusing to seal unhashed row without v2 prefix", sessionID)
		}
	}

	rows, err := q.QueryContext(ctx, `
		SELECT id, session_id, category, content, created_at, prev_hash, hash, scope
		FROM memory_nodes
		WHERE session_id = ?
		ORDER BY created_at ASC, rowid ASC
	`, sessionID)
	if err != nil {
		return nil, nil, 0, err
	}
	var list []legacyRowData
	for rows.Next() {
		var r legacyRowData
		var ns sql.NullString
		if err := rows.Scan(&r.id, &r.sid, &r.category, &r.content, &r.createdAtNano, &r.prevHash, &r.storedHash, &ns); err != nil {
			rows.Close()
			return nil, nil, 0, err
		}
		r.nodeScope = ns.String
		list = append(list, r)
	}
	if err := rows.Close(); err != nil {
		return nil, nil, 0, err
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, err
	}

	seenHashed := false
	unhashedCount := 0
	inV3 := false
	sawAnchorHead := anchor == nil
	expectedPrevHash := legacyGenesisHash

	for _, r := range list {
		prevEmpty := r.prevHash == ""
		hashEmpty := r.storedHash == ""
		if prevEmpty != hashEmpty {
			return nil, nil, 0, fmt.Errorf("merkle integrity violation at node %s: half-hashed row rejected in session %q", r.id, sessionID)
		}
		if prevEmpty && hashEmpty {
			if seenHashed {
				return nil, nil, 0, fmt.Errorf("merkle integrity violation at node %s: interior unhashed row rejected in session %q", r.id, sessionID)
			}
			unhashedCount++
			continue
		}
		seenHashed = true

		if anchor == nil {
			if len(r.storedHash) == 128 {
				return nil, nil, 0, fmt.Errorf("merkle epoch rollback detected at node %s: v3 SHA-512 record present without MERKLE_EPOCH_V3 anchor", r.id)
			}
			if r.prevHash != expectedPrevHash {
				return nil, nil, 0, fmt.Errorf("cryptographic chain break at node %s: expected prev_hash %s, got %s", r.id, expectedPrevHash, r.prevHash)
			}
			computed := computeNodeHashScoped(r.prevHash, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
			if computed != r.storedHash {
				return nil, nil, 0, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", r.id, computed, r.storedHash)
			}
			expectedPrevHash = r.storedHash
			continue
		}
		if !inV3 {
			if len(r.storedHash) != 64 {
				return nil, nil, 0, fmt.Errorf("merkle epoch violation at node %s: expected legacy v1/v2 SHA-256 hash prior to MERKLE_EPOCH_V3 anchor", r.id)
			}
			if r.prevHash != expectedPrevHash {
				return nil, nil, 0, fmt.Errorf("cryptographic chain break at node %s: expected prev_hash %s, got %s", r.id, expectedPrevHash, r.prevHash)
			}
			computed := computeNodeHashScoped(r.prevHash, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
			if computed != r.storedHash {
				return nil, nil, 0, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", r.id, computed, r.storedHash)
			}
			if r.id == anchor.PrevV2HeadNodeID {
				if r.storedHash != anchor.PrevV2HeadHash || r.createdAtNano != anchor.PrevV2HeadCreated {
					return nil, nil, 0, fmt.Errorf("merkle epoch tamper detected at v2 head node %s: does not match signed MERKLE_EPOCH_V3 anchor", r.id)
				}
				sawAnchorHead = true
				inV3 = true
				expectedPrevHash = anchor.AnchorHash
			} else {
				expectedPrevHash = r.storedHash
			}
			continue
		}
		if len(r.storedHash) != 128 {
			return nil, nil, 0, fmt.Errorf("merkle epoch rollback detected at node %s: non-v3 hash after MERKLE_EPOCH_V3 anchor", r.id)
		}
		if r.prevHash != expectedPrevHash {
			return nil, nil, 0, fmt.Errorf("cryptographic chain break at node %s: expected prev_hash %s, got %s", r.id, expectedPrevHash, r.prevHash)
		}
		computed := computeNodeHashV3(r.prevHash, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
		if computed != r.storedHash {
			return nil, nil, 0, fmt.Errorf("tamper detected at node %s: expected hash %s, stored hash %s", r.id, computed, r.storedHash)
		}
		expectedPrevHash = r.storedHash
	}

	if anchor != nil && !sawAnchorHead {
		return nil, nil, 0, fmt.Errorf("merkle epoch truncation detected: v2 head node %s referenced by MERKLE_EPOCH_V3 anchor is missing in session %q", anchor.PrevV2HeadNodeID, sessionID)
	}
	return anchor, list, unhashedCount, nil
}

func querySessionsWithUnhashedQ(ctx context.Context, q sqlQuerier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT DISTINCT session_id
		FROM memory_nodes
		WHERE prev_hash = '' AND hash = ''
		ORDER BY session_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var sessions []string
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return nil, err
		}
		if isMutableIndexSession(sid) {
			continue
		}
		sessions = append(sessions, sid)
	}
	return sessions, rows.Err()
}

// PreviewLegacyUnhashed validates every session containing leading pre-v1 unhashed rows
// read-only (including on-disk ML-DSA-87 epoch key verification when dbPath is file-backed)
// and returns the exact sealing plan without mutating the database.
func PreviewLegacyUnhashed(ctx context.Context, db *sql.DB, dbPath string) (int, int, []LegacySealPreview, error) {
	fileBacked := isFileBackedDBPath(dbPath)
	_, diskPub, err := loadExistingDiskEpochKeyAt(dbPath)
	if err != nil {
		return 0, 0, nil, err
	}
	sessions, err := querySessionsWithUnhashedQ(ctx, db)
	if err != nil {
		return 0, 0, nil, err
	}
	var previews []LegacySealPreview
	totalRows := 0
	for _, sid := range sessions {
		anchor, _, unhashedCount, vErr := validateLegacySession(ctx, db, sid, diskPub, fileBacked)
		if vErr != nil {
			return 0, 0, nil, vErr
		}
		if unhashedCount == 0 {
			continue
		}
		totalRows += unhashedCount
		previews = append(previews, LegacySealPreview{
			SessionID:    sid,
			UnhashedRows: unhashedCount,
			HasV3Anchor:  anchor != nil,
		})
	}
	return len(previews), totalRows, previews, nil
}

// SealLegacyUnhashedTx atomically validates all sessions with unhashed rows inside a single
// write transaction, cryptographically seals contiguous leading pre-v1 unhashed rows as v2,
// recomputes the v2 prefix and v3 suffix, and re-signs affected MERKLE_EPOCH_V3 anchors with
// the vault's local ML-DSA-87 key. Never alters content, scope, created_at, or authority_tier.
func (s *SQLiteStore) SealLegacyUnhashedTx(ctx context.Context) (int, int, []LegacySealPreview, error) {
	fileBacked := isFileBackedDBPath(s.dbPath)
	diskPub, err := s.loadExistingDiskEpochPubHex()
	if err != nil {
		return 0, 0, nil, err
	}

	var previews []LegacySealPreview
	totalRows := 0
	err = s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		sessions, sErr := querySessionsWithUnhashedQ(ctx, tx)
		if sErr != nil {
			return sErr
		}
		for _, sid := range sessions {
			anchor, list, unhashedCount, vErr := validateLegacySession(ctx, tx, sid, diskPub, fileBacked)
			if vErr != nil {
				return vErr
			}
			if unhashedCount == 0 {
				continue
			}

			expectedPrevHash := legacyGenesisHash
			inV3 := false
			for _, r := range list {
				var newPrev, newHash string
				if anchor == nil {
					newPrev = expectedPrevHash
					newHash = computeNodeHashScoped(newPrev, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
					expectedPrevHash = newHash
				} else if !inV3 {
					newPrev = expectedPrevHash
					newHash = computeNodeHashScoped(newPrev, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
					if r.id == anchor.PrevV2HeadNodeID {
						inV3 = true
						if newHash != anchor.PrevV2HeadHash {
							newAnchor, aErr := s.createMerkleEpochV3AnchorTx(tx, sid, r.id, newHash, r.createdAtNano)
							if aErr != nil {
								return aErr
							}
							expectedPrevHash = newAnchor.AnchorHash
						} else {
							expectedPrevHash = anchor.AnchorHash
						}
					} else {
						expectedPrevHash = newHash
					}
				} else {
					newPrev = expectedPrevHash
					newHash = computeNodeHashV3(newPrev, r.id, r.sid, r.nodeScope, r.category, r.content, r.createdAtNano)
					expectedPrevHash = newHash
				}

				if newPrev != r.prevHash || newHash != r.storedHash {
					if _, uErr := tx.Exec(`UPDATE memory_nodes SET prev_hash = ?, hash = ? WHERE id = ?`, newPrev, newHash, r.id); uErr != nil {
						return uErr
					}
				}
			}

			totalRows += unhashedCount
			previews = append(previews, LegacySealPreview{
				SessionID:    sid,
				UnhashedRows: unhashedCount,
				HasV3Anchor:  anchor != nil,
			})
		}
		return nil
	})
	if err != nil {
		return 0, 0, nil, err
	}
	return len(previews), totalRows, previews, nil
}
