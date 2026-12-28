package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func normalizeTestProofStatus(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "verified":
		return "verified", true
	case "waived":
		return "waived", true
	case "missing":
		return "missing", true
	case "invalid":
		return "invalid", true
	default:
		return "", false
	}
}

func sanitizeAndValidateTestProofRecords(records []storage.TestProofRecord) ([]storage.TestProofRecord, error) {
	now := time.Now().UTC()
	cleaned := make([]storage.TestProofRecord, 0, len(records))
	for _, rec := range records {
		obsID := strings.TrimSpace(rec.ObservationID)
		if obsID == "" {
			return nil, fmt.Errorf("observation_id is required")
		}
		normScope, err := scope.Normalize(rec.Scope)
		if err != nil {
			return nil, fmt.Errorf("invalid scope: %w", err)
		}
		repoSHA := strings.TrimSpace(rec.RepoRootSHA256)
		if repoSHA == "" {
			return nil, fmt.Errorf("repo_root_sha256 is required")
		}
		status, ok := normalizeTestProofStatus(rec.Status)
		if !ok {
			return nil, fmt.Errorf("invalid test proof status %q", rec.Status)
		}
		testRef := strings.TrimSpace(rec.TestRef)
		waiver := strings.TrimSpace(rec.WaiverReason)
		if status == "verified" && testRef == "" {
			return nil, fmt.Errorf("test_ref is required when status is verified")
		}
		if status == "waived" && waiver == "" {
			return nil, fmt.Errorf("waiver_reason is required when status is waived")
		}
		createdAt := rec.CreatedAt.UTC()
		if createdAt.IsZero() {
			createdAt = now
		}
		updatedAt := rec.UpdatedAt.UTC()
		if updatedAt.IsZero() {
			updatedAt = now
		}
		cleaned = append(cleaned, storage.TestProofRecord{
			ObservationID:  obsID,
			Scope:          normScope,
			RepoRootSHA256: repoSHA,
			TestRef:        testRef,
			WaiverReason:   waiver,
			Status:         status,
			Reason:         strings.TrimSpace(rec.Reason),
			CreatedAt:      createdAt,
			UpdatedAt:      updatedAt,
		})
	}
	return cleaned, nil
}

const upsertTestProofSQL = `
	INSERT INTO finding_test_proofs (
		observation_id, scope, repo_root_sha256, test_ref, waiver_reason, status, reason, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(observation_id) DO UPDATE SET
		test_ref = excluded.test_ref,
		waiver_reason = excluded.waiver_reason,
		status = excluded.status,
		reason = excluded.reason,
		updated_at = excluded.updated_at
	WHERE finding_test_proofs.scope = excluded.scope
	  AND finding_test_proofs.repo_root_sha256 = excluded.repo_root_sha256
	  AND NOT (finding_test_proofs.status = 'verified' AND excluded.status != 'verified')
`

func execUpsertTestProofsTx(ctx context.Context, tx *sql.Tx, records []storage.TestProofRecord) error {
	if len(records) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, upsertTestProofSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, rec := range records {
		if _, err := stmt.ExecContext(ctx,
			rec.ObservationID,
			rec.Scope,
			rec.RepoRootSHA256,
			rec.TestRef,
			rec.WaiverReason,
			rec.Status,
			rec.Reason,
			rec.CreatedAt.UnixNano(),
			rec.UpdatedAt.UnixNano(),
		); err != nil {
			return err
		}
	}
	return nil
}

// UpsertTestProofs atomically persists deterministic Round-2 regression-test proof records
// through the single-writer SQLite WAL ring while refusing cross-scope overwrites and verified->unverified downgrades.
func (s *SQLiteStore) UpsertTestProofs(ctx context.Context, records []storage.TestProofRecord) error {
	if len(records) == 0 {
		return nil
	}
	cleaned, err := sanitizeAndValidateTestProofRecords(records)
	if err != nil {
		return err
	}
	return s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		return execUpsertTestProofsTx(ctx, tx, cleaned)
	})
}

// ResolveWorkingObservationsWithProofs atomically transitions open pre-commit working/staged
// observations matching filter to 'resolved' and persists proof records strictly for the IDs
// actually transitioned in this transaction, inside one single RunWriteTx.
func (s *SQLiteStore) ResolveWorkingObservationsWithProofs(ctx context.Context, filter storage.WorkingResolveFilter, proofs []storage.TestProofRecord) (int64, error) {
	where, whereArgs, empty, err := buildSQLiteWorkingWhereClause(filter)
	if err != nil || empty {
		return 0, err
	}

	var cleaned []storage.TestProofRecord
	if len(proofs) > 0 {
		cleaned, err = sanitizeAndValidateTestProofRecords(proofs)
		if err != nil {
			return 0, err
		}
	}

	nowNano := time.Now().UnixNano()
	selectQuery := "SELECT id FROM memory_nodes" + where
	updateQuery := "UPDATE memory_nodes SET status = 'resolved', updated_at = ?" + where
	updateArgs := append([]interface{}{nowNano}, whereArgs...)

	var affected atomic.Int64
	err = s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		// Identify the exact open observation IDs transitioned by THIS transaction.
		transitioned := make(map[string]bool)
		if len(cleaned) > 0 {
			rows, qErr := tx.QueryContext(ctx, selectQuery, whereArgs...)
			if qErr != nil {
				return qErr
			}
			for rows.Next() {
				var id string
				if sErr := rows.Scan(&id); sErr != nil {
					rows.Close()
					return sErr
				}
				transitioned[id] = true
			}
			if rErr := rows.Err(); rErr != nil {
				rows.Close()
				return rErr
			}
			_ = rows.Close()
		}

		res, execErr := tx.ExecContext(ctx, updateQuery, updateArgs...)
		if execErr != nil {
			return execErr
		}
		n, rErr := res.RowsAffected()
		if rErr != nil {
			return rErr
		}
		affected.Store(n)

		if n > 0 && len(cleaned) > 0 {
			matched := make([]storage.TestProofRecord, 0, len(cleaned))
			for _, p := range cleaned {
				if transitioned[p.ObservationID] {
					matched = append(matched, p)
				}
			}
			if err := execUpsertTestProofsTx(ctx, tx, matched); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return affected.Load(), nil
}

// ListTestProofs retrieves persisted regression-test proofs with SQL-level (targetScope, mode)
// filtering applied strictly BEFORE ORDER BY / LIMIT.
func (s *SQLiteStore) ListTestProofs(ctx context.Context, targetScope string, mode scope.Mode, limit int) ([]storage.TestProofRecord, error) {
	normScope, parsedMode, err := normalizeProofQueryScope(targetScope, mode)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 10000 {
		limit = 10000
	}

	query := `
		SELECT observation_id, scope, repo_root_sha256, test_ref, waiver_reason, status, reason, created_at, updated_at
		FROM finding_test_proofs
		WHERE 1=1
	`
	var args []any
	query, args = appendSQLiteScopePredicate(query, args, normScope, parsedMode)
	query += " ORDER BY updated_at DESC, rowid DESC LIMIT ?"
	args = append(args, limit)

	return s.queryTestProofRows(ctx, query, args...)
}

// GetTestProofsByIDs fetches persisted regression-test proofs for an explicit set of observation IDs
// while enforcing SQL-level (targetScope, mode) isolation without truncation by unrelated recent updates.
func (s *SQLiteStore) GetTestProofsByIDs(ctx context.Context, targetScope string, mode scope.Mode, observationIDs []string) ([]storage.TestProofRecord, error) {
	normScope, parsedMode, err := normalizeProofQueryScope(targetScope, mode)
	if err != nil {
		return nil, err
	}
	if len(observationIDs) == 0 {
		return nil, nil
	}

	seen := make(map[string]struct{}, len(observationIDs))
	uniqueIDs := make([]string, 0, len(observationIDs))
	for _, raw := range observationIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		uniqueIDs = append(uniqueIDs, id)
	}
	if len(uniqueIDs) == 0 {
		return nil, nil
	}

	const chunkSize = 500
	var out []storage.TestProofRecord
	for start := 0; start < len(uniqueIDs); start += chunkSize {
		end := start + chunkSize
		if end > len(uniqueIDs) {
			end = len(uniqueIDs)
		}
		chunk := uniqueIDs[start:end]
		ph := strings.TrimRight(strings.Repeat("?,", len(chunk)), ",")
		query := `
			SELECT observation_id, scope, repo_root_sha256, test_ref, waiver_reason, status, reason, created_at, updated_at
			FROM finding_test_proofs
			WHERE observation_id IN (` + ph + `)`
		args := make([]any, 0, len(chunk)+8)
		for _, id := range chunk {
			args = append(args, id)
		}
		query, args = appendSQLiteScopePredicate(query, args, normScope, parsedMode)

		recs, qErr := s.queryTestProofRows(ctx, query, args...)
		if qErr != nil {
			return nil, qErr
		}
		out = append(out, recs...)
	}
	return out, nil
}

func normalizeProofQueryScope(targetScope string, mode scope.Mode) (string, scope.Mode, error) {
	normScope, err := scope.Normalize(targetScope)
	if err != nil {
		return "", "", err
	}
	parsedMode := mode
	if parsedMode == "" {
		parsedMode = scope.ModeExact
	} else {
		parsedMode, err = scope.ParseMode(string(mode))
		if err != nil {
			return "", "", err
		}
	}
	if normScope == "" && parsedMode == scope.ModeAncestors {
		parsedMode = scope.ModeExact
	}
	return normScope, parsedMode, nil
}

func (s *SQLiteStore) queryTestProofRows(ctx context.Context, query string, args ...any) ([]storage.TestProofRecord, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		if s.readOnly && isMissingTableErr(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()

	var out []storage.TestProofRecord
	for rows.Next() {
		var rec storage.TestProofRecord
		var createdNano, updatedNano int64
		if err := rows.Scan(
			&rec.ObservationID,
			&rec.Scope,
			&rec.RepoRootSHA256,
			&rec.TestRef,
			&rec.WaiverReason,
			&rec.Status,
			&rec.Reason,
			&createdNano,
			&updatedNano,
		); err != nil {
			return nil, err
		}
		rec.CreatedAt = time.Unix(0, createdNano).UTC()
		rec.UpdatedAt = time.Unix(0, updatedNano).UTC()
		out = append(out, rec)
	}
	return out, rows.Err()
}
