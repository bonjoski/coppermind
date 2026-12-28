package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const maxStoredUncoveredLines = 256

func newCoverageSnapshotID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "cov-" + hex.EncodeToString(buf[:]), nil
}

// UpsertCoverageSnapshot atomically persists a local coverage snapshot and its per-file metrics
// through the single-writer WAL ring, enforcing immutable IsBaseline guarantees per (scope, repo_root_sha256).
func (s *SQLiteStore) UpsertCoverageSnapshot(ctx context.Context, rec storage.CoverageSnapshotRecord, opts storage.CoverageUpsertOptions) (*storage.CoverageSnapshotRecord, error) {
	normScope, err := scope.Normalize(rec.Scope)
	if err != nil {
		return nil, fmt.Errorf("invalid scope: %w", err)
	}
	repoSHA := strings.TrimSpace(rec.RepoRootSHA256)
	if repoSHA == "" {
		return nil, fmt.Errorf("repo_root_sha256 is required")
	}
	format := strings.ToLower(strings.TrimSpace(rec.Format))
	if format == "" {
		return nil, fmt.Errorf("format is required")
	}
	if rec.TotalLinesHit < 0 || rec.TotalLinesTotal < 0 || rec.DiffLinesCovered < 0 || rec.DiffLinesTotal < 0 {
		return nil, fmt.Errorf("coverage line counts must be non-negative")
	}
	if opts.ResetBaseline && !opts.ConfirmReset {
		return nil, fmt.Errorf("%w: --confirm is required with --reset-baseline", storage.ErrBaselineImmutable)
	}

	commitSHA := strings.TrimSpace(rec.CommitSHA)
	baseRef := strings.TrimSpace(rec.BaseRef)
	createdAt := rec.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	snapID := strings.TrimSpace(rec.ID)
	if snapID == "" {
		genID, gErr := newCoverageSnapshotID()
		if gErr != nil {
			return nil, fmt.Errorf("generate snapshot id: %w", gErr)
		}
		snapID = genID
	}

	stored := rec
	stored.ID = snapID
	stored.Scope = normScope
	stored.RepoRootSHA256 = repoSHA
	stored.CommitSHA = commitSHA
	stored.BaseRef = baseRef
	stored.Format = format
	stored.CreatedAt = createdAt

	err = s.RunWriteTx(ctx, func(tx *sql.Tx) error {
		var existingBaselineID string
		err := tx.QueryRow(`
			SELECT id
			FROM coverage_snapshots
			WHERE scope = ? AND repo_root_sha256 = ? AND is_baseline = 1
			LIMIT 1
		`, normScope, repoSHA).Scan(&existingBaselineID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		var dedupID string
		var dedupIsBaseline int
		dedupErr := tx.QueryRow(`
			SELECT id, is_baseline
			FROM coverage_snapshots
			WHERE scope = ? AND repo_root_sha256 = ? AND commit_sha = ? AND format = ?
			LIMIT 1
		`, normScope, repoSHA, commitSHA, format).Scan(&dedupID, &dedupIsBaseline)
		if dedupErr != nil && !errors.Is(dedupErr, sql.ErrNoRows) {
			return dedupErr
		}
		dedupExists := dedupErr == nil

		if stored.IsBaseline {
			if existingBaselineID != "" {
				if !opts.ResetBaseline || !opts.ConfirmReset {
					return storage.ErrBaselineImmutable
				}
				if !dedupExists || existingBaselineID != dedupID {
					if _, err := tx.Exec(`UPDATE coverage_snapshots SET is_baseline = 0 WHERE id = ?`, existingBaselineID); err != nil {
						return err
					}
				}
			}
		} else if dedupExists && dedupIsBaseline == 1 {
			// Prevent non-baseline re-ingest at the same (commit_sha, format) from mutating or demoting an immutable baseline.
			return storage.ErrBaselineImmutable
		}

		var diffPctVal sql.NullFloat64
		if stored.DiffLinePct != nil {
			diffPctVal = sql.NullFloat64{Float64: *stored.DiffLinePct, Valid: true}
		}
		isBaselineInt := 0
		if stored.IsBaseline {
			isBaselineInt = 1
		}

		if dedupExists {
			stored.ID = dedupID
			if _, err := tx.Exec(`
				UPDATE coverage_snapshots
				SET base_ref = ?,
				    is_baseline = ?,
				    total_lines_hit = ?,
				    total_lines_total = ?,
				    total_line_pct = ?,
				    diff_lines_total = ?,
				    diff_lines_covered = ?,
				    diff_line_pct = ?,
				    content_sha256 = ?,
				    created_at = ?
				WHERE id = ?
			`, stored.BaseRef, isBaselineInt, stored.TotalLinesHit, stored.TotalLinesTotal,
				stored.TotalLinePct, stored.DiffLinesTotal, stored.DiffLinesCovered,
				diffPctVal, stored.ContentSHA256, stored.CreatedAt.UnixNano(), stored.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM coverage_file_metrics WHERE snapshot_id = ?`, stored.ID); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`
				INSERT INTO coverage_snapshots (
					id, scope, repo_root_sha256, commit_sha, base_ref, format, is_baseline,
					total_lines_hit, total_lines_total, total_line_pct,
					diff_lines_total, diff_lines_covered, diff_line_pct,
					content_sha256, created_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, stored.ID, stored.Scope, stored.RepoRootSHA256, stored.CommitSHA, stored.BaseRef,
				stored.Format, isBaselineInt, stored.TotalLinesHit, stored.TotalLinesTotal,
				stored.TotalLinePct, stored.DiffLinesTotal, stored.DiffLinesCovered,
				diffPctVal, stored.ContentSHA256, stored.CreatedAt.UnixNano()); err != nil {
				return err
			}
		}

		if len(stored.Files) > 0 {
			stmt, err := tx.Prepare(`
				INSERT INTO coverage_file_metrics (snapshot_id, rel_path, lines_hit, lines_total, uncovered_json)
				VALUES (?, ?, ?, ?, ?)
			`)
			if err != nil {
				return err
			}
			defer stmt.Close()

			copiedFiles := make([]storage.CoverageFileMetricRecord, len(stored.Files))
			for i, fm := range stored.Files {
				uncov := fm.UncoveredLines
				if len(uncov) > maxStoredUncoveredLines {
					uncov = uncov[:maxStoredUncoveredLines]
				}
				if uncov == nil {
					uncov = []int{}
				}
				uncovJSON, mErr := json.Marshal(uncov)
				if mErr != nil {
					return mErr
				}
				if _, err := stmt.Exec(stored.ID, fm.RelPath, fm.LinesHit, fm.LinesTotal, string(uncovJSON)); err != nil {
					return err
				}
				copiedFiles[i] = storage.CoverageFileMetricRecord{
					SnapshotID:     stored.ID,
					RelPath:        fm.RelPath,
					LinesHit:       fm.LinesHit,
					LinesTotal:     fm.LinesTotal,
					UncoveredLines: append([]int(nil), uncov...),
				}
			}
			stored.Files = copiedFiles
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &stored, nil
}

// ListCoverageSnapshots returns coverage snapshots filtered by scope, optional repo digest, and optional base_ref,
// ordered newest-first. Defaults to ModeExact to preserve strict per-scope isolation.
func (s *SQLiteStore) ListCoverageSnapshots(ctx context.Context, filter storage.CoverageQueryFilter) ([]storage.CoverageSnapshotRecord, error) {
	normScope, err := scope.Normalize(filter.Scope)
	if err != nil {
		return nil, fmt.Errorf("invalid scope: %w", err)
	}
	mode := filter.ScopeMode
	if mode == "" {
		mode = scope.ModeExact
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}

	query := `
		SELECT id, scope, repo_root_sha256, commit_sha, base_ref, format, is_baseline,
		       total_lines_hit, total_lines_total, total_line_pct,
		       diff_lines_total, diff_lines_covered, diff_line_pct,
		       content_sha256, created_at
		FROM coverage_snapshots
		WHERE 1=1
	`
	var args []any
	if repoSHA := strings.TrimSpace(filter.RepoRootSHA256); repoSHA != "" {
		query += " AND repo_root_sha256 = ?"
		args = append(args, repoSHA)
	}
	if baseRef := strings.TrimSpace(filter.BaseRef); baseRef != "" {
		query += " AND base_ref = ?"
		args = append(args, baseRef)
	}
	query, args = appendSQLiteScopePredicate(query, args, normScope, mode)
	query += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		if s.readOnly && isMissingTableErr(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()

	var out []storage.CoverageSnapshotRecord
	for rows.Next() {
		rec, err := scanCoverageSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetBaselineCoverageSnapshot returns the immutable baseline snapshot for exact (scope, repo_root_sha256), if present.
func (s *SQLiteStore) GetBaselineCoverageSnapshot(ctx context.Context, targetScope, repoRootSHA256 string) (*storage.CoverageSnapshotRecord, error) {
	normScope, err := scope.Normalize(targetScope)
	if err != nil {
		return nil, fmt.Errorf("invalid scope: %w", err)
	}
	repoSHA := strings.TrimSpace(repoRootSHA256)
	if repoSHA == "" {
		return nil, nil
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, scope, repo_root_sha256, commit_sha, base_ref, format, is_baseline,
		       total_lines_hit, total_lines_total, total_line_pct,
		       diff_lines_total, diff_lines_covered, diff_line_pct,
		       content_sha256, created_at
		FROM coverage_snapshots
		WHERE scope = ? AND repo_root_sha256 = ? AND is_baseline = 1
		ORDER BY created_at ASC, rowid ASC
		LIMIT 1
	`, normScope, repoSHA)

	rec, err := scanCoverageSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		if s.readOnly && isMissingTableErr(err) {
			return nil, nil
		}
		return nil, err
	}
	return &rec, nil
}

// GetCoverageFileMetrics returns per-file line coverage metrics for a persisted snapshot ID.
func (s *SQLiteStore) GetCoverageFileMetrics(ctx context.Context, snapshotID string) ([]storage.CoverageFileMetricRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT snapshot_id, rel_path, lines_hit, lines_total, uncovered_json
		FROM coverage_file_metrics
		WHERE snapshot_id = ?
		ORDER BY rel_path ASC
	`, strings.TrimSpace(snapshotID))
	if err != nil {
		if s.readOnly && isMissingTableErr(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()

	var out []storage.CoverageFileMetricRecord
	for rows.Next() {
		var rec storage.CoverageFileMetricRecord
		var uncovJSON string
		if err := rows.Scan(&rec.SnapshotID, &rec.RelPath, &rec.LinesHit, &rec.LinesTotal, &uncovJSON); err != nil {
			return nil, err
		}
		if strings.TrimSpace(uncovJSON) != "" {
			_ = json.Unmarshal([]byte(uncovJSON), &rec.UncoveredLines)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

type coverageRowScanner interface {
	Scan(dest ...any) error
}

func scanCoverageSnapshot(scanner coverageRowScanner) (storage.CoverageSnapshotRecord, error) {
	var rec storage.CoverageSnapshotRecord
	var isBase int
	var diffPct sql.NullFloat64
	var createdNano int64
	if err := scanner.Scan(
		&rec.ID, &rec.Scope, &rec.RepoRootSHA256, &rec.CommitSHA, &rec.BaseRef, &rec.Format, &isBase,
		&rec.TotalLinesHit, &rec.TotalLinesTotal, &rec.TotalLinePct,
		&rec.DiffLinesTotal, &rec.DiffLinesCovered, &diffPct,
		&rec.ContentSHA256, &createdNano,
	); err != nil {
		return storage.CoverageSnapshotRecord{}, err
	}
	rec.IsBaseline = isBase == 1
	if diffPct.Valid {
		v := diffPct.Float64
		rec.DiffLinePct = &v
	}
	rec.CreatedAt = time.Unix(0, createdNano).UTC()
	return rec, nil
}
