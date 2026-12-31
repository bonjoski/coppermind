package radar

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/pqc"
)

const (
	// MaxRadarCapsuleManifestBytes caps manifest.json inside a radar capsule (1 MiB).
	MaxRadarCapsuleManifestBytes int64 = 1 * 1024 * 1024
	// MaxRadarCapsuleTotalBytes caps cumulative decompressed entry bytes (50 MiB, matching capsule.MaxCartridgeDecompressedBytes).
	MaxRadarCapsuleTotalBytes int64 = capsule.MaxCartridgeDecompressedBytes
	// maxRadarTarStreamOverhead bounds tar framing and PAX/GNU metadata headers (64 KiB).
	maxRadarTarStreamOverhead int64 = 64 * 1024
)

// ErrCapsuleSizeExceeded is returned when a radar capsule exceeds manifest or cumulative decompression limits.
var ErrCapsuleSizeExceeded = errors.New("radar capsule payload exceeds maximum allowed size")

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// FindCapsules discovers radar capsules across configured and default search directories.
func FindCapsules(cfg *RadarConfig) []string {
	var results []string
	seen := make(map[string]bool)

	addFile := func(path string) {
		clean := filepath.Clean(path)
		if strings.HasSuffix(clean, ".capsule") && !seen[clean] {
			if _, err := os.Stat(clean); err == nil {
				results = append(results, clean)
				seen[clean] = true
			}
		}
	}

	scanDir := func(dir string) {
		if dir == "" {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".capsule") {
				addFile(filepath.Join(dir, e.Name()))
			}
		}
	}

	if cfg != nil {
		if cfg.Settings.CapsulePath != "" {
			addFile(cfg.Settings.CapsulePath)
			return results
		}
		if cfg.Settings.CapsuleDir != "" {
			scanDir(cfg.Settings.CapsuleDir)
			return results
		}
		if cfg.Settings.DisableAmbientCapsules {
			return results
		}
	}

	// Project-local directory: .coppermind/capsules/
	scanDir(".coppermind/capsules")

	// User-global directory: ~/.coppermind/capsules/
	home, err := os.UserHomeDir()
	if err == nil {
		scanDir(filepath.Join(home, ".coppermind", "capsules"))
	}

	return results
}

// IngestCapsule extracts radar intelligence facts from a capsule archive and stores them in brain.Manager.
func IngestCapsule(ctx context.Context, capsulePath string, mgr *brain.Manager) (int, error) {
	if strings.TrimSpace(capsulePath) == "" {
		return 0, fmt.Errorf("failed to stat capsule: empty path")
	}
	absPath, err := filepath.Abs(capsulePath)
	if err != nil {
		return 0, fmt.Errorf("failed to resolve capsule path: %w", err)
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, fmt.Errorf("failed to open capsule directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	lfi, err := root.Lstat(base)
	if err != nil {
		return 0, fmt.Errorf("failed to stat capsule: %w", err)
	}
	if !lfi.Mode().IsRegular() {
		return 0, fmt.Errorf("security violation: capsule path %s is not a regular file", capsulePath)
	}

	inFile, err := openRootRegularNoBlock(root, base)
	if err != nil {
		return 0, fmt.Errorf("failed to open capsule: %w", err)
	}
	defer inFile.Close()

	fi, err := inFile.Stat()
	if err != nil || !os.SameFile(lfi, fi) || !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("security violation: capsule file changed or is not regular (%s)", capsulePath)
	}

	gr, err := gzip.NewReader(io.LimitReader(inFile, MaxRadarCapsuleTotalBytes+1))
	if err != nil {
		return 0, fmt.Errorf("invalid gzip capsule: %w", err)
	}
	gr.Multistream(false)
	defer gr.Close()

	const maxStreamBytes = MaxRadarCapsuleTotalBytes + maxRadarTarStreamOverhead
	cr := &countingReader{r: gr}
	tr := tar.NewReader(io.LimitReader(cr, maxStreamBytes+1))

	var manifest *capsule.Manifest
	var dbBytes []byte
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if cr.n > maxStreamBytes {
			return 0, fmt.Errorf("%w: decompressed capsule stream exceeds %d bytes", ErrCapsuleSizeExceeded, maxStreamBytes)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("error reading capsule tar: %w", err)
		}

		if hdr.Typeflag != tar.TypeReg {
			return 0, fmt.Errorf("security violation: non-regular tar entry %q (type %d)", hdr.Name, hdr.Typeflag)
		}
		for k := range hdr.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse.") {
				return 0, fmt.Errorf("security violation: sparse tar entry %q rejected", hdr.Name)
			}
		}

		cleanName := filepath.Clean(hdr.Name)
		if strings.HasPrefix(cleanName, "..") || filepath.IsAbs(cleanName) {
			return 0, fmt.Errorf("security violation: path traversal in capsule (%s)", hdr.Name)
		}

		switch cleanName {
		case "manifest.json":
			limit := MaxRadarCapsuleManifestBytes
			if rem := MaxRadarCapsuleTotalBytes - totalBytes; rem < limit {
				limit = rem
			}
			data, err := io.ReadAll(io.LimitReader(tr, limit+1))
			if cr.n > maxStreamBytes {
				return 0, fmt.Errorf("%w: decompressed capsule stream exceeds %d bytes", ErrCapsuleSizeExceeded, maxStreamBytes)
			}
			if err != nil {
				return 0, err
			}
			if int64(len(data)) > limit {
				return 0, fmt.Errorf("%w: manifest.json exceeds %d bytes", ErrCapsuleSizeExceeded, limit)
			}
			totalBytes += int64(len(data))
			manifest = &capsule.Manifest{}
			if err := json.Unmarshal(data, manifest); err != nil {
				return 0, fmt.Errorf("invalid manifest JSON: %w", err)
			}
		case "coppermind.db":
			limit := MaxRadarCapsuleTotalBytes - totalBytes
			data, err := io.ReadAll(io.LimitReader(tr, limit+1))
			if cr.n > maxStreamBytes {
				return 0, fmt.Errorf("%w: decompressed capsule stream exceeds %d bytes", ErrCapsuleSizeExceeded, maxStreamBytes)
			}
			if err != nil {
				return 0, err
			}
			if int64(len(data)) > limit {
				return 0, fmt.Errorf("%w: coppermind.db exceeds %d bytes", ErrCapsuleSizeExceeded, MaxRadarCapsuleTotalBytes)
			}
			totalBytes += int64(len(data))
			dbBytes = data
		}
	}

	if manifest == nil {
		return 0, fmt.Errorf("missing manifest.json in capsule %s", capsulePath)
	}
	if len(dbBytes) == 0 {
		return 0, fmt.Errorf("empty coppermind.db in capsule %s", capsulePath)
	}

	// Verify database checksum integrity fail-closed (SHA-512 default; legacy SHA-256 non-strict transition)
	if manifest.DBChecksum == "" {
		return 0, fmt.Errorf("integrity violation: missing db_checksum for capsule %s", capsulePath)
	}
	if _, ok := pqc.VerifyDigestHex(dbBytes, manifest.DBChecksum, !pqc.IsCNSA2Strict()); !ok {
		return 0, fmt.Errorf("integrity violation: checksum mismatch for capsule %s", capsulePath)
	}

	// Write payload to temporary sqlite database
	tmpFile, err := os.CreateTemp("", "coppermind-capsule-*.db")
	if err != nil {
		return 0, fmt.Errorf("failed to create temp db: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(dbBytes); err != nil {
		tmpFile.Close()
		return 0, err
	}
	tmpFile.Close()

	db, err := sql.Open("sqlite", tmpPath)
	if err != nil {
		return 0, fmt.Errorf("failed to open capsule database: %w", err)
	}
	defer db.Close()

	// Query for radar memories or all memories in capsule
	rows, err := db.QueryContext(ctx, `
		SELECT id, session_id, category, content, provenance, authority_tier, metadata_json
		FROM memory_nodes
		WHERE category = 'industry_radar' OR session_id LIKE 'radar-%'
	`)
	if err != nil {
		return 0, fmt.Errorf("failed to query capsule memories: %w", err)
	}
	defer rows.Close()

	ingested := 0

	for rows.Next() {
		var id, sessionID, category, content, provenance, authorityTier string
		var metaJSON sql.NullString

		if err := rows.Scan(&id, &sessionID, &category, &content, &provenance, &authorityTier, &metaJSON); err != nil {
			return ingested, err
		}

		meta := make(map[string]string)
		if metaJSON.Valid && metaJSON.String != "" && metaJSON.String != "null" {
			_ = json.Unmarshal([]byte(metaJSON.String), &meta)
		}
		if meta == nil {
			meta = make(map[string]string)
		}
		meta["imported_from_capsule"] = filepath.Base(capsulePath)

		if mgr != nil {
			req := brain.RememberRequest{
				SessionID:       sessionID,
				Category:        "industry_radar",
				Content:         content,
				Provenance:      brain.ProvenanceUntrustedWeb,
				AuthorityTier:   authz.TierName3Episodic,
				LifecycleStatus: string(authz.StatusActive),
				AuthorRole:      "radar-capsule-importer",
				Metadata:        meta,
				Deduplicate:     true,
			}
			if _, err := mgr.Remember(ctx, req); err == nil {
				ingested++
			}
		} else {
			ingested++
		}
	}

	// If no records matched category='industry_radar', fallback to reading all memory nodes
	if ingested == 0 {
		allRows, err := db.QueryContext(ctx, `
			SELECT id, session_id, category, content, provenance, authority_tier, metadata_json
			FROM memory_nodes
		`)
		if err == nil {
			defer allRows.Close()
			for allRows.Next() {
				var id, sessionID, category, content, provenance, authorityTier string
				var metaJSON sql.NullString
				if err := allRows.Scan(&id, &sessionID, &category, &content, &provenance, &authorityTier, &metaJSON); err == nil {
					meta := make(map[string]string)
					if metaJSON.Valid && metaJSON.String != "" && metaJSON.String != "null" {
						_ = json.Unmarshal([]byte(metaJSON.String), &meta)
					}
					if meta == nil {
						meta = make(map[string]string)
					}
					meta["imported_from_capsule"] = filepath.Base(capsulePath)
					if mgr != nil {
						req := brain.RememberRequest{
							SessionID:       sessionID,
							Category:        "industry_radar",
							Content:         content,
							Provenance:      brain.ProvenanceUntrustedWeb,
							AuthorityTier:   authz.TierName3Episodic,
							LifecycleStatus: string(authz.StatusActive),
							AuthorRole:      "radar-capsule-importer",
							Metadata:        meta,
							Deduplicate:     true,
						}
						if _, err := mgr.Remember(ctx, req); err == nil {
							ingested++
						}
					} else {
						ingested++
					}
				}
			}
		}
	}

	return ingested, nil
}
