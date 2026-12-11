package capsule

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/pqc"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

// MaxSnapshotDBBytes bounds snapshot SQLite DB extraction against gzip-bomb memory exhaustion (512 MiB).
const MaxSnapshotDBBytes = 512 * 1024 * 1024

var (
	// ErrUnsignedCapsule indicates a snapshot archive lacked a cryptographic signature and --allow-unsigned was not set.
	ErrUnsignedCapsule = errors.New("security policy violation: snapshot capsule is unsigned (pass --allow-unsigned to override)")
	// ErrSignatureInvalid indicates cryptographic signature verification failed on a snapshot capsule.
	ErrSignatureInvalid = errors.New("security policy violation: cryptographic signature verification failed")
	// ErrTamperedCapsule indicates SHA-512/SHA-256 integrity verification failed on a snapshot capsule.
	ErrTamperedCapsule = errors.New("capsule integrity failure: checksum mismatch")
	// ErrPathTraversal indicates a Zip-Slip or illegal path entry inside a snapshot capsule archive.
	ErrPathTraversal = errors.New("security policy violation: illegal path traversal attempt in capsule")
)

// ImportOptions configures fail-closed verification and dry-run behavior for snapshot restoration.
type ImportOptions struct {
	RequiredPubKey pqc.VerifyingKey
	AllowUnsigned  bool
	CNSA2Strict    bool
	DryRun         bool
}

// Manifest contains integrity and provenance metadata for a portable brain capsule.
type Manifest struct {
	Version      string    `json:"version"`
	ExportedAt   time.Time `json:"exported_at"`
	TotalRecords int       `json:"total_records"`
	DBChecksum   string    `json:"db_checksum"` // SHA-512 hex (legacy SHA-256 accepted in non-strict transition)
	SignatureAlg string    `json:"signature_alg,omitempty"`
	Signature    string    `json:"signature,omitempty"`
	PublicKey    string    `json:"public_key,omitempty"`
}

// ExportCapsule flushes the active SQLite database and packages it into an ML-DSA-87 signed tar.gz capsule.
func ExportCapsule(ctx context.Context, dbPath, outputPath string, privKey *mldsa.PrivateKey) (*Manifest, error) {
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("source database not found: %w", err)
	}

	// 1. Create a pristine snapshot using VACUUM INTO to ensure WAL pages are consolidated
	tmpDir, err := os.MkdirTemp("", "coppermind-export-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	snapshotPath := filepath.Join(tmpDir, "snapshot.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open source database: %w", err)
	}
	// Flush and vacuum into snapshot
	_, err = db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", snapshotPath))
	if err != nil {
		db.Close()
		// Fallback: copy file if VACUUM INTO fails
		if copyErr := copyFile(dbPath, snapshotPath); copyErr != nil {
			return nil, fmt.Errorf("snapshot creation failed: %w", err)
		}
	} else {
		db.Close()
	}

	// Count total records in snapshot
	snapDB, err := sql.Open("sqlite", snapshotPath)
	totalRecords := 0
	if err == nil {
		_ = snapDB.QueryRow("SELECT COUNT(*) FROM memory_nodes").Scan(&totalRecords)
		snapDB.Close()
	}

	// 2. Compute SHA-512 checksum of the snapshot database
	snapshotData, err := os.ReadFile(snapshotPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read snapshot: %w", err)
	}
	checksumBytes := sha512.Sum512(snapshotData)
	checksumHex := hex.EncodeToString(checksumBytes[:])

	manifest := &Manifest{
		Version:      "1.0",
		ExportedAt:   time.Now().UTC(),
		TotalRecords: totalRecords,
		DBChecksum:   checksumHex,
	}

	// Sign manifest with ML-DSA-87 if private key is supplied
	if privKey != nil {
		sigPayload := []byte(fmt.Sprintf("%s:%s:%d", manifest.Version, manifest.DBChecksum, manifest.TotalRecords))
		sig, sErr := pqc.SignMLDSA87(privKey, sigPayload)
		if sErr != nil {
			return nil, fmt.Errorf("failed signing snapshot manifest: %w", sErr)
		}
		manifest.SignatureAlg = pqc.AlgMLDSA87
		manifest.Signature = hex.EncodeToString(sig)
		manifest.PublicKey = hex.EncodeToString(privKey.PublicKey().Bytes())
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}

	// 3. Package into tar.gz archive
	outFile, err := os.Create(outputPath)
	if err != nil {
		return nil, fmt.Errorf("failed to create capsule file: %w", err)
	}
	defer outFile.Close()

	gw := gzip.NewWriter(outFile)
	defer gw.Close()

	tw := tar.NewWriter(gw)
	defer tw.Close()

	// Write manifest.json entry
	if err := writeTarEntry(tw, "manifest.json", manifestBytes); err != nil {
		return nil, err
	}

	// Write coppermind.db entry
	if err := writeTarEntry(tw, "coppermind.db", snapshotData); err != nil {
		return nil, err
	}

	return manifest, nil
}

// ImportCapsule verifies and restores a brain capsule into targetDBPath with strict path traversal defenses.
// For CLI fail-closed enforcement (rejecting unsigned archives unless --allow-unsigned is explicitly set),
// use ImportCapsuleWithOptions.
func ImportCapsule(ctx context.Context, capsulePath, targetDBPath string, requiredPubKey pqc.VerifyingKey) (*Manifest, error) {
	return ImportCapsuleWithOptions(ctx, capsulePath, targetDBPath, ImportOptions{
		RequiredPubKey: requiredPubKey,
		AllowUnsigned:  requiredPubKey.IsZero(),
	})
}

// ImportCapsuleWithOptions verifies path safety, SHA-512 checksum, and ML-DSA-87/dual signatures fail-closed
// before restoring a SQLite vault snapshot archive (or returning manifest metadata in DryRun mode).
func ImportCapsuleWithOptions(ctx context.Context, capsulePath, targetDBPath string, opts ImportOptions) (*Manifest, error) {
	inFile, err := os.Open(capsulePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open capsule file: %w", err)
	}
	defer inFile.Close()

	gr, err := gzip.NewReader(inFile)
	if err != nil {
		return nil, fmt.Errorf("invalid or corrupted gzip capsule: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)

	var manifest *Manifest
	var dbBytes []byte

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("error reading capsule archive: %w", err)
		}

		// Zip Slip / Path Traversal Defense: enforce clean relative paths without .. or /
		cleanName := filepath.Clean(header.Name)
		if strings.HasPrefix(cleanName, "..") || filepath.IsAbs(cleanName) || strings.Contains(cleanName, string(filepath.Separator)+"..") {
			return nil, fmt.Errorf("%w (%s)", ErrPathTraversal, header.Name)
		}

		switch cleanName {
		case "manifest.json":
			data, err := io.ReadAll(io.LimitReader(tr, 1024*1024))
			if err != nil {
				return nil, err
			}
			manifest = &Manifest{}
			if err := json.Unmarshal(data, manifest); err != nil {
				return nil, fmt.Errorf("corrupted manifest in capsule: %w", err)
			}
		case "coppermind.db":
			data, err := io.ReadAll(io.LimitReader(tr, MaxSnapshotDBBytes+1))
			if err != nil {
				return nil, err
			}
			if int64(len(data)) > MaxSnapshotDBBytes {
				return nil, fmt.Errorf("security policy violation: capsule database payload exceeds %d byte cap", MaxSnapshotDBBytes)
			}
			dbBytes = data
		}
	}

	if manifest == nil {
		return nil, fmt.Errorf("invalid capsule: missing manifest.json")
	}
	if len(dbBytes) == 0 {
		return nil, fmt.Errorf("invalid capsule: missing coppermind.db payload")
	}

	strict := opts.CNSA2Strict || pqc.IsCNSA2Strict()

	// 1. Verify Checksum (SHA-512 default; legacy SHA-256 accepted only during non-strict transition)
	if _, ok := pqc.VerifyDigestHex(dbBytes, manifest.DBChecksum, !strict); !ok {
		return nil, fmt.Errorf("%w (expected %s)", ErrTamperedCapsule, manifest.DBChecksum)
	}

	// 2. Verify Cryptographic Signature fail-closed unless AllowUnsigned is explicitly set
	if !opts.RequiredPubKey.IsZero() || !opts.AllowUnsigned {
		if manifest.Signature == "" {
			return nil, ErrUnsignedCapsule
		}
		sigBytes, err := hex.DecodeString(manifest.Signature)
		if err != nil {
			return nil, fmt.Errorf("%w: corrupted signature format: %v", ErrSignatureInvalid, err)
		}
		sigPayload := []byte(fmt.Sprintf("%s:%s:%d", manifest.Version, manifest.DBChecksum, manifest.TotalRecords))
		if !opts.RequiredPubKey.IsZero() {
			if !opts.RequiredPubKey.Verify(sigPayload, sigBytes, strict) {
				return nil, ErrSignatureInvalid
			}
			manifest.SignatureAlg = opts.RequiredPubKey.Algorithm()
		} else {
			if manifest.PublicKey == "" {
				return nil, fmt.Errorf("%w: manifest missing public_key (pass --pubkey to pin trusted signer)", ErrSignatureInvalid)
			}
			pubBytes, pErr := hex.DecodeString(manifest.PublicKey)
			if pErr != nil {
				return nil, fmt.Errorf("%w: invalid manifest public_key", ErrSignatureInvalid)
			}
			alg, ok := pqc.VerifySignatureDual(pubBytes, sigPayload, sigBytes, strict)
			if !ok {
				return nil, ErrSignatureInvalid
			}
			manifest.SignatureAlg = alg
		}
	}

	if opts.DryRun {
		return manifest, nil
	}

	// 3. Atomically restore into target database location via O_CREATE|O_EXCL temp file (symlink-safe)
	targetDir := filepath.Dir(targetDBPath)
	if err := os.MkdirAll(targetDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create target directory: %w", err)
	}

	tmpFile, err := os.CreateTemp(targetDir, ".coppermind-import-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("failed to allocate temp database file: %w", err)
	}
	tmpTarget := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpTarget)
		}
	}()
	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("failed to secure temp database permissions: %w", err)
	}
	if _, err := tmpFile.Write(dbBytes); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("failed to write database: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("failed to sync database: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("failed to close temp database: %w", err)
	}

	// Verify imported MERKLE_EPOCH_V3 anchors and re-seal them under targetDir's local ML-DSA-87 key
	// so cross-machine and existing-directory restores keep single-key pinning intact for all sessions.
	if err := sqlite.VerifyAndResealImportedMerkleEpochs(ctx, tmpTarget, targetDir); err != nil {
		return nil, fmt.Errorf("failed verifying/resealing imported Merkle v3 anchors: %w", err)
	}

	// Remove any existing WAL / SHM files to prevent state collision
	_ = os.Remove(targetDBPath + "-wal")
	_ = os.Remove(targetDBPath + "-shm")

	if err := os.Rename(tmpTarget, targetDBPath); err != nil {
		return nil, fmt.Errorf("failed to replace database: %w", err)
	}
	cleanupTmp = false

	return manifest, nil
}

func writeTarEntry(tw *tar.Writer, name string, content []byte) error {
	header := &tar.Header{
		Name:     name,
		Mode:     0600,
		Size:     int64(len(content)),
		ModTime:  time.Now(),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(header); err != nil {
		return err
	}
	_, err := tw.Write(content)
	return err
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}
