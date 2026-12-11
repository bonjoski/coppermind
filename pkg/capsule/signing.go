package capsule

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/coppermind/pkg/pqc"
)

const (
	// DefaultPrivateKeyFilename is the canonical CNSA 2.0 ML-DSA-87 private key filename emitted by `capsule keygen`.
	DefaultPrivateKeyFilename = "mldsa87.key"

	// DefaultPublicKeyFilename is the canonical CNSA 2.0 ML-DSA-87 public key filename emitted by `capsule keygen`.
	DefaultPublicKeyFilename = "mldsa87.pub"

	maxKeyFileBytes = 32 * 1024 // 32KB anti-DoS cap on key files (accommodates ML-DSA-87 PEM/hex)
)

var (
	ErrKeySymlinkRejected = errors.New("capsule key security violation: symlink target refused fail-closed")
	ErrKeyFileExists      = errors.New("capsule key already exists (pass --force to overwrite)")
	ErrInvalidKeyFormat   = errors.New("invalid ML-DSA-87 / capsule key format")
)

// KeypairFiles summarizes a newly generated local ML-DSA-87 signing keypair.
type KeypairFiles struct {
	Algorithm      string
	PrivateKeyPath string
	PublicKeyPath  string
	PublicKeyHex   string
	PublicKey      *mldsa.PublicKey
	PrivateKey     *mldsa.PrivateKey
}

// SignedCapsuleResult reports the outcome of signing or packing a Mentor or Requirements capsule.
type SignedCapsuleResult struct {
	SchemaVersion string `json:"schema_version"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	ItemCount     int    `json:"item_count"`
	MerkleRoot    string `json:"merkle_root"`
	AuthorityTier string `json:"authority_tier"`
	Provenance    string `json:"provenance"`
	SignatureAlg  string `json:"signature_alg,omitempty"`
	PublicKeyHex  string `json:"public_key,omitempty"`
	OutputPath    string `json:"output_path"`
	Format        string `json:"format"` // "capsule" | "json"
}

// VerifiedCapsuleResult reports the outcome of offline verification of a Mentor or Requirements capsule.
type VerifiedCapsuleResult struct {
	SchemaVersion string `json:"schema_version"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	ItemCount     int    `json:"item_count"`
	MerkleRoot    string `json:"merkle_root"`
	AuthorityTier string `json:"authority_tier"`
	Provenance    string `json:"provenance"`
	SignatureAlg  string `json:"signature_alg,omitempty"`
}

func checkNoSymlinkPath(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrKeySymlinkRejected, path)
	}
	return nil
}

// GenerateMLDSA87Keypair generates a fresh FIPS 204 ML-DSA-87 signing keypair inside outDir.
// Private key permissions are enforced atomically as 0600 via os.OpenRoot + O_CREATE|O_WRONLY|O_EXCL.
// Symlinks on outDir or target key paths are always refused fail-closed. Existing keys are refused unless force is true.
func GenerateMLDSA87Keypair(outDir string, force bool) (*KeypairFiles, error) {
	dir := strings.TrimSpace(outDir)
	if dir == "" {
		return nil, fmt.Errorf("output directory is required")
	}
	cleanDir := filepath.Clean(dir)

	// Refuse symlink output directory fail-closed.
	if fi, err := os.Lstat(cleanDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: output directory %s is a symlink", ErrKeySymlinkRejected, cleanDir)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("output path %s exists and is not a directory", cleanDir)
		}
	} else if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(cleanDir, 0o700); mkErr != nil {
			return nil, fmt.Errorf("failed creating key directory %s: %w", cleanDir, mkErr)
		}
	} else {
		return nil, fmt.Errorf("failed inspecting output directory %s: %w", cleanDir, err)
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("failed opening key directory root %s: %w", cleanDir, err)
	}
	defer root.Close()

	privPath := filepath.Join(cleanDir, DefaultPrivateKeyFilename)
	pubPath := filepath.Join(cleanDir, DefaultPublicKeyFilename)

	for _, name := range []string{DefaultPrivateKeyFilename, DefaultPublicKeyFilename} {
		fi, lErr := root.Lstat(name)
		if lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: %s is a symlink", ErrKeySymlinkRejected, filepath.Join(cleanDir, name))
			}
			if !fi.Mode().IsRegular() {
				return nil, fmt.Errorf("refusing non-regular file target %s", filepath.Join(cleanDir, name))
			}
			if !force {
				return nil, fmt.Errorf("%w: %s", ErrKeyFileExists, filepath.Join(cleanDir, name))
			}
		} else if !os.IsNotExist(lErr) {
			return nil, lErr
		}
	}

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		return nil, fmt.Errorf("failed generating ML-DSA-87 keypair: %w", err)
	}
	pub := priv.PublicKey()

	if force {
		for _, name := range []string{DefaultPrivateKeyFilename, DefaultPublicKeyFilename} {
			if fi, lErr := root.Lstat(name); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("%w: %s is a symlink", ErrKeySymlinkRejected, filepath.Join(cleanDir, name))
			}
			if err := root.Remove(name); err != nil && !os.IsNotExist(err) {
				return nil, fmt.Errorf("failed removing existing key %s: %w", name, err)
			}
		}
	}

	seed := priv.Bytes()
	defer clear(seed)
	privHex := []byte(hex.EncodeToString(seed) + "\n")
	defer clear(privHex)
	pubHexStr := hex.EncodeToString(pub.Bytes())
	pubHex := []byte(pubHexStr + "\n")

	if err := writeKeyFileExclusiveRoot(root, DefaultPrivateKeyFilename, privHex, 0o600); err != nil {
		return nil, fmt.Errorf("failed writing private key %s: %w", privPath, err)
	}
	if err := writeKeyFileExclusiveRoot(root, DefaultPublicKeyFilename, pubHex, 0o644); err != nil {
		_ = root.Remove(DefaultPrivateKeyFilename)
		return nil, fmt.Errorf("failed writing public key %s: %w", pubPath, err)
	}

	return &KeypairFiles{
		Algorithm:      pqc.AlgMLDSA87,
		PrivateKeyPath: privPath,
		PublicKeyPath:  pubPath,
		PublicKeyHex:   pubHexStr,
		PublicKey:      pub,
		PrivateKey:     priv,
	}, nil
}

func writeKeyFileExclusiveRoot(root *os.Root, name string, data []byte, perm os.FileMode) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(name)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(name)
		return err
	}
	return f.Close()
}

// LoadMLDSA87PrivateKey loads an ML-DSA-87 private key from either a direct 64-char hex 32-byte seed
// or a local file path containing hex seed or PKCS8 PEM. Enforces 0600 permissions and refuses symlinks.
func LoadMLDSA87PrivateKey(spec string) (*mldsa.PrivateKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: private key path or hex seed is required", ErrInvalidKeyFormat)
	}

	if key, ok, err := tryDecodeMLDSA87PrivateHex(trimmed); ok {
		return key, err
	}

	if err := checkNoSymlinkPath(trimmed); err != nil {
		return nil, err
	}
	cleanPath := filepath.Clean(trimmed)
	root, err := os.OpenRoot(filepath.Dir(cleanPath))
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open key directory for %q: %v", ErrInvalidKeyFormat, trimmed, err)
	}
	defer root.Close()

	base := filepath.Base(cleanPath)
	lfi, err := root.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot stat private key file %q: %v", ErrInvalidKeyFormat, trimmed, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrKeySymlinkRejected, trimmed)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: private key path %q is not a regular file", ErrInvalidKeyFormat, trimmed)
	}
	if runtime.GOOS != "windows" && lfi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: private key file %q has insecure permissions %04o (expected 0600)", ErrInvalidKeyFormat, trimmed, lfi.Mode().Perm())
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open private key file %q: %v", ErrInvalidKeyFormat, trimmed, err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ffi) || !ffi.Mode().IsRegular() || (runtime.GOOS != "windows" && ffi.Mode().Perm()&0o077 != 0) {
		return nil, fmt.Errorf("%w: private key file identity or permissions changed during load", ErrInvalidKeyFormat)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: failed reading private key file: %v", ErrInvalidKeyFormat, err)
	}
	defer clear(raw)
	if len(raw) > maxKeyFileBytes {
		return nil, fmt.Errorf("%w: private key file exceeds %d bytes", ErrInvalidKeyFormat, maxKeyFileBytes)
	}

	content := strings.TrimSpace(string(raw))
	if key, ok, err := tryDecodeMLDSA87PrivateHex(content); ok {
		return key, err
	}

	if block, _ := pem.Decode(raw); block != nil {
		defer clear(block.Bytes)
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid PKCS8 PEM private key: %v", ErrInvalidKeyFormat, err)
		}
		mlKey, ok := parsed.(*mldsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: PEM private key is not ML-DSA-87", ErrInvalidKeyFormat)
		}
		if mlKey.PublicKey().Parameters() != mldsa.MLDSA87() {
			return nil, fmt.Errorf("%w: PEM ML-DSA key parameter set is not ML-DSA-87", ErrInvalidKeyFormat)
		}
		return mlKey, nil
	}

	return nil, fmt.Errorf("%w: expected 32-byte hex ML-DSA-87 seed or PKCS8 PEM", ErrInvalidKeyFormat)
}

func tryDecodeMLDSA87PrivateHex(s string) (*mldsa.PrivateKey, bool, error) {
	if len(s) != pqc.MLDSA87SeedSize*2 {
		return nil, false, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != pqc.MLDSA87SeedSize {
		return nil, false, nil
	}
	defer clear(b)
	priv, err := pqc.NewMLDSA87PrivateKeyFromSeed(b)
	return priv, true, err
}

// LoadVerifyingPublicKey loads an ML-DSA-87 (2,592-byte) or legacy Ed25519 (32-byte)
// public key from either a raw hex string or a local file path containing hex or PKIX PEM.
func LoadVerifyingPublicKey(spec string) (pqc.VerifyingKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: public key path or hex is required", ErrInvalidKeyFormat)
	}

	if vk, ok, err := tryDecodeVerifyingPublicHex(trimmed); ok {
		return vk, err
	}

	if err := checkNoSymlinkPath(trimmed); err != nil {
		return pqc.VerifyingKey{}, err
	}
	cleanPath := filepath.Clean(trimmed)
	root, err := os.OpenRoot(filepath.Dir(cleanPath))
	if err != nil {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: cannot open public key directory for %q: %v", ErrInvalidKeyFormat, trimmed, err)
	}
	defer root.Close()

	base := filepath.Base(cleanPath)
	lfi, err := root.Lstat(base)
	if err != nil {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: cannot open public key file %q: %v", ErrInvalidKeyFormat, trimmed, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: %s", ErrKeySymlinkRejected, trimmed)
	}
	if !lfi.Mode().IsRegular() {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: public key path %q is not a regular file", ErrInvalidKeyFormat, trimmed)
	}

	f, err := root.Open(base)
	if err != nil {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: cannot open public key file %q: %v", ErrInvalidKeyFormat, trimmed, err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ffi) || !ffi.Mode().IsRegular() {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: public key file identity changed during load", ErrInvalidKeyFormat)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: failed reading public key file: %v", ErrInvalidKeyFormat, err)
	}
	if len(raw) > maxKeyFileBytes {
		return pqc.VerifyingKey{}, fmt.Errorf("%w: public key file exceeds %d bytes", ErrInvalidKeyFormat, maxKeyFileBytes)
	}

	content := strings.TrimSpace(string(raw))
	if vk, ok, err := tryDecodeVerifyingPublicHex(content); ok {
		return vk, err
	}

	if block, _ := pem.Decode(raw); block != nil {
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return pqc.VerifyingKey{}, fmt.Errorf("%w: invalid PKIX PEM public key: %v", ErrInvalidKeyFormat, err)
		}
		switch k := parsed.(type) {
		case *mldsa.PublicKey:
			if k.Parameters() != mldsa.MLDSA87() {
				return pqc.VerifyingKey{}, fmt.Errorf("%w: PEM ML-DSA public key is not ML-DSA-87", ErrInvalidKeyFormat)
			}
			return pqc.VerifyingKey{MLDSA87: k}, nil
		case ed25519.PublicKey:
			return pqc.VerifyingKey{Ed25519: k}, nil
		default:
			return pqc.VerifyingKey{}, fmt.Errorf("%w: PEM public key is neither ML-DSA-87 nor legacy Ed25519", ErrInvalidKeyFormat)
		}
	}

	return pqc.VerifyingKey{}, fmt.Errorf("%w: expected ML-DSA-87 (2592-byte hex/PEM) or legacy Ed25519 (32-byte hex/PEM) public key", ErrInvalidKeyFormat)
}

func tryDecodeVerifyingPublicHex(s string) (pqc.VerifyingKey, bool, error) {
	switch len(s) {
	case pqc.MLDSA87PublicKeySize * 2:
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != pqc.MLDSA87PublicKeySize {
			return pqc.VerifyingKey{}, false, nil
		}
		pub, pErr := pqc.ParseMLDSA87PublicKey(b)
		if pErr != nil {
			return pqc.VerifyingKey{}, true, fmt.Errorf("%w: %v", ErrInvalidKeyFormat, pErr)
		}
		return pqc.VerifyingKey{MLDSA87: pub}, true, nil
	case ed25519.PublicKeySize * 2:
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return pqc.VerifyingKey{}, false, nil
		}
		return pqc.VerifyingKey{Ed25519: ed25519.PublicKey(b)}, true, nil
	default:
		return pqc.VerifyingKey{}, false, nil
	}
}

func defaultSignedOutputPath(inPath string) string {
	lower := strings.ToLower(inPath)
	switch {
	case strings.HasSuffix(lower, ".mentor.json"):
		return inPath[:len(inPath)-len(".mentor.json")] + ".capsule"
	case strings.HasSuffix(lower, ".json"):
		return inPath[:len(inPath)-len(".json")] + ".capsule"
	case strings.HasSuffix(lower, ".capsule"):
		return inPath[:len(inPath)-len(".capsule")] + ".signed.capsule"
	default:
		return inPath + ".capsule"
	}
}

// SignCapsuleFile validates (cognitive firewall + secret quarantine), computes canonical SHA-512 Merkle root,
// signs with the supplied ML-DSA-87 private key, and emits either a `.capsule` (tar.gz) archive or
// signed `.json` manifest (if outPath ends with `.json`). Supports both Mentor (bonjoski-mentor-v1)
// and Requirements (bonjoski-requirements-v1) manifests.
func SignCapsuleFile(inPath, keySpec, outPath string) (*SignedCapsuleResult, error) {
	if strings.TrimSpace(inPath) == "" {
		return nil, fmt.Errorf("input manifest path is required")
	}
	privKey, err := LoadMLDSA87PrivateKey(keySpec)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(outPath) == "" {
		outPath = defaultSignedOutputPath(inPath)
	}
	if err := checkNoSymlinkPath(outPath); err != nil {
		return nil, err
	}

	asJSON := strings.HasSuffix(strings.ToLower(outPath), ".json")
	format := "capsule"
	if asJSON {
		format = "json"
	}

	schema := DetectCapsuleSchema(inPath)
	if schema == RequirementsSchemaVersion {
		m, err := ReadRequirementsCapsuleFile(inPath)
		if err != nil {
			return nil, err
		}
		if asJSON {
			if err := ExportRequirementsCapsuleJSON(m, outPath, privKey); err != nil {
				return nil, err
			}
		} else {
			if err := ExportRequirementsCapsule(m, outPath, privKey); err != nil {
				return nil, err
			}
		}
		return &SignedCapsuleResult{
			SchemaVersion: m.SchemaVersion,
			Name:          m.Name,
			Version:       m.Version,
			ItemCount:     len(m.Criteria),
			MerkleRoot:    m.MerkleRoot,
			AuthorityTier: m.AuthorityTier,
			Provenance:    ProvenanceVerifiedSigned,
			SignatureAlg:  m.SignatureAlg,
			PublicKeyHex:  m.PublicKey,
			OutputPath:    outPath,
			Format:        format,
		}, nil
	}

	m, err := ReadMentorCapsuleFile(inPath)
	if err != nil {
		return nil, err
	}
	if asJSON {
		if err := ExportMentorCapsuleJSON(m, outPath, privKey); err != nil {
			return nil, err
		}
	} else {
		if err := ExportMentorCapsule(m, outPath, privKey); err != nil {
			return nil, err
		}
	}
	return &SignedCapsuleResult{
		SchemaVersion: m.SchemaVersion,
		Name:          m.Name,
		Version:       m.Version,
		ItemCount:     len(m.Cards),
		MerkleRoot:    m.MerkleRoot,
		AuthorityTier: m.AuthorityTier,
		Provenance:    ProvenanceVerifiedSigned,
		SignatureAlg:  m.SignatureAlg,
		PublicKeyHex:  m.PublicKey,
		OutputPath:    outPath,
		Format:        format,
	}, nil
}

// PackCapsuleFile packages a Mentor or Requirements manifest into a verifiable `.capsule` (tar.gz) archive.
// If keySpec is provided, the manifest is freshly signed with ML-DSA-87. If keySpec is omitted, an existing
// valid signature is verified and preserved (or unsigned packing requires allowUnsigned=true).
func PackCapsuleFile(inPath, keySpec, outPath string, allowUnsigned bool) (*SignedCapsuleResult, error) {
	if strings.TrimSpace(inPath) == "" {
		return nil, fmt.Errorf("input manifest path is required")
	}
	if strings.TrimSpace(outPath) == "" {
		outPath = defaultSignedOutputPath(inPath)
	}
	if strings.TrimSpace(keySpec) != "" {
		return SignCapsuleFile(inPath, keySpec, outPath)
	}
	if err := checkNoSymlinkPath(outPath); err != nil {
		return nil, err
	}

	schema := DetectCapsuleSchema(inPath)
	if schema == RequirementsSchemaVersion {
		m, err := ReadRequirementsCapsuleFile(inPath)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(m.MerkleRoot) == "" && allowUnsigned {
			m.MerkleRoot = ComputeRequirementsMerkleRoot(m.Criteria)
		}
		prov, err := VerifyRequirementsManifest(m, MentorImportOptions{AllowUnsigned: allowUnsigned})
		if err != nil {
			return nil, err
		}
		if err := ExportRequirementsCapsule(m, outPath, nil); err != nil {
			return nil, err
		}
		return &SignedCapsuleResult{
			SchemaVersion: m.SchemaVersion,
			Name:          m.Name,
			Version:       m.Version,
			ItemCount:     len(m.Criteria),
			MerkleRoot:    m.MerkleRoot,
			AuthorityTier: m.AuthorityTier,
			Provenance:    prov,
			SignatureAlg:  m.SignatureAlg,
			PublicKeyHex:  m.PublicKey,
			OutputPath:    outPath,
			Format:        "capsule",
		}, nil
	}

	m, err := ReadMentorCapsuleFile(inPath)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(m.MerkleRoot) == "" && allowUnsigned {
		m.MerkleRoot = ComputeMerkleRoot(m.Cards)
	}
	prov, err := VerifyMentorManifest(m, MentorImportOptions{AllowUnsigned: allowUnsigned})
	if err != nil {
		return nil, err
	}
	if err := ExportMentorCapsule(m, outPath, nil); err != nil {
		return nil, err
	}
	return &SignedCapsuleResult{
		SchemaVersion: m.SchemaVersion,
		Name:          m.Name,
		Version:       m.Version,
		ItemCount:     len(m.Cards),
		MerkleRoot:    m.MerkleRoot,
		AuthorityTier: m.AuthorityTier,
		Provenance:    prov,
		SignatureAlg:  m.SignatureAlg,
		PublicKeyHex:  m.PublicKey,
		OutputPath:    outPath,
		Format:        "capsule",
	}, nil
}

// VerifyCapsuleFile auto-detects Mentor or Requirements schema (in JSON or .capsule tar.gz form)
// and runs the full Two-Gate Import Quarantine (Merkle + ML-DSA-87/dual-verify + cognitive firewall + secret scan).
func VerifyCapsuleFile(path string, opts MentorImportOptions) (*VerifiedCapsuleResult, error) {
	if DetectCapsuleSchema(path) == RequirementsSchemaVersion {
		m, err := ReadRequirementsCapsuleFile(path)
		if err != nil {
			return nil, err
		}
		prov, err := VerifyRequirementsManifest(m, opts)
		if err != nil {
			return nil, err
		}
		return &VerifiedCapsuleResult{
			SchemaVersion: m.SchemaVersion,
			Name:          m.Name,
			Version:       m.Version,
			ItemCount:     len(m.Criteria),
			MerkleRoot:    m.MerkleRoot,
			AuthorityTier: TierMentorCapsule,
			Provenance:    prov,
			SignatureAlg:  m.SignatureAlg,
		}, nil
	}

	m, err := ReadMentorCapsuleFile(path)
	if err != nil {
		return nil, err
	}
	prov, err := VerifyMentorManifest(m, opts)
	if err != nil {
		return nil, err
	}
	return &VerifiedCapsuleResult{
		SchemaVersion: m.SchemaVersion,
		Name:          m.Name,
		Version:       m.Version,
		ItemCount:     len(m.Cards),
		MerkleRoot:    m.MerkleRoot,
		AuthorityTier: TierMentorCapsule,
		Provenance:    prov,
		SignatureAlg:  m.SignatureAlg,
	}, nil
}
