package pqc

import (
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// AlgMLDSA87 identifies NIST FIPS 204 ML-DSA-87 (CNSA 2.0 Level 5).
	AlgMLDSA87 = "ML-DSA-87"
	// AlgEd25519 identifies legacy classical Ed25519 (read-only transition verification only).
	AlgEd25519 = "Ed25519"

	// MLDSA87SeedSize is the exact 32-byte FIPS 204 seed length for ML-DSA-87.
	MLDSA87SeedSize = mldsa.PrivateKeySize
	// MLDSA87PublicKeySize is the exact 2,592-byte encoded public key length for ML-DSA-87.
	MLDSA87PublicKeySize = 2592
	// MLDSA87SignatureSize is the exact 4,627-byte signature length for ML-DSA-87.
	MLDSA87SignatureSize = 4627

	// CNSA2StrictEnv enables exclusive CNSA 2.0 verification (rejects legacy Ed25519 / SHA-256).
	CNSA2StrictEnv = "COPPERMIND_CNSA2_STRICT"

	maxSeedFileBytes = 4096
)

var (
	// ErrInvalidMLDSA87Key indicates a malformed or non-ML-DSA-87 key.
	ErrInvalidMLDSA87Key = errors.New("pqc: invalid ML-DSA-87 key")
	// ErrInvalidSignature indicates cryptographic signature verification failed.
	ErrInvalidSignature = errors.New("pqc: signature verification failed")
	// ErrLegacyRejectedStrict indicates a legacy classical signature or digest was rejected under CNSA 2.0 strict mode.
	ErrLegacyRejectedStrict = errors.New("pqc: legacy classical algorithm rejected in CNSA 2.0 strict mode")
	// ErrInsecureKeyPerms indicates a private key file on disk has unsafe permissions (must be 0600).
	ErrInsecureKeyPerms = errors.New("pqc: private key file has insecure permissions (expected 0600)")
	// ErrFIPSModuleIncompatible indicates Go FIPS 140-3 module v1.0.0 cannot execute ML-DSA-87.
	ErrFIPSModuleIncompatible = errors.New("pqc: Go FIPS 140-3 module v1.0.0 does not support crypto/mldsa (requires >= v1.26.0)")
)

// IsCNSA2Strict reports whether CNSA 2.0 strict mode is enabled via COPPERMIND_CNSA2_STRICT.
func IsCNSA2Strict() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(CNSA2StrictEnv)))
	return v == "1" || v == "true" || v == "yes"
}

// CheckFIPS140Compat verifies that if Go FIPS 140-3 mode is active, the underlying
// cryptographic module supports crypto/mldsa (>= v1.26.0, not v1.0.0).
func CheckFIPS140Compat() error {
	if !fips140.Enabled() && !fips140.Enforced() {
		return nil
	}
	ver := strings.TrimSpace(fips140.Version())
	if ver == "v1.0.0" {
		return fmt.Errorf("%w: active module=%s", ErrFIPSModuleIncompatible, ver)
	}
	return nil
}

// GenerateMLDSA87 generates a fresh FIPS 204 ML-DSA-87 keypair using Go 1.27 stdlib.
func GenerateMLDSA87() (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-87 key: %w", err)
	}
	return priv, nil
}

// NewMLDSA87PrivateKeyFromSeed reconstructs an ML-DSA-87 private key from a 32-byte seed,
// zeroing the temporary seed copy immediately after key instantiation.
func NewMLDSA87PrivateKeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	if len(seed) != MLDSA87SeedSize {
		return nil, fmt.Errorf("%w: expected %d-byte seed, got %d", ErrInvalidMLDSA87Key, MLDSA87SeedSize, len(seed))
	}
	var buf [MLDSA87SeedSize]byte
	copy(buf[:], seed)
	defer clear(buf[:])

	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), buf[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMLDSA87Key, err)
	}
	return priv, nil
}

// ParseMLDSA87PublicKey validates exact ML-DSA-87 public key byte length (2,592 bytes)
// and returns the typed *mldsa.PublicKey.
func ParseMLDSA87PublicKey(raw []byte) (*mldsa.PublicKey, error) {
	if len(raw) != MLDSA87PublicKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte public key, got %d", ErrInvalidMLDSA87Key, MLDSA87PublicKeySize, len(raw))
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMLDSA87Key, err)
	}
	return pub, nil
}

// SignMLDSA87 signs msg using a validated ML-DSA-87 private key.
func SignMLDSA87(priv *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: private key is nil", ErrInvalidMLDSA87Key)
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: key parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	sig, err := priv.Sign(nil, msg, nil)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 sign: %w", err)
	}
	if len(sig) != MLDSA87SignatureSize {
		return nil, fmt.Errorf("ML-DSA-87 sign produced unexpected length %d", len(sig))
	}
	return sig, nil
}

// VerifyMLDSA87 verifies a 4,627-byte ML-DSA-87 signature against a 2,592-byte public key.
func VerifyMLDSA87(pubBytes, msg, sig []byte) bool {
	if len(pubBytes) != MLDSA87PublicKeySize || len(sig) != MLDSA87SignatureSize {
		return false
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubBytes)
	if err != nil {
		return false
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return false
	}
	return mldsa.Verify(pub, msg, sig, nil) == nil
}

// VerifyMLDSA87Key verifies a 4,627-byte ML-DSA-87 signature against a typed *mldsa.PublicKey.
func VerifyMLDSA87Key(pub *mldsa.PublicKey, msg, sig []byte) bool {
	if pub == nil {
		return false
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return false
	}
	if len(sig) != MLDSA87SignatureSize {
		return false
	}
	return mldsa.Verify(pub, msg, sig, nil) == nil
}

// VerifySignatureDual verifies a signature strictly bound to the public key's type/length.
// ML-DSA-87 public keys (2,592 bytes) NEVER fall back to classical algorithms.
// Legacy Ed25519 public keys (32 bytes) are permitted only during non-strict transition.
func VerifySignatureDual(pubBytes, msg, sig []byte, strict bool) (string, bool) {
	switch len(pubBytes) {
	case MLDSA87PublicKeySize:
		if VerifyMLDSA87(pubBytes, msg, sig) {
			return AlgMLDSA87, true
		}
		return "", false
	case ed25519.PublicKeySize:
		if strict || IsCNSA2Strict() {
			return "", false
		}
		if len(sig) != ed25519.SignatureSize {
			return "", false
		}
		// cbom:ignore-non-crypto reason="read-only legacy Ed25519 verification during CNSA 2.0 dual-verify transition"
		if ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sig) {
			return AlgEd25519, true
		}
		return "", false
	default:
		return "", false
	}
}

// VerifyingKey represents a pinned public key bound strictly to its cryptographic algorithm
// (ML-DSA-87 preferred, or legacy Ed25519 during non-strict transition).
type VerifyingKey struct {
	MLDSA87 *mldsa.PublicKey
	Ed25519 ed25519.PublicKey
}

// IsZero reports whether no public key is populated.
func (k VerifyingKey) IsZero() bool {
	return k.MLDSA87 == nil && len(k.Ed25519) == 0
}

// Algorithm returns AlgMLDSA87, AlgEd25519, or "" if empty.
func (k VerifyingKey) Algorithm() string {
	if k.MLDSA87 != nil {
		return AlgMLDSA87
	}
	if len(k.Ed25519) == ed25519.PublicKeySize {
		return AlgEd25519
	}
	return ""
}

// RawBytes returns the canonical public key byte encoding.
func (k VerifyingKey) RawBytes() []byte {
	if k.MLDSA87 != nil {
		return k.MLDSA87.Bytes()
	}
	if len(k.Ed25519) == ed25519.PublicKeySize {
		out := make([]byte, ed25519.PublicKeySize)
		copy(out, k.Ed25519)
		return out
	}
	return nil
}

// Verify verifies msg and sig against this pinned key, rejecting legacy Ed25519 under strict mode.
func (k VerifyingKey) Verify(msg, sig []byte, strict bool) bool {
	if k.MLDSA87 != nil {
		return VerifyMLDSA87Key(k.MLDSA87, msg, sig)
	}
	if len(k.Ed25519) == ed25519.PublicKeySize {
		_, ok := VerifySignatureDual(k.Ed25519, msg, sig, strict)
		return ok
	}
	return false
}

// SHA512Hex returns the lowercase 128-char hex SHA-512 digest of data.
func SHA512Hex(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

// KeyIDSHA512 returns a compact deterministic key identifier prefixed with algorithm.
func KeyIDSHA512(alg string, pubBytes []byte) string {
	sum := sha512.Sum512(pubBytes)
	prefix := strings.ToLower(strings.ReplaceAll(alg, "-", ""))
	if prefix == "" {
		prefix = "mldsa87"
	}
	return prefix + ":" + hex.EncodeToString(sum[:16])
}

// HMACSHA512 computes an HMAC-SHA512 tag over data.
func HMACSHA512(key, data []byte) []byte {
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// VerifyDigestHex verifies data against a hex digest string.
// 128-char digests are verified with SHA-512. 64-char legacy SHA-256 digests are accepted
// only when allowLegacySHA256 is true and CNSA 2.0 strict mode is not enabled.
func VerifyDigestHex(data []byte, expectedHex string, allowLegacySHA256 bool) (string, bool) {
	exp := strings.ToLower(strings.TrimSpace(expectedHex))
	switch len(exp) {
	case sha512.Size * 2:
		sum := sha512.Sum512(data)
		got := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(exp)) == 1 {
			return "sha512", true
		}
		return "", false
	case sha256.Size * 2:
		if !allowLegacySHA256 || IsCNSA2Strict() {
			return "", false
		}
		// cbom:ignore-non-crypto reason="read-only legacy SHA-256 checksum verification during CNSA 2.0 dual-verify transition"
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(exp)) == 1 {
			return "sha256", true
		}
		return "", false
	default:
		return "", false
	}
}

// CNSA2TLSConfig returns a TLS 1.3 configuration enforcing ML-KEM-1024 key exchange
// (SecP384r1MLKEM1024 + MLKEM1024 by default, or pure MLKEM1024 when strictExclusive is true).
func CNSA2TLSConfig(certs []tls.Certificate, clientCAs *x509.CertPool, strictExclusive bool) *tls.Config {
	var cfg *tls.Config
	if strictExclusive {
		cfg = &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			Certificates:     certs,
		}
	} else {
		cfg = &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024},
			Certificates:     certs,
		}
	}
	if clientCAs != nil {
		cfg.ClientCAs = clientCAs
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg
}

// LoadOrCreateMLDSA87SeedKey atomically loads or provisions a 32-byte hex ML-DSA-87 seed
// inside dir/filename using os.OpenRoot, O_NOFOLLOW, strict 0600 permission verification,
// and O_CREATE|O_EXCL + root.Link so N=8 concurrent processes safely converge on one key.
func LoadOrCreateMLDSA87SeedKey(dir, filename string) (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	if cleanDir == "" || cleanDir == "." {
		return nil, fmt.Errorf("%w: key directory is required", ErrInvalidMLDSA87Key)
	}
	if strings.ContainsAny(filename, `/\`) || filename == "" || filename == "." || filename == ".." {
		return nil, fmt.Errorf("%w: invalid key filename %q", ErrInvalidMLDSA87Key, filename)
	}
	if fi, err := os.Lstat(cleanDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: key directory %s is a symlink", ErrInvalidMLDSA87Key, cleanDir)
		}
	} else if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(cleanDir, 0o700); mkErr != nil {
			return nil, fmt.Errorf("create key directory: %w", mkErr)
		}
	} else {
		return nil, err
	}

	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("open key root %s: %w", cleanDir, err)
	}
	defer root.Close()

	if priv, err := readSeedKeyFromRoot(root, filename); err == nil {
		return priv, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	// Generate new ML-DSA-87 key and publish atomically via temp file + hard link.
	priv, err := GenerateMLDSA87()
	if err != nil {
		return nil, err
	}
	seed := priv.Bytes()
	defer clear(seed)

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("generate temp suffix: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.%s.tmp", filename, hex.EncodeToString(rnd[:]))

	seedHex := []byte(hex.EncodeToString(seed) + "\n")
	defer clear(seedHex)

	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create temp key file: %w", err)
	}
	if _, err := f.Write(seedHex); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return nil, err
	}

	linkErr := root.Link(tmpName, filename)
	_ = root.Remove(tmpName)
	if linkErr != nil {
		if errors.Is(linkErr, os.ErrExist) {
			// Another concurrent N=8 process won the race; load the winning key.
			return readSeedKeyFromRoot(root, filename)
		}
		return nil, fmt.Errorf("publish key file: %w", linkErr)
	}
	return priv, nil
}

func readSeedKeyFromRoot(root *os.Root, filename string) (*mldsa.PrivateKey, error) {
	lfi, err := root.Lstat(filename)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular non-symlink file", ErrInvalidMLDSA87Key, filename)
	}
	if runtime.GOOS != "windows" && lfi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrInsecureKeyPerms, filename, lfi.Mode().Perm())
	}

	f, err := root.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(lfi, ffi) || !ffi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: file identity changed during load", ErrInvalidMLDSA87Key)
	}
	if runtime.GOOS != "windows" && ffi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrInsecureKeyPerms, filename, ffi.Mode().Perm())
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxSeedFileBytes+1))
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) > maxSeedFileBytes {
		return nil, fmt.Errorf("%w: seed file exceeds %d bytes", ErrInvalidMLDSA87Key, maxSeedFileBytes)
	}
	trimmed := strings.TrimSpace(string(raw))
	seed, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid hex seed", ErrInvalidMLDSA87Key)
	}
	defer clear(seed)
	return NewMLDSA87PrivateKeyFromSeed(seed)
}
