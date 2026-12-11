package pqc

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// RFC 8032 §7.1 TEST 1 (empty message) deterministic Ed25519 vector — zero live Ed25519 keygen/sign calls.
const (
	rfc8032PubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	rfc8032SigHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
		"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)

func TestMLDSA87SignVerifyAndDowngradeRejection(t *testing.T) {
	priv, err := GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	msg := []byte("coppermind-cnsa2-merkle-epoch-v3")
	sig, err := SignMLDSA87(priv, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if len(sig) != MLDSA87SignatureSize {
		t.Fatalf("expected sig len %d, got %d", MLDSA87SignatureSize, len(sig))
	}

	pubBytes := priv.PublicKey().Bytes()
	if len(pubBytes) != MLDSA87PublicKeySize {
		t.Fatalf("expected pub len %d, got %d", MLDSA87PublicKeySize, len(pubBytes))
	}

	alg, ok := VerifySignatureDual(pubBytes, msg, sig, true)
	if !ok || alg != AlgMLDSA87 {
		t.Fatalf("VerifySignatureDual failed: alg=%q ok=%v", alg, ok)
	}

	// Tampered message must fail closed.
	if _, ok := VerifySignatureDual(pubBytes, append(msg, '!'), sig, false); ok {
		t.Fatal("tampered message unexpectedly verified")
	}

	// Truncated / classical-sized signature presented against ML-DSA-87 public key must fail closed.
	if _, ok := VerifySignatureDual(pubBytes, msg, sig[:64], false); ok {
		t.Fatal("truncated 64-byte signature unexpectedly verified against ML-DSA-87 key")
	}

	// Seed round-trip restores identical public key.
	seed := priv.Bytes()
	restored, err := NewMLDSA87PrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewMLDSA87PrivateKeyFromSeed: %v", err)
	}
	if !bytes.Equal(restored.PublicKey().Bytes(), pubBytes) {
		t.Fatal("restored ML-DSA-87 public key mismatch")
	}
}

func TestVerifySignatureDual_LegacyEd25519TransitionAndStrictGate(t *testing.T) {
	pub, _ := hex.DecodeString(rfc8032PubHex)
	sig, _ := hex.DecodeString(rfc8032SigHex)

	// Transition mode accepts legacy Ed25519 vector.
	alg, ok := VerifySignatureDual(pub, nil, sig, false)
	if !ok || alg != AlgEd25519 {
		t.Fatalf("expected transition verify of RFC 8032 vector to pass, got alg=%q ok=%v", alg, ok)
	}

	// Explicit strict flag rejects legacy Ed25519 fail-closed.
	if _, ok := VerifySignatureDual(pub, nil, sig, true); ok {
		t.Fatal("strict mode unexpectedly accepted legacy Ed25519")
	}

	// Env var strict mode also rejects legacy Ed25519 fail-closed.
	t.Setenv(CNSA2StrictEnv, "1")
	if _, ok := VerifySignatureDual(pub, nil, sig, false); ok {
		t.Fatal("COPPERMIND_CNSA2_STRICT=1 unexpectedly accepted legacy Ed25519")
	}
}

func TestVerifyDigestHex_SHA512AndLegacySHA256Transition(t *testing.T) {
	data := []byte("coppermind-payload")
	sha512Hex := SHA512Hex(data)
	if alg, ok := VerifyDigestHex(data, sha512Hex, false); !ok || alg != "sha512" {
		t.Fatalf("expected sha512 verify, got alg=%q ok=%v", alg, ok)
	}
	// Known SHA-256 of "coppermind-payload"
	// Compute via standard vector for empty string: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
	emptySHA256 := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if alg, ok := VerifyDigestHex(nil, emptySHA256, true); !ok || alg != "sha256" {
		t.Fatalf("expected legacy sha256 verify in transition mode, got alg=%q ok=%v", alg, ok)
	}
	if _, ok := VerifyDigestHex(nil, emptySHA256, false); ok {
		t.Fatal("legacy sha256 unexpectedly accepted when allowLegacySHA256=false")
	}
	t.Setenv(CNSA2StrictEnv, "1")
	if _, ok := VerifyDigestHex(nil, emptySHA256, true); ok {
		t.Fatal("legacy sha256 unexpectedly accepted under COPPERMIND_CNSA2_STRICT=1")
	}
}

func TestCNSA2TLSConfigCurves(t *testing.T) {
	cfg := CNSA2TLSConfig(nil, nil, false)
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %x", cfg.MinVersion)
	}
	if len(cfg.CurvePreferences) != 2 || cfg.CurvePreferences[0] != tls.SecP384r1MLKEM1024 || cfg.CurvePreferences[1] != tls.MLKEM1024 {
		t.Fatalf("unexpected curves: %v", cfg.CurvePreferences)
	}
	strict := CNSA2TLSConfig(nil, nil, true)
	if len(strict.CurvePreferences) != 1 || strict.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("unexpected strict curves: %v", strict.CurvePreferences)
	}
}

func TestLoadOrCreateMLDSA87SeedKey_ConcurrentN8AndPerms(t *testing.T) {
	dir := t.TempDir()
	const workers = 8
	pubs := make([][]byte, workers)
	errs := make([]error, workers)

	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			priv, err := LoadOrCreateMLDSA87SeedKey(dir, ".epoch.key")
			if err != nil {
				errs[idx] = err
				return
			}
			pubs[idx] = priv.PublicKey().Bytes()
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if !bytes.Equal(pubs[i], pubs[0]) {
			t.Fatalf("worker %d converged on different public key", i)
		}
	}

	// Unsafe permissions must fail closed.
	keyPath := filepath.Join(dir, ".epoch.key")
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := LoadOrCreateMLDSA87SeedKey(dir, ".epoch.key"); !errors.Is(err, ErrInsecureKeyPerms) {
		t.Fatalf("expected ErrInsecureKeyPerms, got %v", err)
	}

	// Symlink key file must fail closed.
	symDir := t.TempDir()
	if err := os.Symlink(keyPath, filepath.Join(symDir, ".epoch.key")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadOrCreateMLDSA87SeedKey(symDir, ".epoch.key"); err == nil {
		t.Fatal("expected symlink key file to be rejected")
	}
}
