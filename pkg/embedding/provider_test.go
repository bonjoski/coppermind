package embedding

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectConfiguredModel_ReadsCMVECHeaderAndFailsSafe(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("COPPERMIND_EMBEDDER", "")
	t.Setenv("COPPERMIND_OFFLINE", "")

	// 1. Missing model pack falls back to local-hash-128.
	missing := filepath.Join(dir, "default.cmvec")
	t.Setenv("COPPERMIND_STATIC_MODEL", missing)
	if name, dim := InspectConfiguredModel(); name != "local-hash-128" || dim != 128 {
		t.Fatalf("missing pack: got (%q, %d), want (local-hash-128, 128)", name, dim)
	}

	// 2. Real 256-dim CMVEC2 pack reports cmvec1:default-256 and 256 matching LoadStaticEmbedder.
	sum, err := BuildSovereignDevPack(missing)
	if err != nil {
		t.Fatalf("BuildSovereignDevPack: %v", err)
	}
	loaded, err := LoadStaticEmbedder(missing, sum)
	if err != nil {
		t.Fatalf("LoadStaticEmbedder: %v", err)
	}
	name, dim := InspectConfiguredModel()
	if name != loaded.ModelName() || dim != loaded.Dimension() || name != "cmvec1:default-256" || dim != 256 {
		t.Fatalf("real pack: got (%q, %d), want (%q, %d)", name, dim, loaded.ModelName(), loaded.Dimension())
	}

	// 3. Explicit COPPERMIND_EMBEDDER=static with custom filename preserves base name & dim.
	custom := filepath.Join(dir, "custom.cmvec")
	if err := os.Rename(missing, custom); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COPPERMIND_EMBEDDER", "static")
	t.Setenv("COPPERMIND_STATIC_MODEL", custom)
	if name, dim := InspectConfiguredModel(); name != "cmvec1:custom-256" || dim != 256 {
		t.Fatalf("custom pack: got (%q, %d), want (cmvec1:custom-256, 256)", name, dim)
	}

	// 4. Symlink pack path is rejected fail-safe.
	sym := filepath.Join(dir, "sym.cmvec")
	if err := os.Symlink(custom, sym); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COPPERMIND_STATIC_MODEL", sym)
	if name, dim := InspectConfiguredModel(); name != "local-hash-128" || dim != 128 {
		t.Fatalf("symlink pack: got (%q, %d), want (local-hash-128, 128)", name, dim)
	}

	// 5. Corrupt/truncated file falls back to local-hash-128.
	corrupt := filepath.Join(dir, "corrupt.cmvec")
	if err := os.WriteFile(corrupt, []byte("not-a-cmvec-header"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COPPERMIND_STATIC_MODEL", corrupt)
	if name, dim := InspectConfiguredModel(); name != "local-hash-128" || dim != 128 {
		t.Fatalf("corrupt pack: got (%q, %d), want (local-hash-128, 128)", name, dim)
	}

	// 6. Valid 96-byte CMVEC2 header with 0 payload bytes fails minEntryBytes check.
	hdrOnly := make([]byte, CMVEC2HeaderSize)
	copy(hdrOnly[0:8], CMVEC1Magic)
	binary.LittleEndian.PutUint32(hdrOnly[8:12], CMVEC2Version)
	binary.LittleEndian.PutUint32(hdrOnly[12:16], 256)
	binary.LittleEndian.PutUint32(hdrOnly[16:20], 1000)
	hdrOnly[20] = CMVEC1QuantInt8Scale
	truncPack := filepath.Join(dir, "default.cmvec")
	if err := os.WriteFile(truncPack, hdrOnly, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COPPERMIND_STATIC_MODEL", truncPack)
	if name, dim := InspectConfiguredModel(); name != "local-hash-128" || dim != 128 {
		t.Fatalf("truncated payload pack: got (%q, %d), want (local-hash-128, 128)", name, dim)
	}
}
