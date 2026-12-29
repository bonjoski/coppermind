package radar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type zeroStream struct {
	remaining int64
}

func (z *zeroStream) Read(p []byte) (int, error) {
	if z.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.remaining {
		p = p[:z.remaining]
	}
	clear(p)
	z.remaining -= int64(len(p))
	return len(p), nil
}

func writeCapsuleFile(t *testing.T, path string, build func(tw *tar.Writer)) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	build(tw)
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatalf("write capsule: %v", err)
	}
}

func TestAdversarial_IngestCapsuleOversizedManifest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "oversized-manifest.capsule")
	writeCapsuleFile(t, p, func(tw *tar.Writer) {
		size := MaxRadarCapsuleManifestBytes + 1
		if err := tw.WriteHeader(&tar.Header{
			Name:     "manifest.json",
			Mode:     0600,
			Size:     size,
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("write header: %v", err)
		}
		if _, err := io.Copy(tw, &zeroStream{remaining: size}); err != nil {
			t.Fatalf("write body: %v", err)
		}
	})

	_, err := IngestCapsule(context.Background(), p, nil)
	if !errors.Is(err, ErrCapsuleSizeExceeded) {
		t.Fatalf("expected ErrCapsuleSizeExceeded for oversized manifest, got %v", err)
	}
}

func TestAdversarial_IngestCapsuleOversizedDB(t *testing.T) {
	p := filepath.Join(t.TempDir(), "oversized-db.capsule")
	writeCapsuleFile(t, p, func(tw *tar.Writer) {
		manifest := []byte(`{"version":"1.0","total_records":0}`)
		if err := tw.WriteHeader(&tar.Header{
			Name:     "manifest.json",
			Mode:     0600,
			Size:     int64(len(manifest)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("write manifest header: %v", err)
		}
		if _, err := tw.Write(manifest); err != nil {
			t.Fatalf("write manifest body: %v", err)
		}
		dbSize := MaxRadarCapsuleTotalBytes + 1
		if err := tw.WriteHeader(&tar.Header{
			Name:     "coppermind.db",
			Mode:     0600,
			Size:     dbSize,
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("write db header: %v", err)
		}
		if _, err := io.Copy(tw, &zeroStream{remaining: dbSize}); err != nil {
			t.Fatalf("write db body: %v", err)
		}
	})

	_, err := IngestCapsule(context.Background(), p, nil)
	if !errors.Is(err, ErrCapsuleSizeExceeded) {
		t.Fatalf("expected ErrCapsuleSizeExceeded for oversized db, got %v", err)
	}
}

func writeRawPAXHeader(t *testing.T, w io.Writer, payload []byte) {
	t.Helper()
	var hdr [512]byte
	copy(hdr[0:100], "PaxHeaders/bomb")
	copy(hdr[100:108], "0000644\x00")
	copy(hdr[108:116], "0000000\x00")
	copy(hdr[116:124], "0000000\x00")
	copy(hdr[124:136], []byte(formatTarOctal(int64(len(payload)), 11)+"\x00"))
	copy(hdr[136:148], "00000000000\x00")
	copy(hdr[148:156], "        ")
	hdr[156] = tar.TypeXHeader
	copy(hdr[257:263], "ustar\x00")
	copy(hdr[263:265], "00")
	var sum int64
	for _, b := range hdr {
		sum += int64(b)
	}
	copy(hdr[148:156], []byte(formatTarOctal(sum, 6)+"\x00 "))
	if _, err := w.Write(hdr[:]); err != nil {
		t.Fatalf("write raw PAX header: %v", err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("write raw PAX payload: %v", err)
	}
	if rem := len(payload) % 512; rem != 0 {
		var pad [512]byte
		if _, err := w.Write(pad[:512-rem]); err != nil {
			t.Fatalf("write raw PAX padding: %v", err)
		}
	}
}

func formatTarOctal(v int64, digits int) string {
	buf := make([]byte, digits)
	for i := digits - 1; i >= 0; i-- {
		buf[i] = byte('0' + (v & 7))
		v >>= 3
	}
	return string(buf)
}

func TestAdversarial_IngestCapsulePAXBomb(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pax-bomb.capsule")
	var buf bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	pax := []byte("524288 comment=" + strings.Repeat("x", 512*1024-16) + "\n")
	// 110 consecutive raw TypeXHeader entries (~55 MiB) > 50 MiB + 64 KiB.
	for i := 0; i < 110; i++ {
		writeRawPAXHeader(t, gw, pax)
	}
	tw := tar.NewWriter(gw)
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	if err := os.WriteFile(p, buf.Bytes(), 0600); err != nil {
		t.Fatalf("write capsule: %v", err)
	}

	_, err := IngestCapsule(context.Background(), p, nil)
	if !errors.Is(err, ErrCapsuleSizeExceeded) {
		t.Fatalf("expected ErrCapsuleSizeExceeded for PAX bomb, got %v", err)
	}
}

func TestAdversarial_IngestCapsuleMultistreamEmptyGzip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "multi-empty.capsule")
	var buf bytes.Buffer
	// Write an empty gzip stream followed by a second valid gzip stream.
	gw1 := gzip.NewWriter(&buf)
	if err := gw1.Close(); err != nil {
		t.Fatalf("close gw1: %v", err)
	}
	gw2 := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw2)
	manifest := []byte(`{"version":"1.0","total_records":0,"db_checksum":"deadbeef"}`)
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(manifest)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	_, _ = tw.Write(manifest)
	_ = tw.Close()
	_ = gw2.Close()
	if err := os.WriteFile(p, buf.Bytes(), 0600); err != nil {
		t.Fatalf("write capsule: %v", err)
	}

	// Multistream(false) must stop after the first empty stream and fail on missing manifest.
	_, err := IngestCapsule(context.Background(), p, nil)
	if err == nil || !strings.Contains(err.Error(), "missing manifest.json") {
		t.Fatalf("expected Multistream(false) to stop at first stream EOF (missing manifest.json), got %v", err)
	}
}

func TestAdversarial_IngestCapsuleRejectsNonRegularAndSparse(t *testing.T) {
	t.Run("symlink entry", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "sym.capsule")
		writeCapsuleFile(t, p, func(tw *tar.Writer) {
			if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}); err != nil {
				t.Fatalf("write symlink: %v", err)
			}
		})
		if _, err := IngestCapsule(context.Background(), p, nil); err == nil || !strings.Contains(err.Error(), "non-regular") {
			t.Fatalf("expected non-regular rejection, got %v", err)
		}
	})

	t.Run("PAX sparse entry", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "sparse.capsule")
		writeCapsuleFile(t, p, func(tw *tar.Writer) {
			if err := tw.WriteHeader(&tar.Header{
				Name:     "coppermind.db",
				Mode:     0600,
				Size:     0,
				Typeflag: tar.TypeReg,
				PAXRecords: map[string]string{
					"GNU.sparse.major":    "1",
					"GNU.sparse.minor":    "0",
					"GNU.sparse.realsize": "1048576",
				},
			}); err != nil {
				t.Fatalf("write sparse header: %v", err)
			}
		})
		if _, err := IngestCapsule(context.Background(), p, nil); err == nil || !strings.Contains(err.Error(), "sparse") {
			t.Fatalf("expected sparse entry rejection, got %v", err)
		}
	})
}

func TestAdversarial_IngestCapsuleEmptyChecksumRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty-checksum.capsule")
	writeCapsuleFile(t, p, func(tw *tar.Writer) {
		manifest := []byte(`{"version":"1.0","total_records":0}`)
		db := []byte("not-empty-db")
		_ = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(manifest)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(manifest)
		_ = tw.WriteHeader(&tar.Header{Name: "coppermind.db", Mode: 0600, Size: int64(len(db)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(db)
	})
	if _, err := IngestCapsule(context.Background(), p, nil); err == nil || !strings.Contains(err.Error(), "missing db_checksum") {
		t.Fatalf("expected missing db_checksum rejection, got %v", err)
	}
}
