package embedding

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/coppermind/pkg/pqc"
)

// NewEmbedderFromEnv inspects environment variables and instantiates the appropriate embedder.
// Resolution order:
//  1. Explicit COPPERMIND_EMBEDDER=ollama|openai (wrapped in ResilientEmbedder)
//  2. Explicit COPPERMIND_EMBEDDER=static OR auto-detected verified CMVEC1 pack at DefaultStaticModelPath()
//  3. LocalHashEmbedder(128) zero-dependency offline fallback (with concept-cluster synonym expansion)
// IsOfflineEnv reports whether COPPERMIND_OFFLINE disables all outbound network calls.
func IsOfflineEnv() bool {
	v := strings.TrimSpace(os.Getenv("COPPERMIND_OFFLINE"))
	return strings.EqualFold(v, "1") || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

func NewEmbedderFromEnv() Embedder {
	offline := IsOfflineEnv()
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("COPPERMIND_EMBEDDER")))
	if offline && (provider == "ollama" || provider == "openai") {
		provider = "static"
	}

	switch provider {
	case "ollama":
		endpoint := os.Getenv("COPPERMIND_OLLAMA_URL")
		if endpoint == "" {
			endpoint = "http://localhost:11434"
		}
		model := os.Getenv("COPPERMIND_OLLAMA_MODEL")
		if model == "" {
			model = "nomic-embed-text"
		}
		dim := 768
		primary := NewOllamaEmbedder(endpoint, model, dim)
		fallback := NewLocalHashEmbedder(dim)
		return NewResilientEmbedder(primary, fallback)

	case "openai":
		baseURL := os.Getenv("COPPERMIND_OPENAI_URL")
		apiKey := os.Getenv("COPPERMIND_OPENAI_KEY")
		model := os.Getenv("COPPERMIND_OPENAI_MODEL")
		if model == "" {
			model = "text-embedding-3-small"
		}
		dim := 1536
		primary := NewOpenAIEmbedder(baseURL, apiKey, model, dim)
		fallback := NewLocalHashEmbedder(dim)
		return NewResilientEmbedder(primary, fallback)

	case "static", "cmvec", "cmvec1":
		packPath := DefaultStaticModelPath()
		expectedSHA := strings.TrimSpace(os.Getenv("COPPERMIND_STATIC_MODEL_SHA256"))
		if emb, err := LoadStaticEmbedder(packPath, expectedSHA); err == nil {
			return emb
		}
		return NewLocalHashEmbedder(DefaultDimension)

	case "hash", "local-hash":
		return NewLocalHashEmbedder(DefaultDimension)

	default:
		// Auto-discover verified local CMVEC1 pack if installed via `coppermind models pull`
		packPath := DefaultStaticModelPath()
		expectedSHA := strings.TrimSpace(os.Getenv("COPPERMIND_STATIC_MODEL_SHA256"))
		if emb, err := LoadStaticEmbedder(packPath, expectedSHA); err == nil {
			return emb
		}
		return NewLocalHashEmbedder(DefaultDimension)
	}
}

// InspectConfiguredModel returns the expected embedder model name and dimension without
// opening/loading full static weights into memory (for sub-25ms read-only status/doctor).
func InspectConfiguredModel() (string, int) {
	provider := strings.ToLower(strings.TrimSpace(os.Getenv("COPPERMIND_EMBEDDER")))
	if IsOfflineEnv() && (provider == "ollama" || provider == "openai") {
		provider = "static"
	}
	switch provider {
	case "ollama":
		m := strings.TrimSpace(os.Getenv("COPPERMIND_OLLAMA_MODEL"))
		if m == "" {
			m = "nomic-embed-text"
		}
		return m, 768
	case "openai":
		m := strings.TrimSpace(os.Getenv("COPPERMIND_OPENAI_MODEL"))
		if m == "" {
			m = "text-embedding-3-small"
		}
		return m, 1536
	case "hash", "local-hash":
		return NewLocalHashEmbedder(DefaultDimension).ModelName(), DefaultDimension
	default:
		if modelName, dim, ok := inspectCMVECHeader(DefaultStaticModelPath()); ok {
			return modelName, dim
		}
		return NewLocalHashEmbedder(DefaultDimension).ModelName(), DefaultDimension
	}
}

// inspectCMVECHeader reads and validates only the fixed CMVEC1/CMVEC2 header (<=96 bytes)
// using os.OpenRoot + non-blocking O_NOFOLLOW + post-open f.Stat() to eliminate symlink/FIFO TOCTOU.
func inspectCMVECHeader(packPath string) (string, int, bool) {
	cleanPath := filepath.Clean(strings.TrimSpace(packPath))
	if cleanPath == "" || cleanPath == "." {
		return "", 0, false
	}
	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)
	if base == "" || base == "." || base == ".." {
		return "", 0, false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", 0, false
	}
	defer root.Close()

	f, err := openRootRegularNoBlock(root, base)
	if err != nil {
		return "", 0, false
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < CMVEC1HeaderSize || fi.Size() > MaxCMVEC1FileBytes {
		return "", 0, false
	}

	hdr := make([]byte, CMVEC2HeaderSize)
	n, err := io.ReadFull(io.LimitReader(f, CMVEC2HeaderSize), hdr)
	if err != nil && err != io.ErrUnexpectedEOF {
		return "", 0, false
	}
	if n < CMVEC1HeaderSize || string(hdr[0:8]) != CMVEC1Magic {
		return "", 0, false
	}
	headerSize := int64(CMVEC1HeaderSize)
	ver := binary.LittleEndian.Uint32(hdr[8:12])
	switch ver {
	case CMVEC2Version:
		headerSize = CMVEC2HeaderSize
		if n < CMVEC2HeaderSize || fi.Size() < headerSize {
			return "", 0, false
		}
	case CMVEC1Version:
		if pqc.IsCNSA2Strict() {
			return "", 0, false
		}
	default:
		return "", 0, false
	}
	dim := binary.LittleEndian.Uint32(hdr[12:16])
	vocabSize := binary.LittleEndian.Uint32(hdr[16:20])
	quant := hdr[20]
	if dim == 0 || dim > MaxCMVEC1Dimension || vocabSize == 0 || vocabSize > MaxCMVEC1VocabSize || quant != CMVEC1QuantInt8Scale {
		return "", 0, false
	}
	minEntryBytes := uint64(2 + 1 + 4 + dim)
	if uint64(fi.Size()-headerSize) < uint64(vocabSize)*minEntryBytes {
		return "", 0, false
	}
	baseName := strings.TrimSuffix(base, filepath.Ext(base))
	if baseName == "" {
		baseName = "static"
	}
	return fmt.Sprintf("cmvec1:%s-%d", baseName, dim), int(dim), true
}
