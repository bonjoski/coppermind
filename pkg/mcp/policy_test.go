package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/epvp"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestMCP_PolicyPropagatesAcrossProjects(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COPPERMIND_DATA_DIR", home)

	pm := project.NewManager(home)
	if _, _, err := pm.ResolveProject("altvault"); err != nil {
		t.Fatalf("resolve altvault: %v", err)
	}
	_, defDir, err := pm.ResolveProject("default")
	if err != nil {
		t.Fatalf("resolve default: %v", err)
	}

	store, err := sqlite.NewSQLiteStore(defDir + "/coppermind.db")
	if err != nil {
		t.Fatalf("sqlite store: %v", err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer func() { _ = mgr.Close() }()
	mgr.SetPolicy(epvp.Policy{
		RequireMemguardPrewrite: true,
		BlockRawSecrets:         true,
		AllowedVaultScopes:      []string{"bonjoski/*"},
		MaxRecallLimit:          2,
		RequireSignedCapsules:   true,
	})

	var out bytes.Buffer
	srv := NewServer(mgr, &out)
	srv.SetDefaultProject("default")
	srv.SetProjectStoreOpener(func(dbPath string) (brain.MemoryStore, error) {
		return sqlite.NewSQLiteStore(dbPath)
	})

	for _, proj := range []string{"default", "altvault"} {
		args, _ := json.Marshal(map[string]any{
			"project": proj,
			"scope":   "evil/other",
			"content": "unauthorized scope write on " + proj,
		})
		res, err := srv.callRemember(context.Background(), args)
		if err == nil && (res == nil || !res.IsError) {
			t.Fatalf("expected policy denial on project %q, got res=%+v err=%v", proj, res, err)
		}
		if err != nil && !strings.Contains(err.Error(), "allowed_vault_scopes") {
			t.Fatalf("unexpected error on project %q: %v", proj, err)
		}
	}
}
