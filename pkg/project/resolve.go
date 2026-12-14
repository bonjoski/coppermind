package project

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/scope"
	_ "modernc.org/sqlite"
)

// ActiveVaultContext is the single shared resolution result used by status, doctor, brief, and scope
// so every command inspects the exact same vault DB, runtime profile, scope, and pending queues.
type ActiveVaultContext struct {
	VaultName        string `json:"vault_name"`
	DataDir          string `json:"data_dir"`
	VaultDir         string `json:"vault_dir"`
	DBPath           string `json:"db_path"`
	Profile          string `json:"profile"` // "local" | "cluster"
	Scope            string `json:"scope,omitempty"`
	ScopeSource      string `json:"scope_source,omitempty"` // "flag" | "env" | ".coppermind.yaml" | "none"
	PendingInbox     int    `json:"pending_inbox"`
	PendingProposals int    `json:"pending_proposals"`
}

// ResolveProfile returns the canonical runtime profile ("local" or "cluster").
func ResolveProfile() string {
	p := strings.ToLower(strings.TrimSpace(os.Getenv("COPPERMIND_PROFILE")))
	if p == "cluster" || p == "b" || p == "profile-b" || p == "profile_b" {
		return "cluster"
	}
	return "local"
}

// ResolveActiveVault resolves the active vault context using the shared precedence chain
// for status, doctor, brief, and scope commands (including read-only pending queue counts).
func ResolveActiveVault(dataDir, projectFlag, cwd string) (*ActiveVaultContext, error) {
	return ResolveActiveVaultWithScope(dataDir, projectFlag, "", cwd)
}

// ResolveActiveVaultLight resolves the active vault path, profile, and scope without opening
// SQLite to query pending counts (zero extra hop tax on recall/brief/remember/mcp hot paths).
func ResolveActiveVaultLight(dataDir, projectFlag, cwd string) (*ActiveVaultContext, error) {
	pm := NewManager(dataDir)
	vaultName, vaultDir, err := pm.ResolveProjectWithCwd(projectFlag, cwd)
	if err != nil {
		return nil, err
	}
	dbPath := filepath.Join(vaultDir, "coppermind.db")
	profile := ResolveProfile()
	gitCtx := gitscope.Detect(cwd)
	resolvedScope, scopeSource, scErr := resolveScopeWithSource("", cwd, gitCtx.RepoPath)
	if scErr != nil {
		return nil, scErr
	}
	return &ActiveVaultContext{
		VaultName:   vaultName,
		DataDir:     pm.RootDataDir(),
		VaultDir:    vaultDir,
		DBPath:      dbPath,
		Profile:     profile,
		Scope:       resolvedScope,
		ScopeSource: scopeSource,
	}, nil
}

// ResolveActiveVaultWithScope resolves the active vault context including explicit scope flag tracking.
func ResolveActiveVaultWithScope(dataDir, projectFlag, scopeFlag, cwd string) (*ActiveVaultContext, error) {
	pm := NewManager(dataDir)
	vaultName, vaultDir, err := pm.ResolveProjectWithCwd(projectFlag, cwd)
	if err != nil {
		return nil, err
	}

	dbPath := filepath.Join(vaultDir, "coppermind.db")
	profile := ResolveProfile()

	gitCtx := gitscope.Detect(cwd)
	resolvedScope, scopeSource, scErr := resolveScopeWithSource(scopeFlag, cwd, gitCtx.RepoPath)
	if scErr != nil {
		return nil, scErr
	}

	ctxOut := &ActiveVaultContext{
		VaultName:   vaultName,
		DataDir:     pm.RootDataDir(),
		VaultDir:    vaultDir,
		DBPath:      dbPath,
		Profile:     profile,
		Scope:       resolvedScope,
		ScopeSource: scopeSource,
	}

	if profile == "local" {
		ctxOut.PendingInbox, ctxOut.PendingProposals = readPendingCountsReadOnly(dbPath)
	}

	return ctxOut, nil
}

func resolveScopeWithSource(explicit, cwd, repoRoot string) (string, string, error) {
	if strings.TrimSpace(explicit) != "" {
		norm, err := scope.Normalize(explicit)
		if err != nil {
			return "", "", err
		}
		if norm != "" {
			return norm, "flag", nil
		}
	}
	if env := strings.TrimSpace(os.Getenv("COPPERMIND_SCOPE")); env != "" {
		norm, err := scope.Normalize(env)
		if err != nil {
			return "", "", err
		}
		if norm != "" {
			return norm, "env", nil
		}
	}
	fromYAML, err := scope.ResolveFromDir(cwd, repoRoot)
	if err != nil {
		return "", "", err
	}
	if fromYAML != "" {
		return fromYAML, ".coppermind.yaml", nil
	}
	return "", "none", nil
}

// readPendingCountsReadOnly inspects pending inbox tickets and PROPOSED memories using a
// bounded read-only SQLite connection after strict Lstat sidecar verification.
func readPendingCountsReadOnly(dbPath string) (pendingInbox int, pendingProposals int) {
	dbBytes, walBytes, _, exists, err := VerifySafeSQLiteSidecars(dbPath)
	if err != nil || !exists || dbBytes == 0 {
		return 0, 0
	}

	dsn := ReadOnlyURI(dbPath, walBytes == 0)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, 0
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	qctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	_ = db.QueryRowContext(qctx, "SELECT COUNT(*) FROM pending_lens_tickets WHERE status = 'pending'").Scan(&pendingInbox)
	_ = db.QueryRowContext(qctx, "SELECT COUNT(*) FROM memory_nodes WHERE lifecycle_status = 'PROPOSED'").Scan(&pendingProposals)
	return pendingInbox, pendingProposals
}
