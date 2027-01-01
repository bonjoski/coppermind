package project

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/kit/redact"
)

var validProjectNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_\-\.]{1,64}$`)

// Config models the top-level Coppermind user configuration.
type Config struct {
	CurrentProject string `json:"current_project,omitempty"`
	Provider       string `json:"provider,omitempty"`
	Model          string `json:"model,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	APIKey         string `json:"api_key,omitempty"`
}

// LogValue redacts APIKey when logging Config via slog.
func (c Config) LogValue() slog.Value {
	keyAttr := slog.String("api_key", "")
	if c.APIKey != "" {
		keyAttr = slog.Any("api_key", redact.NewSecret(c.APIKey))
	}
	return slog.GroupValue(
		slog.String("current_project", c.CurrentProject),
		slog.String("provider", c.Provider),
		slog.String("model", c.Model),
		slog.String("endpoint", c.Endpoint),
		keyAttr,
	)
}

// ProjectInfo provides metadata regarding an isolated cognitive vault.
type ProjectInfo struct {
	Name        string    `json:"name"`
	DataDir     string    `json:"data_dir"`
	DBPath      string    `json:"db_path"`
	IsActive    bool      `json:"is_active"`
	MemoryCount int       `json:"memory_count"`
	CreatedAt   time.Time `json:"created_at"`
}

// Manager coordinates project vault isolation, switching, and discovery.
type Manager struct {
	rootDataDir string
}

// NewManager creates a project manager operating within rootDataDir (defaults to $COPPERMIND_DATA_DIR or ~/.coppermind).
func NewManager(rootDataDir string) *Manager {
	if rootDataDir == "" {
		if envDir := strings.TrimSpace(os.Getenv("COPPERMIND_DATA_DIR")); envDir != "" {
			rootDataDir = envDir
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				rootDataDir = ".coppermind"
			} else {
				rootDataDir = filepath.Join(home, ".coppermind")
			}
		}
	}
	_ = os.MkdirAll(rootDataDir, 0700)
	_ = os.MkdirAll(filepath.Join(rootDataDir, "projects"), 0700)
	return &Manager{rootDataDir: rootDataDir}
}

// ResolveProject identifies the target project based on precedence:
// 1. Explicit override flag
// 2. COPPERMIND_PROJECT environment variable
// 3. Ambient Git context (if inside a git repository, defaults to "github")
// 4. Configured active project in config.json
// 5. Existing legacy "github" vault if present on disk, otherwise clean-slate "default"
func (m *Manager) ResolveProject(explicit string) (string, string, error) {
	return m.ResolveProjectWithCwdContext(context.Background(), explicit, "")
}

// ResolveProjectContext is the context-aware variant of ResolveProject.
func (m *Manager) ResolveProjectContext(ctx context.Context, explicit string) (string, string, error) {
	return m.ResolveProjectWithCwdContext(ctx, explicit, "")
}

// ResolveProjectWithCwd resolves the active project vault using an explicit working directory
// for ambient git detection (defaults to process cwd when empty).
func (m *Manager) ResolveProjectWithCwd(explicit, cwd string) (string, string, error) {
	return m.ResolveProjectWithCwdContext(context.Background(), explicit, cwd)
}

// ResolveProjectWithCwdContext is the context-aware variant of ResolveProjectWithCwd.
func (m *Manager) ResolveProjectWithCwdContext(ctx context.Context, explicit, cwd string) (string, string, error) {
	projectName := strings.TrimSpace(explicit)

	if projectName == "" {
		projectName = strings.TrimSpace(os.Getenv("COPPERMIND_PROJECT"))
	}

	if projectName == "" {
		// Ambient Git context check
		gitCtx := gitscope.DetectContext(ctx, cwd)
		if gitCtx.IsGit {
			projectName = "github"
		}
	}

	if projectName == "" {
		cfg, err := m.LoadConfig()
		if err == nil && cfg.CurrentProject != "" {
			projectName = cfg.CurrentProject
		}
	}

	if projectName == "" {
		// Backward compatibility: if an existing user already has a github vault DB and no default DB,
		// keep resolving github; clean-slate installs default to "default".
		githubDB := filepath.Join(m.rootDataDir, "projects", "github", "coppermind.db")
		defaultDB := filepath.Join(m.rootDataDir, "projects", "default", "coppermind.db")
		if _, gErr := os.Stat(githubDB); gErr == nil {
			if _, dErr := os.Stat(defaultDB); os.IsNotExist(dErr) {
				projectName = "github"
			}
		}
	}

	if projectName == "" {
		projectName = "default"
	}

	if err := ValidateProjectName(projectName); err != nil {
		return "", "", err
	}

	projectDir := filepath.Join(m.rootDataDir, "projects", projectName)
	_ = os.MkdirAll(projectDir, 0700)

	// Migration: If root coppermind.db exists and this is the "github" or "default" project,
	// and projects/<name>/coppermind.db does not exist yet, migrate root database into the vault.
	m.migrateRootDBIfNeeded(projectName, projectDir)

	return projectName, projectDir, nil
}

func (m *Manager) migrateRootDBIfNeeded(projectName, projectDir string) {
	if projectName != "github" && projectName != "default" {
		return
	}
	destDB := filepath.Join(projectDir, "coppermind.db")
	if _, err := os.Stat(destDB); err == nil {
		return // Vault already has its DB
	}

	rootDB := filepath.Join(m.rootDataDir, "coppermind.db")
	if info, err := os.Stat(rootDB); err == nil && !info.IsDir() {
		// Copy or move root database into project vault
		data, err := os.ReadFile(rootDB)
		if err == nil {
			_ = os.WriteFile(destDB, data, 0600)
		}
	}
}

// ListProjects returns all available isolated vaults.
func (m *Manager) ListProjects() ([]ProjectInfo, error) {
	projectsDir := filepath.Join(m.rootDataDir, "projects")
	entries, err := os.ReadDir(projectsDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read projects directory: %w", err)
	}

	cfg, _ := m.LoadConfig()
	active := cfg.CurrentProject
	if active == "" {
		githubDB := filepath.Join(projectsDir, "github", "coppermind.db")
		defaultDB := filepath.Join(projectsDir, "default", "coppermind.db")
		if _, gErr := os.Stat(githubDB); gErr == nil {
			if _, dErr := os.Stat(defaultDB); os.IsNotExist(dErr) {
				active = "github"
			}
		}
	}
	if active == "" {
		active = "default"
	}

	var list []ProjectInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		dataDir := filepath.Join(projectsDir, name)
		dbPath := filepath.Join(dataDir, "coppermind.db")
		info, _ := e.Info()

		createdAt := time.Now()
		if info != nil {
			createdAt = info.ModTime()
		}

		list = append(list, ProjectInfo{
			Name:      name,
			DataDir:   dataDir,
			DBPath:    dbPath,
			IsActive:  name == active,
			CreatedAt: createdAt,
		})
	}

	// Always ensure at least "github" and "personal" exist
	if len(list) == 0 {
		_, _ = m.CreateProject("github")
		_, _ = m.CreateProject("personal")
		return m.ListProjects()
	}

	return list, nil
}

// CreateProject provisions a new isolated project vault.
func (m *Manager) CreateProject(name string) (ProjectInfo, error) {
	name = strings.TrimSpace(name)
	if err := ValidateProjectName(name); err != nil {
		return ProjectInfo{}, err
	}

	projectDir := filepath.Join(m.rootDataDir, "projects", name)
	if err := os.MkdirAll(projectDir, 0700); err != nil {
		return ProjectInfo{}, fmt.Errorf("failed to create project directory: %w", err)
	}

	return ProjectInfo{
		Name:      name,
		DataDir:   projectDir,
		DBPath:    filepath.Join(projectDir, "coppermind.db"),
		CreatedAt: time.Now(),
	}, nil
}

// SetCurrentProject sets the active project in config.json.
func (m *Manager) SetCurrentProject(name string) error {
	name = strings.TrimSpace(name)
	if err := ValidateProjectName(name); err != nil {
		return err
	}

	// Ensure vault directory exists
	_, _ = m.CreateProject(name)

	cfg, _ := m.LoadConfig()
	cfg.CurrentProject = name
	return m.SaveConfig(cfg)
}

// SaveConfig writes config.json preserving file mode 0600.
func (m *Manager) SaveConfig(cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(m.rootDataDir, "config.json"), data, 0600)
}

// LoadConfig reads config.json.
func (m *Manager) LoadConfig() (Config, error) {
	var cfg Config
	cfgPath := filepath.Join(m.rootDataDir, "config.json")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

// RootDataDir returns the resolved root data directory (e.g. ~/.coppermind).
func (m *Manager) RootDataDir() string {
	return m.rootDataDir
}

// ValidateProjectName ensures a project vault name matches the strict allowlist
// and cannot escape the projects directory.
func ValidateProjectName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "." || trimmed == ".." || !validProjectNameRegex.MatchString(trimmed) {
		return fmt.Errorf("invalid project name %q: must match %s", name, validProjectNameRegex.String())
	}
	return nil
}

// DeleteProject deletes an isolated project vault.
func (m *Manager) DeleteProject(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || name == "github" || name == "default" {
		return fmt.Errorf("cannot delete protected default project %q", name)
	}
	if err := ValidateProjectName(name); err != nil {
		return err
	}

	projectDir := filepath.Join(m.rootDataDir, "projects", name)
	return os.RemoveAll(projectDir)
}
