package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/epvp"
	"github.com/bonjoski/coppermind/pkg/keystore"
	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/router"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/postgres"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

// ApplyGlobalFlags consumes leading global CLI flags, applying them to process
// environment variables, and returns the remaining subcommand arguments.
func ApplyGlobalFlags(args []string) []string {
	for len(args) > 0 {
		if (args[0] == "--project" || args[0] == "-p") && len(args) > 1 {
			_ = os.Setenv("COPPERMIND_PROJECT", args[1])
			args = args[2:]
		} else if strings.HasPrefix(args[0], "--project=") {
			_ = os.Setenv("COPPERMIND_PROJECT", strings.TrimPrefix(args[0], "--project="))
			args = args[1:]
		} else if strings.HasPrefix(args[0], "-p=") {
			_ = os.Setenv("COPPERMIND_PROJECT", strings.TrimPrefix(args[0], "-p="))
			args = args[1:]
		} else if (args[0] == "--data-dir") && len(args) > 1 {
			_ = os.Setenv("COPPERMIND_DATA_DIR", args[1])
			args = args[2:]
		} else if strings.HasPrefix(args[0], "--data-dir=") {
			_ = os.Setenv("COPPERMIND_DATA_DIR", strings.TrimPrefix(args[0], "--data-dir="))
			args = args[1:]
		} else if (args[0] == "--profile" || args[0] == "-profile") && len(args) > 1 {
			_ = os.Setenv("COPPERMIND_PROFILE", args[1])
			args = args[2:]
		} else if strings.HasPrefix(args[0], "--profile=") {
			_ = os.Setenv("COPPERMIND_PROFILE", strings.TrimPrefix(args[0], "--profile="))
			args = args[1:]
		} else if strings.HasPrefix(args[0], "-profile=") {
			_ = os.Setenv("COPPERMIND_PROFILE", strings.TrimPrefix(args[0], "-profile="))
			args = args[1:]
		} else if args[0] == "--offline" || args[0] == "-offline" || args[0] == "--offline=true" {
			_ = os.Setenv("COPPERMIND_OFFLINE", "1")
			args = args[1:]
		} else if args[0] == "--no-color" || args[0] == "-no-color" || args[0] == "--no-color=true" {
			_ = os.Setenv("NO_COLOR", "1")
			args = args[1:]
		} else {
			break
		}
	}
	return args
}

// GetDBPath resolves the SQLite database path for the active or explicit project vault.
func GetDBPath(dataDir, explicitProject string) string {
	vCtx, err := project.ResolveActiveVaultLight(dataDir, explicitProject, "")
	if err != nil {
		if dataDir == "" {
			home, _ := os.UserHomeDir()
			dataDir = filepath.Join(home, ".coppermind")
		}
		return filepath.Join(dataDir, "coppermind.db")
	}
	return vCtx.DBPath
}

// GetProfile returns the active Coppermind runtime profile.
func GetProfile() string {
	return project.ResolveProfile()
}

// OpenSQLiteMemoryStore opens a SQLite-backed brain.MemoryStore for the given database path.
// It satisfies mcp.ProjectStoreOpener for cross-project vault switching.
func OpenSQLiteMemoryStore(dbPath string) (brain.MemoryStore, error) {
	return sqlite.NewSQLiteStore(dbPath)
}

// LoadPolicyFromEnv loads the active EPVP policy from the environment.
func LoadPolicyFromEnv() (epvp.Policy, bool, error) {
	return epvp.LoadFromEnv()
}

// InitManager initializes the brain manager, embedder, storage backend, and scratchpad
// for the resolved active vault.
func InitManager(dataDir, explicitProject string, pol epvp.Policy, polSet bool) (*brain.Manager, string, error) {
	vCtx, err := project.ResolveActiveVaultLight(dataDir, explicitProject, "")
	if err != nil {
		return nil, "", err
	}
	projectName := vCtx.VaultName

	embedder := embedding.NewEmbedderFromEnv()
	profile := vCtx.Profile

	if profile == "cluster" {
		pgURL := strings.TrimSpace(os.Getenv("COPPERMIND_POSTGRES_URL"))
		if pgURL == "" {
			return nil, "", errors.New("cluster profile requires COPPERMIND_POSTGRES_URL to be set")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		store, pgErr := postgres.NewPostgresStore(ctx, postgres.Config{
			URL:       pgURL,
			Dimension: embedder.Dimension(),
		})
		if pgErr != nil {
			return nil, "", fmt.Errorf("failed to open cluster postgres store: %w", pgErr)
		}

		redisAddr := os.Getenv("COPPERMIND_REDIS_ADDR")
		if redisAddr == "" {
			redisAddr = "127.0.0.1:6379"
		}
		sp := scratchpad.NewRedisScratchpad(redisAddr)
		mgr := brain.NewManager(store, embedder, sp)
		if polSet {
			mgr.SetPolicy(pol)
		}
		return mgr, projectName, nil
	}

	store, err := sqlite.NewSQLiteStore(vCtx.DBPath)
	if err != nil {
		return nil, "", fmt.Errorf("failed to open storage at %s: %w", vCtx.DBPath, err)
	}

	sp := scratchpad.NewMemoryScratchpad()
	mgr := brain.NewManager(store, embedder, sp)
	if polSet {
		mgr.SetPolicy(pol)
	}
	return mgr, projectName, nil
}

// InitBroker constructs the AMQP or embedded task broker for the active profile.
func InitBroker() (queue.Broker, error) {
	amqpURL := strings.TrimSpace(os.Getenv("COPPERMIND_RABBITMQ_URL"))
	if amqpURL != "" || GetProfile() == "cluster" {
		if amqpURL == "" {
			return nil, errors.New("cluster profile requires COPPERMIND_RABBITMQ_URL to be set")
		}
		return queue.NewRabbitMQBroker(amqpURL, "coppermind.tasks")
	}
	return queue.NewEmbeddedBroker(256), nil
}

// InitRouter constructs the configured LLM model router, or an offline stub when offline is true.
func InitRouter(offline bool) router.ModelRouter {
	if offline {
		return router.NewOfflineRouter()
	}
	dataDir := os.Getenv("COPPERMIND_DATA_DIR")
	pm := project.NewManager(dataDir)
	cfg, _ := pm.LoadConfig()

	provider := strings.ToLower(strings.TrimSpace(os.Getenv("COPPERMIND_PROVIDER")))
	if provider == "" && cfg.Provider != "" {
		provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	}

	endpoint := os.Getenv("COPPERMIND_LITELLM_URL")
	if endpoint == "" && cfg.Endpoint != "" {
		endpoint = cfg.Endpoint
	}

	model := os.Getenv("COPPERMIND_MODEL")
	if model == "" && cfg.Model != "" {
		model = cfg.Model
	}

	apiKey := os.Getenv("COPPERMIND_API_KEY")
	if apiKey == "" && cfg.APIKey != "" {
		apiKey = cfg.APIKey
	}

	ks := keystore.NewLocksmithKeystore()

	if provider == "gemini" {
		if apiKey == "" {
			apiKey = os.Getenv("GEMINI_API_KEY")
			if apiKey == "" {
				apiKey = os.Getenv("GEMINI-API-KEY")
			}
		}
		if apiKey == "" {
			apiKey, _ = ks.GetSecret(context.Background(), "GEMINI-API-KEY")
			if apiKey == "" {
				apiKey, _ = ks.GetSecret(context.Background(), "GEMINI_API_KEY")
			}
		}
		if endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta/openai"
		}
		if model == "" {
			model = "gemini-3.5-flash-lite"
		}
		if apiKey == "" && endpoint == "" {
			return router.NewLiteLLMRouter("", "")
		}
		return router.NewLiteLLMRouterWithModel(endpoint, apiKey, model)
	}

	if apiKey == "" {
		apiKey = os.Getenv("OPENAI_API_KEY")
	}
	if apiKey == "" {
		apiKey = os.Getenv("GEMINI_API_KEY")
		if apiKey == "" {
			apiKey = os.Getenv("GEMINI-API-KEY")
		}
		if apiKey != "" && endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta/openai"
			if model == "" {
				model = "gemini-3.5-flash-lite"
			}
		}
	}

	if endpoint == "" {
		endpoint = os.Getenv("OPENAI_BASE_URL")
	}

	if apiKey == "" {
		apiKey, _ = ks.GetSecret(context.Background(), "GEMINI-API-KEY")
		if apiKey == "" {
			apiKey, _ = ks.GetSecret(context.Background(), "GEMINI_API_KEY")
		}
		if apiKey != "" && endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta/openai"
			if model == "" {
				model = "gemini-3.5-flash-lite"
			}
		} else if apiKey == "" {
			apiKey, _ = ks.GetSecret(context.Background(), "OPENAI_API_KEY")
		}
	}

	if endpoint == "" && apiKey == "" {
		return router.NewLiteLLMRouter("", "")
	}

	return router.NewLiteLLMRouterWithModel(endpoint, apiKey, model)
}
