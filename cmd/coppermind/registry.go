package main

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/version"
)

// CommandSpec defines a canonical CLI subcommand in the live Coppermind registry.
type CommandSpec struct {
	Name       string
	Aliases    []string
	Tier       string
	Summary    string
	Badge      string // "", "[interactive]", "[destructive]", "[network]"
	Core       bool
	AgentSafe  bool
	SubActions []string
}

var workflowTiers = []string{
	"Core Daily",
	"Vaults & Scopes",
	"Knowledge Flow & Ingestion",
	"Capsules & Security",
	"Daemons & Maintenance",
}

// cliCommands is the single source of truth for root --help, completions, llms.txt, and help tests.
var cliCommands = []CommandSpec{
	// Tier 1: Core Daily
	{Name: "remember", Tier: "Core Daily", Summary: "Store an architectural fact, decision, or runbook (supports '-' stdin)", Core: true, AgentSafe: true},
	{Name: "recall", Tier: "Core Daily", Summary: "Hybrid BM25+vector search over stored memories (--json, --why, --scope-mode)", Core: true, AgentSafe: true},
	{Name: "brief", Tier: "Core Daily", Summary: "Compile <8ms <=800-token deterministic workspace context brief", Core: true, AgentSafe: true},
	{Name: "status", Tier: "Core Daily", Summary: "Display active vault path, WAL state, scope, memory & 4-queue counts (--test-health scorecard)", Core: true, AgentSafe: true},
	{Name: "doctor", Tier: "Core Daily", Summary: "Run 14-pillar local/cluster diagnostic suite (--fix, --strict, --json)", Core: true, AgentSafe: true},
	{Name: "scratchpad", Tier: "Core Daily", Summary: "Manage fast in-memory working state & CAS handoffs", AgentSafe: true, SubActions: []string{"get", "set", "cas", "keys", "handoff"}},

	// Tier 2: Vaults & Scopes
	{Name: "project", Aliases: []string{"projects"}, Tier: "Vaults & Scopes", Summary: "Manage isolated project vaults (list, use, create, delete)", Core: true, AgentSafe: true, SubActions: []string{"list", "use", "create", "delete"}},
	{Name: "scope", Aliases: []string{"scopes"}, Tier: "Vaults & Scopes", Summary: "Inspect hierarchical scopes & inherited invariants (list, show, resolve)", AgentSafe: true, SubActions: []string{"list", "show", "resolve"}},
	{Name: "config", Tier: "Vaults & Scopes", Summary: "Display or update persistent CLI config (provider, model, endpoint)", AgentSafe: true, SubActions: []string{"list", "get", "set"}},
	{Name: "tui", Tier: "Vaults & Scopes", Summary: "Launch terminal Memory Explorer (search, graph, timeline, inbox)", Badge: "[interactive]", Core: true, AgentSafe: false},
	{Name: "ui", Tier: "Vaults & Scopes", Summary: "Launch loopback 127.0.0.1 token-gated Web Memory Explorer", Badge: "[interactive]", AgentSafe: false},

	// Tier 3: Knowledge Flow & Ingestion
	{Name: "seed", Tier: "Knowledge Flow & Ingestion", Summary: "Ingest markdown files or directories into memory", AgentSafe: true},
	{Name: "index", Tier: "Knowledge Flow & Ingestion", Summary: "Incrementally AST-chunk and index a codebase into semantic memory", Core: true, AgentSafe: true},
	{Name: "watch", Tier: "Knowledge Flow & Ingestion", Summary: "Read-only hash-incremental Markdown/Obsidian watcher (--once for CI)", Badge: "[interactive]", AgentSafe: false},
	{Name: "ingest-tinmind", Aliases: []string{"ingest-flightdeck"}, Tier: "Knowledge Flow & Ingestion", Summary: "Ingest Tinmind .jsonl/.jsonl.zst traces (64 MiB cap, TAINT_EXTERNAL_USER)", AgentSafe: true},
	{Name: "ingest-debrief", Tier: "Knowledge Flow & Ingestion", Summary: "Ingest Tinmind debrief --json findings (16 MiB cap, TIER_3_EPISODIC)", AgentSafe: true},
	{Name: "digest", Tier: "Knowledge Flow & Ingestion", Summary: "Aggregate 14-30d security blind spots & synthesize coaching digest", AgentSafe: true},
	{Name: "coverage", Tier: "Knowledge Flow & Ingestion", Summary: "Ingest Go coverprofile/LCOV snapshots & compute baseline/diff-line coverage deltas", AgentSafe: true, SubActions: []string{"ingest", "diff"}},
	{Name: "tests", Tier: "Knowledge Flow & Ingestion", Summary: "Audit recurring-class regression test gaps joined with local coverage metrics", AgentSafe: true, SubActions: []string{"gaps"}},
	{Name: "graph", Tier: "Knowledge Flow & Ingestion", Summary: "Inspect 1-2 hop knowledge graph edges and file impact (neighbors, impact)", AgentSafe: true, SubActions: []string{"neighbors", "impact"}},
	{Name: "hook", Tier: "Knowledge Flow & Ingestion", Summary: "Manage Git episodic capture & pkg/memguard diff hooks", AgentSafe: true, SubActions: []string{"install", "uninstall", "status", "check", "verify-diff", "ingest-commit"}},
	{Name: "inbox", Tier: "Knowledge Flow & Ingestion", Summary: "Inspect, dismiss, or prune zero-API-key pending commit lens review tickets", AgentSafe: true, SubActions: []string{"list", "dismiss", "prune"}},
	{Name: "observations", Aliases: []string{"obs"}, Tier: "Knowledge Flow & Ingestion", Summary: "List, filter, and resolve memory lens observations", AgentSafe: true},
	{Name: "proposals", Aliases: []string{"proposal"}, Tier: "Knowledge Flow & Ingestion", Summary: "Review, approve, or reject quarantined memory proposals", AgentSafe: true, SubActions: []string{"list", "approve", "reject"}},
	{Name: "consolidate", Tier: "Knowledge Flow & Ingestion", Summary: "Prepare or submit sleep-cycle episodic memory consolidation bundles", AgentSafe: true, SubActions: []string{"prepare", "submit"}},
	{Name: "dispatch", Tier: "Knowledge Flow & Ingestion", Summary: "Enqueue an asynchronous memory or lens reflection task", AgentSafe: true},
	{Name: "radar", Tier: "Knowledge Flow & Ingestion", Summary: "Synchronize or inspect industry standards and threat intelligence feeds", Badge: "[network]", Core: true, AgentSafe: true, SubActions: []string{"sync", "detect", "list", "export-capsule"}},

	// Tier 4: Capsules & Security
	{Name: "capsule", Tier: "Capsules & Security", Summary: "Manage signed Mentor/Requirements capsules & .capsule v2 cartridges", AgentSafe: true, SubActions: []string{"keygen", "sign", "pack", "pack-memories", "export", "inspect", "merge", "import", "list", "verify"}},
	{Name: "export", Tier: "Capsules & Security", Summary: "Export full SQLite vault snapshot archive (see 'capsule export' for v2)", AgentSafe: true},
	{Name: "import", Tier: "Capsules & Security", Summary: "Restore full SQLite vault snapshot (signed fail-closed; --dry-run, --yes)", Badge: "[destructive]", Core: true, AgentSafe: false},
	{Name: "verify", Tier: "Capsules & Security", Summary: "Audit cryptographic Merkle v3 (SHA-512 / ML-DSA-87) chain integrity for a session", Core: true, AgentSafe: true},
	{Name: "policy", Tier: "Capsules & Security", Summary: "Emit PPMS v1 policy manifest or validate EPVP 1.0 envelopes (--stdin)", AgentSafe: true, SubActions: []string{"manifest", "validate"}},
	{Name: "requirements", Tier: "Capsules & Security", Summary: "Generate <=3 sprint-ready Given/When/Then abuse-case criteria (ephemeral)", AgentSafe: true},
	{Name: "mentor", Tier: "Capsules & Security", Summary: "Distill recurring resolved CRIT/HIGH observations into local TIER_2 guardrail cards", AgentSafe: true, SubActions: []string{"distill"}},
	{Name: "distill", Tier: "Capsules & Security", Summary: "Distill sanitized post-mortem lesson into capsule JSON (supports '-' stdin)", AgentSafe: true},

	// Tier 5: Daemons & Maintenance
	{Name: "mcp", Tier: "Daemons & Maintenance", Summary: "Start the Model Context Protocol (MCP) server over STDIO", AgentSafe: true},
	{Name: "daemon", Tier: "Daemons & Maintenance", Summary: "Manage background UDS/TCP daemon (start, status, health, stop, restart)", Core: true, AgentSafe: true, SubActions: []string{"start", "status", "health", "stop", "restart"}},
	{Name: "models", Tier: "Daemons & Maintenance", Summary: "Manage offline CMVEC1 static neural embedding packs (list, pull)", Badge: "[network]", AgentSafe: true, SubActions: []string{"list", "pull"}},
	{Name: "reindex-vectors", Tier: "Daemons & Maintenance", Summary: "Re-embed stored memories in micro-batches using the active embedder", AgentSafe: true},
	{Name: "maintain", Tier: "Daemons & Maintenance", Summary: "Run safe vault maintenance (backfill scopes, prune inbox, consolidate commits, unquarantine; --dry-run, --yes)", Badge: "[destructive]", AgentSafe: false},
	{Name: "vacuum", Aliases: []string{"gc"}, Tier: "Daemons & Maintenance", Summary: "Purge expired TTL memories and compact SQLite WAL (--dry-run, --yes)", Badge: "[destructive]", AgentSafe: false},
	{Name: "capabilities", Tier: "Daemons & Maintenance", Summary: "Emit static UB-CAP-v1 CLI/MCP capability descriptor (--json)", Core: true, AgentSafe: true},
	{Name: "completion", Tier: "Daemons & Maintenance", Summary: "Generate shell completion script (zsh, bash, fish)", AgentSafe: true, SubActions: []string{"zsh", "bash", "fish"}},
	{Name: "version", Tier: "Daemons & Maintenance", Summary: "Print version, commit SHA, Go runtime, and SQLite schema version", AgentSafe: true},
}

// RenderRootUsage formats the progressive core root CLI help output (~13 core commands across 5 tiers).
func RenderRootUsage() string {
	return renderUsage(false)
}

// RenderFullUsage formats all registered CLI commands across all 5 workflow tiers (--help-all).
func RenderFullUsage() string {
	return renderUsage(true)
}

func renderUsage(includeAll bool) string {
	var sb strings.Builder
	sb.WriteString("Coppermind — Local-First AI Memory System for Coding Agents\n\n")
	sb.WriteString("Usage:\n")
	sb.WriteString("  coppermind [global flags] <command> [arguments]\n\n")
	sb.WriteString("Global Flags:\n")
	sb.WriteString("  -p, --project <name>  Target isolated project vault (default: ambient git or 'default')\n")
	sb.WriteString("  --data-dir <dir>      Root data directory (default: ~/.coppermind)\n")
	sb.WriteString("  --profile <mode>      Runtime profile: local (SQLite WAL) or cluster (Postgres/Redis)\n")
	sb.WriteString("  --offline             Fail closed (exit 10) on any outbound network operation\n")
	sb.WriteString("  --no-color            Disable ANSI color styling\n")
	sb.WriteString("  -h, --help            Show core help (use --help-all to list all commands)\n")
	sb.WriteString("  -v, --version         Print version information\n")

	for _, tier := range workflowTiers {
		sb.WriteString("\n" + tier + ":\n")
		for _, c := range cliCommands {
			if c.Tier != tier {
				continue
			}
			if !includeAll && !c.Core {
				continue
			}
			desc := c.Summary
			if c.Badge != "" {
				desc = c.Badge + " " + desc
			}
			sb.WriteString(fmt.Sprintf("  %-18s %s\n", c.Name, desc))
		}
	}

	sb.WriteString("\nExit Codes:\n")
	sb.WriteString("  0  Success | 1  Runtime error | 2  Usage/flag/TTY error | 10  Policy/quarantine/signature/offline denial\n\n")
	sb.WriteString("Examples:\n")
	sb.WriteString("  coppermind remember --category architecture \"Use pure-Go SQLite WAL mode\"\n")
	sb.WriteString("  coppermind recall --json --why \"Which database mode do we use?\"\n")
	sb.WriteString("  coppermind brief --scope-mode ancestors --json\n")
	sb.WriteString("  coppermind status --json && coppermind doctor\n")
	if !includeAll {
		sb.WriteString(fmt.Sprintf("  coppermind --help-all            # Show all %d commands across 5 tiers\n", len(cliCommands)))
	}
	sb.WriteString("  coppermind <command> --help\n")
	return sb.String()
}

// GenerateLLMsTxt produces the canonical, zero-drift <600-token llms.txt from the live CLI & MCP registries.
func GenerateLLMsTxt() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# Coppermind (`bonjoski/coppermind` v%s)\n\n", version.Version))
	sb.WriteString("> Local-first AI memory system giving coding agents persistent, searchable, tamper-evident memory across sessions—zero cloud dependencies.\n\n")
	sb.WriteString("- Stack: Pure-Go SQLite WAL (Profile A) or optional PostgreSQL 17 + pgvector / Redis (Profile B), hybrid vector+BM25, knowledge graph, hierarchical scopes (`.coppermind.yaml`), signed `.capsule` v2 cartridges, in-process `pkg/memguard` quarantine.\n")
	sb.WriteString("- Exit codes: `0` OK, `1` runtime, `2` usage/non-TTY (`UB-CLI-v2` FixForwardError JSON on STDERR), `10` policy/quarantine/signature/offline denial (`UB-MCP-v1`).\n\n")

	sb.WriteString("## Agent-Safe CLI Commands\n")
	for _, tier := range workflowTiers {
		var cmds []string
		for _, c := range cliCommands {
			if c.Tier == tier && c.AgentSafe {
				cmds = append(cmds, "`"+c.Name+"`")
			}
		}
		if len(cmds) > 0 {
			sb.WriteString(fmt.Sprintf("- **%s**: %s\n", tier, strings.Join(cmds, ", ")))
		}
	}
	sb.WriteString("- **Guards**: `tui`/`ui`/`watch` exit `2` non-TTY (`watch --once`, `ui --headless`); `import`/`vacuum`/`maintain`/`project delete`/`capsule merge`/`observations --resolve-scope` require `--yes` non-TTY (support `--dry-run`); `import` verifies signatures fail-closed (`exit 10`).\n\n")

	sb.WriteString("## Live MCP Tools (`coppermind mcp`)\n")
	tools := mcp.ToolNames()
	quoted := make([]string, len(tools))
	for i, t := range tools {
		quoted[i] = "`" + t + "`"
	}
	sb.WriteString("- " + strings.Join(quoted, ", ") + "\n")
	sb.WriteString("- `coppermind_recall` supports `scope`, `scope_mode`, `lens` (`mentor`/`requirements`), `emit_receipt` (`BLPR-v1`), and `UB-MCP-v1` denials (`exit_code: 10`).\n\n")

	sb.WriteString("## Quick Recipes\n")
	sb.WriteString("- `coppermind brief --json` | `coppermind status --json` | `coppermind doctor --json`\n")
	sb.WriteString("- `echo \"fact\" | coppermind remember --category architecture -` | `coppermind recall --json --why \"<q>\"`\n")
	sb.WriteString("- `coppermind recall --lens mentor --json \"<topic>\"` | `coppermind requirements --json \"<story>\"` | `coppermind distill -`\n")
	return sb.String()
}

// BuildCapabilitiesDescriptor constructs the static UB-CAP-v1 capability descriptor (<5ms, zero DB/network I/O).
func BuildCapabilitiesDescriptor() map[string]any {
	type capCommand struct {
		Name       string   `json:"name"`
		Aliases    []string `json:"aliases,omitempty"`
		Tier       string   `json:"tier"`
		Summary    string   `json:"summary"`
		Badge      string   `json:"badge,omitempty"`
		Core       bool     `json:"core"`
		AgentSafe  bool     `json:"agent_safe"`
		SubActions []string `json:"sub_actions,omitempty"`
	}
	cmds := make([]capCommand, 0, len(cliCommands))
	for _, c := range cliCommands {
		cmds = append(cmds, capCommand{
			Name:       c.Name,
			Aliases:    c.Aliases,
			Tier:       c.Tier,
			Summary:    c.Summary,
			Badge:      c.Badge,
			Core:       c.Core,
			AgentSafe:  c.AgentSafe,
			SubActions: c.SubActions,
		})
	}
	return map[string]any{
		"schema":         "ub-cap-v1",
		"tool":           "coppermind",
		"version":        version.Version,
		"commit":         version.Commit,
		"go_version":     runtime.Version(),
		"os_arch":        version.OSArch(),
		"schema_version": version.SchemaVersion,
		"global_flags": []string{
			"-p", "--project", "--data-dir", "--profile", "--offline", "--no-color", "-h", "--help", "--help-all", "-v", "--version",
		},
		"exit_codes": map[string]string{
			"0":  "ok",
			"1":  "runtime_error",
			"2":  "usage_or_non_tty_error",
			"10": "policy_quarantine_signature_or_offline_denial",
		},
		"cli_commands": cmds,
		"mcp_tools":    mcp.ToolNames(),
	}
}

// GenerateCompletion generates a shell completion script for zsh, bash, or fish from the live CLI registry.
func GenerateCompletion(shell string) (string, error) {
	names := make([]string, 0, len(cliCommands))
	for _, c := range cliCommands {
		names = append(names, c.Name)
	}
	allCmds := strings.Join(names, " ")

	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		var sb strings.Builder
		sb.WriteString("# bash completion for coppermind (auto-generated)\n")
		sb.WriteString("_coppermind_completions() {\n")
		sb.WriteString("  local cur prev\n")
		sb.WriteString("  cur=\"${COMP_WORDS[COMP_CWORD]}\"\n")
		sb.WriteString("  prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n")
		sb.WriteString("  if [[ ${COMP_CWORD} -eq 1 ]]; then\n")
		sb.WriteString(fmt.Sprintf("    COMPREPLY=( $(compgen -W \"%s --help --help-all --version --project --data-dir --profile --offline --no-color\" -- \"${cur}\") )\n", allCmds))
		sb.WriteString("    return 0\n")
		sb.WriteString("  fi\n")
		sb.WriteString("  case \"${COMP_WORDS[1]}\" in\n")
		for _, c := range cliCommands {
			if len(c.SubActions) > 0 {
				sb.WriteString(fmt.Sprintf("    %s) COMPREPLY=( $(compgen -W \"%s --help\" -- \"${cur}\") ); return 0 ;;\n", c.Name, strings.Join(c.SubActions, " ")))
			}
		}
		sb.WriteString("  esac\n")
		sb.WriteString("}\n")
		sb.WriteString("complete -F _coppermind_completions coppermind\n")
		return sb.String(), nil

	case "zsh":
		var sb strings.Builder
		sb.WriteString("#compdef coppermind\n")
		sb.WriteString("# zsh completion for coppermind (auto-generated)\n")
		sb.WriteString("_coppermind() {\n")
		sb.WriteString("  local -a commands\n")
		sb.WriteString("  commands=(\n")
		for _, c := range cliCommands {
			esc := strings.ReplaceAll(c.Summary, "'", "")
			sb.WriteString(fmt.Sprintf("    '%s:%s'\n", c.Name, esc))
		}
		sb.WriteString("  )\n")
		sb.WriteString("  if (( CURRENT == 2 )); then\n")
		sb.WriteString("    _describe 'command' commands\n")
		sb.WriteString("    return\n")
		sb.WriteString("  fi\n")
		sb.WriteString("  case $words[2] in\n")
		for _, c := range cliCommands {
			if len(c.SubActions) > 0 {
				sb.WriteString(fmt.Sprintf("    %s) compadd %s --help ;;\n", c.Name, strings.Join(c.SubActions, " ")))
			}
		}
		sb.WriteString("  esac\n")
		sb.WriteString("}\n")
		sb.WriteString("compdef _coppermind coppermind\n")
		return sb.String(), nil

	case "fish":
		var sb strings.Builder
		sb.WriteString("# fish completion for coppermind (auto-generated)\n")
		sb.WriteString("complete -c coppermind -f\n")
		for _, c := range cliCommands {
			esc := strings.ReplaceAll(c.Summary, "'", "")
			sb.WriteString(fmt.Sprintf("complete -c coppermind -n '__fish_use_subcommand' -a '%s' -d '%s'\n", c.Name, esc))
			for _, sub := range c.SubActions {
				sb.WriteString(fmt.Sprintf("complete -c coppermind -n '__fish_seen_subcommand_from %s' -a '%s'\n", c.Name, sub))
			}
		}
		return sb.String(), nil

	default:
		return "", fmt.Errorf("unsupported shell %q (expected zsh, bash, or fish)", shell)
	}
}
