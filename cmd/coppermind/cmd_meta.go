package main

import (
	"fmt"
	"os"
	"runtime"

	"github.com/bonjoski/coppermind/pkg/mcp"
	"github.com/bonjoski/coppermind/pkg/version"
)

func runCapabilities(args []string) int {
	fs := newFlagSet("capabilities")
	asJSON := fs.Bool("json", false, "Emit UB-CAP-v1 JSON capability descriptor")
	quiet := fs.Bool("quiet", false, "Emit command names only")
	fs.BoolVar(quiet, "q", false, "Emit command names only (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind capabilities [--json] [-q]\n\nEmit static UB-CAP-v1 capability descriptor (<5ms, zero DB or network I/O)."); code >= 0 {
		return code
	}

	desc := BuildCapabilitiesDescriptor()
	if *asJSON {
		printJSON(desc)
		return ExitOK
	}
	if *quiet {
		for _, c := range cliCommands {
			fmt.Println(c.Name)
		}
		return ExitOK
	}
	fmt.Printf("Coppermind v%s (schema=ub-cap-v1, sqlite_schema=v%d, go=%s)\n", version.Version, version.SchemaVersion, runtime.Version())
	fmt.Printf("CLI Commands (%d): core=%d | MCP Tools (%d)\n", len(cliCommands), 13, len(mcp.ToolNames()))
	fmt.Println("Run 'coppermind capabilities --json' for the full machine-readable UB-CAP-v1 manifest.")
	return ExitOK
}

func runVersion(args []string) int {
	fs := newFlagSet("version")
	asJSON := fs.Bool("json", false, "Emit version metadata as JSON")
	quiet := fs.Bool("quiet", false, "Print bare semantic version only")
	fs.BoolVar(quiet, "q", false, "Print bare semantic version only (alias)")
	if code := parseFlagsOrExit(fs, args, "Usage: coppermind version [--json] [-q]\n\nPrint Coppermind semantic version, git commit SHA, Go runtime, and SQLite schema version."); code >= 0 {
		return code
	}

	if *asJSON {
		printJSON(map[string]any{
			"version":        version.Version,
			"commit":         version.Commit,
			"build_time":     version.BuildTime,
			"go_version":     runtime.Version(),
			"os_arch":        version.OSArch(),
			"schema_version": version.SchemaVersion,
		})
		return ExitOK
	}
	if *quiet {
		fmt.Println(version.Version)
		return ExitOK
	}
	fmt.Printf("coppermind version %s (go=%s, os=%s, schema=v%d)\n", version.String(), runtime.Version(), version.OSArch(), version.SchemaVersion)
	return ExitOK
}

func runCompletion(args []string) int {
	const helpText = `Usage: coppermind completion <zsh|bash|fish>

Generate shell completion scripts from the live Coppermind command registry.

Examples:
  coppermind completion zsh  > "${fpath[1]}/_coppermind"
  coppermind completion bash > /etc/bash_completion.d/coppermind
  coppermind completion fish > ~/.config/fish/completions/coppermind.fish`

	if isActionHelp(args) || hasHelpFlag(args) {
		return printSubcommandHelp(helpText, nil)
	}
	if len(args) < 1 {
		return exitError(ExitUsage, "MISSING_ARGUMENT", "shell argument required (zsh, bash, or fish)", "Run 'coppermind completion --help' for usage.", hasJSONFlag(args))
	}
	script, err := GenerateCompletion(args[0])
	if err != nil {
		return exitError(ExitUsage, "INVALID_SHELL", err.Error(), "Supported shells: zsh, bash, fish.", hasJSONFlag(args))
	}
	_, _ = fmt.Fprint(os.Stdout, script)
	return ExitOK
}
