package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/daemon"
	"github.com/bonjoski/coppermind/pkg/flightdeck"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
)

const (
	// ExitOK indicates successful execution.
	ExitOK = 0
	// ExitRuntime indicates an operational or runtime failure.
	ExitRuntime = 1
	// ExitUsage indicates invalid CLI arguments, unknown flags/commands, or missing confirmation/TTY.
	ExitUsage = 2
	// ExitPolicyBlocked indicates a security policy, quarantine, signature, or cross-scope denial (matches UB-MCP-v1).
	ExitPolicyBlocked = 10
)

// FixForwardError implements the UB-CLI-v2 structured machine error payload emitted to STDERR.
type FixForwardError struct {
	Schema   string `json:"schema"`
	Code     string `json:"code"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error"`
	Hint     string `json:"hint,omitempty"`
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func isActionHelp(args []string) bool {
	if len(args) == 0 {
		return false
	}
	a := strings.ToLower(strings.TrimSpace(args[0]))
	return a == "-h" || a == "--help" || a == "-help" || a == "help"
}

func hasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true" || a == "--format=json" || a == "-format=json" {
			return true
		}
	}
	return false
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func printSubcommandHelp(header string, fs *flag.FlagSet) {
	fmt.Fprintln(os.Stdout, strings.TrimRight(header, "\n"))
	if fs != nil {
		hasFlags := false
		fs.VisitAll(func(*flag.Flag) { hasFlags = true })
		if hasFlags {
			fmt.Fprintln(os.Stdout, "\nFlags:")
			fs.SetOutput(os.Stdout)
			fs.PrintDefaults()
		}
	}
	os.Exit(ExitOK)
}

func parseFlagsOrExit(fs *flag.FlagSet, args []string, header string) {
	if hasHelpFlag(args) {
		printSubcommandHelp(header, fs)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSubcommandHelp(header, fs)
		}
		hint := fmt.Sprintf("Run 'coppermind %s --help' for usage.", fs.Name())
		exitError(ExitUsage, "INVALID_FLAGS", err.Error(), hint, hasJSONFlag(args))
	}
}

func exitError(code int, errCode, msg, hint string, explicitJSON bool) {
	if explicitJSON || !isTerminal(os.Stderr) {
		payload := FixForwardError{
			Schema:   "ub-cli-v2",
			Code:     errCode,
			ExitCode: code,
			Error:    strings.TrimSpace(msg),
			Hint:     strings.TrimSpace(hint),
		}
		b, _ := json.Marshal(payload)
		fmt.Fprintln(os.Stderr, string(b))
		os.Exit(code)
	}
	fmt.Fprintf(os.Stderr, "Error: %s\n", strings.TrimSpace(msg))
	if strings.TrimSpace(hint) != "" {
		fmt.Fprintf(os.Stderr, "Hint: %s\n", strings.TrimSpace(hint))
	}
	os.Exit(code)
}

func isPolicyError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, security.ErrSecretRejected) ||
		errors.Is(err, scope.ErrCrossScopeSupersession) ||
		errors.Is(err, capsule.ErrUnsignedCapsule) ||
		errors.Is(err, capsule.ErrSignatureInvalid) ||
		errors.Is(err, capsule.ErrTamperedCapsule) ||
		errors.Is(err, capsule.ErrPathTraversal) ||
		errors.Is(err, capsule.ErrDistillFirewallBlocked) ||
		errors.Is(err, capsule.ErrDistillSecretDetected) ||
		errors.Is(err, capsule.ErrDistillVerifyCmdBad) ||
		errors.Is(err, daemon.ErrUnsafeTCPBind) ||
		errors.Is(err, flightdeck.ErrTraceSymlinkRefused) ||
		errors.Is(err, flightdeck.ErrTraceTooLarge) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "security policy violation") ||
		strings.Contains(low, "quarantine") ||
		strings.Contains(low, "unsigned") ||
		strings.Contains(low, "signature verification failed") ||
		strings.Contains(low, "checksum mismatch") ||
		strings.Contains(low, "cross-scope")
}

func exitForError(err error, hint string, explicitJSON bool) {
	if isPolicyError(err) {
		exitError(ExitPolicyBlocked, "POLICY_BLOCKED", err.Error(), hint, explicitJSON)
	}
	exitError(ExitRuntime, "RUNTIME_ERROR", err.Error(), hint, explicitJSON)
}

func requireNonTTYConfirm(opName string, yes, dryRun, explicitJSON bool) {
	if dryRun || yes {
		return
	}
	if !isTerminal(os.Stdin) {
		exitError(
			ExitUsage,
			"CONFIRMATION_REQUIRED",
			fmt.Sprintf("%s is destructive and requires confirmation in non-interactive mode", opName),
			"Pass --yes to confirm or --dry-run to preview without mutating state.",
			explicitJSON,
		)
	}
}

func requireInteractiveTTY(cmdName, headlessHint string, explicitJSON bool) {
	if !isTerminal(os.Stdin) {
		exitError(
			ExitUsage,
			"NON_TTY_INTERACTIVE",
			fmt.Sprintf("%s requires an interactive terminal (TTY)", cmdName),
			headlessHint,
			explicitJSON,
		)
	}
}

func readBoundedStdin(maxBytes int64) (string, error) {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxBytes {
		return "", fmt.Errorf("stdin input exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	return strings.TrimSpace(string(data)), nil
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(os.Stdout, string(b))
}
