package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/daemon"
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/flightdeck"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
	"github.com/bonjoski/coppermind/pkg/storage"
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
	Schema     string   `json:"schema"`
	Code       string   `json:"code"`
	ExitCode   int      `json:"exit_code"`
	Error      string   `json:"error"`
	Hint       string   `json:"hint,omitempty"`
	DidYouMean string   `json:"did_you_mean,omitempty"`
	ValidFlags []string `json:"valid_flags,omitempty"`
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

func isOfflineMode(args ...string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--offline" || a == "-offline" || a == "--offline=true" {
			return true
		}
	}
	return embedding.IsOfflineEnv()
}

func requireOnlineOrExit(operation string, explicitJSON bool, args ...string) {
	if isOfflineMode(args...) {
		exitError(
			ExitPolicyBlocked,
			"OFFLINE_MODE_BLOCKED",
			fmt.Sprintf("blocked %s in --offline mode (fail-closed network denial)", operation),
			"Omit --offline (and unset COPPERMIND_OFFLINE) or supply local --from-file / cached capsules instead.",
			explicitJSON,
		)
	}
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("no-color", false, "Disable ANSI color styling")
	return fs
}

func formatFlagName(name string) string {
	if len(name) <= 1 {
		return "-" + name
	}
	return "--" + name
}

func levenshteinDist(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			m := prev[j] + 1
			if curr[j-1]+1 < m {
				m = curr[j-1] + 1
			}
			if prev[j-1]+cost < m {
				m = prev[j-1] + cost
			}
			curr[j] = m
		}
		copy(prev, curr)
	}
	return prev[len(rb)]
}

func collectValidFlags(fs *flag.FlagSet) []string {
	if fs == nil {
		return nil
	}
	var out []string
	fs.VisitAll(func(f *flag.Flag) {
		out = append(out, formatFlagName(f.Name))
	})
	return out
}

func findClosestFlag(bad string, fs *flag.FlagSet) string {
	if fs == nil || bad == "" {
		return ""
	}
	cleanBad := strings.TrimLeft(bad, "-")
	best := ""
	bestDist := 4
	fs.VisitAll(func(f *flag.Flag) {
		d := levenshteinDist(cleanBad, f.Name)
		if d < bestDist {
			bestDist = d
			best = formatFlagName(f.Name)
		}
	})
	return best
}

func printSubcommandHelp(header string, fs *flag.FlagSet) {
	fmt.Fprintln(os.Stdout, strings.TrimRight(header, "\n"))
	if fs != nil {
		var flags []*flag.Flag
		fs.VisitAll(func(f *flag.Flag) { flags = append(flags, f) })
		if len(flags) > 0 {
			fmt.Fprintln(os.Stdout, "\nFlags:")
			for _, f := range flags {
				label := formatFlagName(f.Name)
				if f.DefValue != "" && f.DefValue != "false" {
					fmt.Fprintf(os.Stdout, "  %-20s %s (default: %s)\n", label, f.Usage, f.DefValue)
				} else {
					fmt.Fprintf(os.Stdout, "  %-20s %s\n", label, f.Usage)
				}
			}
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
		var didYouMean string
		if idx := strings.Index(err.Error(), "flag provided but not defined:"); idx >= 0 {
			bad := strings.TrimSpace(strings.TrimPrefix(err.Error()[idx:], "flag provided but not defined:"))
			didYouMean = findClosestFlag(bad, fs)
			if didYouMean != "" {
				hint = fmt.Sprintf("Did you mean %s? %s", didYouMean, hint)
			}
		}
		exitErrorWithMeta(ExitUsage, "INVALID_FLAGS", err.Error(), hint, didYouMean, collectValidFlags(fs), hasJSONFlag(args))
	}
	if nc := fs.Lookup("no-color"); nc != nil && nc.Value.String() == "true" {
		_ = os.Setenv("NO_COLOR", "1")
	}
}

func exitError(code int, errCode, msg, hint string, explicitJSON bool) {
	exitErrorWithMeta(code, errCode, msg, hint, "", nil, explicitJSON)
}

func exitErrorWithMeta(code int, errCode, msg, hint, didYouMean string, validFlags []string, explicitJSON bool) {
	if explicitJSON || !isTerminal(os.Stderr) {
		payload := FixForwardError{
			Schema:     "ub-cli-v2",
			Code:       errCode,
			ExitCode:   code,
			Error:      strings.TrimSpace(msg),
			Hint:       strings.TrimSpace(hint),
			DidYouMean: didYouMean,
			ValidFlags: validFlags,
		}
		b, _ := json.Marshal(payload)
		fmt.Fprintln(os.Stderr, string(b))
		os.Exit(code)
	}
	fmt.Fprintf(os.Stderr, "Error: %s\n", strings.TrimSpace(msg))
	if didYouMean != "" {
		fmt.Fprintf(os.Stderr, "Did you mean: %s\n", didYouMean)
	}
	if strings.TrimSpace(hint) != "" {
		fmt.Fprintf(os.Stderr, "Hint: %s\n", strings.TrimSpace(hint))
	}
	os.Exit(code)
}

func isPolicyError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, brain.ErrPolicyDenied) ||
		errors.Is(err, security.ErrSecretRejected) ||
		errors.Is(err, scope.ErrCrossScopeSupersession) ||
		errors.Is(err, scope.ErrConfigSymlinkRefused) ||
		errors.Is(err, scope.ErrConfigTooLarge) ||
		errors.Is(err, capsule.ErrUnsignedCapsule) ||
		errors.Is(err, capsule.ErrSignatureInvalid) ||
		errors.Is(err, capsule.ErrTamperedCapsule) ||
		errors.Is(err, capsule.ErrPathTraversal) ||
		errors.Is(err, capsule.ErrDistillFirewallBlocked) ||
		errors.Is(err, capsule.ErrDistillSecretDetected) ||
		errors.Is(err, capsule.ErrDistillVerifyCmdBad) ||
		errors.Is(err, daemon.ErrUnsafeTCPBind) ||
		errors.Is(err, flightdeck.ErrTraceSymlinkRefused) ||
		errors.Is(err, flightdeck.ErrTraceTooLarge) ||
		errors.Is(err, digest.ErrSymlinkRefused) ||
		errors.Is(err, digest.ErrDebriefTooLarge) ||
		errors.Is(err, digest.ErrNonRegularFile) ||
		errors.Is(err, digest.ErrUnsafePermissions) ||
		errors.Is(err, digest.ErrNonLoopbackURL) ||
		errors.Is(err, digest.ErrOfflineBlocked) ||
		errors.Is(err, digest.ErrRedirectBlocked) ||
		errors.Is(err, coverage.ErrSymlinkRefused) ||
		errors.Is(err, coverage.ErrProfileTooLarge) ||
		errors.Is(err, coverage.ErrNonRegularFile) ||
		errors.Is(err, coverage.ErrUnsafePath) ||
		errors.Is(err, coverage.ErrTooManyRecords) ||
		errors.Is(err, coverage.ErrDiffTruncated) ||
		errors.Is(err, storage.ErrBaselineImmutable) {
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
