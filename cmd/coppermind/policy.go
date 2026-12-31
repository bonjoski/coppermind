package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/coppermind/pkg/epvp"
)

func runPolicy(args []string) int {
	return runPolicyWithIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runPolicyWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = `Usage: coppermind policy <manifest|validate> [flags]

PPMS v1 / EPVP 1.0 policy introspection and delegated validation.

Subcommands:
  manifest [--json]      Print Coppermind's canonical PPMS v1 policy manifest JSON
  validate --stdin       Validate an EPVP 1.0 policy envelope piped on stdin`

	if len(args) == 0 {
		_, _ = fmt.Fprintln(stdout, usage)
		return ExitUsage
	}

	switch args[0] {
	case "-h", "--help", "-help", "help":
		_, _ = fmt.Fprintln(stdout, usage)
		return ExitOK
	case "manifest":
		return runPolicyManifest(args[1:], stdout, stderr)
	case "validate":
		return runPolicyValidate(args[1:], stdin, stdout, stderr)
	default:
		if hasJSONFlag(args) || !isTTYWriter(stderr) {
			b, _ := json.Marshal(FixForwardError{
				Schema:   "ub-cli-v2",
				Code:     "UNKNOWN_SUBCOMMAND",
				ExitCode: ExitUsage,
				Error:    fmt.Sprintf("unknown policy subcommand %q", args[0]),
				Hint:     "Run 'coppermind policy --help' for supported subcommands (manifest, validate).",
			})
			_, _ = fmt.Fprintln(stderr, string(b))
			return ExitUsage
		}
		_, _ = fmt.Fprintf(stderr, "Error: unknown policy subcommand %q\n\n%s\n", args[0], usage)
		return ExitUsage
	}
}

func isTTYWriter(w io.Writer) bool {
	if f, ok := w.(*os.File); ok {
		return isTerminal(f)
	}
	return false
}

func runPolicyManifest(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("policy manifest")
	asJSON := fs.Bool("json", true, "Emit PPMS v1 manifest as JSON (default true)")

	const header = "Usage: coppermind policy manifest [--json]\n\nPrint Coppermind's canonical PPMS v1 policy manifest JSON to stdout."
	if hasHelpFlag(args) {
		_, _ = fmt.Fprintln(stdout, header)
		return ExitOK
	}
	if err := fs.Parse(args); err != nil {
		b, _ := json.Marshal(FixForwardError{
			Schema:     "ub-cli-v2",
			Code:       "INVALID_FLAGS",
			ExitCode:   ExitUsage,
			Error:      err.Error(),
			Hint:       "Run 'coppermind policy manifest --help' for usage.",
			ValidFlags: collectValidFlags(fs),
		})
		_, _ = fmt.Fprintln(stderr, string(b))
		return ExitUsage
	}
	if !*asJSON || fs.NArg() > 0 {
		b, _ := json.Marshal(FixForwardError{
			Schema:   "ub-cli-v2",
			Code:     "INVALID_FLAGS",
			ExitCode: ExitUsage,
			Error:    "coppermind policy manifest only emits JSON and takes no positional arguments",
			Hint:     "Run 'coppermind policy manifest [--json]'.",
		})
		_, _ = fmt.Fprintln(stderr, string(b))
		return ExitUsage
	}

	raw := epvp.ManifestBytes()
	if _, err := stdout.Write(raw); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error writing policy manifest: %v\n", err)
		return ExitRuntime
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		_, _ = fmt.Fprintln(stdout)
	}
	return ExitOK
}

func runPolicyValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("policy validate")
	useStdin := fs.Bool("stdin", false, "Read EPVP 1.0 JSON validation envelope from stdin (required)")

	const header = "Usage: coppermind policy validate --stdin\n\nValidate an EPVP 1.0 JSON policy block read strictly from stdin (never argv)."
	if hasHelpFlag(args) {
		_, _ = fmt.Fprintln(stdout, header)
		return ExitOK
	}
	if err := fs.Parse(args); err != nil {
		b, _ := json.Marshal(FixForwardError{
			Schema:     "ub-cli-v2",
			Code:       "INVALID_FLAGS",
			ExitCode:   ExitUsage,
			Error:      err.Error(),
			Hint:       "Run 'coppermind policy validate --help' for usage.",
			ValidFlags: collectValidFlags(fs),
		})
		_, _ = fmt.Fprintln(stderr, string(b))
		return ExitUsage
	}

	// STRIDE Information Disclosure invariant: never accept policy payloads via argv.
	if !*useStdin || fs.NArg() > 0 {
		b, _ := json.Marshal(FixForwardError{
			Schema:   "ub-cli-v2",
			Code:     "POLICY_STDIN_REQUIRED",
			ExitCode: ExitUsage,
			Error:    "coppermind policy validate requires --stdin with no positional arguments",
			Hint:     "Pipe an EPVP 1.0 JSON envelope via stdin: coppermind policy validate --stdin",
		})
		_, _ = fmt.Fprintln(stderr, string(b))
		return ExitUsage
	}

	resp := epvp.ValidateReader(stdin)
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error encoding validation response: %v\n", err)
		return ExitRuntime
	}
	if !resp.Valid {
		return ExitRuntime
	}
	return ExitOK
}
