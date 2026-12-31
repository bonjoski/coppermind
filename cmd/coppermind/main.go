//go:debug tlskex=no256ecc

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/bonjoski/coppermind/internal/cli"
)

func main() {
	os.Exit(executeCLI(os.Args[1:]))
}

var cliDispatch = map[string]func([]string) int{
	"mcp":               runMCP,
	"daemon":            runDaemon,
	"remember":          runRemember,
	"recall":            runRecall,
	"scratchpad":        runScratchpad,
	"dispatch":          runDispatch,
	"seed":              runSeed,
	"index":             runIndex,
	"export":            runExport,
	"import":            runImport,
	"capsule":           runCapsule,
	"requirements":      runRequirements,
	"mentor":            runMentor,
	"distill":           runDistill,
	"verify":            runVerify,
	"policy":            runPolicy,
	"vacuum":            runVacuum,
	"gc":                runVacuum,
	"maintain":          runMaintain,
	"project":           runProject,
	"projects":          runProject,
	"scope":             runScope,
	"scopes":            runScope,
	"config":            runConfig,
	"doctor":            runDoctor,
	"hook":              runHook,
	"observations":      runObservations,
	"obs":               runObservations,
	"proposals":         runProposals,
	"proposal":          runProposals,
	"radar":             runRadar,
	"models":            runModels,
	"reindex-vectors":   runReindexVectors,
	"graph":             runGraph,
	"brief":             runBrief,
	"inbox":             runInbox,
	"consolidate":       runConsolidate,
	"tui":               runTUI,
	"ui":                runUI,
	"watch":             runWatch,
	"ingest-tinmind":    runIngestFlightdeck,
	"ingest-flightdeck": runIngestFlightdeck,
	"ingest-debrief":    runIngestDebrief,
	"digest":            runDigest,
	"coverage":          runCoverage,
	"tests":             runTests,
	"status":            runStatus,
	"completion":        runCompletion,
	"capabilities":      runCapabilities,
	"version":           runVersion,
	"--version":         runVersion,
	"-v":                runVersion,
}

func executeCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return ExitOK
	}
	args = cli.ApplyGlobalFlags(args)
	if len(args) == 0 {
		printUsage()
		return ExitOK
	}

	command := args[0]
	cmdArgs := args[1:]
	if command != "policy" && command != "help" && command != "--help" && command != "-h" && command != "--help-all" && command != "-help-all" {
		if code := loadActivePolicyOrExit(hasJSONFlag(cmdArgs)); code >= 0 {
			return code
		}
	}
	if handler, ok := cliDispatch[command]; ok {
		return handler(cmdArgs)
	}
	switch command {
	case "--help-all", "-help-all":
		printFullUsage()
		return ExitOK
	case "help", "--help", "-h":
		if len(cmdArgs) > 0 && (cmdArgs[0] == "--all" || cmdArgs[0] == "-all" || cmdArgs[0] == "all") {
			printFullUsage()
		} else {
			printUsage()
		}
		return ExitOK
	default:
		if strings.HasPrefix(command, "-") {
			return exitError(ExitUsage, "UNKNOWN_FLAG", fmt.Sprintf("unknown flag: %q", command), "Run 'coppermind --help' for available global flags and commands.", hasJSONFlag(args))
		}
		return exitError(ExitUsage, "UNKNOWN_COMMAND", fmt.Sprintf("unknown command: %q", command), "Run 'coppermind --help' to list all commands.", hasJSONFlag(args))
	}
}
