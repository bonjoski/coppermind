package main

import (
	"fmt"
	"os"

	"github.com/bonjoski/coppermind/internal/cli"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/epvp"
	"github.com/bonjoski/coppermind/pkg/queue"
	"github.com/bonjoski/coppermind/pkg/router"
	_ "modernc.org/sqlite"
)

var (
	activeEPVPPolicy epvp.Policy
	activeEPVPSet    bool
)

func printUsage() {
	_, _ = fmt.Fprint(os.Stdout, RenderRootUsage())
}

func printFullUsage() {
	_, _ = fmt.Fprint(os.Stdout, RenderFullUsage())
}

func getDBPath(dataDir, explicitProject string) string {
	return cli.GetDBPath(dataDir, explicitProject)
}

func getProfile() string {
	return cli.GetProfile()
}

func initManager(dataDir, explicitProject string) (*brain.Manager, string, error) {
	return cli.InitManager(dataDir, explicitProject, activeEPVPPolicy, activeEPVPSet)
}

func loadActivePolicyOrExit(explicitJSON bool) int {
	pol, active, err := cli.LoadPolicyFromEnv()
	if err != nil {
		return exitError(
			ExitPolicyBlocked,
			"POLICY_BLOCKED",
			err.Error(),
			"Validate policy with 'coppermind policy validate --stdin' or unset BONJOSKI_POLICY_COPPERMIND.",
			explicitJSON,
		)
	}
	activeEPVPPolicy = pol
	activeEPVPSet = active
	return -1
}

func enforceSignedCapsulesPolicy(allowUnsigned, explicitJSON bool) int {
	if activeEPVPSet && activeEPVPPolicy.RequireSignedCapsules && allowUnsigned {
		return exitError(
			ExitPolicyBlocked,
			"POLICY_BLOCKED",
			"unsigned capsule operations are denied by BONJOSKI_POLICY_COPPERMIND (require_signed_capsules=true)",
			"Provide a signed ML-DSA-87 capsule or update BONJOSKI_POLICY_COPPERMIND.",
			explicitJSON,
		)
	}
	return -1
}

func initBroker() (queue.Broker, error) {
	return cli.InitBroker()
}

func initRouter() router.ModelRouter {
	return cli.InitRouter(isOfflineMode())
}
