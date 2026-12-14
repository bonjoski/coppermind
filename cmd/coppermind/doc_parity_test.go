package main

import (
	"os"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/mcp"
)

// TestCI_DocParity verifies zero drift across AGENTS.md, llms.txt, README.md,
// and live MCP/CLI registries.
func TestCI_DocParity(t *testing.T) {
	agentsBytes, err := os.ReadFile("../../AGENTS.md")
	if err != nil {
		t.Fatalf("failed reading AGENTS.md: %v", err)
	}
	llmsBytes, err := os.ReadFile("../../llms.txt")
	if err != nil {
		t.Fatalf("failed reading llms.txt: %v", err)
	}
	readmeBytes, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatalf("failed reading README.md: %v", err)
	}

	agentsText := string(agentsBytes)
	llmsText := string(llmsBytes)
	readmeText := string(readmeBytes)

	for _, tool := range mcp.ToolNames() {
		if !strings.Contains(agentsText, tool) {
			t.Errorf("AGENTS.md missing live MCP tool %q", tool)
		}
		if !strings.Contains(llmsText, tool) {
			t.Errorf("llms.txt missing live MCP tool %q", tool)
		}
	}

	var foundVerify bool
	for _, cmd := range cliCommands {
		if cmd.Name == "verify" {
			foundVerify = true
			if !strings.Contains(cmd.Summary, "Merkle v3") {
				t.Errorf("registry verify summary must reference Merkle v3, got %q", cmd.Summary)
			}
		}
	}
	if !foundVerify {
		t.Errorf("verify command missing from cliCommands registry")
	}

	if !strings.Contains(readmeText, `"mcpServers"`) {
		t.Errorf("README.md Start Here Step 5 should include copy-pasteable mcpServers JSON block")
	}
}
