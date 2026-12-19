package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bonjoski/coppermind/pkg/epvp"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runPolicyWithIO([]string{"manifest", "--json"}, nil, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "coppermind" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":20}}`)
		code := runPolicyWithIO([]string{"validate", "--stdin"}, in, &stdout, &stderr)
		if code != ExitOK {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":999}}`)
		code := runPolicyWithIO([]string{"validate", "--stdin"}, in, &stdout, &stderr)
		if code != ExitRuntime {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runPolicyWithIO([]string{"validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != ExitUsage {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedAndEnforcement(t *testing.T) {
	bin := getTestBinary(t)
	home := t.TempDir()
	cwd := t.TempDir()

	t.Run("malformed BONJOSKI_POLICY_COPPERMIND fails closed at startup", func(t *testing.T) {
		env := map[string]string{
			"HOME":                       home,
			"COPPERMIND_PROFILE":         "local",
			"BONJOSKI_POLICY_COPPERMIND": `{"require_memguard_prewrite":true,"block_raw_secrets":true,"unknown_flag":1}`,
		}
		res := runCLI(t, bin, cwd, env, "", "status", "--json")
		if res.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d), got %d (stdout=%q stderr=%q)", ExitPolicyBlocked, res.exitCode, res.stdout, res.stderr)
		}
		var ff FixForwardError
		if err := json.Unmarshal([]byte(strings.TrimSpace(res.stderr)), &ff); err != nil || ff.Code != "POLICY_BLOCKED" {
			t.Fatalf("expected POLICY_BLOCKED FixForwardError on stderr, got err=%v raw=%q", err, res.stderr)
		}
	})

	t.Run("oversized BONJOSKI_POLICY_COPPERMIND fails closed at startup", func(t *testing.T) {
		env := map[string]string{
			"HOME":                       home,
			"COPPERMIND_PROFILE":         "local",
			"BONJOSKI_POLICY_COPPERMIND": strings.Repeat("a", epvp.MaxEnvPolicyBytes+10),
		}
		res := runCLI(t, bin, cwd, env, "", "doctor", "--json")
		if res.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d), got %d (stderr=%q)", ExitPolicyBlocked, res.exitCode, res.stderr)
		}
	})

	t.Run("require_signed_capsules blocks --allow-unsigned", func(t *testing.T) {
		env := map[string]string{
			"HOME":                       home,
			"COPPERMIND_PROFILE":         "local",
			"BONJOSKI_POLICY_COPPERMIND": `{"require_memguard_prewrite":true,"block_raw_secrets":true,"require_signed_capsules":true}`,
		}
		res := runCLI(t, bin, cwd, env, "", "import", "--allow-unsigned", "--dry-run", "--json", "nonexistent.capsule")
		if res.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d), got %d (stderr=%q)", ExitPolicyBlocked, res.exitCode, res.stderr)
		}
	})

	t.Run("allowed_vault_scopes blocks unauthorized, empty-slice, global, and scope-mode=all bypasses", func(t *testing.T) {
		env := map[string]string{
			"HOME":                       home,
			"COPPERMIND_PROFILE":         "local",
			"BONJOSKI_POLICY_COPPERMIND": `{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["bonjoski/*"]}`,
		}
		res := runCLI(t, bin, cwd, env, "", "remember", "--scope", "evil/other", "--json", "test note")
		if res.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d) for evil/other, got %d (stderr=%q)", ExitPolicyBlocked, res.exitCode, res.stderr)
		}
		// Global empty scope must also fail closed when allowed_vault_scopes does not contain '*'.
		resGlobal := runCLI(t, bin, cwd, env, "", "remember", "--json", "global scope note")
		if resGlobal.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d) for empty global scope, got %d (stderr=%q)", ExitPolicyBlocked, resGlobal.exitCode, resGlobal.stderr)
		}
		// Exact parent scope 'bonjoski' must not match 'bonjoski/*'.
		resParent := runCLI(t, bin, cwd, env, "", "remember", "--scope", "bonjoski", "--json", "parent scope note")
		if resParent.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d) for parent scope bonjoski, got %d (stderr=%q)", ExitPolicyBlocked, resParent.exitCode, resParent.stderr)
		}
		// scope-mode=all must be rejected under restricted allowed_vault_scopes.
		resAll := runCLI(t, bin, cwd, env, "", "recall", "--scope", "bonjoski/coppermind", "--scope-mode", "all", "--json", "test")
		if resAll.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d) for scope-mode=all, got %d (stderr=%q)", ExitPolicyBlocked, resAll.exitCode, resAll.stderr)
		}
		// Empty allowed_vault_scopes: [] must fail closed (deny all).
		emptyEnv := map[string]string{
			"HOME":                       home,
			"COPPERMIND_PROFILE":         "local",
			"BONJOSKI_POLICY_COPPERMIND": `{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":[]}`,
		}
		resEmpty := runCLI(t, bin, cwd, emptyEnv, "", "remember", "--scope", "bonjoski/coppermind", "--json", "denied note")
		if resEmpty.exitCode != ExitPolicyBlocked {
			t.Fatalf("expected ExitPolicyBlocked (%d) for empty allowed_vault_scopes, got %d (stderr=%q)", ExitPolicyBlocked, resEmpty.exitCode, resEmpty.stderr)
		}
	})

	t.Run("max_recall_limit clamps recall results", func(t *testing.T) {
		env := map[string]string{
			"HOME":                       home,
			"COPPERMIND_PROFILE":         "local",
			"BONJOSKI_POLICY_COPPERMIND": `{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["*"],"max_recall_limit":2}`,
		}
		for _, msg := range []string{"alpha recall entry", "beta recall entry", "gamma recall entry"} {
			r := runCLI(t, bin, cwd, env, "", "remember", "--json", msg)
			if r.exitCode != ExitOK {
				t.Fatalf("remember failed: exit=%d stderr=%q", r.exitCode, r.stderr)
			}
		}
		rec := runCLI(t, bin, cwd, env, "", "recall", "--limit", "10", "--json", "recall entry")
		if rec.exitCode != ExitOK {
			t.Fatalf("recall failed: exit=%d stderr=%q", rec.exitCode, rec.stderr)
		}
		var doc struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal([]byte(rec.stdout), &doc); err != nil {
			t.Fatalf("decode recall json: %v (%s)", err, rec.stdout)
		}
		if doc.Count > 2 {
			t.Fatalf("expected recall count clamped to max_recall_limit=2, got %d", doc.Count)
		}
	})
}
