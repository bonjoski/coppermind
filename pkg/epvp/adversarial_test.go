package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/coppermind/pkg/version"
)

func TestManifest_ParityWithRepoRootAndVersion(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("failed reading repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded pkg/epvp/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" {
		t.Fatalf("unexpected manifest/epvp version: %+v", doc)
	}
	if doc["tool"] != ToolName {
		t.Fatalf("expected tool %q, got %v", ToolName, doc["tool"])
	}
	if doc["version"] != version.Version {
		t.Fatalf("manifest version %q != pkg/version.Version %q", doc["version"], version.Version)
	}

	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("missing defaults map in manifest")
	}
	for _, profileName := range []string{"baseline", "hardened"} {
		rawDef, err := json.Marshal(defaults[profileName])
		if err != nil {
			t.Fatalf("marshal default %s: %v", profileName, err)
		}
		errs, _ := ValidatePolicyBlock(rawDef)
		if len(errs) > 0 {
			t.Fatalf("default profile %q failed validation: %+v", profileName, errs)
		}
	}

	rawText := string(embedded)
	if strings.Contains(rawText, "file://") || strings.Contains(rawText, "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_ValidBaselineAndHardened(t *testing.T) {
	req := `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"allow_cross_scope_supersession":false,"allowed_vault_scopes":["bonjoski/*","platform/payments"],"max_recall_limit":20,"require_signed_capsules":true}}`
	resp := ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{
			name:     "empty input",
			payload:  "   ",
			wantCode: "EMPTY_INPUT",
		},
		{
			name:     "malformed json",
			payload:  `{"protocol_version":"1.0"`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "trailing json smuggling",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true}}{"extra":1}`,
			wantCode: "TRAILING_DATA",
		},
		{
			name:     "unknown envelope field",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","evil":true,"policy":{"require_memguard_prewrite":true,"block_raw_secrets":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "wrong protocol version",
			payload:  `{"protocol_version":"2.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true}}`,
			wantCode: "UNSUPPORTED_PROTOCOL",
		},
		{
			name:     "spoofed tool name",
			payload:  `{"protocol_version":"1.0","tool":"tinmind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true}}`,
			wantCode: "TOOL_MISMATCH",
		},
		{
			name:     "null policy",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":null}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "missing required field",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true}}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "unknown policy property fail-closed",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"disable_quarantine":true}}`,
			wantCode: "UNKNOWN_FIELD",
		},
		{
			name:     "boolean type confusion",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":"true","block_raw_secrets":true}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_recall_limit float rejection",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":20.5}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_recall_limit below min",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":0}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "max_recall_limit above max",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":201}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "vault scope parent traversal",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["bonjoski/.."]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "vault scope mid-segment wildcard",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["bonj*ski/repo"]}}`,
			wantCode: "INVALID_VALUE",
		},
		{
			name:     "duplicate policy key rejected",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":999,"max_recall_limit":5}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "case-mismatched envelope key rejected",
			payload:  `{"PROTOCOL_VERSION":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "vault scope control char injection",
			payload:  `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["bonjoski/\nsecret"]}}`,
			wantCode: "INVALID_VALUE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected invalid response for %q, got valid", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestEPVP_ErrorMessagesNeverEchoRawPolicyValues(t *testing.T) {
	sentinelSecret := "SUPER_SENSITIVE_SCOPE_SECRET_9911"
	payload := `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["` + sentinelSecret + `"]}}`
	resp := ValidateReader(strings.NewReader(payload))
	if resp.Valid {
		t.Fatalf("expected invalid response")
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), sentinelSecret) {
		t.Fatalf("EPVP error message leaked raw policy value: %s", string(rawResp))
	}

	_, _, err := LoadFromEnvValue(`{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["`+sentinelSecret+`"]}`, true)
	if err == nil || strings.Contains(err.Error(), sentinelSecret) {
		t.Fatalf("LoadFromEnvValue error leaked raw policy value or succeeded unexpectedly: %v", err)
	}
}

func TestLoadFromEnv_FailClosedAndUnsetDefaults(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active {
		t.Fatalf("unset env should succeed with active=false, got active=%t err=%v", active, err)
	}
	if !pol.RequireMemguardPrewrite || !pol.BlockRawSecrets || pol.MaxRecallLimit != 20 || !pol.RequireSignedCapsules {
		t.Fatalf("unexpected default policy: %+v", pol)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty set", raw: "   "},
		{name: "oversized >64KiB", raw: `{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["` + strings.Repeat("a", MaxEnvPolicyBytes) + `"]}`},
		{name: "malformed json", raw: `{"require_memguard_prewrite":`},
		{name: "unknown key", raw: `{"require_memguard_prewrite":true,"block_raw_secrets":true,"evil":1}`},
		{name: "missing required", raw: `{"max_recall_limit":5}`},
		{name: "trailing token", raw: `{"require_memguard_prewrite":true,"block_raw_secrets":true}{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, active, err := LoadFromEnvValue(tc.raw, true)
			if !active || !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid for %s, got active=%t err=%v", tc.name, active, err)
			}
		})
	}

	validPol, active, err := LoadFromEnvValue(`{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":7,"allowed_vault_scopes":["bonjoski/*"]}`, true)
	if err != nil || !active || validPol.MaxRecallLimit != 7 || !validPol.ScopeAllowed("bonjoski/coppermind") || validPol.ScopeAllowed("bonjoski") || validPol.ScopeAllowed("") || validPol.ScopeAllowed("other/repo") {
		t.Fatalf("unexpected valid policy parse result: pol=%+v active=%t err=%v", validPol, active, err)
	}

	emptyScopesPol, active, err := LoadFromEnvValue(`{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":[]}`, true)
	if err != nil || !active {
		t.Fatalf("expected empty scopes slice to parse cleanly, got active=%t err=%v", active, err)
	}
	if emptyScopesPol.ScopeAllowed("bonjoski/coppermind") || emptyScopesPol.ScopeAllowed("") {
		t.Fatalf("empty allowed_vault_scopes must fail closed (deny all), got allowed")
	}
}

func TestValidate_PayloadTooLargeDoS(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+128)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}
}

func TestValidate_MaxRequestBytesConsistentWithKit(t *testing.T) {
	if MaxRequestBytes != MaxEnvPolicyBytes {
		t.Fatalf("expected MaxRequestBytes (%d) == MaxEnvPolicyBytes (%d)", MaxRequestBytes, MaxEnvPolicyBytes)
	}
	justOver := `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"allowed_vault_scopes":["` + strings.Repeat("a", MaxRequestBytes) + `"]}}`
	resp := ValidateReader(strings.NewReader(justOver))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE from ValidateReader, got %+v", resp)
	}
}

func TestValidate_ConcurrentStressN16(t *testing.T) {
	payload := `{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":15}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp := ValidateReader(strings.NewReader(payload))
				if !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzValidateBytes(f *testing.F) {
	f.Add([]byte(`{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true}}`))
	f.Add([]byte(`{"protocol_version":"1.0","tool":"coppermind","policy":{"require_memguard_prewrite":true,"block_raw_secrets":true,"max_recall_limit":10}}{}`))
	f.Add([]byte(`{"protocol_version":"2.0","tool":"evil","policy":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		resp := ValidateBytes(data)
		if resp.ProtocolVersion != ProtocolVersion || resp.Tool != ToolName {
			t.Fatalf("unexpected envelope header: %+v", resp)
		}
		if resp.Valid && len(resp.Errors) > 0 {
			t.Fatalf("valid response must not contain errors: %+v", resp)
		}
	})
}
