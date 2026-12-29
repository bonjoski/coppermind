package security

import (
	"errors"
	"strings"
	"testing"
)

func TestSanitizeMemory_RejectsStandaloneCredentials(t *testing.T) {
	// 1. Raw private key should fail closed
	rawPrivKey := `-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIAbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFG
-----END EC PRIVATE KEY-----`
	_, err := SanitizeMemory(rawPrivKey)
	if !errors.Is(err, ErrSecretRejected) {
		t.Fatalf("expected ErrSecretRejected for raw private key, got: %v", err)
	}

	// 2. Standalone high-entropy raw secret token
	rawSecret := "dGhpcy1pcy1hLWhpZ2gtZW50" + "cm9weS1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
	_, err = SanitizeMemory(rawSecret)
	if !errors.Is(err, ErrSecretRejected) {
		t.Fatalf("expected ErrSecretRejected for raw high-entropy token, got: %v", err)
	}
}

func TestSanitizeMemory_RedactsEmbeddedCredentials(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		expectedSub string
		redactedMin int
	}{
		{
			name:        "OpenAI API Key",
			input:       "Failed model call using key sk-proj-1234567890abcdef1234567890abcdef in worker",
			expectedSub: "[REDACTED_OPENAI_KEY]",
			redactedMin: 1,
		},
		{
			name:        "Anthropic API Key",
			input:       "Configured Claude with sk-ant-api03-abcdef1234567890abcdef1234567890-abcdef",
			expectedSub: "[REDACTED_ANTHROPIC_KEY]",
			redactedMin: 1,
		},
		{
			name:        "AWS Access Key",
			input:       "Deployment failed for IAM user AKIAIOSFODNN7EXAMPLE",
			expectedSub: "[REDACTED_AWS_KEY]",
			redactedMin: 1,
		},
		{
			name:        "GitHub PAT",
			input:       "Pushed to origin with ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
			expectedSub: "[REDACTED_GITHUB_TOKEN]",
			redactedMin: 1,
		},
		{
			name:        "PostgreSQL URI Password",
			input:       "Database URL is postgres://dbadmin:SuperSecretPassword123!@10.0.0.1:5432/proddb",
			expectedSub: "postgres://dbadmin:[REDACTED_PASSWORD]@10.0.0.1:5432/proddb",
			redactedMin: 1,
		},
		{
			name:        "Quoted API Key Assignment",
			input:       `export API_KEY="my-super-secret-production-token"`,
			expectedSub: `API_KEY="[REDACTED_CREDENTIAL]"`,
			redactedMin: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := SanitizeMemory(tc.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.RedactedCount < tc.redactedMin {
				t.Errorf("expected at least %d redactions, got %d", tc.redactedMin, res.RedactedCount)
			}
			if !strings.Contains(res.SanitizedText, tc.expectedSub) {
				t.Errorf("expected output to contain %q, got: %q", tc.expectedSub, res.SanitizedText)
			}
		})
	}
}

func TestSanitizeMemory_PreservesBenignCodeSymbolsWhileRedactingRealSecrets(t *testing.T) {
	codeSnippet := `diff --git a/BiometricAuth.kt b/BiometricAuth.kt
+import github.com/bonjoski/coppermind/pkg/lenses
+@OptIn(ExperimentalLayoutApi::class)
+prompt.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
+intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
+for (i in 2..CategorizationEngine.MAX_SPLITS_PER_TRANSACTION) {
+    val enumVal = ClassificationSource.APPLE_FOUNDATION_MODELS
+    val info = workManager.getWorkInfosForUniqueWork(UNIQUE_PERIODIC_WORK)
+}
+// Author: 16763738+example@users.noreply.github.com
+// TestHostEval_RejectsForgedExpiredAndReplayedEvalTokens
+val leaked = "AIzaSyFakeTestKey1234567890123456789012"
+val opaque = "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0"
`

	res, err := SanitizeMemory(codeSnippet)
	if err != nil {
		t.Fatalf("SanitizeMemory failed on code diff: %v", err)
	}

	mustPreserve := []string{
		"BiometricManager.Authenticators.BIOMETRIC_STRONG",
		"Intent.FLAG_ACTIVITY_NEW_TASK",
		"CategorizationEngine.MAX_SPLITS_PER_TRANSACTION",
		"ClassificationSource.APPLE_FOUNDATION_MODELS",
		"ExperimentalLayoutApi::class",
		"getWorkInfosForUniqueWork(UNIQUE_PERIODIC_WORK)",
		"github.com/bonjoski/coppermind/pkg/lenses",
		"16763738+example@users.noreply.github.com",
		"TestHostEval_RejectsForgedExpiredAndReplayedEvalTokens",
	}
	for _, sym := range mustPreserve {
		if !strings.Contains(res.SanitizedText, sym) {
			t.Errorf("code-aware sanitizer erroneously clobbered benign symbol %q:\n%s", sym, res.SanitizedText)
		}
	}

	mustRedact := []string{
		"AIzaSyFakeTestKey1234567890123456789012",
		"X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
	}
	for _, sec := range mustRedact {
		if strings.Contains(res.SanitizedText, sec) {
			t.Errorf("code-aware sanitizer failed to redact real secret %q", sec)
		}
	}
	if !strings.Contains(res.SanitizedText, "[REDACTED_GOOGLE_KEY]") {
		t.Errorf("expected [REDACTED_GOOGLE_KEY] in sanitized output")
	}
	if !strings.Contains(res.SanitizedText, "[REDACTED_HIGH_ENTROPY_SECRET]") {
		t.Errorf("expected [REDACTED_HIGH_ENTROPY_SECRET] for opaque mixed-entropy secret")
	}
}

func TestSanitizeMemory_Gate2AdversarialRegressions(t *testing.T) {
	// 1. Single-token file:symbol references (entry_point / checked_surfaces) MUST NOT fail Step 2
	for _, benignRef := range []string{
		"pkg/lenses/gitdiff.go:ReadLocalSiblingFiles",
		"pkg/storage/sqlite/sqlite.go:ListObservationsScoped",
		"TestHostEval_RejectsForgedExpiredAndReplayedEvalTokens",
	} {
		res, err := SanitizeMemory(benignRef)
		if err != nil {
			t.Fatalf("Step 2 falsely rejected benign code ref %q: %v", benignRef, err)
		}
		if res.SanitizedText != benignRef {
			t.Errorf("Step 2/4 mutated benign code ref %q -> %q", benignRef, res.SanitizedText)
		}
	}

	// 2. Dotted multi-part secret (<24 char segments) MUST NOT evade Step 4 via dot-splitting
	dottedSecret := "A9kL2pQmR5tY8wZa3v.B7cD1eF4gH6jN0xM2q"
	if _, sErr := SanitizeMemory("token=" + dottedSecret); !errors.Is(sErr, ErrSecretRejected) {
		t.Fatalf("expected standalone dotted secret to fail closed in Step 2, got: %v", sErr)
	}
	res, err := SanitizeMemory("config line with token=" + dottedSecret)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if strings.Contains(res.SanitizedText, dottedSecret) {
		t.Errorf("dotted secret bypassed Step 4 redaction: %q", res.SanitizedText)
	}

	// 3. Secret appended after github.com/ prefix MUST NOT evade Step 4
	ghSecret := "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0"
	res, err = SanitizeMemory("url https://github.com/org/repo/" + ghSecret)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if strings.Contains(res.SanitizedText, ghSecret) {
		t.Errorf("github.com-prefixed secret bypassed Step 4 redaction: %q", res.SanitizedText)
	}

	// 4. Co-located secret after Step 3 redaction in same URL token MUST still be redacted
	coSecret := "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0"
	res, err = SanitizeMemory("DSN: postgres://u:SuperPass123!@host:5432/db?api=" + coSecret)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if strings.Contains(res.SanitizedText, coSecret) {
		t.Errorf("co-located secret after Step 3 redaction bypassed Step 4: %q", res.SanitizedText)
	}

	// 5. Base64url secret with -/_ and mixed case (no digits) MUST still be redacted
	b64urlNoDigits := "AbCdEfGhIjKlMnOpQrStUvWxYz-aBcDeFgHiJkLmNoPqRsTuVwXyZ_qR"
	res, err = SanitizeMemory("key " + b64urlNoDigits)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if strings.Contains(res.SanitizedText, b64urlNoDigits) {
		t.Errorf("base64url secret without digits bypassed Step 4 redaction: %q", res.SanitizedText)
	}

	// 6. Multi-segment <20-char secret split under github.com/ prefix MUST NOT evade Step 4
	splitGH := "https://github.com/A9kL2pQmR5tY8wZa3v/B7cD1eF4gH6jN0xM2q"
	res, err = SanitizeMemory("leaked " + splitGH)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if strings.Contains(res.SanitizedText, "A9kL2pQmR5tY8wZa3v") {
		t.Errorf("multi-segment github.com secret bypassed Step 4 redaction: %q", res.SanitizedText)
	}

	// 7. Benign date-prefixed and numbered kebab-case filenames MUST be preserved (both Step 2 & Step 4)
	benignKebab := []string{
		"2026-12-03-coppermind-lens-convergence-batching-and-delta-audit-rfc.md",
		"docs/plans/accepted/2026-12-03-coppermind-lens-convergence-batching-and-delta-audit-rfc.md:L10-L20",
		"docs/use-cases/03c-zero-api-key-host-evaluated-lenses.md",
		"docs/2026-12-03-ed25519-hardening-guide.md",
		"pkg/2026-12-03-cross-os-path-canonicalization-helper.go",
	}
	for _, fn := range benignKebab {
		// Step 2 standalone single token
		standalone, sErr := SanitizeMemory(fn)
		if sErr != nil {
			t.Fatalf("Step 2 falsely rejected benign kebab filename %q: %v", fn, sErr)
		}
		if standalone.SanitizedText != fn || standalone.RedactedCount != 0 {
			t.Errorf("Step 2/4 mutated benign kebab filename %q -> %q (redacted=%d)", fn, standalone.SanitizedText, standalone.RedactedCount)
		}
		// Step 4 embedded in prose/diff
		embedded, eErr := SanitizeMemory("Reviewed file " + fn + " for accuracy")
		if eErr != nil {
			t.Fatalf("Step 4 errored on embedded kebab filename %q: %v", fn, eErr)
		}
		if !strings.Contains(embedded.SanitizedText, fn) || embedded.RedactedCount != 0 {
			t.Errorf("Step 4 falsely redacted benign kebab filename %q -> %q", fn, embedded.SanitizedText)
		}
	}

	// 8. Secrets smuggled inside kebab-case filenames MUST still be redacted fail-closed
	smuggled := []struct {
		name      string
		input     string
		mustStrip string
	}{
		{
			name:      "mixed_case_opaque_token_in_filename",
			input:     "file docs/2026-12-03-X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0.md",
			mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
		},
		{
			name:      "lowercase_long_alnum_secret_in_filename",
			input:     "file docs/2026-12-03-x9kl2pqmr5ty8wza3vb7cd1ef4gh6jn0.md",
			mustStrip: "x9kl2pqmr5ty8wza3vb7cd1ef4gh6jn0",
		},
		{
			name:      "split_multi_segment_hex_secret_in_filename",
			input:     "file docs/foo-bar-a9k2-m5p8-q3w7-z4x9-b1c6-d8e2.md",
			mustStrip: "a9k2-m5p8-q3w7-z4x9-b1c6-d8e2",
		},
		{
			name:      "deterministic_openai_key_in_filename",
			input:     "file docs/2026-12-03-sk-proj-1234567890abcdef1234567890abcdef.md",
			mustStrip: "sk-proj-1234567890abcdef1234567890abcdef",
		},
		{
			name:      "secret_in_parent_directory_before_benign_kebab_file",
			input:     "file X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0/2026-12-03-clean-doc-title.md",
			mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
		},
		{
			name:      "multi_segment_sub20_secret_split_across_path_dirs",
			input:     "leaked A9kL2pQmR5tY8wZa3v/B7cD1eF4gH6jN0xM2q/2026-12-03-clean-doc.md",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
	}
	for _, tc := range smuggled {
		t.Run(tc.name, func(t *testing.T) {
			got, sErr := SanitizeMemory(tc.input)
			if sErr != nil {
				// Rejecting fail-closed is also acceptable.
				return
			}
			if strings.Contains(got.SanitizedText, tc.mustStrip) || got.RedactedCount == 0 {
				t.Errorf("kebab filename exemption leaked secret %q: %q", tc.mustStrip, got.SanitizedText)
			}
		})
	}

	// Standalone multi-segment <20-char path secret MUST fail closed in Step 2 as well
	if _, sErr := SanitizeMemory("A9kL2pQmR5tY8wZa3v/B7cD1eF4gH6jN0xM2q/a.go"); !errors.Is(sErr, ErrSecretRejected) {
		t.Fatalf("expected standalone multi-segment path secret to fail closed in Step 2, got: %v", sErr)
	}
}

func FuzzSanitizeMemory_KebabFilenameNeverLeaksKnownSecrets(f *testing.F) {
	f.Add("2026-12-03-coppermind-lens-convergence-rfc.md")
	f.Add("docs/foo-bar-a9k2-m5p8-q3w7.md")
	f.Add("docs/2026-12-03-X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0.md")
	f.Fuzz(func(t *testing.T, prefix string) {
		if strings.ContainsAny(prefix, "\x00\r\n") || len(prefix) > 128 {
			return
		}
		// Never panic on arbitrary filename-like input
		_, _ = SanitizeMemory(prefix)
		// Any embedded deterministic credential must NEVER survive sanitization
		secret := "sk-proj-1234567890abcdef1234567890abcdef"
		res, err := SanitizeMemory("note " + prefix + "-" + secret + ".md")
		if err == nil && strings.Contains(res.SanitizedText, secret) {
			t.Fatalf("leaked OpenAI key through filename prefix %q: %q", prefix, res.SanitizedText)
		}
	})
}

func TestSanitizeMemory_TypedErrorsAndRedactionLabel(t *testing.T) {
	privPayloads := []string{
		"-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA0\n" + "-----END " + "RSA PRIVATE KEY-----",
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjE=\n" + "-----END " + "OPENSSH PRIVATE KEY-----",
		"-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\n" + "lQO+BF2X1234567890\n" + "-----END " + "PGP PRIVATE KEY BLOCK-----",
	}
	for _, p := range privPayloads {
		_, err := SanitizeMemory(p)
		if !errors.Is(err, ErrSecretRejected) {
			t.Fatalf("expected ErrSecretRejected for private key, got: %v", err)
		}
		if !errors.Is(err, ErrPrivateKeyDetected) {
			t.Fatalf("expected ErrPrivateKeyDetected for private key, got: %v", err)
		}
		if got := RedactionLabel(err); got != "[REDACTED_PRIVATE_KEY]" {
			t.Fatalf("expected [REDACTED_PRIVATE_KEY], got %q", got)
		}
	}

	rawSecret := "dGhpcy1pcy1hLWhpZ2gtZW50" + "cm9weS1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
	_, err := SanitizeMemory(rawSecret)
	if !errors.Is(err, ErrSecretRejected) {
		t.Fatalf("expected ErrSecretRejected for raw high-entropy token, got: %v", err)
	}
	if errors.Is(err, ErrPrivateKeyDetected) {
		t.Fatalf("did not expect ErrPrivateKeyDetected for raw high-entropy token, got: %v", err)
	}
	if got := RedactionLabel(err); got != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Fatalf("expected [REDACTED_HIGH_ENTROPY_SECRET], got %q", got)
	}

	if got := RedactionLabel(errors.New("other error")); got != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Fatalf("expected fail-closed [REDACTED_HIGH_ENTROPY_SECRET] for untyped error, got %q", got)
	}
	if got := RedactionLabel(nil); got != "[REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Fatalf("expected fail-closed [REDACTED_HIGH_ENTROPY_SECRET] for nil error, got %q", got)
	}
}

func TestSanitizeMemory_Unit01BenignFileSymbolRefsAndDocsURLs(t *testing.T) {
	benign := []string{
		// Extended file extensions + symbol / line-range / #L suffixes
		"src/components/SecurityBanner.tsx:renderAlert:42-67",
		"src/auth/session.ts:validateToken#L18-L44",
		"src/ui/Modal.jsx:DialogFooter:12",
		"scripts/build.mjs:bundleAssets:100-140",
		"Cargo.toml:12-18",
		"ios/App.xcodeproj/project.pbxproj:1234-1250",
		"android/build.gradle:45-60",
		"android/app/build.gradle.kts:42",
		"android/AndroidManifest.xml:10-25",
		"ios/Info.plist:15",
		"proto/service.proto:ValidateRequest:55",
		"infra/network.tf:18-44",
		"infra/variables.hcl:9",
		"web/styles.css:101-120",
		"web/index.html:14",
		"src/main.zig:init:33-50",
		"pkg/lenses/batch.go:(*DefaultHostEvaluator).PrepareBatchWithOptions:105-120",
		"pkg/security/sanitizer.go:(*Sanitizer).checkToken#L142-L160",
		"docs/plans/accepted/2026-12-26-coppermind-signal-hygiene-and-shift-left-rfc.md#L140-L166",
		"docs/use-cases/03c-zero-api-key-host-evaluated-lenses.md#L10-L25",
		"src/task-scheduler-service.ts:runOnce:88",
		"pkg/disk-cache-manager.go:Flush:19-31",
		"src/components/UserProfileSettingsPanel.tsx:renderHeader:42",
		// Credential-free https:// documentation & advisory URLs
		"https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
		"https://nvd.nist.gov/vuln/detail/CVE-2026-12345",
		"https://cwe.mitre.org/data/definitions/79.html",
		"https://developer.apple.com/documentation/security/certificate-key-and-trust-services",
		"https://pkg.go.dev/golang.org/x/crypto/hkdf",
		"https://datatracker.ietf.org/doc/html/rfc9449",
		"https://github.com/bonjoski/coppermind/blob/main/pkg/security/sanitizer.go#L10-L20",
		"https://github.com/bonjoski/coppermind/security/advisories/GHSA-1234-5678-abcd",
		"https://docs.example.com/OWASP_API_Security_Top_10#section-overview",
	}

	for _, ref := range benign {
		t.Run("standalone/"+ref, func(t *testing.T) {
			res, err := SanitizeMemory(ref)
			if err != nil {
				t.Fatalf("falsely rejected benign reference %q: %v", ref, err)
			}
			if res.SanitizedText != ref || res.RedactedCount != 0 {
				t.Fatalf("falsely mutated benign reference %q -> %q (redacted=%d)", ref, res.SanitizedText, res.RedactedCount)
			}
		})
		embeddedInput := "EntryPoint: (" + ref + ") see docs"
		res, err := SanitizeMemory(embeddedInput)
		if err != nil {
			t.Fatalf("falsely rejected embedded benign reference %q: %v", ref, err)
		}
		if !strings.Contains(res.SanitizedText, ref) || res.RedactedCount != 0 {
			t.Fatalf("falsely redacted embedded benign reference %q -> %q", ref, res.SanitizedText)
		}
	}

	// Markdown-linked benign docs URL
	md := "Reference: [OWASP](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)"
	res, err := SanitizeMemory(md)
	if err != nil || res.SanitizedText != md || res.RedactedCount != 0 {
		t.Fatalf("falsely redacted markdown docs link: err=%v out=%q", err, res.SanitizedText)
	}
}

func TestSanitizeMemory_Unit01BlocksPathPrefixedAndURLSmuggledSecrets(t *testing.T) {
	// Secrets that must NEVER survive either standalone (Step 2) or embedded in prose (Step 3/4).
	cases := []struct {
		name       string
		payload    string
		mustStrip  string
		standalone bool
	}{
		{name: "path_AKIA", payload: "pkg/foo.go:" + "AKIA" + "IOSFODNN7EXAMPLE", mustStrip: "AKIA" + "IOSFODNN7EXAMPLE", standalone: true},
		{name: "path_ASIA", payload: "pkg/foo.go:" + "ASIA" + "1234567890ABCDEF", mustStrip: "ASIA" + "1234567890ABCDEF", standalone: true},
		{name: "path_ghp", payload: "pkg/foo.go:" + "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", mustStrip: "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", standalone: true},
		{name: "path_github_pat", payload: "pkg/foo.go:" + "github_pat_" + "11ABCDEFGH0123456789_xyz", mustStrip: "github_pat_" + "11ABCDEFGH0123456789_xyz", standalone: true},
		{name: "path_glpat", payload: "pkg/foo.go:" + "glpat-" + "1234567890abcdefghij", mustStrip: "glpat-" + "1234567890abcdefghij", standalone: true},
		{name: "path_glpat_low_entropy", payload: "pkg/foo.go:" + "glpat-" + "aaaaaaaaaaaaaaaaaaaa", mustStrip: "glpat-" + "aaaaaaaaaaaaaaaaaaaa", standalone: true},
		{name: "path_sk_proj", payload: "pkg/foo.go:" + "sk-" + "proj-1234567890abcdef1234567890abcdef", mustStrip: "sk-" + "proj-1234567890abcdef1234567890abcdef", standalone: true},
		{name: "path_sk_ant", payload: "pkg/foo.go:" + "sk-" + "ant-api03-abcdef1234567890abcdef123456", mustStrip: "sk-" + "ant-api03-abcdef1234567890abcdef123456", standalone: true},
		{name: "path_xoxb", payload: "pkg/foo.go:" + "xoxb" + "-1234567890-abcdef123456", mustStrip: "xoxb" + "-1234567890-abcdef123456", standalone: true},
		{name: "path_AIza", payload: "pkg/foo.go:" + "AIza" + "SyFakeTestKey1234567890123456789012", mustStrip: "AIza" + "SyFakeTestKey1234567890123456789012", standalone: true},
		{name: "path_eyJ_jwt", payload: "pkg/foo.go:" + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", mustStrip: "eyJ" + "hbGciOiJIUzI1NiJ9", standalone: true},
		{name: "path_embedded_AKIA_no_boundary", payload: "pkg/foo.go:bar" + "AKIA" + "IOSFODNN7EXAMPLE", mustStrip: "AKIA" + "IOSFODNN7EXAMPLE", standalone: true},
		{name: "path_opaque_20char_tail", payload: "pkg/foo.go:X9kL2pQmR5tY8wZa3vB7", mustStrip: "X9kL2pQmR5tY8wZa3vB7", standalone: true},
		{name: "path_opaque_hex_20char_tail", payload: "pkg/foo.go:a1b2c3d4e5f60718293a", mustStrip: "a1b2c3d4e5f60718293a", standalone: true},
		{name: "path_hex_filename", payload: "pkg/a1b2c3d4e5f60718293a.tsx", mustStrip: "a1b2c3d4e5f60718293a", standalone: true},
		{name: "path_fragment_opaque", payload: "pkg/foo.go#X9kL2pQmR5tY8wZa3vB7cD1e", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1e", standalone: true},
		{name: "url_userinfo", payload: "https://user:SuperSecretPass123@example.com/docs", mustStrip: "SuperSecretPass123", standalone: true},
		{name: "url_query_token_ghp", payload: "https://github.com/org/repo?token=" + "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", mustStrip: "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", standalone: true},
		{name: "url_query_key_opaque", payload: "https://docs.example.com/a?api_key=X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", standalone: true},
		{name: "url_query_sig_opaque", payload: "https://docs.example.com/a?X-Amz-Signature=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", standalone: true},
		{name: "url_query_secret_opaque", payload: "https://docs.example.com/a?client_secret=X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", standalone: true},
		{name: "url_query_auth_opaque", payload: "https://docs.example.com/a?auth=X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", standalone: true},
		{name: "url_path_hex_24", payload: "https://docs.example.com/a/a1b2c3d4e5f6a7b8c9d0e1f2", mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2", standalone: true},
		{name: "url_path_b64_24", payload: "https://docs.example.com/a/X9kL2pQmR5tY8wZa3vB7cD1e", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1e", standalone: true},
		{name: "url_path_split_hex", payload: "https://docs.example.com/a1b2c3d4e5f6/0718293a4b5c", mustStrip: "a1b2c3d4e5f6", standalone: true},
		{name: "url_path_b64url_mixed", payload: "https://docs.example.com/X9kL2pQmR5tY_wZa3vB7cD1e", mustStrip: "X9kL2pQmR5tY_wZa3vB7cD1e", standalone: true},
		{name: "url_query_split_secret", payload: "https://docs.example.com/doc?p1=A9kL2pQmR5tY8wZa3v&p2=B7cD1eF4gH6jN0xM2q", mustStrip: "A9kL2pQmR5tY8wZa3v", standalone: true},
		{name: "url_fragment_secret", payload: "https://docs.example.com/doc#X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", standalone: true},
		{name: "url_host_secret", payload: "https://X9kL2pQmR5tY8wZa3vB7cD1e.example.com/docs", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1e", standalone: true},
		{name: "url_ip_literal", payload: "https://10.0.0.1/X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", standalone: true},
		{name: "url_percent_encoded_ghp", payload: "https://docs.example.com/%67hp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", mustStrip: "%67hp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", standalone: true},
		{name: "url_non443_port", payload: "https://docs.example.com:8443/X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0", standalone: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.standalone {
				got, err := SanitizeMemory(tc.payload)
				if err == nil && strings.Contains(got.SanitizedText, tc.mustStrip) {
					t.Errorf("standalone secret leaked (%s): %q", tc.name, got.SanitizedText)
				}
			}
			embedded := "EntryPoint: " + tc.payload + " in handler"
			got, err := SanitizeMemory(embedded)
			if err == nil && strings.Contains(got.SanitizedText, tc.mustStrip) {
				t.Errorf("embedded secret leaked (%s): %q", tc.name, got.SanitizedText)
			}
		})
	}

	// Verify direct helper rejection for short/borderline cases (e.g., query param keys, %2f, 20-char tails, IP URLs)
	mustRejectBenign := []string{
		"pkg/foo.go:AKIA123456789012",
		"pkg/foo.go:X9kL2pQmR5tY8wZa3vB7",
		"pkg/foo.go:a1b2c3d4e5f60718293a",
		"pkg/foo.go?token=short",
		"user@host/pkg/foo.go",
		"https://docs.example.com/a?token=short",
		"https://docs.example.com/a?api_key=short",
		"https://docs.example.com/a?sig=short",
		"https://docs.example.com/a?secret=short",
		"https://docs.example.com/a?auth=short",
		"https://docs.example.com/a%2Fb",
		"https://docs.example.com/a%252Fb",
		"https://10.0.0.1/docs",
		"https://docs.example.com/a/b;token=short",
		"https://docs.example.com/token=short",
		"https://docs.example.com/doc#token=short",
		"https://docs.example.com:8443/docs",
		"https://docs.example.com/a/b?q=a+b+c+d+e+f+g+h+i+j+k+l+m",
		"https://github.com/org/repo/commit/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
	}
	for _, s := range mustRejectBenign {
		if isBenignStructuredToken(s) || isBenignCodeLocationOrIdentifier(s) {
			t.Errorf("allowlist erroneously accepted unsafe token %q", s)
		}
	}
}

func FuzzSanitizeMemory_Unit01NeverLeaksSmuggledSecrets(f *testing.F) {
	f.Add("pkg/foo.go:", "tsx")
	f.Add("https://docs.example.com/guide?ref=", "md")
	f.Add("https://github.com/org/repo/blob/main/", "go")
	f.Fuzz(func(t *testing.T, prefix, ext string) {
		if strings.ContainsAny(prefix+ext, "\x00\r\n") || len(prefix) > 96 || len(ext) > 12 {
			return
		}
		_, _ = SanitizeMemory(prefix + "file." + ext)
		secrets := []string{
			"AKIA" + "IOSFODNN7EXAMPLE",
			"ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
			"glpat-" + "1234567890abcdefghij",
			"sk-" + "proj-1234567890abcdef1234567890abcdef",
			"xoxb" + "-1234567890-abcdef123456",
			"AIza" + "SyFakeTestKey1234567890123456789012",
		}
		for _, sec := range secrets {
			payload := prefix + sec
			if isBenignStructuredToken(payload) || isBenignCodeLocationOrIdentifier(payload) {
				t.Fatalf("allowlist bypassed for secret %q with prefix %q", sec, prefix)
			}
		}
	})
}

func TestSanitizeMemory_Unit01Round2AuditRegressions(t *testing.T) {
	// 1. Literal "[REDACTED_" spoofing MUST NOT bypass URL/query/Step 4 redaction
	spoofCases := []struct {
		name      string
		input     string
		mustStrip string
	}{
		{
			name:      "path_redacted_spoof_AKIA",
			input:     "https://docs.example.com/[REDACTED_" + "AKIA" + "IOSFODNN7EXAMPLE",
			mustStrip: "AKIA" + "IOSFODNN7EXAMPLE",
		},
		{
			name:      "path_redacted_spoof_opaque",
			input:     "https://docs.example.com/[REDACTED_X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
			mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
		},
		{
			name:      "query_redacted_spoof_ghp",
			input:     "note https://docs.example.com/?token=[REDACTED_" + "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
			mustStrip: "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		},
		{
			name:      "query_redacted_spoof_prefix_bracket",
			input:     "note https://docs.example.com/?api_key=[REDACTED_]X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
			mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
		},
		// 2. Co-located non-URL secret sharing whitespace token with unsafe URL
		{
			name:      "markdown_link_text_secret_beside_unsafe_url",
			input:     "ref [X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0](https://docs.example.com/a1b2c3d4e5f6/0718293a4b5c)",
			mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
		},
		{
			name:      "call_arg_secret_beside_unsafe_url",
			input:     `call("https://docs.example.com/a1b2c3d4e5f6/0718293a4b5c","X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0")`,
			mustStrip: "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
		},
		// 3. Digit-free mixed-case base64url <=21-char segments
		{
			name:      "url_path_split_b64url_19_19",
			input:     "https://docs.example.com/AbCdEfGhIjKl-MnOpQr/StUvWxYzAbCd_EfGhIj",
			mustStrip: "AbCdEfGhIjKl-MnOpQr",
		},
		{
			name:      "url_query_split_b64url_19_19",
			input:     "https://docs.example.com/doc?p1=AbCdEfGhIjKl-MnOpQr&p2=StUvWxYzAbCd_EfGhIj",
			mustStrip: "AbCdEfGhIjKl-MnOpQr",
		},
		{
			name:      "path_split_b64url_19_19",
			input:     "pkg/AbCdEfGhIjKl-MnOpQr/StUvWxYzAbCd_EfGhIj.go",
			mustStrip: "AbCdEfGhIjKl-MnOpQr",
		},
		{
			name:      "path_b64url_21char_tail",
			input:     "pkg/foo.go:AbCdEfGhIjKlMnOpQr_sT",
			mustStrip: "AbCdEfGhIjKlMnOpQr_sT",
		},
		// 4. Prefixed url=, uppercase HTTPS://, and #fragment secrets
		{
			name:      "prefixed_url_eq_split_query",
			input:     "config url=https://docs.example.com/doc?p1=A9kL2pQmR5tY8wZa3v&p2=B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		{
			name:      "uppercase_HTTPS_split_query",
			input:     "link HTTPS://docs.example.com/doc?p1=A9kL2pQmR5tY8wZa3v&p2=B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		{
			name:      "fragment_token_hex",
			input:     "redirect https://docs.example.com/doc#token=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
		},
		{
			name:      "fragment_split_secret",
			input:     "redirect https://docs.example.com/doc#p1=A9kL2pQmR5tY8wZa3v&p2=B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		// 5. Unlisted / doubled extensions on hex/base64 secrets
		{
			name:      "hex_with_bak_ext",
			input:     "pkg/foo.go:a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.bak",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
		},
		{
			name:      "hex_with_double_go_ext",
			input:     "https://docs.example.com/a1b2c3d4e5f6a7b8c9d0e1f2.go.go",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2",
		},
		{
			name:      "hex_with_patch_ext",
			input:     "https://github.com/org/repo/commit/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d67890abcd.patch",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d67890abcd",
		},
		{
			name:      "b64_with_pem_ext",
			input:     "https://docs.example.com/AAAA+BBBB+CCCC+DDDD+EEEE.pem",
			mustStrip: "AAAA+BBBB+CCCC+DDDD+EEEE",
		},
		// 6. Query key parity (session, percent-encoded api%5Fkey)
		{
			name:      "query_session_16char",
			input:     "cb https://example.com/oauth?session=a1b2c3d4e5f6a7b8",
			mustStrip: "a1b2c3d4e5f6a7b8",
		},
		{
			name:      "query_percent_encoded_api_key",
			input:     "cb https://example.com/api?api%5Fkey=12345678abcd",
			mustStrip: "12345678abcd",
		},
		// 7. Empty-username URL userinfo, colon-less userinfo, split subdomain hex
		{
			name:      "empty_username_userinfo",
			input:     "url https://:ShortPass1@example.com/docs",
			mustStrip: "ShortPass1",
		},
		{
			name:      "colonless_userinfo_token",
			input:     "url https://tok12345secret@example.com/docs",
			mustStrip: "tok12345secret",
		},
		{
			name:      "split_subdomain_hex",
			input:     "https://a1b2c3d4e5f6.0718293a4b5c.example.com/docs",
			mustStrip: "a1b2c3d4e5f6",
		},
	}

	for _, tc := range spoofCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := SanitizeMemory(tc.input)
			if err == nil && strings.Contains(res.SanitizedText, tc.mustStrip) {
				t.Errorf("round-2 regression leaked %q in %q (from %q)", tc.mustStrip, res.SanitizedText, tc.input)
			}
		})
	}

	// Under Option A, query-string URLs are excluded from isBenignDocsURL while benign local PoCs remain intact.
	queryDocs := "https://docs.example.com/search?keyword=security&author=johndoe123&design=minimalist"
	if isBenignStructuredToken(queryDocs) {
		t.Fatalf("Option A allowlist must reject query-string URL %q", queryDocs)
	}
	localPoC := "POST http://127.0.0.1:9090/admin/reset?force=true"
	resPoC, err := SanitizeMemory(localPoC)
	if err != nil || resPoC.SanitizedText != localPoC || resPoC.RedactedCount != 0 {
		t.Fatalf("unexpected mutation on benign local PoC URL: err=%v out=%q count=%d", err, resPoC.SanitizedText, resPoC.RedactedCount)
	}

	// Verify prefix-matching longer URLs are not truncated and duplicate URLs are counted accurately
	dup := "a https://docs.example.com/a1b2c3d4e5f6/0718293a4b5c b https://docs.example.com/a1b2c3d4e5f6/0718293a4b5c"
	resDup, err := SanitizeMemory(dup)
	if err != nil {
		t.Fatalf("unexpected err on duplicate URLs: %v", err)
	}
	if resDup.SanitizedText != "a [REDACTED_HIGH_ENTROPY_SECRET] b [REDACTED_HIGH_ENTROPY_SECRET]" || resDup.RedactedCount != 2 {
		t.Errorf("unexpected duplicate URL result: %q (count=%d)", resDup.SanitizedText, resDup.RedactedCount)
	}
	pref := "https://docs.example.com/a?x=a1b2c3d4e5f60718293a4b5c https://docs.example.com/a?x=a1b2c3d4e5f60718293a4b5c&ok=1"
	resPref, err := SanitizeMemory(pref)
	if err != nil {
		t.Fatalf("unexpected err on prefix-matching URLs: %v", err)
	}
	if resPref.SanitizedText != "[REDACTED_HIGH_ENTROPY_SECRET] [REDACTED_HIGH_ENTROPY_SECRET]" {
		t.Errorf("prefix-matching URL was truncated instead of cleanly redacted: %q", resPref.SanitizedText)
	}

	// Verify direct helper blocks split subdomain hex and digit-free b64url path/tail
	for _, unsafe := range []string{
		"https://a1b2c3d4e5f6.0718293a4b5c.example.com/docs",
		"pkg/foo.go:AbCdEfGhIjKlMnOpQr_sT",
		"pkg/AbCdEfGhIjKl-MnOpQr/StUvWxYzAbCd_EfGhIj.go",
		"pkg/foo.go:a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.bak",
	} {
		if isBenignStructuredToken(unsafe) || isBenignCodeLocationOrIdentifier(unsafe) {
			t.Errorf("allowlist accepted unsafe round-2 token %q", unsafe)
		}
	}
}

func TestSanitizeMemory_Unit01Round3AuditRegressions(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		mustStrip string
	}{
		// 1. Percent-encoded URL fragment bypasses
		{
			name:      "fragment_percent_encoded_api_key",
			input:     "redirect https://docs.example.com/doc#api%5Fkey=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
		},
		{
			name:      "fragment_percent_encoded_sibling_and_token",
			input:     "redirect https://docs.example.com/doc#note=%20&token=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
		},
		// 2. Digit-free mixed-case base64url (2-3 char case runs) & pure-alpha query pairs
		{
			name:      "query_split_pure_alpha_mixed_case",
			input:     "https://docs.example.com/doc?p1=AbCdEfGhIjKlMnOpQr&p2=StUvWxYzAbCdEfGhIj",
			mustStrip: "AbCdEfGhIjKlMnOpQr",
		},
		{
			name:      "url_path_b64url_2_3_char_runs",
			input:     "https://docs.example.com/ABcdefGHijklMNopqr-st/UVwxyzABcdefGHijkl_mn",
			mustStrip: "ABcdefGHijklMNopqr-st",
		},
		{
			name:      "path_b64url_2_3_char_runs",
			input:     "pkg/ABcdefGHijklMNopqr-st/UVwxyzABcdefGHijkl_mn.go",
			mustStrip: "ABcdefGHijklMNopqr-st",
		},
		// 3. Semicolon matrix and query delimiters
		{
			name:      "url_matrix_semicolon_token_hex",
			input:     "ref https://docs.example.com/api;token=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
		},
		{
			name:      "url_semicolon_split_query_secret",
			input:     "ref https://docs.example.com/api?p1=A9kL2pQmR5tY8wZa3v;p2=B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		// 4. Residual hostname, encoded colon-less userinfo, and empty-username redis://
		{
			name:      "split_subdomain_low_entropy_hex",
			input:     "see https://112233445566.778899aabbcc.aa.aa/a",
			mustStrip: "112233445566",
		},
		{
			name:      "percent_encoded_colonless_userinfo",
			input:     "see https://tok%2D12345@aa.bb",
			mustStrip: "tok%2D12345",
		},
		{
			name:      "empty_username_redis_uri",
			input:     "conn redis" + "://:ShortPass1@127.0.0.1:6379",
			mustStrip: "ShortPass1",
		},
		// 5. Bracketed query keys & canonical unseparated session/secret names
		{
			name:      "bracketed_auth_token_key",
			input:     "cb https://example.com/api?auth[token]=a1b2c3d4e5f6a7b8",
			mustStrip: "a1b2c3d4e5f6a7b8",
		},
		{
			name:      "jsessionid_hex",
			input:     "cb https://example.com/api?jsessionid=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
		},
		// 6. Non-alnum and long extension suffixes
		{
			name:      "hex_with_bak_tilde",
			input:     "https://docs.example.com/0123456789abcdef0123456789abcdef.bak~",
			mustStrip: "0123456789abcdef0123456789abcdef",
		},
		{
			name:      "hex_with_trailing_dot",
			input:     "pkg/foo.go:a1b2c3d4e5f6a7b8c9d0e1f2.bak.",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2",
		},
		{
			name:      "hex_with_long_ext",
			input:     "https://docs.example.com/a1b2c3d4e5f6a7b8c9d0e1f2.aaaaaaaaa",
			mustStrip: "a1b2c3d4e5f6a7b8c9d0e1f2",
		},
		// 7. Step 4 prefix-matching secret truncation
		{
			name:      "step4_prefix_matching_longer_secret",
			input:     "a=X9kL2pQmR5tY8wZa3vB7cD1e b=X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0",
			mustStrip: "F4gH6jN0",
		},
		// 8. Fuzz-discovered bare query key credential smuggling
		{
			name:      "fuzz_bare_query_key_AKIA",
			input:     "https://0.AA?" + "AKIA" + "IOSFODNN7EXAMPLE",
			mustStrip: "AKIA" + "IOSFODNN7EXAMPLE",
		},
		// 9. Option A Round-3 Audit Regressions
		{
			name:      "percent_encoded_AKIA_in_path",
			input:     "ref https://docs.example.com/%41%4B%49%41%49%4F%53%46%4F%44%4E%4E%37%45%58%41%4D%50%4C%45",
			mustStrip: "%41%4B%49%41",
		},
		{
			name:      "percent_encoded_AKIA_in_query",
			input:     "ref https://docs.example.com/api?x=%41%4B%49%41%49%4F%53%46%4F%44%4E%4E%37%45%58%41%4D%50%4C%45",
			mustStrip: "%41%4B%49%41",
		},
		{
			name:      "percent_encoded_full_ghp",
			input:     "ref https://docs.example.com/%67%68%70%5F%41%42%43%44%45%46%47%48%49%4A%4B%4C%4D%4E%4F%50%51%52%53%54%55%56%57%58%59%5A%30%31%32%33%34%35%36%37%38%39",
			mustStrip: "%67%68%70%5F",
		},
		{
			name:      "spa_hash_router_oauth_token",
			input:     "redirect https://app.example.com/#/oauth/callback?token=112233445566778899aa",
			mustStrip: "112233445566778899aa",
		},
		{
			name:      "spa_hashbang_token",
			input:     "redirect https://app.example.com/#!token=a1b2c3d4e5f6a7b8",
			mustStrip: "a1b2c3d4e5f6a7b8",
		},
		{
			name:      "split_across_matrix_segments",
			input:     "ref https://docs.example.com/a;p1=A9kL2pQmR5tY8wZa3v/b;p2=B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		{
			name:      "split_across_query_and_fragment",
			input:     "ref https://docs.example.com/doc?p1=A9kL2pQmR5tY8wZa3v#p2=B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		{
			name:      "split_across_bare_query_keys",
			input:     "ref https://docs.example.com/doc?A9kL2pQmR5tY8wZa3v&B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		{
			name:      "split_across_comma_query",
			input:     "ref https://docs.example.com/doc?p1=A9kL2pQmR5tY8wZa3v,B7cD1eF4gH6jN0xM2q",
			mustStrip: "A9kL2pQmR5tY8wZa3v",
		},
		{
			name:      "split_pure_hex_halves_query",
			input:     "ref https://docs.example.com/doc?p1=112233445566&p2=778899aabbcc",
			mustStrip: "112233445566",
		},
		{
			name:      "split_pure_hex_halves_path",
			input:     "ref https://a.aa/112233445566/778899aabbcc",
			mustStrip: "112233445566",
		},
		{
			name:      "uppercase_redis_empty_user",
			input:     "conn REDIS" + "://:Pass1@a.b",
			mustStrip: "Pass1",
		},
		{
			name:      "uppercase_postgres_empty_user",
			input:     "conn POSTGRES" + "://:Pass1@a.b:5432",
			mustStrip: "Pass1",
		},
		{
			name:      "postgres_with_query_token",
			input:     "conn postgres" + "://u:" + "pass@host:5432/db?token=a1b2c3d4e5f6a7b8",
			mustStrip: "a1b2c3d4e5f6a7b8",
		},
		// 10. Option A Round-2 Regressions (nested ?token=, basic auth usernames, subdomain alpha/split)
		{
			name:      "nested_query_oauth_token",
			input:     "redirect https://app.example.com/doc?next=/oauth?token=aabbccddeeff1122",
			mustStrip: "aabbccddeeff1122",
		},
		{
			name:      "nested_fragment_query_token",
			input:     "redirect https://app.example.com/doc#a=1?token=112233445566778899aa",
			mustStrip: "112233445566778899aa",
		},
		{
			name:      "redis_basic_auth_hex_username",
			input:     "conn redis" + "://112233445566778899aabbcc:" + "pass@127.0.0.1:6379",
			mustStrip: "112233445566778899aabbcc",
		},
		{
			name:      "https_basic_auth_hex_username",
			input:     "curl https" + "://112233445566778899aabbcc:" + "pass@api.example.com/v1",
			mustStrip: "112233445566778899aabbcc",
		},
		{
			name:      "redis_basic_auth_base64_username",
			input:     "conn redis" + "://AAAA+BBBB+CCCC+DDDD:" + "pass@127.0.0.1:6379",
			mustStrip: "AAAA+BBBB+CCCC+DDDD",
		},
		{
			name:      "subdomain_digit_free_opaque_alpha",
			input:     "see https://AbCdEfGhIjKlMnOpQrStUvWxYz.example.com/docs",
			mustStrip: "AbCdEfGhIjKlMnOpQrStUvWxYz",
		},
		{
			name:      "subdomain_split_digit_free_alpha",
			input:     "see https://AbCdEfGhIjKlMnOpQr.StUvWxYzAbCdEfGhIj.example.com/docs",
			mustStrip: "AbCdEfGhIjKlMnOpQr",
		},
		{
			name:      "split_hex_across_subdomain_and_path",
			input:     "see https://a1b2c3d4e5f6.example.com/0718293a4b5c",
			mustStrip: "a1b2c3d4e5f6",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := SanitizeMemory(tc.input)
			if err == nil && strings.Contains(res.SanitizedText, tc.mustStrip) {
				t.Errorf("round-3 regression leaked %q in %q (from %q)", tc.mustStrip, res.SanitizedText, tc.input)
			}
		})
	}

	// Zero-width/Plane-14-only input must return stripped empty string (not raw input).
	zwOnly, err := SanitizeMemory("\u200b\U000E0041\ufeff")
	if err != nil || zwOnly.SanitizedText != "" {
		t.Errorf("expected zero-width-only input stripped to empty, got err=%v text=%q", err, zwOnly.SanitizedText)
	}
}

func TestShannonEntropy_ParityAndNoRegression(t *testing.T) {
	if got := ShannonEntropy(""); got != 0 {
		t.Fatalf("empty ShannonEntropy=%f, want 0", got)
	}
	if got := ShannonEntropy("aaaaaaaaaaaa"); got != 0 {
		t.Fatalf("uniform ShannonEntropy=%f, want 0", got)
	}
	padded := strings.Repeat("A", 32) + "X9kL2pQmR5tY8wZa3vB7cD1eF4gH6jN0" + strings.Repeat("B", 32)
	if !hasHighEntropySegment(padded, 24, 4.2) {
		t.Fatalf("expected hasHighEntropySegment to detect padded high-entropy token")
	}
	if !hasHighEntropyWindowOnly(padded, 16, 3.95) {
		t.Fatalf("expected hasHighEntropyWindowOnly to detect mixed-entropy window")
	}
}
