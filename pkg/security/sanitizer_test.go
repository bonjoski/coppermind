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
	rawSecret := "dGhpcy1pcy1hLWhpZ2gtZW50cm9weS1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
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
