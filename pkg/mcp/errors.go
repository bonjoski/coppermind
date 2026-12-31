package mcp

import (
	"errors"
	"fmt"
	"strings"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/digest"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/security"
)

// classifyCoppermindError maps Coppermind quarantine, validation, and policy denials to
// UB-MCP-v1 FixForwardError payloads (exit_code: 10) and general I/O errors to exit_code: 1.
func classifyCoppermindError(toolName string, err error) *ToolCallResult {
	errMsg := SanitizeSingleLine(err.Error())

	switch {
	case errors.Is(err, security.ErrSecretRejected):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_SECRET_QUARANTINE",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        "Paused memory write: raw credential or private key blocked by secret quarantine.",
			RemediationCmd: "locksmith checkout --secret <name>",
			Why:            "Coppermind never persists raw credentials or private keys in memory vaults; use Locksmith opaque leases instead.",
			References:     []string{"https://github.com/bonjoski/coppermind/blob/main/docs/use-cases/05-episodic-scratchpad-integrity.md"},
		})

	case errors.Is(err, security.ErrPromptInjectionRejected):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_FIREWALL_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        "Paused memory write: untrusted input triggered the memory firewall.",
			RemediationCmd: "coppermind recall --category quarantined_observations",
			Why:            "Untrusted content containing prompt-injection or delimiter-smuggling directives is blocked to preserve memory integrity.",
			References:     []string{"https://github.com/bonjoski/coppermind/blob/main/docs/use-cases/05-episodic-scratchpad-integrity.md"},
		})

	case errors.Is(err, brain.ErrInvalidAuthorSignature), errors.Is(err, brain.ErrScratchpadIntegrityFail):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        "Paused operation: memory validation failed cryptographic integrity verification.",
			RemediationCmd: "coppermind doctor",
			Why:            "Signed memories must verify against their Ed25519 author public key before entering the vault.",
		})

	case errors.Is(err, ErrReceiptPolicyDeny):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_RECEIPT_POLICY_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        "Paused receipt emission: FABRIAL_RECEIPT_DIR failed symlink and containment verification.",
			RemediationCmd: "fabrial doctor --fix",
			Why:            "BLPR-v1 receipts must be written atomically inside a real, non-symlinked directory owned by the local user.",
		})

	case errors.Is(err, lenses.ErrEvalTokenInvalid),
		errors.Is(err, lenses.ErrEvalTokenExpired),
		errors.Is(err, lenses.ErrEvalTokenReplayed),
		errors.Is(err, lenses.ErrEvalTokenSessionMismatch):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_EVAL_TOKEN_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_lens_prepare",
			Why:            "Host-evaluated lens submissions require a fresh, unexpired, single-use HMAC-SHA256 eval_token bound to the active session.",
		})

	case errors.Is(err, digest.ErrDigestTokenInvalid),
		errors.Is(err, digest.ErrDigestTokenExpired),
		errors.Is(err, digest.ErrDigestTokenReplayed),
		errors.Is(err, digest.ErrDigestTokenSessionMismatch):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_DIGEST_TOKEN_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_digest_prepare",
			Why:            "Host-evaluated digest submissions require a fresh, unexpired, single-use HMAC-SHA512 eval_token bound to deterministic findings.",
		})

	case errors.Is(err, digest.ErrInvalidDigestJSON), errors.Is(err, digest.ErrInvalidWindowDays):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_DIGEST_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_digest_prepare",
			Why:            "Digest requests require valid window bounds (1..365 days) and strict JSON matching DigestOutputSchema.",
		})

	case errors.Is(err, lenses.ErrTestProofRequired):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_TEST_PROOF_REQUIRED",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind_lens_prepare",
			Why:            "Repository .coppermind.yaml enables require_test_proof: true; resolving CRITICAL/HIGH findings requires a verified substantive test hunk (regression_tests) or an explicit >=16-char waiver (regression_waivers).",
		})

	case errors.Is(err, lenses.ErrInvalidFindingsJSON):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_LENS_INVALID_JSON",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: findings_json must be valid JSON matching {\"findings\": [...]}.", SanitizeSingleLine(toolName)),
			RemediationCmd: "coppermind_lens_prepare",
			Why:            "Coppermind only ingests deterministically parsed and PoC-gated JSON findings from host-evaluated lenses.",
		})

	case errors.Is(err, lenses.ErrUnknownLens), errors.Is(err, lenses.ErrInvalidBatchArgs):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind status",
			Why:            "Specify a configured lens, preset ('gate2'|'ideation'), or non-overlapping lenses array (2..6 configured lenses, incompatible with from_inbox).",
		})

	case errors.Is(err, lenses.ErrDistillMinOccurrences),
		errors.Is(err, lenses.ErrDistillInvalidCapsuleName),
		errors.Is(err, capsule.ErrMentorTierEscalation),
		errors.Is(err, capsule.ErrMentorValidation):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind mentor distill --dry-run",
			Why:            "Distilled mentor cards require >=2 distinct resolved CRIT/HIGH occurrences, local-distilled-<slug> capsule naming, and strict TIER_2_MENTOR_CAPSULE authority lock.",
		})

	case errors.Is(err, capsule.ErrMentorFirewallBlocked):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_FIREWALL_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind mentor distill --dry-run",
			Why:            "Distilled mentor cards must pass OWASP LLM01 prompt-injection and invisible/bidi rune screening fail closed.",
		})

	case errors.Is(err, capsule.ErrMentorSecretDetected):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_SECRET_QUARANTINE",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind mentor distill --dry-run",
			Why:            "Distilled mentor cards must never retain raw credentials or secrets.",
		})

	case errors.Is(err, ErrProjectStoreOpenerNotConfigured):
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_STORE_OPENER_MISSING",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      false,
			Summary:        fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg),
			RemediationCmd: "coppermind status",
			Why:            "Switching to a non-default project vault requires an explicit ProjectStoreOpener wired by the host process.",
		})

	case isValidationPolicyError(errMsg):
		summary := fmt.Sprintf("Paused %s: %s", SanitizeSingleLine(toolName), errMsg)
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_VALIDATION_DENY",
			ExitCode:       ExitCodePolicyDeny,
			Retryable:      true,
			Summary:        summary,
			RemediationCmd: "coppermind status",
			Why:            "Tool arguments must pass schema, trigger, and policy validation before execution.",
		})

	default:
		summary := fmt.Sprintf("Failed %s: %s", SanitizeSingleLine(toolName), errMsg)
		return NewUBMCPv1ErrorResult(FixForwardError{
			Code:           "COPPERMIND_RUNTIME_ERROR",
			ExitCode:       ExitCodeRuntimeErr,
			Retryable:      true,
			Summary:        summary,
			RemediationCmd: "coppermind doctor",
			Why:            "Coppermind encountered a local runtime error while handling this request.",
		})
	}
}

func isValidationPolicyError(msg string) bool {
	lower := strings.ToLower(msg)
	for _, needle := range []string{
		"invalid arguments",
		"cannot be empty",
		"is required",
		"unknown action",
		"unknown scratchpad action",
		"unknown trigger",
		"unsupported trigger",
		"invalid trigger",
		"policy",
		"quarantine",
		"validation",
		"forbidden",
		"denied",
		"supersession",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
