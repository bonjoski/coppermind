package security

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var (
	// ErrSecretRejected is returned when a payload is determined to be a raw credential or private key.
	ErrSecretRejected = errors.New("security policy violation: storing raw credentials or private keys in Coppermind memory is strictly forbidden")
)

// SecretPattern defines a curated signature for credentials.
type SecretPattern struct {
	Name        string
	Regex       *regexp.Regexp
	IsCritical  bool
	Replacement string
}

var builtinPatterns = []SecretPattern{
	{
		Name:        "Private Key Block",
		Regex:       regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY(?: BLOCK)?-----[\s\S]+?-----END (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY(?: BLOCK)?-----`),
		IsCritical:  true,
		Replacement: "[REDACTED_PRIVATE_KEY]",
	},
	{
		Name:        "AWS Access Key ID",
		Regex:       regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_AWS_KEY]",
	},
	{
		Name:        "Anthropic API Key",
		Regex:       regexp.MustCompile(`\bsk-ant-[a-zA-Z0-9_\-]{20,}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_ANTHROPIC_KEY]",
	},
	{
		Name:        "OpenAI API Key",
		Regex:       regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9_\-]{20,}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_OPENAI_KEY]",
	},
	{
		Name:        "Google API Key",
		Regex:       regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_GOOGLE_KEY]",
	},
	{
		Name:        "GitHub Personal/App Token",
		Regex:       regexp.MustCompile(`\bgh[pousr]_[a-zA-Z0-9]{36,255}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_GITHUB_TOKEN]",
	},
	{
		Name:        "GitHub Fine-Grained Token",
		Regex:       regexp.MustCompile(`\bgithub_pat_[a-zA-Z0-9_]{22,255}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_GITHUB_PAT]",
	},
	{
		Name:        "Slack Token",
		Regex:       regexp.MustCompile(`\bxox[baprs]-[0-9a-zA-Z\-]{10,128}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_SLACK_TOKEN]",
	},
	{
		Name:        "JSON Web Token",
		Regex:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_JWT]",
	},
	{
		Name:        "Database Connection Password",
		Regex:       regexp.MustCompile(`\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s]+:)([^@\s]+)(@[^\s"']+\b)`),
		IsCritical:  false,
		Replacement: "${1}[REDACTED_PASSWORD]${3}",
	},
	{
		Name:        "Bearer Authorization Token",
		Regex:       regexp.MustCompile(`(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]{16,}=*`),
		IsCritical:  false,
		Replacement: "${1}[REDACTED_BEARER_TOKEN]",
	},
	{
		Name:        "Generic Quoted Secret Assignment",
		Regex:       regexp.MustCompile(`(?i)\b((?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\s*[:=]\s*["'])([^"'\r\n]{8,})(["'])`),
		IsCritical:  false,
		Replacement: "${1}[REDACTED_CREDENTIAL]${3}",
	},
}

// SanitizationResult holds the output of secret redaction.
type SanitizationResult struct {
	SanitizedText  string
	RedactedCount  int
	DetectedTypes  []string
	RejectedReason string
}

// CheckPrivateKeyBlock rejects any private key block (case-insensitive, NFKC- and
// zero-width/Plane-14-tag-normalized) regardless of total payload length.
func CheckPrivateKeyBlock(input string) error {
	cleaned := stripZeroWidthRunes(norm.NFKC.String(input))
	upper := strings.ToUpper(cleaned)
	if strings.Contains(upper, "-----BEGIN") && strings.Contains(upper, "PRIVATE KEY") {
		return fmt.Errorf("%w: private key block detected", ErrSecretRejected)
	}
	return nil
}

// SanitizeMemory evaluates input text for secrets, stripping or rejecting credentials.
func SanitizeMemory(input string) (*SanitizationResult, error) {
	// Step 0: De-obfuscate zero-width runes and decompose Unicode (NFKC) FIRST.
	// This defeats zero-width rune smuggling (ADV-01).
	cleanedInput := stripZeroWidthRunes(norm.NFKC.String(input))

	trimmed := strings.TrimSpace(cleanedInput)
	if len(trimmed) == 0 {
		return &SanitizationResult{SanitizedText: input}, nil
	}

	result := &SanitizationResult{
		SanitizedText: cleanedInput,
	}

	// 1. Check for standalone private key blocks (all variants including PGP/OpenSSH) (ADV-03)
	if err := CheckPrivateKeyBlock(cleanedInput); err != nil {
		return nil, err
	}

	// 2. Check for standalone high-entropy token (exempting benign code symbols/file:symbol refs)
	tokens := strings.Fields(trimmed)
	if len(tokens) == 1 && len(trimmed) >= 24 &&
		!isBenignStructuredToken(trimmed) &&
		!isBenignCodeLocationOrIdentifier(trimmed) &&
		hasHighEntropySegment(trimmed, 24, 4.2) &&
		hasSecretCharMix(trimmed) {
		return nil, fmt.Errorf("%w: raw high-entropy secret detected", ErrSecretRejected)
	}

	// 3. Regex redaction of known credential signatures
	for _, p := range builtinPatterns {
		if p.Regex.MatchString(result.SanitizedText) {
			matches := p.Regex.FindAllString(result.SanitizedText, -1)
			result.RedactedCount += len(matches)
			result.DetectedTypes = append(result.DetectedTypes, p.Name)
			result.SanitizedText = p.Regex.ReplaceAllString(result.SanitizedText, p.Replacement)
		}
	}

	// 4. Code-aware sliding-window entropy scanning to defeat padding dilution attacks (ADV-02)
	// while avoiding false-positive clobbering of legitimate code expressions, enum constants,
	// import paths, and noreply git emails inside real source diffs.
	words := strings.Fields(result.SanitizedText)
	for _, word := range words {
		if isBenignStructuredToken(word) {
			continue
		}
		for _, sub := range splitCodeTokens(word) {
			candidate := strings.Trim(sub, `"',;:=()[]{}<>!@#$%^&*?~`+"`")
			if len(candidate) < 24 || strings.Contains(candidate, "[REDACTED_") {
				continue
			}
			if isBenignCodeLocationOrIdentifier(candidate) {
				continue
			}
			if hasHighEntropySegment(candidate, 24, 4.3) && hasSecretCharMix(candidate) {
				result.SanitizedText = strings.ReplaceAll(result.SanitizedText, candidate, "[REDACTED_HIGH_ENTROPY_SECRET]")
				result.RedactedCount++
				result.DetectedTypes = append(result.DetectedTypes, "High-Entropy Secret")
			}
		}
	}

	return result, nil
}

var (
	rePureAlphaIdent = regexp.MustCompile(`^[A-Za-z_]+$`)
	reGitHubNoreply  = regexp.MustCompile(`(?i)^[0-9]+\+[a-z0-9-]+@users\.noreply\.github\.com$`)
	reCodeImportPath = regexp.MustCompile(`^(?:https?://)?(?:github\.com|gitlab\.com|golang\.org|gopkg\.in|modernc\.org|google\.golang\.org)/[A-Za-z0-9._/\-]+$`)
	reFileSymbolRef  = regexp.MustCompile(`^[A-Za-z0-9_./-]+\.(?:go|py|rs|kt|swift|ts|js|sh|yaml|yml|json|sql|md|rb|c|h)(?::[A-Za-z0-9_.*()-]+)?$`)
	reKebabFilename  = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)+\.(?:go|py|rs|kt|swift|ts|js|sh|yaml|yml|json|sql|md|rb|c|h)$`)
)

func isBenignStructuredToken(word string) bool {
	trimmed := strings.Trim(word, `"',;:=()[]{}<>`)
	if reGitHubNoreply.MatchString(trimmed) {
		return true
	}
	if reCodeImportPath.MatchString(trimmed) && !strings.Contains(trimmed, "@") && !strings.Contains(trimmed, "?") {
		// Reject import-path exemption if any path segment (or the slash-stripped tail)
		// looks like an embedded opaque secret (defeats multi-segment <20-char splits).
		segs := strings.Split(trimmed, "/")
		var suspiciousTail strings.Builder
		for _, seg := range segs {
			if len(seg) >= 12 && !rePureAlphaIdent.MatchString(seg) && hasSecretCharMix(seg) {
				if len(seg) >= 20 && hasHighEntropySegment(seg, 20, 4.2) {
					return false
				}
				suspiciousTail.WriteString(seg)
			}
		}
		if tail := suspiciousTail.String(); len(tail) >= 24 && hasHighEntropySegment(tail, 24, 4.2) {
			return false
		}
		return true
	}
	return false
}

// isBenignCodeLocationOrIdentifier returns true for pure alphabetic/underscore code identifiers
// or file:symbol/file:line code references (such as "pkg/lenses/gitdiff.go:ReadLocalSiblingFiles"
// or date-prefixed kebab-case doc/source filenames) that contain no opaque high-entropy secret segments.
func isBenignCodeLocationOrIdentifier(s string) bool {
	if rePureAlphaIdent.MatchString(s) || reGitHubNoreply.MatchString(s) {
		return true
	}
	if reFileSymbolRef.MatchString(s) {
		var suspiciousTail strings.Builder
		for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == ':' }) {
			if rePureAlphaIdent.MatchString(seg) || isBenignKebabFilenameSegment(seg) {
				continue
			}
			if len(seg) >= 12 && hasSecretCharMix(seg) {
				if len(seg) >= 20 && hasHighEntropySegment(seg, 20, 4.2) {
					return false
				}
				suspiciousTail.WriteString(seg)
			}
		}
		if tail := suspiciousTail.String(); len(tail) >= 24 && hasHighEntropySegment(tail, 24, 4.2) {
			return false
		}
		return true
	}
	return false
}

// isBenignKebabFilenameSegment allows strictly lowercase hyphenated source/doc filenames
// (e.g. "2026-12-03-coppermind-lens-convergence-batching-and-delta-audit-rfc.md" or
// "03c-zero-api-key-host-evaluated-lenses.md") while rejecting uppercase, embedded opaque tokens,
// or split multi-segment hex/alphanumeric credentials fail-closed.
func isBenignKebabFilenameSegment(seg string) bool {
	if !reKebabFilename.MatchString(seg) {
		return false
	}
	dotIdx := strings.LastIndexByte(seg, '.')
	if dotIdx <= 0 {
		return false
	}
	parts := strings.Split(seg[:dotIdx], "-")
	if len(parts) < 2 {
		return false
	}

	idx := 0
	// Allow a single leading YYYY-MM-DD date prefix.
	if len(parts) >= 4 &&
		len(parts[0]) == 4 && isAllDigits(parts[0]) &&
		len(parts[1]) == 2 && isAllDigits(parts[1]) &&
		len(parts[2]) == 2 && isAllDigits(parts[2]) {
		idx = 3
	}

	alphaWords := 0
	nonAlphaParts := 0
	nonAlphaChars := 0
	for _, p := range parts[idx:] {
		if len(p) == 0 || len(p) > 24 {
			return false
		}
		if isAllLowerAlpha(p) {
			alphaWords++
			continue
		}
		// Non-pure-alpha segments (e.g. "v2", "03c", "sha256", "ed25519") are strictly bounded
		// so split hex/alphanumeric secrets cannot accumulate enough entropy to evade redaction.
		if len(p) > 7 {
			return false
		}
		nonAlphaParts++
		nonAlphaChars += len(p)
		if nonAlphaParts > 3 || nonAlphaChars > 8 {
			return false
		}
	}
	return alphaWords >= 2
}

func isAllLowerAlpha(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

// splitCodeTokens breaks chained code expressions (e.g. ".setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG")
// into individual lexical tokens so multi-symbol source code does not artificially inflate Shannon entropy.
// Dotted chains are split ONLY when every segment is a pure alphabetic/underscore identifier or digits
// so multi-part secrets like "A9kL2pQmR5tY8wZa3v.B7cD1eF4gH6jN0xM2q" are NEVER split below the 24-char floor.
func splitCodeTokens(word string) []string {
	parts := strings.FieldsFunc(word, func(r rune) bool {
		switch r {
		case '(', ')', '[', ']', '{', '}', ',', ';', '<', '>', '"', '\'', '`', '=', '&', '?':
			return true
		default:
			return false
		}
	})
	var out []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		if strings.Contains(p, ".") || strings.Contains(p, "::") {
			norm := strings.ReplaceAll(p, "::", ".")
			segs := strings.Split(norm, ".")
			allPureIdent := true
			for _, seg := range segs {
				if seg == "" {
					continue
				}
				cleanSeg := strings.TrimLeft(seg, "+-!@#$&*")
				if cleanSeg == "" {
					continue
				}
				if !rePureAlphaIdent.MatchString(cleanSeg) && !isAllDigits(cleanSeg) {
					allPureIdent = false
					break
				}
			}
			if allPureIdent {
				for _, seg := range segs {
					if seg != "" {
						out = append(out, seg)
					}
				}
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// hasSecretCharMix verifies that a high-entropy token looks like an opaque credential/key
// (mixing digits, base64 +/=, or base64url -/_ with mixed-case letters at high entropy)
// rather than natural-language prose or pure alphabetic identifiers.
func hasSecretCharMix(s string) bool {
	var hasUpper, hasLower, hasDigit, hasB64Sym, hasURLSym bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == '+' || r == '/' || r == '=':
			hasB64Sym = true
		case r == '-' || r == '_':
			hasURLSym = true
		}
	}
	if hasDigit && (hasUpper || hasLower) {
		return true
	}
	if hasB64Sym && hasUpper && hasLower {
		return true
	}
	if hasURLSym && hasUpper && hasLower && hasHighEntropySegment(s, 24, 4.4) {
		return true
	}
	return false
}

func stripZeroWidthRunes(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200F) || r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F) {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// hasHighEntropySegment slides a window across candidate runes to defeat low-entropy padding.
func hasHighEntropySegment(s string, winLen int, threshold float64) bool {
	runes := []rune(s)
	if len(runes) < winLen {
		return ShannonEntropy(s) >= threshold
	}

	// Overall check
	if ShannonEntropy(s) >= threshold {
		return true
	}

	// Sliding window scan
	for start := 0; start+winLen <= len(runes); start++ {
		window := runes[start : start+winLen]
		if shannonEntropyRunes(window) >= threshold {
			return true
		}
	}
	return false
}

func shannonEntropyRunes(runes []rune) float64 {
	if len(runes) == 0 {
		return 0.0
	}
	freq := make(map[rune]float64)
	for _, r := range runes {
		freq[r]++
	}
	total := float64(len(runes))
	var entropy float64
	for _, count := range freq {
		p := count / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ShannonEntropy calculates the bits of entropy per character.
func ShannonEntropy(s string) float64 {
	return shannonEntropyRunes([]rune(s))
}
