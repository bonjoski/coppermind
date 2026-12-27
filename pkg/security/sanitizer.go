package security

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var (
	// ErrSecretRejected is returned when a payload is determined to be a raw credential or private key.
	ErrSecretRejected = errors.New("security policy violation: storing raw credentials or private keys in Coppermind memory is strictly forbidden")
	// ErrPrivateKeyDetected identifies private key block rejections while remaining wrapped with ErrSecretRejected.
	ErrPrivateKeyDetected = errors.New("private key block detected")
)

// RedactionLabel returns a truthful, typed placeholder for a sanitization error.
func RedactionLabel(err error) string {
	if errors.Is(err, ErrPrivateKeyDetected) {
		return "[REDACTED_PRIVATE_KEY]"
	}
	return "[REDACTED_HIGH_ENTROPY_SECRET]"
}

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
		Name:        "GitLab Personal Access Token",
		Regex:       regexp.MustCompile(`\bglpat-[a-zA-Z0-9_\-]{20,}\b`),
		IsCritical:  false,
		Replacement: "[REDACTED_GITLAB_TOKEN]",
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
		Regex:       regexp.MustCompile(`(?i)\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s]*:)([^@\s]+)(@[^\s"']+\b)`),
		IsCritical:  false,
		Replacement: "${1}[REDACTED_PASSWORD]${3}",
	},
	{
		Name:        "HTTP(S) URL Userinfo Password",
		Regex:       regexp.MustCompile(`(?i)\b(https?:\/\/[^:/\s@]*:)([^@\s]+)(@[^\s"'<>]+)`),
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
	return checkPrivateKeyBlockNormalized(cleaned)
}

func checkPrivateKeyBlockNormalized(cleaned string) error {
	upper := strings.ToUpper(cleaned)
	if strings.Contains(upper, "-----BEGIN") && strings.Contains(upper, "PRIVATE KEY") {
		return fmt.Errorf("%w: %w", ErrSecretRejected, ErrPrivateKeyDetected)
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
		return &SanitizationResult{SanitizedText: cleanedInput}, nil
	}

	result := &SanitizationResult{
		SanitizedText: cleanedInput,
	}

	// 1. Check for standalone private key blocks (all variants including PGP/OpenSSH) (ADV-03)
	if err := checkPrivateKeyBlockNormalized(cleanedInput); err != nil {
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

	// 3b. Fail-closed URL pass (Option A): exempts only strict credential-free docs URLs and
	// benign non-sensitive URLs; rejects/redacts any URL containing %, ;, [, ], unredacted @,
	// credential prefixes, sensitive query/fragment keys, opaque blobs, or URL-wide split secrets.
	result.SanitizedText = redactUnsafeURLs(result.SanitizedText, &result.RedactedCount, &result.DetectedTypes)

	// 4. Code-aware sliding-window entropy scanning to defeat padding dilution attacks (ADV-02)
	// while avoiding false-positive clobbering of legitimate code expressions, enum constants,
	// import paths, and noreply git emails inside real source diffs.
	// Replaces each whitespace word in-place (longest-first within a word) to avoid stale-snapshot
	// prefix truncation or duplicate double-counting.
	result.SanitizedText = reNonSpaceToken.ReplaceAllStringFunc(result.SanitizedText, func(word string) string {
		if reExactRedactedToken.MatchString(strings.Trim(word, "\"',;:=(){}<>`")) {
			return word
		}
		trimmedWord := strings.Trim(word, "\"',;:=()[]{}<>`")
		if isBenignStructuredToken(word) || isBenignCodeLocationOrIdentifier(trimmedWord) {
			return word
		}
		var toRedact []string
		seenCand := make(map[string]bool)
		for _, sub := range splitCodeTokens(word) {
			candidate := strings.Trim(sub, `"',;:=()[]{}<>!@#$%^&*?~`+"`")
			if candidate == "" || seenCand[candidate] || reExactRedactedTokenInner.MatchString(candidate) {
				continue
			}
			if isBenignStructuredToken(candidate) || isBenignCodeLocationOrIdentifier(candidate) {
				continue
			}
			if hasCredentialPrefix(candidate) || (len(candidate) >= 24 && hasHighEntropySegment(candidate, 24, 4.3) && hasSecretCharMix(candidate)) {
				seenCand[candidate] = true
				toRedact = append(toRedact, candidate)
			}
		}
		if len(toRedact) == 0 {
			return word
		}
		sort.Slice(toRedact, func(i, j int) bool { return len(toRedact[i]) > len(toRedact[j]) })
		out := word
		for _, cand := range toRedact {
			if strings.Contains(out, cand) {
				out = strings.ReplaceAll(out, cand, "[REDACTED_HIGH_ENTROPY_SECRET]")
				result.RedactedCount++
				result.DetectedTypes = append(result.DetectedTypes, "High-Entropy Secret")
			}
		}
		return out
	})

	return result, nil
}

const (
	benignFileExtensions = `(?:go|py|rs|kts|kt|swift|tsx|ts|jsx|mjs|js|sh|toml|pbxproj|gradle|xml|plist|proto|tf|hcl|css|html|zig|yaml|yml|json|sql|md|rb|c|h)`
	benignFileSuffix     = `(?::(?:[A-Za-z0-9_.*()-]+(?::L?\d+(?:-L?\d+)?)?|L?\d+(?:-L?\d+)?))?(?:#L\d+(?:-L?\d+)?)?`
)

var (
	rePureAlphaIdent          = regexp.MustCompile(`^[A-Za-z_]+$`)
	rePureHex                 = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	rePureBase64              = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
	reGitHubNoreply           = regexp.MustCompile(`(?i)^[0-9]+\+[a-z0-9-]+@users\.noreply\.github\.com$`)
	reCodeImportPath          = regexp.MustCompile(`^(?:https?://)?(?:github\.com|gitlab\.com|golang\.org|gopkg\.in|modernc\.org|google\.golang\.org)/[A-Za-z0-9._/\-]+$`)
	reFileSymbolRef           = regexp.MustCompile(`^[A-Za-z0-9_./-]+\.` + benignFileExtensions + benignFileSuffix + `$`)
	reKebabFilename           = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)+\.` + benignFileExtensions + `$`)
	reTrailingExt             = regexp.MustCompile(`(?:\.[A-Za-z0-9_~-]{1,16})+[.]*$`)
	reURLToken                = regexp.MustCompile(`(?i)(?:https?|postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^\s"'<>(){}` + "`" + `]+`)
	reBenignURLFragment       = regexp.MustCompile(`^(?:L\d+(?:-L?\d+)?|[a-z0-9]+(?:-[a-z0-9]+)*)$`)
	reNonSpaceToken           = regexp.MustCompile(`\S+`)
	reExactRedactedToken      = regexp.MustCompile(`^\[REDACTED_(?:PRIVATE_KEY|AWS_KEY|ANTHROPIC_KEY|OPENAI_KEY|GOOGLE_KEY|GITHUB_TOKEN|GITHUB_PAT|GITLAB_TOKEN|SLACK_TOKEN|JWT|PASSWORD|BEARER_TOKEN|CREDENTIAL|HIGH_ENTROPY_SECRET|SECURITY_POLICY_VIOLATION)\]$`)
	reExactRedactedTokenInner = regexp.MustCompile(`^REDACTED_(?:PRIVATE_KEY|AWS_KEY|ANTHROPIC_KEY|OPENAI_KEY|GOOGLE_KEY|GITHUB_TOKEN|GITHUB_PAT|GITLAB_TOKEN|SLACK_TOKEN|JWT|PASSWORD|BEARER_TOKEN|CREDENTIAL|HIGH_ENTROPY_SECRET|SECURITY_POLICY_VIOLATION)$`)
	reCredentialPrefix        = regexp.MustCompile(`(?:(?:AKIA|ASIA)[0-9A-Z]{12,}|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{8,}|glpat-[A-Za-z0-9_\-]{8,}|xox[baprs]-[A-Za-z0-9_\-]{8,}|AIza[0-9A-Za-z_\-]{16,}|eyJ[A-Za-z0-9_\-]{10,})|(?:^|[^A-Za-z0-9])sk-(?:(?:ant|proj|svcacct|admin)-[A-Za-z0-9_\-]{4,}|[A-Za-z0-9_\-]{12,})`)

	sensitiveQueryKeyExact = map[string]struct{}{
		"token": {}, "key": {}, "apikey": {}, "sig": {}, "signature": {},
		"secret": {}, "auth": {}, "authorization": {}, "password": {},
		"passwd": {}, "pwd": {}, "pass": {}, "cred": {}, "credential": {}, "credentials": {},
		"cookie": {}, "cookies": {}, "session": {}, "sessionid": {}, "sess": {},
		"sid": {}, "jsessionid": {}, "phpsessid": {}, "sessiontoken": {},
		"apisecret": {}, "privatekey": {}, "csrftoken": {}, "xsrftoken": {},
		"jwt": {}, "bearer": {}, "nonce": {}, "oauth": {},
	}
	sensitiveQueryKeyCompound = map[string]struct{}{
		"apikey": {}, "accesskey": {}, "secretkey": {}, "apisecret": {}, "privatekey": {},
		"accesstoken": {}, "authtoken": {}, "idtoken": {}, "refreshtoken": {},
		"sessiontoken": {}, "csrftoken": {}, "xsrftoken": {}, "clientsecret": {},
		"sessionid": {}, "jsessionid": {}, "phpsessid": {},
		"xamzsignature": {}, "xamzcredential": {}, "xamzsecuritytoken": {},
	}
)

func isBenignStructuredToken(word string) bool {
	trimmed := strings.Trim(word, "\"',;:=()[]{}<>`")
	if reGitHubNoreply.MatchString(trimmed) {
		return true
	}
	if reCodeImportPath.MatchString(trimmed) && !strings.Contains(trimmed, "@") && !strings.Contains(trimmed, "?") {
		return hasSafePathSegments(strings.Split(trimmed, "/"), 24, true, false)
	}
	if strings.HasPrefix(trimmed, "https://") {
		return isBenignDocsURL(trimmed)
	}
	return false
}

// isBenignDocsURL implements a strict default-deny allowlist for credential-free ASCII https://
// documentation/advisory links: zero query strings, zero percent-encoding, zero userinfo, zero
// matrix ';', zero brackets, and only simple section/#L line-range fragments.
func isBenignDocsURL(s string) bool {
	if !strings.HasPrefix(s, "https://") || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7E {
			return false
		}
	}
	if strings.ContainsAny(s, "?@%;\\[]=&,!") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.RawQuery != "" {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	if !isValidDocsHostname(u.Hostname()) {
		return false
	}
	if hasUnsafeURLComponents(s) {
		return false
	}
	if u.Fragment != "" {
		if len(u.Fragment) > 64 || !reBenignURLFragment.MatchString(u.Fragment) {
			return false
		}
		if hasCredentialPrefix(u.Fragment) || isOpaqueHexOrBase64Segment(u.Fragment, 24) {
			return false
		}
	}
	return true
}

// redactUnsafeURLs fails closed on any non-allowlisted URL containing encoding/delimiter tricks
// (%, ;, [, ]), unredacted userinfo (@), credential prefixes, sensitive query/fragment keys,
// opaque blobs, or URL-wide split secrets across path/query/fragment/bare-key components.
func redactUnsafeURLs(text string, redactedCount *int, detectedTypes *[]string) string {
	if !strings.Contains(text, "://") {
		return text
	}
	return reURLToken.ReplaceAllStringFunc(text, func(cand string) string {
		rawCand := strings.TrimRight(cand, ";.,")
		trailing := cand[len(rawCand):]
		if isBenignStructuredToken(rawCand) {
			return cand
		}
		scrubbed := rawCand
		if schemeIdx := strings.Index(rawCand, "://"); schemeIdx >= 0 {
			afterScheme := rawCand[schemeIdx+3:]
			authEnd := len(afterScheme)
			if i := strings.IndexAny(afterScheme, "/?#"); i >= 0 {
				authEnd = i
			}
			rawAuth := afterScheme[:authEnd]
			if strings.Contains(rawAuth, ":[REDACTED_PASSWORD]@") {
				scrubbedAuth := strings.Replace(rawAuth, ":[REDACTED_PASSWORD]@", ":", 1)
				scrubbed = rawCand[:schemeIdx+3] + scrubbedAuth + afterScheme[authEnd:]
			}
		}
		if strings.ContainsAny(scrubbed, "%;[]") || strings.Contains(scrubbed, "@") || hasCredentialPrefix(rawCand) || hasUnsafeURLComponents(rawCand) {
			*redactedCount++
			*detectedTypes = append(*detectedTypes, "High-Entropy Secret")
			return "[REDACTED_HIGH_ENTROPY_SECRET]" + trailing
		}
		return cand
	})
}

func hasUnsafeURLComponents(rawCand string) bool {
	schemeIdx := strings.Index(rawCand, "://")
	if schemeIdx < 0 {
		return false
	}
	afterScheme := rawCand[schemeIdx+3:]
	beforeFrag, rawFrag, hasFrag := strings.Cut(afterScheme, "#")
	beforeQuery, rawQuery, hasQuery := strings.Cut(beforeFrag, "?")
	rawAuth, rawPath, hasPath := strings.Cut(beforeQuery, "/")

	var suspiciousTail strings.Builder
	rawHostPort := rawAuth
	if atIdx := strings.LastIndexByte(rawAuth, '@'); atIdx >= 0 {
		userPart, _, _ := strings.Cut(rawAuth[:atIdx], ":")
		if isUnsafeURLPiece(userPart, &suspiciousTail) || (len(userPart) >= 16 && strings.ContainsAny(userPart, "+=") && rePureBase64.MatchString(userPart)) {
			return true
		}
		rawHostPort = rawAuth[atIdx+1:]
	}
	rawHost := rawHostPort
	if h, _, splitErr := net.SplitHostPort(rawHostPort); splitErr == nil {
		rawHost = h
	} else {
		rawHost = strings.Trim(rawHostPort, "[]")
	}
	if rawHost != "" && !checkSafeDocsHostnameSecrets(rawHost, &suspiciousTail) {
		return true
	}

	if hasPath && rawPath != "" {
		if !checkSafePathSegments(strings.Split(rawPath, "/"), 24, true, true, &suspiciousTail) {
			return true
		}
	}
	if hasQuery && rawQuery != "" && hasUnsafeURLKVList(rawQuery, &suspiciousTail) {
		return true
	}
	if hasFrag && rawFrag != "" && hasUnsafeURLKVList(rawFrag, &suspiciousTail) {
		return true
	}
	return isSuspiciousConcatTail(suspiciousTail.String())
}

func hasUnsafeURLKVList(raw string, suspiciousTail *strings.Builder) bool {
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' || r == ',' || r == '?' }) {
		if pair == "" {
			continue
		}
		key, val, hasEq := strings.Cut(pair, "=")
		if hasEq && len(val) >= 8 && isSensitiveQueryKey(key) {
			return true
		}
		if isUnsafeURLPiece(key, suspiciousTail) {
			return true
		}
		if hasEq && isUnsafeURLPiece(val, suspiciousTail) {
			return true
		}
	}
	return false
}

func isUnsafeURLPiece(piece string, suspiciousTail *strings.Builder) bool {
	if piece == "" {
		return false
	}
	if hasCredentialPrefix(piece) || (!isBenignSlugSegment(piece) && isOpaqueHexOrBase64Segment(piece, 24)) {
		return true
	}
	if len(piece) >= 20 && hasHighEntropySegment(piece, 20, 4.2) && hasSecretCharMix(piece) {
		return true
	}
	if len(piece) >= 12 && (rePureHex.MatchString(piece) || isHighEntropyAlphaOrURLToken(piece) || hasSecretCharMix(piece)) {
		suspiciousTail.WriteString(piece)
	}
	return false
}

func checkSafeDocsHostnameSecrets(host string, suspiciousTail *strings.Builder) bool {
	labels := strings.Split(host, ".")
	for i, lbl := range labels {
		if i == len(labels)-1 && len(labels) > 1 {
			continue
		}
		if hasCredentialPrefix(lbl) || isOpaqueHexOrBase64Segment(lbl, 24) || (len(lbl) >= 20 && isHighEntropyAlphaOrURLToken(lbl)) {
			return false
		}
		if len(lbl) >= 20 && hasHighEntropySegment(lbl, 20, 4.2) && hasSecretCharMix(lbl) {
			return false
		}
		if len(lbl) >= 12 && (rePureHex.MatchString(lbl) || isHighEntropyAlphaOrURLToken(lbl) || hasSecretCharMix(lbl)) {
			suspiciousTail.WriteString(lbl)
		}
	}
	return true
}

func hasUnsafeDocsHostnameSecrets(host string) bool {
	var suspiciousTail strings.Builder
	if !checkSafeDocsHostnameSecrets(host, &suspiciousTail) {
		return true
	}
	return isSuspiciousConcatTail(suspiciousTail.String())
}

func isValidDocsHostname(host string) bool {
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(host, ".")
	for i, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for _, r := range lbl {
			isLDH := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
			if !isLDH {
				return false
			}
		}
		if i == len(labels)-1 && (len(lbl) < 2 || !isAllASCIIAlpha(lbl)) {
			return false
		}
	}
	return !hasUnsafeDocsHostnameSecrets(host)
}

// isSensitiveQueryKey checks exact segment tokens (splitting on '-', '_', '.', '[', ']', ':')
// and normalized compound names (decoding percent-encoded keys like api%5Fkey) so session/nonce/
// cookie/oauth/cred/jwt/bearer/bracketed keys are caught while author/keyword/design are preserved.
func isSensitiveQueryKey(rawKey string) bool {
	candidates := []string{strings.ToLower(rawKey)}
	if unesc, err := url.QueryUnescape(rawKey); err == nil && unesc != rawKey {
		candidates = append(candidates, strings.ToLower(unesc))
	}
	for _, k := range candidates {
		parts := strings.FieldsFunc(k, func(r rune) bool {
			return r == '-' || r == '_' || r == '.' || r == '[' || r == ']' || r == ':' || r == '/' || r == '?' || r == '!'
		})
		var joined strings.Builder
		for _, p := range parts {
			if _, ok := sensitiveQueryKeyExact[p]; ok {
				return true
			}
			joined.WriteString(p)
		}
		if _, ok := sensitiveQueryKeyCompound[joined.String()]; ok {
			return true
		}
	}
	return false
}

func hasCredentialPrefix(s string) bool {
	return reCredentialPrefix.MatchString(s)
}

func isOpaqueHexOrBase64Segment(seg string, minLen int) bool {
	if len(seg) < minLen || isAllDigits(seg) {
		return false
	}
	if rePureHex.MatchString(seg) {
		return true
	}
	if strings.ContainsAny(seg, "+=") && rePureBase64.MatchString(seg) {
		return true
	}
	return hasHighEntropySegment(seg, minLen, 4.2) && hasSecretCharMix(seg)
}

func isSuspiciousConcatTail(tail string) bool {
	if len(tail) < 24 {
		return false
	}
	return rePureHex.MatchString(tail) || hasHighEntropySegment(tail, 24, 4.2)
}

func hasSafePathSegments(segs []string, minOpaqueLen int, allowKebab, allowSlug bool) bool {
	var suspiciousTail strings.Builder
	if !checkSafePathSegments(segs, minOpaqueLen, allowKebab, allowSlug, &suspiciousTail) {
		return false
	}
	return !isSuspiciousConcatTail(suspiciousTail.String())
}

func checkSafePathSegments(segs []string, minOpaqueLen int, allowKebab, allowSlug bool, suspiciousTail *strings.Builder) bool {
	for _, seg := range segs {
		if seg == "" || reExactRedactedToken.MatchString(seg) {
			continue
		}
		isPureHex12 := len(seg) >= 12 && rePureHex.MatchString(seg)
		if rePureAlphaIdent.MatchString(seg) && !isHighEntropyAlphaOrURLToken(seg) && !isPureHex12 {
			continue
		}
		if hasCredentialPrefix(seg) {
			return false
		}
		if allowKebab && isBenignKebabFilenameSegment(seg) {
			continue
		}
		if allowSlug && isBenignSlugSegment(seg) {
			continue
		}
		base := reTrailingExt.ReplaceAllString(seg, "")
		if isOpaqueHexOrBase64Segment(base, minOpaqueLen) || isOpaqueHexOrBase64Segment(seg, minOpaqueLen) {
			return false
		}
		if firstDot := strings.IndexByte(seg, '.'); firstDot >= minOpaqueLen && isOpaqueHexOrBase64Segment(seg[:firstDot], minOpaqueLen) {
			return false
		}
		if len(seg) >= 12 && (rePureHex.MatchString(seg) || hasSecretCharMix(seg) || isHighEntropyAlphaOrURLToken(seg)) {
			suspiciousTail.WriteString(seg)
		}
	}
	return true
}

// isHighEntropyAlphaOrURLToken identifies digit-free mixed-case opaque tokens (including 2-3 char
// case runs like "ABcdefGHijklMNopqr-st") via a 16-char Shannon window threshold (3.95 bits) that
// spares natural camelCase/PascalCase identifiers (e.g. "TestHostEval_Rejects...": 3.875 bits).
func isHighEntropyAlphaOrURLToken(s string) bool {
	if len(s) < 16 {
		return false
	}
	var hasUpper, hasLower bool
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			hasUpper = true
		} else if r >= 'a' && r <= 'z' {
			hasLower = true
		}
	}
	return hasUpper && hasLower && hasHighEntropyWindowOnly(s, 16, 3.95)
}

// hasHighEntropyWindowOnly checks strictly winLen-sized sliding windows (skipping the whole-string
// entropy check that naturally inflates on long readable identifiers like "(*Type).LongMethodName").
func hasHighEntropyWindowOnly(s string, winLen int, threshold float64) bool {
	runes := []rune(s)
	if len(runes) < winLen {
		return shannonEntropyRunes(runes) >= threshold
	}
	for start := 0; start+winLen <= len(runes); start++ {
		if shannonEntropyRunes(runes[start:start+winLen]) >= threshold {
			return true
		}
	}
	return false
}

// isBenignCodeLocationOrIdentifier returns true for pure alphabetic/underscore code identifiers
// or file:symbol/file:line/#Lline code references (such as "pkg/lenses/gitdiff.go:ReadLocalSiblingFiles"
// or date-prefixed kebab-case doc/source filenames) that contain no credential prefixes or opaque secret segments.
func isBenignCodeLocationOrIdentifier(s string) bool {
	if rePureAlphaIdent.MatchString(s) || reGitHubNoreply.MatchString(s) {
		return true
	}
	if reFileSymbolRef.MatchString(s) {
		if strings.ContainsAny(s, "?@") || hasCredentialPrefix(s) {
			return false
		}
		segs := strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == ':' || r == '#' })
		return hasSafePathSegments(segs, 20, true, false)
	}
	return false
}

// isBenignSlugSegment allows human-readable hyphen/underscore URL path or fragment slugs
// (e.g. "A01_2021-Broken_Access_Control", "www-project-top-ten") while rejecting random
// mixed-case base64url strings and multi-part hex/alphanumeric tokens.
func isBenignSlugSegment(seg string) bool {
	if !strings.ContainsAny(seg, "-_") || strings.ContainsAny(seg, "+/=?@") || hasCredentialPrefix(seg) {
		return false
	}
	parts := strings.FieldsFunc(seg, func(r rune) bool { return r == '-' || r == '_' })
	if len(parts) < 2 {
		return false
	}
	idx := 0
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
		if isSimpleWord(p) {
			alphaWords++
			continue
		}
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

func isSimpleWord(s string) bool {
	if s == "" {
		return false
	}
	if isAllLowerAlpha(s) {
		return true
	}
	if len(s) <= 5 && isAllUpperAlpha(s) {
		return true
	}
	return s[0] >= 'A' && s[0] <= 'Z' && isAllLowerAlpha(s[1:])
}

func isAllUpperAlpha(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

func isAllASCIIAlpha(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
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
	if hasURLSym && hasUpper && hasLower && (hasHighEntropySegment(s, 24, 4.4) || hasHighEntropyWindowOnly(s, 16, 3.95)) {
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
