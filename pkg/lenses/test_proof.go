package lenses

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxTestCoverageContextBytes hard-caps the serialized <test_coverage_context> section (<=600 tokens).
	MaxTestCoverageContextBytes = 2400
	// MaxTestCoverageSourceFiles bounds how many modified source files are inspected for paired tests.
	MaxTestCoverageSourceFiles = 24
	// MaxTestFileInspectBytes caps per-file reads while scanning paired tests for pattern markers.
	MaxTestFileInspectBytes = 32 * 1024
	// MaxCachedTestDiffBytes caps the retained test-file-only diff slice cached per eval token.
	MaxCachedTestDiffBytes = 64 * 1024
	// MaxWaiverReasonChars caps stored waiver_reason length after trimming/collapsing whitespace.
	MaxWaiverReasonChars = 300
	// MinWaiverReasonRunes requires substantive justification for non-code/doc/config waivers.
	MinWaiverReasonRunes = 16
	// MinWaiverReasonAlnum requires at least 8 alphanumeric runes inside a waiver reason.
	MinWaiverReasonAlnum = 8
	// MaxTestFuncNameLen bounds ASCII test identifier length.
	MaxTestFuncNameLen = 128

	// TestProofStatusVerified indicates every resolved CRIT/HIGH finding had a verified test hunk.
	TestProofStatusVerified = "verified"
	// TestProofStatusWaived indicates every resolved CRIT/HIGH finding had a valid waiver (or mix of verified+waived).
	TestProofStatusWaived = "waived"
	// TestProofStatusPartial indicates some, but not all, resolved CRIT/HIGH findings had verified/waived proofs.
	TestProofStatusPartial = "partial"
	// TestProofStatusMissing indicates no resolved CRIT/HIGH findings had verified proofs or valid waivers.
	TestProofStatusMissing = "missing"
)

// ErrTestProofRequired indicates opt-in require_test_proof rejected a Round-2 CRIT/HIGH closure
// lacking a verified substantive test hunk or explicit >=16-char waiver reason.
var ErrTestProofRequired = errors.New("regression test proof required for resolved CRITICAL/HIGH finding")

// RegressionTestProof captures the deterministic verification outcome for one resolved finding.
type RegressionTestProof struct {
	ObservationID string `json:"observation_id"`
	TestRef       string `json:"test_ref,omitempty"`
	WaiverReason  string `json:"waiver_reason,omitempty"`
	Status        string `json:"status"` // verified|waived|missing|invalid
	Verified      bool   `json:"verified"`
	Reason        string `json:"reason,omitempty"`
}

// cachedTestDiff stores a bounded test-file-only diff slice for Round-2 proof verification.
type cachedTestDiff struct {
	diff      string
	createdAt time.Time
}

// CanonicalizeRepoRelPath returns a clean POSIX repo-relative path or "" if unsafe, absolute, or traversing.
func CanonicalizeRepoRelPath(raw string) string {
	return canonicalizeTestProofPath(raw)
}

// ExtractEntryPointSourcePath extracts and canonicalizes a repo-relative file path from an
// observation entry_point (e.g., "pkg/auth/verify.go:Verify" -> "pkg/auth/verify.go").
// Bare symbol names without a path separator or file extension return "".
func ExtractEntryPointSourcePath(entryPoint string) string {
	raw := strings.TrimSpace(entryPoint)
	if raw == "" {
		return ""
	}
	if idx := strings.IndexAny(raw, ": ("); idx > 0 {
		raw = raw[:idx]
	}
	clean := canonicalizeTestProofPath(raw)
	if clean == "" {
		return ""
	}
	if !strings.Contains(clean, "/") && path.Ext(clean) == "" {
		return ""
	}
	return clean
}

// PairedTestInspection summarizes confined paired-test discovery and resilience traits for a source file.
type PairedTestInspection struct {
	SourcePath      string
	SourceExists    bool
	PairedTestPath  string
	PairedTestFound bool
	Traits          []string
}

// OpenRepoRootFS opens repoRoot inside a symlink-resolved os.Root for confined, traversal-safe file reads.
func OpenRepoRootFS(repoRoot string) (*os.Root, error) {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return nil, fmt.Errorf("empty repo root")
	}
	absRoot, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, err
	}
	if evalRoot, rErr := filepath.EvalSymlinks(absRoot); rErr == nil {
		absRoot = evalRoot
	}
	return os.OpenRoot(absRoot)
}

// InspectPairedTestTraits inspects paired test files for relSourcePath strictly inside rootFS
// with O_NOFOLLOW | O_NONBLOCK and a 32 KiB per-file read cap.
func InspectPairedTestTraits(rootFS *os.Root, relSourcePath string) PairedTestInspection {
	clean := canonicalizeTestProofPath(relSourcePath)
	if clean == "" || rootFS == nil {
		return PairedTestInspection{}
	}
	res := PairedTestInspection{SourcePath: clean}
	if fi, err := rootFS.Lstat(clean); err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
		res.SourceExists = true
	}

	// If the observation itself points to an allowlisted test file, inspect it directly.
	if IsAllowlistedTestFile(clean) {
		if content, ok := readBoundedRegularFile(rootFS, clean, MaxTestFileInspectBytes); ok {
			res.PairedTestPath = clean
			res.PairedTestFound = true
			res.Traits = detectTestPatterns(content)
		}
		return res
	}

	seenTraits := make(map[string]struct{})
	addTraits := func(ts []string) {
		for _, t := range ts {
			if _, dup := seenTraits[t]; !dup {
				seenTraits[t] = struct{}{}
				res.Traits = append(res.Traits, t)
			}
		}
	}

	for _, cand := range candidatePairedTestPaths(clean) {
		if content, ok := readBoundedRegularFile(rootFS, cand, MaxTestFileInspectBytes); ok {
			if !res.PairedTestFound {
				res.PairedTestPath = cand
				res.PairedTestFound = true
			}
			addTraits(detectTestPatterns(content))
		}
	}
	if !res.PairedTestFound && strings.HasSuffix(strings.ToLower(clean), ".rs") {
		if content, ok := readBoundedRegularFile(rootFS, clean, MaxTestFileInspectBytes); ok && strings.Contains(content, "#[cfg(test)]") {
			res.PairedTestPath = clean + "#cfg_test"
			res.PairedTestFound = true
			addTraits(detectTestPatterns(content))
		}
	}
	return res
}

// canonicalizeTestProofPath returns a clean POSIX repo-relative path or "" if unsafe/absolute/traversal.
func canonicalizeTestProofPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "\\") || strings.HasPrefix(trimmed, "/") || strings.ContainsAny(trimmed, "<>") {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] >= 0x7f {
			return ""
		}
	}
	cleaned := path.Clean(trimmed)
	cleaned = strings.TrimPrefix(cleaned, "./")
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

// IsAllowlistedTestFile reports whether relPath is a canonical repo-relative test file path.
func IsAllowlistedTestFile(relPath string) bool {
	p := canonicalizeTestProofPath(relPath)
	if p == "" {
		return false
	}
	base := path.Base(p)
	lowerBase := strings.ToLower(base)
	lowerPath := strings.ToLower(p)

	switch {
	case strings.HasSuffix(lowerBase, "_test.go"):
		return true
	case strings.HasSuffix(lowerBase, ".test.ts"),
		strings.HasSuffix(lowerBase, ".spec.ts"),
		strings.HasSuffix(lowerBase, ".test.tsx"),
		strings.HasSuffix(lowerBase, ".spec.tsx"),
		strings.HasSuffix(lowerBase, ".test.js"),
		strings.HasSuffix(lowerBase, ".spec.js"),
		strings.HasSuffix(lowerBase, ".test.jsx"),
		strings.HasSuffix(lowerBase, ".spec.jsx"),
		strings.HasSuffix(lowerBase, ".test.mjs"),
		strings.HasSuffix(lowerBase, ".spec.mjs"):
		return true
	case strings.HasSuffix(lowerBase, ".py") && (strings.HasPrefix(lowerBase, "test_") || strings.HasSuffix(lowerBase, "_test.py")):
		return true
	case strings.HasSuffix(lowerBase, "_test.rs"):
		return true
	case strings.HasSuffix(lowerBase, ".rs") && (strings.HasPrefix(lowerPath, "tests/") || strings.Contains(lowerPath, "/tests/")):
		return true
	case strings.HasSuffix(base, "Test.kt"), strings.HasSuffix(base, "Tests.kt"),
		strings.HasSuffix(base, "Test.swift"), strings.HasSuffix(base, "Tests.swift"),
		strings.HasSuffix(base, "Test.java"), strings.HasSuffix(base, "Tests.java"):
		return true
	default:
		return false
	}
}

func isValidTestFuncIdent(name string) bool {
	if len(name) == 0 || len(name) > MaxTestFuncNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isSourceCodeFile(relPath string) bool {
	p := canonicalizeTestProofPath(relPath)
	if p == "" || IsAllowlistedTestFile(p) {
		return false
	}
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".rs", ".kt", ".swift":
		return true
	default:
		return false
	}
}

func candidatePairedTestPaths(relPath string) []string {
	dir := path.Dir(relPath)
	base := path.Base(relPath)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	join := func(d, name string) string {
		if d == "." || d == "" {
			return name
		}
		return path.Join(d, name)
	}

	switch strings.ToLower(ext) {
	case ".go":
		return []string{join(dir, stem+"_test.go")}
	case ".ts", ".tsx", ".js", ".jsx", ".mjs":
		return []string{
			join(dir, stem+".test"+ext),
			join(dir, stem+".spec"+ext),
		}
	case ".py":
		return []string{
			join(dir, "test_"+stem+".py"),
			join(dir, stem+"_test.py"),
			join("tests", "test_"+stem+".py"),
		}
	case ".rs":
		return []string{
			join("tests", stem+".rs"),
			join(dir, stem+"_test.rs"),
		}
	case ".kt":
		out := []string{join(dir, stem+"Test.kt")}
		if strings.Contains(dir, "src/main/") {
			testDir := strings.Replace(dir, "src/main/", "src/test/", 1)
			out = append([]string{join(testDir, stem+"Test.kt")}, out...)
		}
		return out
	case ".swift":
		return []string{join(dir, stem+"Tests.swift"), join(dir, stem+"Test.swift")}
	default:
		return nil
	}
}

// DetectTestPatterns classifies static test resilience traits (table_driven, fuzz, race_safe, negative_error_check)
// across test source or added diff text without executing tests.
func DetectTestPatterns(content string) []string {
	return detectTestPatterns(content)
}

func detectTestPatterns(content string) []string {
	lower := strings.ToLower(content)
	var traits []string
	if strings.Contains(content, "[]struct") || strings.Contains(lower, "parametrize") || strings.Contains(lower, "test.each(") || strings.Contains(lower, "it.each(") {
		traits = append(traits, "table_driven")
	}
	if strings.Contains(content, "func Fuzz") || strings.Contains(lower, "proptest") || strings.Contains(lower, "hypothesis") {
		traits = append(traits, "fuzz")
	}
	if strings.Contains(content, "t.Parallel(") || strings.Contains(lower, "sync.waitgroup") || strings.Contains(lower, "goroutine") {
		traits = append(traits, "race_safe")
	}
	if strings.Contains(lower, "wantErr") || strings.Contains(lower, "wanterr") || strings.Contains(lower, "errors.is(") ||
		strings.Contains(lower, "pytest.raises") || strings.Contains(lower, "tothrow") || strings.Contains(lower, "should_panic") ||
		strings.Contains(lower, "err !=") || strings.Contains(lower, "assert_err") {
		traits = append(traits, "negative_error_check")
	}
	return traits
}

// ReadBoundedRegularFile safely reads up to maxBytes from a confined non-symlink regular file inside rootFS.
func ReadBoundedRegularFile(rootFS *os.Root, relPath string, maxBytes int64) (string, bool) {
	return readBoundedRegularFile(rootFS, relPath, maxBytes)
}

func readBoundedRegularFile(rootFS *os.Root, relPath string, maxBytes int64) (string, bool) {
	if rootFS == nil {
		return "", false
	}
	clean := canonicalizeTestProofPath(relPath)
	if clean == "" {
		return "", false
	}
	fi, err := rootFS.Lstat(clean)
	if err != nil || fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", false
	}
	f, err := openRootRegularNoBlock(rootFS, clean)
	if err != nil {
		return "", false
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil || !fInfo.Mode().IsRegular() {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", false
	}
	return string(data), true
}

func fileHasSecuritySinkHint(relPath, diffText string) bool {
	lowerPath := strings.ToLower(relPath)
	for _, kw := range []string{"auth", "crypto", "secret", "token", "sanitiz", "hook", "sandbox", "mcp", "parser", "sql", "exec", "scope", "security", "vault", "policy", "eval", "lens"} {
		if strings.Contains(lowerPath, kw) {
			return true
		}
	}
	risk := ClassifyDiffRisk([]string{relPath}, diffText, 0, nil)
	return risk.Profile == RiskProfileAdversarial
}

func escapeXMLAttr(s string) string {
	s = escapeXMLContent(s)
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, `"`, "&quot;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// BuildTestCoverageContext builds a bounded (<=2400 bytes / <=600 tokens) XML map from modified
// source files to their paired test files, modification status, and lightweight test traits.
// All filesystem checks are confined inside os.OpenRoot(repoRoot) with symlink refusal.
func BuildTestCoverageContext(repoRoot string, changedFiles []string, diffText string) string {
	if len(changedFiles) == 0 {
		return ""
	}
	changedSet := make(map[string]bool, len(changedFiles))
	var sources []string
	seenSrc := make(map[string]bool)
	for _, raw := range changedFiles {
		clean := canonicalizeTestProofPath(raw)
		if clean == "" {
			continue
		}
		changedSet[clean] = true
		if isSourceCodeFile(clean) && !seenSrc[clean] {
			seenSrc[clean] = true
			sources = append(sources, clean)
		}
	}
	if len(sources) == 0 {
		return ""
	}
	sort.Strings(sources)
	if len(sources) > MaxTestCoverageSourceFiles {
		sources = sources[:MaxTestCoverageSourceFiles]
	}

	var rootFS *os.Root
	if trimmedRoot := strings.TrimSpace(repoRoot); trimmedRoot != "" {
		if absRoot, err := filepath.Abs(trimmedRoot); err == nil {
			if evalRoot, rErr := filepath.EvalSymlinks(absRoot); rErr == nil {
				absRoot = evalRoot
			}
			if r, oErr := os.OpenRoot(absRoot); oErr == nil {
				rootFS = r
				defer rootFS.Close()
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("<test_coverage_context>\n")
	reminderNeeded := false
	entriesWritten := 0

	for _, src := range sources {
		candidates := candidatePairedTestPaths(src)
		paired := ""
		pairedModified := false
		var patterns []string

		for _, cand := range candidates {
			if changedSet[cand] {
				paired = cand
				pairedModified = true
				if rootFS != nil {
					if content, ok := readBoundedRegularFile(rootFS, cand, MaxTestFileInspectBytes); ok {
						patterns = detectTestPatterns(content)
					}
				}
				break
			}
			if rootFS != nil {
				if content, ok := readBoundedRegularFile(rootFS, cand, MaxTestFileInspectBytes); ok {
					paired = cand
					patterns = detectTestPatterns(content)
					break
				}
			}
		}
		// Rust inline #[cfg(test)] fallback.
		if paired == "" && strings.HasSuffix(strings.ToLower(src), ".rs") && rootFS != nil {
			if content, ok := readBoundedRegularFile(rootFS, src, MaxTestFileInspectBytes); ok && strings.Contains(content, "#[cfg(test)]") {
				paired = src + "#cfg_test"
				pairedModified = changedSet[src]
				patterns = detectTestPatterns(content)
			}
		}

		status := "missing"
		if paired != "" {
			status = "present"
		}
		modStr := "no"
		if pairedModified {
			modStr = "yes"
		}
		if !pairedModified && fileHasSecuritySinkHint(src, diffText) {
			reminderNeeded = true
		}

		patStr := "none"
		if len(patterns) > 0 {
			patStr = strings.Join(patterns, ",")
		}
		line := fmt.Sprintf("  <pair source=\"%s\" test=\"%s\" status=\"%s\" modified=\"%s\" patterns=\"%s\"/>\n",
			escapeXMLAttr(src), escapeXMLAttr(paired), status, modStr, patStr)
		if sb.Len()+len(line)+160 > MaxTestCoverageContextBytes {
			sb.WriteString("  <truncated/>\n")
			break
		}
		sb.WriteString(line)
		entriesWritten++
	}

	if entriesWritten == 0 {
		return ""
	}
	if reminderNeeded {
		const note = "  <note>Security-relevant source file modified without paired test update; emit concrete recommended_test blueprints on findings.</note>\n"
		if sb.Len()+len(note)+len("</test_coverage_context>\n") <= MaxTestCoverageContextBytes {
			sb.WriteString(note)
		}
	}
	sb.WriteString("</test_coverage_context>\n")
	return sb.String()
}

// ExtractTestFileDiff filters a unified git diff in linear time to retain only sections
// touching allowlisted test files, bounded to maxBytes (default MaxCachedTestDiffBytes).
// Header lines (+++ b/...) are recognized strictly outside @@ hunk bodies to prevent spoofing.
func ExtractTestFileDiff(diffText string, maxBytes int) string {
	if diffText == "" {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = MaxCachedTestDiffBytes
	}
	var sb strings.Builder
	lines := strings.Split(diffText, "\n")
	inTestFile := false
	inHunk := false
	pendingHeader := ""

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			inTestFile = false
			inHunk = false
			pendingHeader = line + "\n"
			if bPath := parseDiffGitBPath(line); bPath != "" && IsAllowlistedTestFile(bPath) {
				inTestFile = true
				if sb.Len()+len(pendingHeader) > maxBytes {
					break
				}
				sb.WriteString(pendingHeader)
				pendingHeader = ""
			}
			continue
		}
		if !inHunk && strings.HasPrefix(line, "+++ ") {
			bPath := parsePlusPlusPath(line)
			if bPath != "" && IsAllowlistedTestFile(bPath) {
				if !inTestFile {
					inTestFile = true
					if pendingHeader != "" {
						if sb.Len()+len(pendingHeader) > maxBytes {
							break
						}
						sb.WriteString(pendingHeader)
						pendingHeader = ""
					}
				}
			} else {
				inTestFile = false
				pendingHeader = ""
			}
		} else if strings.HasPrefix(line, "@@ ") {
			inHunk = true
		}
		if !inTestFile {
			continue
		}
		if sb.Len()+len(line)+1 > maxBytes {
			break
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func parseDiffGitBPath(line string) string {
	// Format: diff --git a/<old> b/<new>
	idx := strings.LastIndex(line, " b/")
	if idx < 0 {
		return ""
	}
	raw := strings.TrimSpace(line[idx+3:])
	raw = strings.Trim(raw, `"`)
	return canonicalizeTestProofPath(raw)
}

func parsePlusPlusPath(line string) string {
	raw := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
	if raw == "/dev/null" {
		return ""
	}
	raw = strings.Trim(raw, `"`)
	raw = strings.TrimPrefix(raw, "b/")
	return canonicalizeTestProofPath(raw)
}

type parsedDiffHunk struct {
	header     string
	addedLines []string
}

type parsedTestFileDiff struct {
	hunks []parsedDiffHunk
}

func parseUnifiedDiffAddedHunks(diffText string) map[string]*parsedTestFileDiff {
	files := make(map[string]*parsedTestFileDiff)
	var curPath string
	var curFile *parsedTestFileDiff
	var curHunk *parsedDiffHunk
	inHunk := false

	lines := strings.Split(diffText, "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			curPath = parseDiffGitBPath(line)
			curFile = nil
			curHunk = nil
			inHunk = false
			if curPath != "" {
				f, ok := files[curPath]
				if !ok {
					f = &parsedTestFileDiff{}
					files[curPath] = f
				}
				curFile = f
			}
			continue
		}
		if !inHunk && strings.HasPrefix(line, "+++ ") {
			p := parsePlusPlusPath(line)
			if p == "" {
				curPath = ""
				curFile = nil
				curHunk = nil
				continue
			}
			curPath = p
			f, ok := files[curPath]
			if !ok {
				f = &parsedTestFileDiff{}
				files[curPath] = f
			}
			curFile = f
			curHunk = nil
			continue
		}
		if curFile == nil {
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			inHunk = true
			header := ""
			if end := strings.Index(line[3:], " @@"); end >= 0 {
				header = strings.TrimSpace(line[3+end+3:])
			}
			curFile.hunks = append(curFile.hunks, parsedDiffHunk{header: header})
			curHunk = &curFile.hunks[len(curFile.hunks)-1]
			continue
		}
		if curHunk != nil && strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			curHunk.addedLines = append(curHunk.addedLines, line[1:])
		}
	}
	return files
}

func isValidWaiverReason(reason string) (string, bool) {
	collapsed := strings.Join(strings.Fields(strings.TrimSpace(sanitizeRunes(reason))), " ")
	if collapsed == "" {
		return "", false
	}
	if utf8.RuneCountInString(collapsed) > MaxWaiverReasonChars {
		runes := []rune(collapsed)
		collapsed = string(runes[:MaxWaiverReasonChars])
	}
	// Sanitize BEFORE checking rune/alnum minimums so redacted secrets never count as valid waivers.
	sanitized := sanitizeAuxiliaryField(collapsed)
	if strings.HasPrefix(sanitized, "[REDACTED_") {
		return "", false
	}
	if utf8.RuneCountInString(sanitized) < MinWaiverReasonRunes {
		return "", false
	}
	alnum := 0
	for _, r := range sanitized {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			alnum++
		}
	}
	if alnum < MinWaiverReasonAlnum {
		return "", false
	}
	return sanitized, true
}

func parseTestRef(ref string) (filePath, funcName string, ok bool) {
	trimmed := strings.TrimSpace(ref)
	colonIdx := strings.LastIndexByte(trimmed, ':')
	if colonIdx <= 0 || colonIdx >= len(trimmed)-1 {
		return "", "", false
	}
	filePath = canonicalizeTestProofPath(trimmed[:colonIdx])
	funcName = strings.TrimSpace(trimmed[colonIdx+1:])
	if filePath == "" || !IsAllowlistedTestFile(filePath) || !isValidTestFuncIdent(funcName) {
		return "", "", false
	}
	// For Go test files, require an executable Test* or Fuzz* identifier (reject private helpers).
	if strings.HasSuffix(strings.ToLower(filePath), "_test.go") &&
		!strings.HasPrefix(funcName, "Test") && !strings.HasPrefix(funcName, "Fuzz") {
		return "", "", false
	}
	return filePath, funcName, true
}

func lineDeclaresTestFunc(line, funcName string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") {
		return false
	}
	// Go: func TestFoo( / func FuzzFoo(
	if strings.HasPrefix(trimmed, "func "+funcName+"(") || strings.HasPrefix(trimmed, "func "+funcName+" (") {
		return true
	}
	// Go subtest: t.Run("TestFoo" or t.Run(`TestFoo`
	if strings.Contains(trimmed, `t.Run("`+funcName+`"`) || strings.Contains(trimmed, "t.Run(`"+funcName+"`") {
		return true
	}
	// Python: def test_foo( / async def test_foo(
	if strings.HasPrefix(trimmed, "def "+funcName+"(") || strings.HasPrefix(trimmed, "async def "+funcName+"(") {
		return true
	}
	// Rust: fn test_foo( / async fn test_foo(
	if strings.HasPrefix(trimmed, "fn "+funcName+"(") || strings.HasPrefix(trimmed, "async fn "+funcName+"(") || strings.HasPrefix(trimmed, "pub fn "+funcName+"(") {
		return true
	}
	// Kotlin: fun testFoo( / fun `testFoo`(
	if strings.HasPrefix(trimmed, "fun "+funcName+"(") || strings.HasPrefix(trimmed, "fun `"+funcName+"`(") {
		return true
	}
	// JS/TS: test("foo" / it("foo" / describe("foo"
	if strings.HasPrefix(trimmed, `test("`+funcName+`"`) || strings.HasPrefix(trimmed, `test('`+funcName+`'`) ||
		strings.HasPrefix(trimmed, `it("`+funcName+`"`) || strings.HasPrefix(trimmed, `it('`+funcName+`'`) ||
		strings.HasPrefix(trimmed, `function `+funcName+"(") {
		return true
	}
	return false
}

func headerContainsFunc(header, funcName string) bool {
	if header == "" {
		return false
	}
	if strings.Contains(header, "func "+funcName+"(") ||
		strings.Contains(header, "def "+funcName+"(") ||
		strings.Contains(header, "fn "+funcName+"(") ||
		strings.Contains(header, "fun "+funcName+"(") ||
		strings.Contains(header, `test("`+funcName+`"`) ||
		strings.Contains(header, `test('`+funcName+`'`) ||
		strings.Contains(header, `it("`+funcName+`"`) ||
		strings.Contains(header, `it('`+funcName+`'`) {
		return true
	}
	return false
}

// isTopLevelFuncHeader detects the start of a new top-level or sibling test declaration when scanning
// forward inside a hunk so body lines from a sibling test do not bleed into the referenced test.
func isTopLevelFuncHeader(line string) bool {
	if len(line) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(line)
	// Sibling subtest/JS test declarations may be indented.
	if strings.HasPrefix(trimmed, `t.Run(`) ||
		strings.HasPrefix(trimmed, `test("`) || strings.HasPrefix(trimmed, `test('`) ||
		strings.HasPrefix(trimmed, `it("`) || strings.HasPrefix(trimmed, `it('`) {
		return true
	}
	if line[0] == ' ' || line[0] == '\t' {
		return false
	}
	return strings.HasPrefix(line, "func ") ||
		strings.HasPrefix(line, "def ") ||
		strings.HasPrefix(line, "async def ") ||
		strings.HasPrefix(line, "fn ") ||
		strings.HasPrefix(line, "pub fn ") ||
		strings.HasPrefix(line, "async fn ") ||
		strings.HasPrefix(line, "fun ") ||
		strings.HasPrefix(line, "function ") ||
		strings.HasPrefix(line, "async function ")
}

func advanceBlockComment(line string, inBlockComment *bool) string {
	s := strings.TrimSpace(line)
	if *inBlockComment {
		if end := strings.Index(s, "*/"); end >= 0 {
			*inBlockComment = false
			s = strings.TrimSpace(s[end+2:])
		} else {
			return ""
		}
	}
	for strings.HasPrefix(s, "/*") {
		if end := strings.Index(s[2:], "*/"); end >= 0 {
			s = strings.TrimSpace(s[end+4:])
		} else {
			*inBlockComment = true
			return ""
		}
	}
	return s
}

func isSubstantiveTestLine(line string, inBlockComment *bool) bool {
	s := advanceBlockComment(line, inBlockComment)
	if s == "" {
		return false
	}
	// Strip line comments.
	if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "#") {
		return false
	}
	// Strip trailing inline // comment before checking emptiness.
	if idx := strings.Index(s, "//"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
		if s == "" {
			return false
		}
	}
	// Ignore standalone punctuation/braces/empty closures/decorators.
	trimmedPunct := strings.Trim(s, "{}()[],;: \t")
	if trimmedPunct == "" {
		return false
	}
	// Reject blank-identifier no-ops (e.g. `_ = 0`, `_ = x`).
	if strings.HasPrefix(s, "_ =") || strings.HasPrefix(s, "_=") {
		return false
	}
	// Reject Python docstrings (pure quoted literal line).
	if strings.HasPrefix(s, `"""`) || strings.HasPrefix(s, `'''`) {
		return false
	}
	// Reject skip/noop-only statements (including simple wrapped `if true { t.Skip(...) }`).
	lower := strings.ToLower(s)
	isSkipExpr := func(expr string) bool {
		e := strings.TrimSpace(expr)
		return strings.HasPrefix(e, "t.skip(") || strings.HasPrefix(e, "t.skipf(") || strings.HasPrefix(e, "t.skipnow(") ||
			strings.HasPrefix(e, "b.skip(") || strings.HasPrefix(e, "b.skipf(") ||
			strings.HasPrefix(e, "pytest.skip(") || strings.HasPrefix(e, "self.skiptest(") ||
			strings.HasPrefix(e, "test.skip(") || strings.HasPrefix(e, "it.skip(") ||
			strings.HasPrefix(e, "return") || e == "pass" || e == "..." ||
			strings.HasPrefix(e, "todo!(") || strings.HasPrefix(e, "unimplemented!(")
	}
	if isSkipExpr(lower) {
		return false
	}
	if strings.HasPrefix(lower, "if ") {
		if inner := inlineBodyAfterBrace(lower); inner != "" && isSkipExpr(inner) {
			return false
		}
	}
	// Ignore pure function signature opening lines ending in "{" or ":" with no inline body.
	if (strings.HasPrefix(s, "func ") || strings.HasPrefix(s, "def ") || strings.HasPrefix(s, "async def ") ||
		strings.HasPrefix(s, "fn ") || strings.HasPrefix(s, "pub fn ") || strings.HasPrefix(s, "fun ") ||
		strings.HasPrefix(s, "function ") || strings.HasPrefix(s, "async function ")) &&
		(strings.HasSuffix(s, "{") || strings.HasSuffix(s, ":")) {
		return false
	}
	// Single-line func declaration with empty braces: func TestFoo(t *testing.T) {}
	if (strings.HasPrefix(s, "func ") || strings.HasPrefix(s, "fn ") || strings.HasPrefix(s, "fun ")) &&
		strings.Contains(s, "{}") && strings.HasSuffix(s, "{}") {
		return false
	}
	// Require at least one call/assertion/comparison/assignment/table-literal token.
	return strings.ContainsAny(s, "(=!<>.:")
}

func inlineBodyAfterBrace(line string) string {
	open := strings.IndexByte(line, '{')
	close := strings.LastIndexByte(line, '}')
	if open >= 0 && close > open {
		return strings.TrimSpace(line[open+1 : close])
	}
	return ""
}

func hunkVerifiesTestFunc(h parsedDiffHunk, funcName string) bool {
	inBlockComment := false
	// Case 1: Hunk header names the existing test function (e.g., table-driven case added inside TestFoo).
	if headerContainsFunc(h.header, funcName) {
		for _, added := range h.addedLines {
			if isTopLevelFuncHeader(added) && !lineDeclaresTestFunc(added, funcName) {
				break
			}
			if isSubstantiveTestLine(added, &inBlockComment) {
				return true
			}
		}
		return false
	}
	// Case 2: Added lines declare the test function (or subtest t.Run("TestFunc", ...)).
	matched := false
	for _, added := range h.addedLines {
		if !matched {
			codeLine := advanceBlockComment(added, &inBlockComment)
			if codeLine == "" {
				continue
			}
			if lineDeclaresTestFunc(codeLine, funcName) {
				matched = true
				if inline := inlineBodyAfterBrace(codeLine); inline != "" {
					if isSubstantiveTestLine(inline, &inBlockComment) {
						return true
					}
				}
			}
			continue
		}
		if isTopLevelFuncHeader(added) && !lineDeclaresTestFunc(added, funcName) {
			break
		}
		if isSubstantiveTestLine(added, &inBlockComment) {
			return true
		}
	}
	return false
}

// VerifyRegressionTestProof deterministically checks each proof against the unified git diff.
// Rejects missing files, non-test files, traversal paths, missing function declarations,
// empty bodies, comment-only additions, and skip-only stubs.
func VerifyRegressionTestProof(diffText string, proofs []RegressionTestProof) ([]RegressionTestProof, error) {
	if len(proofs) == 0 {
		return nil, nil
	}
	parsedFiles := parseUnifiedDiffAddedHunks(diffText)
	out := make([]RegressionTestProof, len(proofs))

	for i, p := range proofs {
		res := RegressionTestProof{
			ObservationID: strings.TrimSpace(p.ObservationID),
			TestRef:       strings.TrimSpace(p.TestRef),
			WaiverReason:  strings.TrimSpace(p.WaiverReason),
		}

		if res.TestRef != "" {
			filePath, funcName, ok := parseTestRef(res.TestRef)
			if !ok {
				res.Status = "invalid"
				res.Reason = "test_ref must be allowlisted repo-relative test_file:TestFunc with valid ASCII identifier"
				out[i] = res
				continue
			}
			res.TestRef = filePath + ":" + funcName
			pf, exists := parsedFiles[filePath]
			if !exists || len(pf.hunks) == 0 {
				res.Status = "missing"
				res.Reason = "referenced test file has no added hunks in diff"
				out[i] = res
				continue
			}
			verified := false
			for _, h := range pf.hunks {
				if hunkVerifiesTestFunc(h, funcName) {
					verified = true
					break
				}
			}
			if verified {
				res.Status = TestProofStatusVerified
				res.Verified = true
			} else {
				res.Status = "invalid"
				res.Reason = "referenced test function not found with substantive non-skip body in added diff hunks"
			}
			out[i] = res
			continue
		}

		if res.WaiverReason != "" {
			cleanWaiver, ok := isValidWaiverReason(res.WaiverReason)
			if !ok {
				res.Status = "invalid"
				res.Reason = "waiver_reason must contain >=16 characters and >=8 alphanumeric characters"
				out[i] = res
				continue
			}
			res.WaiverReason = cleanWaiver
			res.Status = TestProofStatusWaived
			res.Verified = false
			out[i] = res
			continue
		}

		res.Status = "missing"
		res.Reason = "no regression_tests entry or waiver_reason provided"
		out[i] = res
	}
	return out, nil
}
