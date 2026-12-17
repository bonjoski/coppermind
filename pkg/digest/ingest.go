package digest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/memguard"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
)

// ValidateDebriefFile validates a local Tinmind debrief JSON file path inside os.OpenRoot
// with O_NOFOLLOW + O_NONBLOCK, Lstat non-symlink checks, regular-file & safe-mode checks,
// and the 16 MiB size cap.
func ValidateDebriefFile(filePath string, maxBytes int64) (string, int64, error) {
	maxCap := clampMaxBytes(maxBytes)
	root, f, sfi, absPath, err := openConfinedDebriefFile(filePath, maxCap)
	if err != nil {
		return "", 0, err
	}
	_ = f.Close()
	_ = root.Close()
	return absPath, sfi.Size(), nil
}

// IngestDebriefFile safely reads a Tinmind debrief --json report from filePath and persists
// its ChainFinding summaries as TIER_3_EPISODIC memories through Coppermind's single-writer WAL.
func IngestDebriefFile(ctx context.Context, mgr *brain.Manager, filePath string, opts IngestOptions) (*IngestResult, error) {
	if mgr == nil {
		return nil, fmt.Errorf("brain manager is required")
	}
	normScope, err := scope.Normalize(opts.Scope)
	if err != nil {
		return nil, err
	}
	opts.Scope = normScope
	maxCap := clampMaxBytes(opts.MaxBytes)
	root, f, _, _, err := openConfinedDebriefFile(filePath, maxCap)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
		_ = root.Close()
	}()

	return IngestDebriefReader(ctx, mgr, f, opts)
}

// IngestDebriefReader reads a bounded Tinmind debrief --json stream (e.g., from --stdin)
// and persists its ChainFinding summaries as TIER_3_EPISODIC memories.
func IngestDebriefReader(ctx context.Context, mgr *brain.Manager, r io.Reader, opts IngestOptions) (*IngestResult, error) {
	if mgr == nil {
		return nil, fmt.Errorf("brain manager is required")
	}
	if r == nil {
		return nil, fmt.Errorf("%w: nil input reader", ErrMalformedDebrief)
	}
	normScope, err := scope.Normalize(opts.Scope)
	if err != nil {
		return nil, err
	}
	opts.Scope = normScope

	maxCap := clampMaxBytes(opts.MaxBytes)
	raw, err := io.ReadAll(io.LimitReader(r, maxCap+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxCap {
		return nil, fmt.Errorf("%w (exceeded %d bytes)", ErrDebriefTooLarge, maxCap)
	}

	report, err := ParseDebriefReport(raw)
	if err != nil {
		return nil, err
	}
	return ingestReport(ctx, mgr, report, opts)
}

// ParseDebriefReport strictly decodes and schema-validates a DebriefReport JSON payload.
func ParseDebriefReport(data []byte) (*DebriefReport, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrMalformedDebrief)
	}

	var report DebriefReport
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&report); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedDebrief, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrMalformedDebrief)
	}

	sv := strings.TrimSpace(report.SchemaVersion)
	if sv == "" || !strings.HasPrefix(sv, "1.") {
		return nil, fmt.Errorf("%w: unsupported or missing schema_version %q", ErrMalformedDebrief, report.SchemaVersion)
	}

	for i := range report.Findings {
		f := &report.Findings[i]
		if strings.TrimSpace(f.RuleID) == "" {
			return nil, fmt.Errorf("%w: finding[%d] missing rule_id", ErrMalformedDebrief, i)
		}
		if strings.TrimSpace(f.CWE) == "" {
			return nil, fmt.Errorf("%w: finding[%d] missing cwe", ErrMalformedDebrief, i)
		}
		if _, ok := normalizeSeverity(f.Severity); !ok {
			return nil, fmt.Errorf("%w: finding[%d] invalid severity %q", ErrMalformedDebrief, i, f.Severity)
		}
		if strings.TrimSpace(f.Explanation) == "" {
			return nil, fmt.Errorf("%w: finding[%d] missing explanation", ErrMalformedDebrief, i)
		}
	}

	return &report, nil
}

func ingestReport(ctx context.Context, mgr *brain.Manager, report *DebriefReport, opts IngestOptions) (*IngestResult, error) {
	reportSession := strings.TrimSpace(opts.SessionID)
	if reportSession == "" {
		reportSession = strings.TrimSpace(report.SessionID)
	}
	if reportSession == "" {
		reportSession = "tinmind-debrief"
	}

	res := &IngestResult{
		SchemaVersion: report.SchemaVersion,
		SessionID:     reportSession,
		FindingsRead:  len(report.Findings),
	}

	if report.Clean && len(report.Findings) == 0 {
		res.SkippedClean = true
		return res, nil
	}

	for i := range report.Findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := report.Findings[i]
		storedID, redactedCount, quarantined, note, err := storeChainFinding(ctx, mgr, reportSession, opts, f)
		if err != nil {
			return nil, err
		}
		res.RedactedCount += redactedCount
		if quarantined {
			res.QuarantinedCount++
			if note != "" {
				res.QuarantineNotes = append(res.QuarantineNotes, note)
			}
			continue
		}
		res.StoredCount++
		res.StoredIDs = append(res.StoredIDs, storedID)
	}

	return res, nil
}

func storeChainFinding(
	ctx context.Context,
	mgr *brain.Manager,
	fallbackSession string,
	opts IngestOptions,
	f ChainFinding,
) (storedID string, redactedCount int, quarantined bool, note string, err error) {
	normRule := sanitizeSingleLineBounded(f.RuleID, 128)
	normCWE := normalizeCWE(f.CWE)
	normSev, _ := normalizeSeverity(f.Severity)

	sessionID := strings.TrimSpace(f.SessionID)
	if sessionID == "" {
		sessionID = fallbackSession
	}
	sessionID = sanitizeSingleLineBounded(sessionID, 128)
	if sessionID == "" {
		sessionID = "tinmind-debrief"
	}

	cleanFiles := make([]string, 0, len(f.Files))
	for _, file := range f.Files {
		cf := sanitizeSingleLineBounded(file, 256)
		if cf != "" {
			cleanFiles = append(cleanFiles, cf)
		}
	}
	filesText := "(none)"
	if len(cleanFiles) > 0 {
		filesText = strings.Join(cleanFiles, ", ")
	}

	rawSummary := fmt.Sprintf(
		"[Tinmind Chain Finding] rule=%s cwe=%s severity=%s session=%s\nFiles: %s\nExplanation: %s\nRemediation: %s",
		normRule,
		normCWE,
		normSev,
		sessionID,
		filesText,
		truncateUTF8(strings.TrimSpace(f.Explanation), 2048),
		truncateUTF8(strings.TrimSpace(f.Remediation), 1024),
	)

	// Pass rawSummary directly into mgr.Remember so MemoryValidator executes memguard.Normalize
	// BEFORE security.SanitizeMemory (recovering cloaked U+E0000 Unicode tags & Base64 injections
	// before secret redaction/NFKC stripping can mask them). Also validate all metadata fields
	// through the same memguard + cognitive threat + SanitizeMemory pipeline.
	meta := map[string]string{
		"source":     "tinmind-debrief",
		"cwe":        normCWE,
		"rule_id":    normRule,
		"session_id": sessionID,
		"severity":   normSev,
	}
	if chainID := sanitizeSingleLineBounded(f.ChainID, 128); chainID != "" {
		meta["chain_id"] = chainID
	}
	if len(cleanFiles) > 0 {
		meta["files"] = truncateUTF8(strings.Join(cleanFiles, ","), 1024)
	}
	if !f.StartedAt.IsZero() {
		meta["started_at"] = f.StartedAt.UTC().Format(time.RFC3339)
	}
	if !f.EndedAt.IsZero() {
		meta["ended_at"] = f.EndedAt.UTC().Format(time.RFC3339)
	}
	if len(f.EvidenceSeq) > 0 {
		seqParts := make([]string, 0, len(f.EvidenceSeq))
		for _, seq := range f.EvidenceSeq {
			seqParts = append(seqParts, strconv.FormatUint(seq, 10))
		}
		meta["evidence_seq"] = truncateUTF8(strings.Join(seqParts, ","), 256)
	}
	if repo := sanitizeSingleLineBounded(opts.RepoName, 128); repo != "" {
		meta["git_repo"] = repo
	}

	fw := memguard.NewFirewall()
	for k, v := range meta {
		normMeta := memguard.Normalize(v)
		gv := fw.Gate(&memguard.MemoryRecord{
			AgentID:    "tinmind-debrief",
			Taint:      memguard.TAINT_EXTERNAL_USER,
			Content:    v,
			TaskIntent: CategorySecurityChainFinding,
		}, memguard.PRIVILEGE_HIGH)
		if gv.Status == memguard.DecisionQuarantined || normMeta.StrippedRunes > 0 || len(normMeta.DecodedPayloads) > 0 {
			return "", redactedCount, true, fmt.Sprintf("finding %s/%s metadata %q rejected by cognitive firewall", normRule, normCWE, k), nil
		}
		cleanedXML, _ := security.SanitizeXMLDelimiters(v)
		if threat, tErr := security.InspectCognitiveThreats(cleanedXML); tErr == nil && threat != nil && threat.IsCritical {
			return "", redactedCount, true, fmt.Sprintf("finding %s/%s metadata %q rejected by cognitive threat scan", normRule, normCWE, k), nil
		}
		if mSec, mErr := security.SanitizeMemory(cleanedXML); mErr != nil {
			return "", redactedCount, true, fmt.Sprintf("finding %s/%s metadata %q rejected by secret policy", normRule, normCWE, k), nil
		} else {
			redactedCount += mSec.RedactedCount
			meta[k] = mSec.SanitizedText
		}
	}

	node, remErr := mgr.Remember(ctx, brain.RememberRequest{
		SessionID:     sessionID,
		Category:      CategorySecurityChainFinding,
		Content:       rawSummary,
		Provenance:    brain.ProvenanceExternalUser,
		AuthorityTier: authz.TierName3Episodic,
		Severity:      strings.ToLower(normSev),
		Scope:         opts.Scope,
		Deduplicate:   opts.Deduplicate,
		Metadata:      meta,
	})
	if remErr != nil {
		if isSecurityPolicyRejection(remErr) {
			return "", redactedCount, true, fmt.Sprintf("finding %s/%s quarantined: %v", normRule, normCWE, remErr), nil
		}
		return "", redactedCount, false, "", remErr
	}
	if node != nil && node.Metadata != nil {
		if rc, pErr := strconv.Atoi(node.Metadata["redacted_secrets"]); pErr == nil && rc > 0 {
			redactedCount += rc
		}
	}
	if node != nil && node.Category == "quarantined_observations" {
		return "", redactedCount, true, fmt.Sprintf("finding %s/%s quarantined into %s", normRule, normCWE, node.ID), nil
	}
	if node == nil {
		return "", redactedCount, false, "", fmt.Errorf("remember returned nil node without error")
	}
	return node.ID, redactedCount, false, "", nil
}

func isSecurityPolicyRejection(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, security.ErrSecretRejected) || errors.Is(err, security.ErrPromptInjectionRejected) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "secret policy") ||
		strings.Contains(low, "prompt injection") ||
		strings.Contains(low, "untrusted input rejected") ||
		strings.Contains(low, "cognitive firewall")
}

func openConfinedDebriefFile(filePath string, maxBytes int64) (*os.Root, *os.File, os.FileInfo, string, error) {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return nil, nil, nil, "", fmt.Errorf("%w: empty debrief file path", ErrMalformedDebrief)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("%w: %v", ErrMalformedDebrief, err)
	}
	parent := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	if base == "" || base == "." || base == ".." {
		return nil, nil, nil, "", fmt.Errorf("%w: invalid filename %q", ErrMalformedDebrief, filePath)
	}

	pfi, err := os.Lstat(parent)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, nil, "", fmt.Errorf("%w: parent %s", ErrSymlinkRefused, parent)
	}
	if !pfi.IsDir() {
		return nil, nil, nil, "", fmt.Errorf("%w: parent %s is not a directory", ErrNonRegularFile, parent)
	}
	if err := verifyNoAncestorSymlinks(parent); err != nil {
		return nil, nil, nil, "", err
	}

	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, nil, nil, "", err
	}

	fi, err := root.Lstat(base)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		_ = root.Close()
		return nil, nil, nil, "", fmt.Errorf("%w: %s", ErrSymlinkRefused, absPath)
	}
	if !fi.Mode().IsRegular() {
		_ = root.Close()
		return nil, nil, nil, "", fmt.Errorf("%w: %s", ErrNonRegularFile, absPath)
	}

	f, err := openRootFileNoFollow(root, base)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, "", err
	}

	sfi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, "", err
	}
	if !sfi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, "", fmt.Errorf("%w: %s", ErrNonRegularFile, absPath)
	}
	if err := verifySafeFileMode(sfi, absPath); err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, "", err
	}
	if maxBytes > 0 && sfi.Size() > maxBytes {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, "", fmt.Errorf("%w (%d bytes > %d)", ErrDebriefTooLarge, sfi.Size(), maxBytes)
	}

	return root, f, sfi, absPath, nil
}

func clampMaxBytes(maxBytes int64) int64 {
	if maxBytes <= 0 || maxBytes > MaxDebriefBytes {
		return MaxDebriefBytes
	}
	return maxBytes
}

// verifyNoAncestorSymlinks walks every ancestor directory component of absDir so nested
// symlinked ancestors (e.g. symdir/sub/debrief.json) fail closed with ErrSymlinkRefused,
// while permitting Darwin's top-level OS firmlinks (/var, /tmp, /etc -> private/*).
func verifyNoAncestorSymlinks(absDir string) error {
	clean := filepath.Clean(absDir)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	parts := strings.Split(strings.Trim(rest, string(filepath.Separator)), string(filepath.Separator))

	cur := vol + string(filepath.Separator)
	if vol != "" && !strings.HasPrefix(rest, string(filepath.Separator)) {
		cur = vol
	}
	for i, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if runtime.GOOS == "darwin" && i == 0 && (part == "var" || part == "tmp" || part == "etc") {
				if target, rErr := os.Readlink(cur); rErr == nil && target == "private/"+part {
					continue
				}
			}
			return fmt.Errorf("%w: ancestor %s", ErrSymlinkRefused, cur)
		}
	}
	return nil
}

func normalizeSeverity(raw string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "CRITICAL", true
	case "HIGH":
		return "HIGH", true
	case "MEDIUM":
		return "MEDIUM", true
	case "LOW":
		return "LOW", true
	default:
		return "", false
	}
}

func normalizeCWE(raw string) string {
	s := sanitizeSingleLineBounded(strings.ToUpper(raw), 64)
	if strings.HasPrefix(s, "CWE-") || s == "" {
		return s
	}
	return s
}

func sanitizeSingleLineBounded(s string, maxBytes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	return truncateUTF8(cleaned, maxBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
