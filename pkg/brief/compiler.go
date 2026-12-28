package brief

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/coverage"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/gitscope"
	"github.com/bonjoski/coppermind/pkg/lenses"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const (
	// HardMaxTokens enforces the strict <=800-token ceiling (~3,200 chars).
	HardMaxTokens = 800
	// MaxTestGapHotspotTokens bounds the optional Slot 4 recurring test-gap hotspot line.
	MaxTestGapHotspotTokens = 40
	charsPerToken           = 4
)

// BriefRequest configures deterministic live context compilation.
type BriefRequest struct {
	RepoDir      string   `json:"repo_dir,omitempty"`
	Scope        string   `json:"scope,omitempty"`
	ScopeMode    string   `json:"scope_mode,omitempty"` // "ancestors" | "exact" | "subtree" | "lineage" | "all"
	IncludeWhy   bool     `json:"include_why,omitempty"`
	MaxTokens    int      `json:"max_tokens,omitempty"`
	TouchedFiles []string `json:"touched_files,omitempty"`
	DetectedSDKs []string `json:"detected_sdks,omitempty"`
	Format       string   `json:"format,omitempty"` // "markdown" | "json"
}

// BriefProvenanceItem explains why a specific memory or alert was included in the compiled brief.
type BriefProvenanceItem struct {
	Slot          string `json:"slot"`
	ID            string `json:"id,omitempty"`
	Scope         string `json:"scope,omitempty"`
	AuthorityTier string `json:"authority_tier,omitempty"`
	Reason        string `json:"reason"`
}

// BriefResult captures the compiled token-budgeted project brief and latency metrics.
type BriefResult struct {
	Repo              string                `json:"repo"`
	Branch            string                `json:"branch"`
	Scope             string                `json:"scope,omitempty"`
	ScopeMode         string                `json:"scope_mode,omitempty"`
	TouchedFiles      []string              `json:"touched_files,omitempty"`
	InvariantsCount   int                   `json:"invariants_count"`
	OpenAlertsCount     int                   `json:"open_alerts_count"`
	PendingInboxCount   int                   `json:"pending_inbox_count"`
	DecisionsCount      int                   `json:"decisions_count"`
	MentorNudgesCount   int                   `json:"mentor_nudges_count"`
	TestGapHotspotCount int                   `json:"test_gap_hotspot_count,omitempty"`
	Provenance          []BriefProvenanceItem `json:"provenance,omitempty"`
	EstimatedTokens   int                   `json:"estimated_tokens"`
	Duration          time.Duration         `json:"duration"`
	Markdown          string                `json:"markdown"`
}

// Compile deterministically assembles a <=800-token 4-slot live project brief in <8ms
// with zero LLM calls and read-only SQLite WAL queries.
func Compile(ctx context.Context, mgr *brain.Manager, req BriefRequest) (*BriefResult, error) {
	start := time.Now()
	maxTokens := req.MaxTokens
	if maxTokens <= 0 || maxTokens > HardMaxTokens {
		maxTokens = HardMaxTokens
	}
	maxChars := maxTokens * charsPerToken

	repoDir := strings.TrimSpace(req.RepoDir)
	gitCtx := gitscope.Detect(repoDir)
	repoName := gitCtx.RepoName
	if repoName == "" && repoDir != "" {
		repoName = filepath.Base(repoDir)
	}
	if repoName == "" {
		repoName = "workspace"
	}
	branch := gitCtx.Branch
	if branch == "" {
		branch = "main"
	}

	activeScope, err := scope.Resolve(req.Scope, repoDir, gitCtx.RepoPath)
	if err != nil {
		return nil, err
	}

	effectiveScopeMode := scope.ModeAncestors
	if strings.TrimSpace(req.ScopeMode) != "" {
		parsedMode, mErr := scope.ParseMode(req.ScopeMode)
		if mErr != nil {
			return nil, mErr
		}
		effectiveScopeMode = parsedMode
	}

	if mgr != nil {
		if pol, ok := mgr.Policy(); ok {
			if !pol.ScopeAllowed(activeScope) {
				return nil, fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, activeScope)
			}
			if effectiveScopeMode == scope.ModeAll && !pol.ScopeAllowed("") {
				return nil, fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
			}
		}
	}

	touched := req.TouchedFiles
	if len(touched) == 0 && gitCtx.IsGit {
		touched = detectDirtyFiles(ctx, repoDir)
	}

	res := &BriefResult{
		Repo:         repoName,
		Branch:       branch,
		Scope:        activeScope,
		ScopeMode:    string(effectiveScopeMode),
		TouchedFiles: touched,
	}

	// Slot budgets (chars): 250 / 200 / 200 / 150 tokens = 1000 / 800 / 800 / 600 chars
	slot1Budget := (maxChars * 250) / 800
	slot2Budget := (maxChars * 200) / 800
	slot3Budget := (maxChars * 200) / 800
	slot4Budget := maxChars - slot1Budget - slot2Budget - slot3Budget

	var graphStore storage.GraphStore
	var inboxStore storage.InboxStore
	if mgr != nil && mgr.Store() != nil {
		graphStore, _ = mgr.Store().(storage.GraphStore)
		inboxStore, _ = mgr.Store().(storage.InboxStore)
	}

	// Slot 1: Touched-File TIER_0/TIER_1 Invariants (via 1-hop graph entity index)
	var slot1Lines []string
	if graphStore != nil && len(touched) > 0 {
		seen := make(map[string]bool)
		for _, f := range touched {
			nodes, err := graphStore.ImpactForFile(ctx, f, 5)
			if err != nil {
				continue
			}
			for _, n := range nodes {
				if seen[n.ID] || n.Derived {
					continue
				}
				if n.AuthorityTier != "TIER_0_SOVEREIGN" && n.AuthorityTier != "TIER_1_ARCHITECTURE" {
					continue
				}
				if activeScope != "" && !scope.Matches(n.Scope, activeScope, effectiveScopeMode) {
					continue
				}
				if mgr != nil {
					if pol, ok := mgr.Policy(); ok && !pol.ScopeAllowed(n.Scope) {
						continue
					}
				}
				seen[n.ID] = true
				whyTag := ""
				if req.IncludeWhy {
					reason := fmt.Sprintf("touched-file graph edge on %s (mode=%s)", f, effectiveScopeMode)
					whyTag = fmt.Sprintf(" [why: %s]", reason)
					res.Provenance = append(res.Provenance, BriefProvenanceItem{
						Slot:          "invariants",
						ID:            n.ID,
						Scope:         n.Scope,
						AuthorityTier: n.AuthorityTier,
						Reason:        reason,
					})
				}
				slot1Lines = append(slot1Lines, fmt.Sprintf("- [%s] (%s) %s%s", n.AuthorityTier, f, compactLine(n.Content, 160), whyTag))
				res.InvariantsCount++
				if len(slot1Lines) >= 5 {
					break
				}
			}
			if len(slot1Lines) >= 5 {
				break
			}
		}
	}
	if len(slot1Lines) == 0 && mgr != nil {
		// Fallback to active TIER_0/TIER_1 invariants for current repo & configured scope mode
		q := repoName + " architecture invariant security policy"
		if activeScope != "" {
			q = activeScope + " " + q
		}
		recalled, _ := mgr.Recall(ctx, brain.RecallRequest{
			Query:         q,
			AuthorityTier: "TIER_1_ARCHITECTURE",
			ActiveRepo:    repoName,
			ActiveBranch:  branch,
			Scope:         activeScope,
			ScopeMode:     effectiveScopeMode,
			ActiveScope:   activeScope,
			Hybrid:        true,
			Limit:         3,
		})
		for _, r := range recalled {
			scopeTag := ""
			if r.Node.Scope != "" {
				scopeTag = " (" + r.Node.Scope + ")"
			}
			whyTag := ""
			if req.IncludeWhy {
				reason := fmt.Sprintf("hybrid recall score=%.2f scope_mode=%s", r.Score, effectiveScopeMode)
				whyTag = fmt.Sprintf(" [why: %s]", reason)
				res.Provenance = append(res.Provenance, BriefProvenanceItem{
					Slot:          "invariants",
					ID:            r.Node.ID,
					Scope:         r.Node.Scope,
					AuthorityTier: r.Node.AuthorityTier,
					Reason:        reason,
				})
			}
			slot1Lines = append(slot1Lines, fmt.Sprintf("- [%s]%s %s%s", r.Node.AuthorityTier, scopeTag, compactLine(r.Node.Content, 160), whyTag))
			res.InvariantsCount++
		}
	}

	// Slot 2: Open High/Critical Observations + Pending Zero-Key Lens Inbox
	var slot2Lines []string
	if mgr != nil {
		pol, hasPol := mgr.Policy()
		var obs []*brain.MemoryNode
		if scopedStore, ok := mgr.Store().(storage.ScopeModeObservationStore); ok {
			obs, _ = scopedStore.ListObservationsByScopeMode(ctx, "", activeScope, effectiveScopeMode, "", "open", "high", 4)
		} else {
			obs, _ = mgr.ListObservations(ctx, "", "", "open", "high", 4)
		}
		for _, o := range obs {
			if hasPol && !pol.ScopeAllowed(o.Scope) {
				continue
			}
			if activeScope != "" && !scope.Matches(o.Scope, activeScope, effectiveScopeMode) {
				continue
			}
			res.OpenAlertsCount++
			slot2Lines = append(slot2Lines, fmt.Sprintf("- [%s/%s] %s", strings.ToUpper(o.Severity), o.SourceLens, compactLine(o.Content, 140)))
		}
	}
	if inboxStore != nil {
		var tickets []storage.PendingLensTicket
		if scopedInbox, ok := mgr.Store().(storage.ScopedInboxStore); ok {
			tickets, _ = scopedInbox.ListPendingTicketsScoped(ctx, "", "pending", activeScope, effectiveScopeMode, 10)
		} else {
			tickets, _ = inboxStore.ListPendingTickets(ctx, "", "pending", 10)
		}
		pol, hasPol := mgr.Policy()
		filteredTickets := make([]storage.PendingLensTicket, 0, len(tickets))
		for _, t := range tickets {
			if hasPol && !pol.ScopeAllowed(t.Scope) {
				continue
			}
			if activeScope != "" && !scope.Matches(t.Scope, activeScope, effectiveScopeMode) {
				continue
			}
			filteredTickets = append(filteredTickets, t)
		}
		res.PendingInboxCount = len(filteredTickets)
		if len(filteredTickets) > 0 {
			slot2Lines = append(slot2Lines, fmt.Sprintf("- [INBOX] %d pending commit lens ticket(s); oldest (%s): %s",
				len(filteredTickets), filteredTickets[0].LensName, compactLine(filteredTickets[0].Summary, 110)))
		}
	}

	// Slot 3: Recent Decisions & Dead-Ends on Repo/Branch
	var slot3Lines []string
	if mgr != nil {
		for _, cat := range []string{"dead_end", "decision"} {
			recalled, _ := mgr.Recall(ctx, brain.RecallRequest{
				Query:        repoName + " " + branch + " " + cat,
				Category:     cat,
				ActiveRepo:   repoName,
				ActiveBranch: branch,
				Scope:        activeScope,
				ScopeMode:    effectiveScopeMode,
				ActiveScope:  activeScope,
				Hybrid:       true,
				Limit:        2,
			})
			for _, r := range recalled {
				tag := strings.ToUpper(r.Node.Category)
				whyTag := ""
				if req.IncludeWhy {
					reason := fmt.Sprintf("recent %s recall score=%.2f scope_mode=%s", cat, r.Score, effectiveScopeMode)
					whyTag = fmt.Sprintf(" [why: %s]", reason)
					res.Provenance = append(res.Provenance, BriefProvenanceItem{
						Slot:          "decisions",
						ID:            r.Node.ID,
						Scope:         r.Node.Scope,
						AuthorityTier: r.Node.AuthorityTier,
						Reason:        reason,
					})
				}
				slot3Lines = append(slot3Lines, fmt.Sprintf("- [%s] %s%s", tag, compactLine(r.Node.Content, 150), whyTag))
				res.DecisionsCount++
				if len(slot3Lines) >= 3 {
					break
				}
			}
			if len(slot3Lines) >= 3 {
				break
			}
		}
	}

	// Slot 4: <=2 Matched Guardrail Mentor Cards (<=120 tokens each) + Active Scratchpad Handoffs
	var slot4Lines []string
	var handoffLines []string
	if mgr != nil && mgr.Scratchpad() != nil {
		keys := mgr.Scratchpad().Keys(ctx)
		for _, k := range keys {
			if strings.HasPrefix(k, "handoff:") || k == "active_task" {
				if val, ok := mgr.Scratchpad().Get(ctx, k); ok {
					handoffLines = append(handoffLines, fmt.Sprintf("- [SCRATCHPAD:%s] %s", k, compactLine(val, 120)))
					if len(handoffLines) >= 2 {
						break
					}
				}
			}
		}
	}
	if mgr != nil && mgr.Store() != nil {
		mentorQuery, sdkHints := buildGuardrailQueryAndHints(repoName, touched, req.DetectedSDKs)
		if mentorQuery != "" || len(sdkHints) > 0 {
			var allowScope func(string) bool
			if pol, hasPol := mgr.Policy(); hasPol {
				allowScope = pol.ScopeAllowed
			}
			ml := lenses.NewSQLiteMentorLens(mgr.Store(), embedding.NewLocalHashEmbedder(128))
			if nudges, err := ml.MatchContextScoped(ctx, mentorQuery, sdkHints, activeScope, effectiveScopeMode, allowScope, lenses.MaxMentorNudgeCards); err == nil {
				for _, n := range nudges {
					cardLine := formatGuardrailLine(n)
					if req.IncludeWhy {
						reason := fmt.Sprintf("mentor guardrail score=%.2f tier=%s", n.Score, n.AuthorityTier)
						if n.Scope != "" {
							reason += " scope=" + n.Scope
						}
						res.Provenance = append(res.Provenance, BriefProvenanceItem{
							Slot:          "guardrails",
							ID:            n.CardID,
							Scope:         n.Scope,
							AuthorityTier: n.AuthorityTier,
							Reason:        reason,
						})
					}
					slot4Lines = append(slot4Lines, cardLine)
					res.MentorNudgesCount++
					if res.MentorNudgesCount >= lenses.MaxMentorNudgeCards {
						break
					}
				}
			}
		}
	}
	slot4Lines = append(slot4Lines, handoffLines...)
	if mgr != nil && mgr.Store() != nil && len(touched) > 0 {
		var allowScope func(string) bool
		if pol, hasPol := mgr.Policy(); hasPol {
			allowScope = pol.ScopeAllowed
		}
		hsRepoRoot := repoDir
		if gitCtx.IsGit && gitCtx.RepoPath != "" {
			hsRepoRoot = gitCtx.RepoPath
		}
		if hs, hsErr := coverage.FindBriefTestGapHotspot(ctx, mgr.Store(), coverage.BriefHotspotOptions{
			Scope:        activeScope,
			ScopeMode:    effectiveScopeMode,
			AllowScope:   allowScope,
			RepoRoot:     hsRepoRoot,
			TouchedFiles: touched,
		}); hsErr == nil && hs != nil {
			hsLine := formatTestGapHotspotLine(hs)
			if hsLine != "" {
				slot4Lines = append(slot4Lines, hsLine)
				res.TestGapHotspotCount = 1
				if req.IncludeWhy {
					reason := fmt.Sprintf("recurring %s (%dx CRIT/HIGH, unverified=%d, below_median=%t)", hs.PatternKey, hs.Occurrences, hs.UnverifiedCount, hs.BelowMedian)
					res.Provenance = append(res.Provenance, BriefProvenanceItem{
						Slot:   "guardrails",
						Scope:  hs.Scope,
						Reason: reason,
					})
				}
			}
		}
	}

	// Assemble with downward rollover and strict hard ceiling
	header := fmt.Sprintf("<coppermind_brief repo=%q branch=%q>\n", repoName, branch)
	if activeScope != "" {
		header = fmt.Sprintf("<coppermind_brief repo=%q branch=%q scope=%q>\n", repoName, branch, activeScope)
	}
	footer := "</coppermind_brief>"
	avail := maxChars - len(header) - len(footer)
	if avail < 200 {
		avail = 200
	}

	sections := []struct {
		title  string
		lines  []string
		budget int
	}{
		{"## Invariants", slot1Lines, slot1Budget},
		{"## Alerts & Inbox", slot2Lines, slot2Budget},
		{"## Recent Decisions & Dead-Ends", slot3Lines, slot3Budget},
		{"## Guardrails", slot4Lines, slot4Budget},
	}

	var body strings.Builder
	rollover := 0
	for _, sec := range sections {
		if len(sec.lines) == 0 {
			rollover += sec.budget
			continue
		}
		secBudget := sec.budget + rollover
		rollover = 0
		chunk := sec.title + "\n" + strings.Join(sec.lines, "\n") + "\n"
		if len(chunk) > secBudget {
			chunk = truncateBudget(chunk, secBudget)
		}
		if body.Len()+len(chunk) > avail {
			remaining := avail - body.Len()
			if remaining > 24 {
				body.WriteString(truncateBudget(chunk, remaining))
			}
			break
		}
		body.WriteString(chunk)
		if secBudget > len(chunk) {
			rollover += secBudget - len(chunk)
		}
	}

	if body.Len() == 0 {
		body.WriteString("No active invariants, alerts, or recent decisions matched this workspace.\n")
	}

	md := header + body.String() + footer
	if len(md) > maxChars {
		md = truncateBudget(md, maxChars-len(footer)) + footer
	}

	res.Markdown = md
	res.EstimatedTokens = (len(md) + charsPerToken - 1) / charsPerToken
	res.Duration = time.Since(start)
	return res, nil
}

// MarshalJSONOutput serializes the brief result as indented JSON.
func (r *BriefResult) MarshalJSONOutput() (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func detectDirtyFiles(ctx context.Context, repoDir string) []string {
	tctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(tctx, "git", "-c", "core.fsmonitor=", "status", "--porcelain")
	if repoDir != "" {
		cmd.Dir = repoDir
	}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		if len(line) < 4 {
			continue
		}
		p := strings.TrimSpace(line[3:])
		if idx := strings.Index(p, " -> "); idx >= 0 {
			p = strings.TrimSpace(p[idx+4:])
		}
		if p != "" {
			files = append(files, filepath.ToSlash(p))
		}
		if len(files) >= 12 {
			break
		}
	}
	return files
}

func compactLine(s string, max int) string {
	clean := strings.Join(strings.Fields(s), " ")
	runes := []rune(clean)
	if len(runes) <= max {
		return clean
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return strings.TrimSpace(string(runes[:max-3])) + "..."
}

func truncateBudget(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 4 {
		return string(runes[:max])
	}
	return strings.TrimRight(string(runes[:max-4]), " \t") + "...\n"
}

var guardrailExtHints = map[string]string{
	".go":    "go",
	".py":    "python",
	".ts":    "typescript",
	".tsx":   "typescript",
	".js":    "javascript",
	".jsx":   "javascript",
	".rs":    "rust",
	".swift": "swift",
	".kt":    "kotlin",
	".sql":   "sql",
	".yaml":  "yaml",
	".yml":   "yaml",
	".sh":    "shell",
}

var guardrailPathHints = []string{
	"mcp", "sqlite", "sql", "postgres", "auth", "authz", "oauth", "crypto", "hmac",
	"hook", "sandbox", "exec", "http", "router", "handler", "api", "rag", "prompt",
	"llm", "parser", "filepath", "symlink", "merkle", "secret", "redact", "sanitize",
}

func buildGuardrailQueryAndHints(repoName string, touched []string, explicitSDKs []string) (string, []string) {
	var queryParts []string
	if strings.TrimSpace(repoName) != "" {
		queryParts = append(queryParts, strings.TrimSpace(repoName))
	}
	seenSDK := make(map[string]struct{})
	var sdkHints []string
	addSDK := func(tok string) {
		t := strings.ToLower(strings.TrimSpace(tok))
		if t == "" {
			return
		}
		if _, dup := seenSDK[t]; dup {
			return
		}
		seenSDK[t] = struct{}{}
		sdkHints = append(sdkHints, t)
	}
	const maxExplicitSDKs = 16
	for i, s := range explicitSDKs {
		if i >= maxExplicitSDKs {
			break
		}
		addSDK(s)
	}
	for _, f := range touched {
		clean := filepath.ToSlash(strings.TrimSpace(f))
		if clean == "" {
			continue
		}
		queryParts = append(queryParts, clean)
		lower := strings.ToLower(clean)
		if ext := strings.ToLower(filepath.Ext(lower)); ext != "" {
			if hint, ok := guardrailExtHints[ext]; ok {
				addSDK(hint)
			}
		}
		if strings.Contains(lower, "dockerfile") {
			addSDK("docker")
		}
		if strings.Contains(lower, ".github/workflows/") {
			addSDK("actions")
		}
		for _, kw := range guardrailPathHints {
			if strings.Contains(lower, kw) {
				addSDK(kw)
			}
		}
	}
	return strings.TrimSpace(strings.Join(queryParts, " ")), sdkHints
}

func formatGuardrailLine(n lenses.MentorNudge) string {
	tag := "MENTOR"
	if n.Derived {
		if cTag := compactLine(n.CapsuleTag, capsule.MaxDistilledCapsuleNameLen); cTag != "" {
			tag = "GUARDRAIL|" + capsule.TierMentorCapsule + "|" + cTag
		} else {
			tag = "GUARDRAIL|" + capsule.TierMentorCapsule
		}
	}
	title := compactLine(n.Title, 64)
	secDef := compactLine(n.SecureDefault, 110)
	line := fmt.Sprintf("- [%s] %s: %s", tag, title, secDef)
	for lenses.EstimateTokens(line) > lenses.MaxMentorNudgeTokens && len([]rune(secDef)) > 24 {
		secDef = compactLine(secDef, len([]rune(secDef))-16)
		line = fmt.Sprintf("- [%s] %s: %s", tag, title, secDef)
	}
	for lenses.EstimateTokens(line) > lenses.MaxMentorNudgeTokens && len([]rune(title)) > 16 {
		title = compactLine(title, len([]rune(title))-8)
		line = fmt.Sprintf("- [%s] %s: %s", tag, title, secDef)
	}
	if lenses.EstimateTokens(line) > lenses.MaxMentorNudgeTokens {
		words := strings.Fields(line)
		if len(words) > lenses.MaxMentorNudgeTokens {
			line = strings.Join(words[:lenses.MaxMentorNudgeTokens], " ")
		}
		maxChars := lenses.MaxMentorNudgeTokens * charsPerToken
		if len([]rune(line)) > maxChars {
			line = compactLine(line, maxChars)
		}
	}
	return line
}

func formatTestGapHotspotLine(hs *coverage.BriefTestGapHotspot) string {
	if hs == nil {
		return ""
	}
	details := []string{fmt.Sprintf("%dx CRIT/HIGH", hs.Occurrences)}
	if hs.MissingProofCount > 0 {
		details = append(details, "no test proof")
	} else if hs.UnverifiedCount > 0 {
		details = append(details, "unverified proof")
	}
	if hs.FileCoveragePct != nil && hs.BelowMedian && hs.RepoMedianPct != nil {
		details = append(details, fmt.Sprintf("%.0f%% cov < %.0f%% med", *hs.FileCoveragePct, *hs.RepoMedianPct))
	} else if hs.FileCoveragePct != nil {
		details = append(details, fmt.Sprintf("%.0f%% cov", *hs.FileCoveragePct))
	}
	xmlEsc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	fileStr := xmlEsc.Replace(compactLine(hs.FilePath, 48))
	patStr := xmlEsc.Replace(compactLine(hs.PatternKey, 28))
	detailStr := strings.Join(details, ", ")
	line := fmt.Sprintf("- [TEST-GAP] %s: %s (%s)", fileStr, patStr, detailStr)
	for lenses.EstimateTokens(line) > MaxTestGapHotspotTokens && len([]rune(fileStr)) > 16 {
		fileStr = compactLine(fileStr, len([]rune(fileStr))-8)
		line = fmt.Sprintf("- [TEST-GAP] %s: %s (%s)", fileStr, patStr, detailStr)
	}
	for lenses.EstimateTokens(line) > MaxTestGapHotspotTokens && len([]rune(patStr)) > 12 {
		patStr = compactLine(patStr, len([]rune(patStr))-6)
		line = fmt.Sprintf("- [TEST-GAP] %s: %s (%s)", fileStr, patStr, detailStr)
	}
	if lenses.EstimateTokens(line) > MaxTestGapHotspotTokens {
		words := strings.Fields(line)
		for len(words) > 4 && lenses.EstimateTokens(strings.Join(words, " ")) > MaxTestGapHotspotTokens {
			words = words[:len(words)-1]
		}
		line = strings.Join(words, " ")
		maxChars := MaxTestGapHotspotTokens * charsPerToken
		if len([]rune(line)) > maxChars {
			line = compactLine(line, maxChars)
		}
	}
	return line
}
