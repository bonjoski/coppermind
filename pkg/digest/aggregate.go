package digest

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/project"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
	_ "modernc.org/sqlite"
)

type clusterKey struct {
	ruleID string
	cwe    string
}

type clusterAcc struct {
	cluster      BlindSpotCluster
	maxSevWeight float64
	sessionsSet  map[string]struct{}
	filesSet     map[string]struct{}
	explSet      map[string]struct{}
	remSet       map[string]struct{}
}

// AggregateBlindSpotsFromDB opens dbPath using Coppermind's fail-closed sidecar checks
// and a strict ?mode=ro read-only SQLite URI, aggregates recurring security_chain_finding
// blind spots over the requested 14-30 day (1..365) sprint window, and attaches own-repo
// AST-indexed known-good reference snippets.
func AggregateBlindSpotsFromDB(ctx context.Context, dbPath string, opts AggregateOptions) (*DigestReport, error) {
	normOpts, err := normalizeAggregateOptions(opts)
	if err != nil {
		return nil, err
	}

	dbBytes, walBytes, _, exists, err := project.VerifySafeSQLiteSidecars(dbPath)
	if err != nil {
		return nil, err
	}
	windowEnd := normOpts.Now
	windowStart := windowEnd.Add(-time.Duration(normOpts.Days) * 24 * time.Hour)

	if !exists || dbBytes == 0 {
		return &DigestReport{
			Days:          normOpts.Days,
			WindowStart:   windowStart,
			WindowEnd:     windowEnd,
			Scope:         normOpts.Scope,
			RepoName:      normOpts.RepoName,
			ReadOnly:      true,
			TotalFindings: 0,
			Clusters:      []BlindSpotCluster{},
		}, nil
	}

	dsn := project.ReadOnlyURI(dbPath, walBytes == 0)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed opening read-only sqlite snapshot: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(2)

	return AggregateBlindSpotsRO(ctx, db, normOpts)
}

// AggregateBlindSpotsRO executes the 14-30 day CWE/pattern blind-spot aggregation against
// an existing read-only *sql.DB snapshot connection without performing any mutations.
func AggregateBlindSpotsRO(ctx context.Context, db *sql.DB, opts AggregateOptions) (*DigestReport, error) {
	if db == nil {
		return nil, fmt.Errorf("sqlite db is required")
	}
	normOpts, err := normalizeAggregateOptions(opts)
	if err != nil {
		return nil, err
	}

	windowEnd := normOpts.Now
	windowStart := windowEnd.Add(-time.Duration(normOpts.Days) * 24 * time.Hour)

	rows, err := db.QueryContext(ctx, `
		SELECT id, session_id, content, metadata_json, created_at, expires_at, severity, scope
		FROM memory_nodes
		WHERE category = ?
		  AND derived = 0
		  AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)
		ORDER BY created_at DESC
		LIMIT 10000
	`, CategorySecurityChainFinding)
	if err != nil {
		return nil, fmt.Errorf("failed querying security chain findings: %w", err)
	}
	defer rows.Close()

	nowNano := windowEnd.UnixNano()
	groups := make(map[clusterKey]*clusterAcc)
	totalFindings := 0

	for rows.Next() {
		var (
			id, sessionID, content string
			metaJSON, rowScope     sql.NullString
			rowSeverity            sql.NullString
			createdAtNano          int64
			expiresAtNano          sql.NullInt64
		)
		if scanErr := rows.Scan(&id, &sessionID, &content, &metaJSON, &createdAtNano, &expiresAtNano, &rowSeverity, &rowScope); scanErr != nil {
			return nil, scanErr
		}
		if expiresAtNano.Valid && expiresAtNano.Int64 > 0 && expiresAtNano.Int64 < nowNano {
			continue
		}
		if (normOpts.Scope != "" || normOpts.ScopeMode == scope.ModeExact) &&
			!scope.Matches(rowScope.String, normOpts.Scope, normOpts.ScopeMode) {
			continue
		}

		var meta map[string]string
		if metaJSON.Valid && len(metaJSON.String) > 0 {
			_ = json.Unmarshal([]byte(metaJSON.String), &meta)
		}
		if normOpts.RepoName != "" && !strings.EqualFold(meta["git_repo"], normOpts.RepoName) {
			continue
		}

		effTime := effectiveFindingTime(createdAtNano, meta)
		if effTime.Before(windowStart) {
			continue
		}

		ruleID, cwe, sev := extractRuleCWESeverity(meta, rowSeverity.String, content)
		if ruleID == "" {
			ruleID = "UNKNOWN-RULE"
		}
		if cwe == "" {
			cwe = "CWE-UNKNOWN"
		}

		sevWeight := severityWeight(sev)
		sess := strings.TrimSpace(meta["session_id"])
		if sess == "" {
			sess = strings.TrimSpace(sessionID)
		}

		key := clusterKey{ruleID: ruleID, cwe: cwe}
		acc, ok := groups[key]
		if !ok {
			acc = &clusterAcc{
				cluster: BlindSpotCluster{
					RuleID:      ruleID,
					CWE:         cwe,
					MaxSeverity: sev,
					FirstSeen:   effTime,
					LastSeen:    effTime,
				},
				maxSevWeight: sevWeight,
				sessionsSet:  make(map[string]struct{}),
				filesSet:     make(map[string]struct{}),
				explSet:      make(map[string]struct{}),
				remSet:       make(map[string]struct{}),
			}
			groups[key] = acc
		}

		acc.cluster.Count++
		acc.cluster.Score += sevWeight
		totalFindings++

		if sevWeight > acc.maxSevWeight {
			acc.maxSevWeight = sevWeight
			acc.cluster.MaxSeverity = sev
		}
		if effTime.Before(acc.cluster.FirstSeen) {
			acc.cluster.FirstSeen = effTime
		}
		if effTime.After(acc.cluster.LastSeen) {
			acc.cluster.LastSeen = effTime
		}
		if sess != "" {
			acc.sessionsSet[sess] = struct{}{}
		}
		if rawFiles := meta["files"]; rawFiles != "" {
			for _, f := range strings.Split(rawFiles, ",") {
				cf := sanitizeSingleLineBounded(f, 256)
				if cf != "" {
					acc.filesSet[cf] = struct{}{}
				}
			}
		}

		expl, rem := extractExplanationAndRemediation(content)
		if expl != "" && len(acc.cluster.SampleExplanations) < 3 {
			if sec, sErr := security.SanitizeMemory(expl); sErr == nil {
				cleanExpl := sanitizeSingleLineBounded(sec.SanitizedText, 256)
				if _, seen := acc.explSet[cleanExpl]; !seen && cleanExpl != "" {
					acc.explSet[cleanExpl] = struct{}{}
					acc.cluster.SampleExplanations = append(acc.cluster.SampleExplanations, cleanExpl)
				}
			}
		}
		if rem != "" && len(acc.cluster.SampleRemediations) < 2 {
			if sec, sErr := security.SanitizeMemory(rem); sErr == nil {
				cleanRem := sanitizeSingleLineBounded(sec.SanitizedText, 256)
				if _, seen := acc.remSet[cleanRem]; !seen && cleanRem != "" {
					acc.remSet[cleanRem] = struct{}{}
					acc.cluster.SampleRemediations = append(acc.cluster.SampleRemediations, cleanRem)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	accs := make([]*clusterAcc, 0, len(groups))
	for _, acc := range groups {
		for s := range acc.sessionsSet {
			acc.cluster.Sessions = append(acc.cluster.Sessions, s)
		}
		sort.Strings(acc.cluster.Sessions)

		for f := range acc.filesSet {
			acc.cluster.Files = append(acc.cluster.Files, f)
		}
		sort.Strings(acc.cluster.Files)
		if len(acc.cluster.Files) > 10 {
			acc.cluster.Files = acc.cluster.Files[:10]
		}
		accs = append(accs, acc)
	}

	sort.Slice(accs, func(i, j int) bool {
		if accs[i].cluster.Score != accs[j].cluster.Score {
			return accs[i].cluster.Score > accs[j].cluster.Score
		}
		if accs[i].cluster.Count != accs[j].cluster.Count {
			return accs[i].cluster.Count > accs[j].cluster.Count
		}
		if accs[i].maxSevWeight != accs[j].maxSevWeight {
			return accs[i].maxSevWeight > accs[j].maxSevWeight
		}
		if !accs[i].cluster.LastSeen.Equal(accs[j].cluster.LastSeen) {
			return accs[i].cluster.LastSeen.After(accs[j].cluster.LastSeen)
		}
		if accs[i].cluster.RuleID != accs[j].cluster.RuleID {
			return accs[i].cluster.RuleID < accs[j].cluster.RuleID
		}
		return accs[i].cluster.CWE < accs[j].cluster.CWE
	})

	if len(accs) > normOpts.Limit {
		accs = accs[:normOpts.Limit]
	}

	clusters := make([]BlindSpotCluster, 0, len(accs))
	for _, acc := range accs {
		cl := acc.cluster
		if !normOpts.SkipReferenceLookup {
			snippets, lErr := LookupKnownGoodSnippetsRO(ctx, db, cl, LookupOptions{
				RepoName:    normOpts.RepoName,
				Scope:       normOpts.Scope,
				ScopeMode:   normOpts.ScopeMode,
				MaxSnippets: normOpts.MaxSnippets,
			})
			if lErr != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			cl.ReferenceSnippets = snippets
		}
		clusters = append(clusters, cl)
	}

	return &DigestReport{
		Days:          normOpts.Days,
		WindowStart:   windowStart,
		WindowEnd:     windowEnd,
		Scope:         normOpts.Scope,
		RepoName:      normOpts.RepoName,
		ReadOnly:      true,
		TotalFindings: totalFindings,
		Clusters:      clusters,
	}, nil
}

func normalizeAggregateOptions(opts AggregateOptions) (AggregateOptions, error) {
	if opts.Days == 0 {
		opts.Days = DefaultDigestDays
	}
	if opts.Days < MinDigestDays || opts.Days > MaxDigestDays {
		return opts, fmt.Errorf("%w: got %d", ErrInvalidWindowDays, opts.Days)
	}
	if opts.Limit <= 0 {
		opts.Limit = DefaultMaxBlindSpots
	}
	if opts.Limit > 100 {
		opts.Limit = 100
	}
	if opts.MaxSnippets <= 0 {
		opts.MaxSnippets = 2
	}
	if opts.MaxSnippets > 5 {
		opts.MaxSnippets = 5
	}
	normScope, err := scope.Normalize(opts.Scope)
	if err != nil {
		return opts, err
	}
	opts.Scope = normScope
	if opts.ScopeMode != "" {
		parsed, err := scope.ParseMode(string(opts.ScopeMode))
		if err != nil {
			return opts, err
		}
		opts.ScopeMode = parsed
	} else if opts.Scope != "" {
		opts.ScopeMode = scope.ModeAncestors
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	} else {
		opts.Now = opts.Now.UTC()
	}
	opts.RepoName = strings.TrimSpace(opts.RepoName)
	return opts, nil
}

func effectiveFindingTime(createdAtNano int64, meta map[string]string) time.Time {
	eff := time.Unix(0, createdAtNano).UTC()
	if meta != nil {
		if ended := strings.TrimSpace(meta["ended_at"]); ended != "" {
			if parsed, err := time.Parse(time.RFC3339, ended); err == nil {
				pUTC := parsed.UTC()
				if pUTC.Before(eff) {
					eff = pUTC
				}
			}
		}
	}
	return eff
}

func extractRuleCWESeverity(meta map[string]string, rowSeverity, content string) (ruleID, cwe, severity string) {
	if meta != nil {
		ruleID = sanitizeSingleLineBounded(meta["rule_id"], 128)
		cwe = normalizeCWE(meta["cwe"])
		if s, ok := normalizeSeverity(meta["severity"]); ok {
			severity = s
		}
	}
	if severity == "" {
		if s, ok := normalizeSeverity(rowSeverity); ok {
			severity = s
		} else {
			severity = "MEDIUM"
		}
	}
	if ruleID == "" || cwe == "" {
		for _, tok := range strings.Fields(content) {
			if ruleID == "" && strings.HasPrefix(tok, "rule=") {
				ruleID = sanitizeSingleLineBounded(strings.TrimPrefix(tok, "rule="), 128)
			}
			if cwe == "" && strings.HasPrefix(tok, "cwe=") {
				cwe = normalizeCWE(strings.TrimPrefix(tok, "cwe="))
			}
		}
	}
	return ruleID, cwe, severity
}

func extractExplanationAndRemediation(content string) (expl, rem string) {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Explanation:") && expl == "" {
			expl = strings.TrimSpace(strings.TrimPrefix(trimmed, "Explanation:"))
		} else if strings.HasPrefix(trimmed, "Remediation:") && rem == "" {
			rem = strings.TrimSpace(strings.TrimPrefix(trimmed, "Remediation:"))
		}
	}
	if expl == "" {
		expl = strings.TrimSpace(content)
	}
	return expl, rem
}

func severityWeight(sev string) float64 {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 4.0
	case "HIGH":
		return 3.0
	case "MEDIUM":
		return 2.0
	case "LOW":
		return 1.0
	default:
		return 1.0
	}
}
