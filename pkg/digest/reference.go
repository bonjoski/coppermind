package digest

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
)

type patternProfile struct {
	keywords     []string
	positives    []*regexp.Regexp
	antiPatterns []*regexp.Regexp
}

var (
	universalAntiPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)InsecureSkipVerify\s*[:=]\s*true`),
		regexp.MustCompile(`(?i)NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0`),
		regexp.MustCompile(`(?i)chmod\s+(?:-R\s+)?0?777\b`),
		regexp.MustCompile(`(?i)\b0o?777\b`),
		regexp.MustCompile(`(?i)Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']`),
		regexp.MustCompile(`(?i)AllowAllOrigins\s*[:=]\s*true`),
	}

	cweProfiles = map[string]patternProfile{
		"CWE-295": {
			keywords: []string{"tls", "Config", "MinVersion", "VersionTLS13", "VersionTLS12", "RootCAs", "VerifyPeerCertificate", "ServerName"},
			positives: []*regexp.Regexp{
				regexp.MustCompile(`\btls\.Config\b`),
				regexp.MustCompile(`\bMinVersion\s*:\s*tls\.VersionTLS1[23]\b`),
				regexp.MustCompile(`\bInsecureSkipVerify\s*:\s*false\b`),
				regexp.MustCompile(`\bRootCAs\s*:`),
				regexp.MustCompile(`\bVerifyPeerCertificate\b`),
			},
			antiPatterns: []*regexp.Regexp{
				regexp.MustCompile(`(?i)MinVersion\s*:\s*tls\.Version(?:TLS10|TLS11|SSL30)`),
			},
		},
		"CWE-942": {
			keywords: []string{"cors", "AllowedOrigins", "Access-Control-Allow-Origin", "Origin"},
			positives: []*regexp.Regexp{
				regexp.MustCompile(`(?i)\bAllowedOrigins\b`),
				regexp.MustCompile(`(?i)Access-Control-Allow-Origin`),
				regexp.MustCompile(`(?i)\bcheckOrigin\b|\ballowedOrigin`),
			},
		},
		"CWE-693": {
			keywords: []string{"OpenRoot", "O_NOFOLLOW", "Lstat", "0600", "0o600", "0700", "0o700", "seccomp", "Landlock"},
			positives: []*regexp.Regexp{
				regexp.MustCompile(`\bos\.OpenRoot\b`),
				regexp.MustCompile(`\bO_NOFOLLOW\b`),
				regexp.MustCompile(`\bos\.Lstat\b|\broot\.Lstat\b`),
				regexp.MustCompile(`\b0o?[67]00\b`),
			},
		},
		"CWE-200": {
			keywords: []string{"SanitizeMemory", "ScrubText", "FingerprintSecret", "HMAC", "Redact", "secret", "fingerprint"},
			positives: []*regexp.Regexp{
				regexp.MustCompile(`\bSanitizeMemory\b`),
				regexp.MustCompile(`\bScrubText\b|\bScrub\b`),
				regexp.MustCompile(`\bFingerprintSecret\b`),
				regexp.MustCompile(`\bhmac\.New\b|\bsha512\b`),
			},
			antiPatterns: []*regexp.Regexp{
				regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+)?PRIVATE KEY-----`),
				regexp.MustCompile(`\bos\.Environ\s*\(`),
			},
		},
		"CWE-532": {
			keywords: []string{"SanitizeMemory", "ScrubText", "Redact", "FingerprintSecret", "slog", "Mask"},
			positives: []*regexp.Regexp{
				regexp.MustCompile(`\bSanitizeMemory\b`),
				regexp.MustCompile(`\bScrubText\b|\bRedact\b`),
				regexp.MustCompile(`\bFingerprintSecret\b`),
			},
			antiPatterns: []*regexp.Regexp{
				regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+)?PRIVATE KEY-----`),
			},
		},
		"CWE-829": {
			keywords: []string{"sha512", "sha256", "Verify", "allowlist", "OpenRoot", "checksum"},
			positives: []*regexp.Regexp{
				regexp.MustCompile(`\bsha512\b|\bsha256\b`),
				regexp.MustCompile(`\bVerify[A-Za-z0-9_]*\b`),
				regexp.MustCompile(`\bOpenRoot\b`),
			},
			antiPatterns: []*regexp.Regexp{
				regexp.MustCompile(`(?i)curl\s+[^|\n]+\|\s*(?:sh|bash)`),
				regexp.MustCompile(`(?i)--allow-unauthenticated`),
			},
		},
		"CWE-494": {
			keywords: []string{"sha512", "sha256", "Verify", "checksum", "digest"},
			positives: []*regexp.Regexp{
				regexp.MustCompile(`\bsha512\b|\bsha256\b`),
				regexp.MustCompile(`\bVerify[A-Za-z0-9_]*\b`),
			},
		},
	}

	ruleToDefaultCWE = map[string]string{
		"TM-CHAIN-DOWNGRADE":   "CWE-295",
		"TM-CHAIN-SECRET-LEAK": "CWE-200",
		"TM-CHAIN-DEP-DRIFT":   "CWE-829",
	}
)

type codeCandidate struct {
	nodeID    string
	content   string
	scope     string
	meta      map[string]string
	ftsMatched bool
}

// LookupKnownGoodSnippetsRO queries AST-indexed local workspace code chunks over a read-only
// ?mode=ro SQLite connection and returns verified known-good reference snippets for cluster.
func LookupKnownGoodSnippetsRO(ctx context.Context, db *sql.DB, cluster BlindSpotCluster, opts LookupOptions) ([]ReferenceSnippet, error) {
	if db == nil {
		return nil, fmt.Errorf("sqlite db is required")
	}
	normOpts, err := normalizeLookupOptions(opts)
	if err != nil {
		return nil, err
	}

	profile, searchTerms := buildSearchProfile(cluster)
	ftsIDs := make(map[string]bool)
	var orderedFTSIDs []string

	if ftsQuery := buildSafeFTSQuery(searchTerms); ftsQuery != "" {
		rows, qErr := db.QueryContext(ctx, `
			SELECT id FROM memory_fts WHERE memory_fts MATCH ? ORDER BY bm25(memory_fts) LIMIT 60
		`, ftsQuery)
		if qErr == nil {
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err == nil && id != "" && !ftsIDs[id] {
					ftsIDs[id] = true
					orderedFTSIDs = append(orderedFTSIDs, id)
				}
			}
			_ = rows.Close()
		}
	}

	var candidates []codeCandidate
	seenIDs := make(map[string]bool)

	appendCandidate := func(id, content, rowScope string, meta map[string]string) bool {
		if seenIDs[id] {
			return false
		}
		if (normOpts.Scope != "" || normOpts.ScopeMode == scope.ModeExact) &&
			!scope.Matches(rowScope, normOpts.Scope, normOpts.ScopeMode) {
			return false
		}
		if normOpts.RepoName != "" && (meta == nil || !strings.EqualFold(meta["git_repo"], normOpts.RepoName)) {
			return false
		}
		seenIDs[id] = true
		candidates = append(candidates, codeCandidate{
			nodeID:     id,
			content:    content,
			scope:      rowScope,
			meta:       meta,
			ftsMatched: ftsIDs[id],
		})
		return true
	}

	// 1. Fetch FTS5-matched AST code chunks directly first so large vaults never drop BM25 hits.
	if len(orderedFTSIDs) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(orderedFTSIDs)), ",")
		args := make([]any, 0, len(orderedFTSIDs))
		for _, id := range orderedFTSIDs {
			args = append(args, id)
		}
		ftsRows, fErr := db.QueryContext(ctx, `
			SELECT id, content, metadata_json, scope
			FROM memory_nodes
			WHERE id IN (`+placeholders+`)
			  AND category = 'code'
			  AND provenance = 'TRUST_LOCAL_WORKSPACE'
			  AND derived = 0
			  AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)
		`, args...)
		if fErr == nil {
			for ftsRows.Next() {
				var (
					id, content        string
					metaJSON, rowScope sql.NullString
				)
				if err := ftsRows.Scan(&id, &content, &metaJSON, &rowScope); err != nil {
					_ = ftsRows.Close()
					return nil, err
				}
				var meta map[string]string
				if metaJSON.Valid && len(metaJSON.String) > 0 {
					_ = json.Unmarshal([]byte(metaJSON.String), &meta)
				}
				appendCandidate(id, content, rowScope.String, meta)
			}
			if err := ftsRows.Err(); err != nil {
				_ = ftsRows.Close()
				return nil, err
			}
			_ = ftsRows.Close()
		}
	}

	// 2. Bounded recency fallback with optional SQL scope predicate, collecting up to 400 matching candidates.
	fallbackSQL := `
		SELECT id, content, metadata_json, scope
		FROM memory_nodes
		WHERE category = 'code'
		  AND provenance = 'TRUST_LOCAL_WORKSPACE'
		  AND derived = 0
		  AND (lifecycle_status = 'ACTIVE' OR lifecycle_status = '' OR lifecycle_status IS NULL)`
	var fallbackArgs []any
	fallbackSQL, fallbackArgs = appendSQLScopePredicate(fallbackSQL, fallbackArgs, normOpts.Scope, normOpts.ScopeMode)
	fallbackSQL += ` ORDER BY updated_at DESC LIMIT 2000`

	rows, err := db.QueryContext(ctx, fallbackSQL, fallbackArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id, content        string
			metaJSON, rowScope sql.NullString
		)
		if err := rows.Scan(&id, &content, &metaJSON, &rowScope); err != nil {
			return nil, err
		}
		var meta map[string]string
		if metaJSON.Valid && len(metaJSON.String) > 0 {
			_ = json.Unmarshal([]byte(metaJSON.String), &meta)
		}
		appendCandidate(id, content, rowScope.String, meta)
		if len(candidates) >= 400 {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return scoreAndSelectSnippets(candidates, cluster, profile, searchTerms, normOpts), nil
}

// LookupKnownGoodSnippets queries AST-indexed own-repo code chunks via brain.Manager hybrid recall
// and applies the same anti-pattern rejection and AST scoring pipeline.
func LookupKnownGoodSnippets(ctx context.Context, mgr *brain.Manager, cluster BlindSpotCluster, opts LookupOptions) ([]ReferenceSnippet, error) {
	if mgr == nil {
		return nil, fmt.Errorf("brain manager is required")
	}
	normOpts, err := normalizeLookupOptions(opts)
	if err != nil {
		return nil, err
	}

	profile, searchTerms := buildSearchProfile(cluster)
	queryText := strings.Join(searchTerms, " ")
	if strings.TrimSpace(queryText) == "" {
		queryText = cluster.CWE + " " + cluster.RuleID
	}

	results, err := mgr.Recall(ctx, brain.RecallRequest{
		Query:      queryText,
		Category:   "code",
		Provenance: brain.ProvenanceLocalWorkspace,
		GitRepo:    normOpts.RepoName,
		Scope:      normOpts.Scope,
		ScopeMode:  normOpts.ScopeMode,
		Hybrid:     true,
		Limit:      40,
	})
	if err != nil {
		return nil, err
	}

	candidates := make([]codeCandidate, 0, len(results))
	for _, r := range results {
		if r == nil || r.Node == nil || r.Node.Derived || r.Node.Provenance != brain.ProvenanceLocalWorkspace {
			continue
		}
		candidates = append(candidates, codeCandidate{
			nodeID:     r.Node.ID,
			content:    r.Node.Content,
			scope:      r.Node.Scope,
			meta:       r.Node.Metadata,
			ftsMatched: true,
		})
	}

	return scoreAndSelectSnippets(candidates, cluster, profile, searchTerms, normOpts), nil
}

func normalizeLookupOptions(opts LookupOptions) (LookupOptions, error) {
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
	opts.RepoName = strings.TrimSpace(opts.RepoName)
	return opts, nil
}

func buildSearchProfile(cluster BlindSpotCluster) (patternProfile, []string) {
	cwe := normalizeCWE(cluster.CWE)
	prof, ok := cweProfiles[cwe]
	if !ok {
		if mapped, hasRule := ruleToDefaultCWE[strings.ToUpper(strings.TrimSpace(cluster.RuleID))]; hasRule {
			prof = cweProfiles[mapped]
			ok = true
		}
	}

	termSet := make(map[string]struct{})
	var terms []string
	addTerm := func(t string) {
		clean := strings.TrimSpace(t)
		if len(clean) < 2 {
			return
		}
		low := strings.ToLower(clean)
		if _, seen := termSet[low]; seen {
			return
		}
		termSet[low] = struct{}{}
		terms = append(terms, clean)
	}

	if ok {
		for _, kw := range prof.keywords {
			addTerm(kw)
		}
	}

	for _, s := range cluster.SampleRemediations {
		for _, tok := range extractSafeIdentifierTokens(s) {
			addTerm(tok)
		}
	}
	for _, s := range cluster.SampleExplanations {
		for _, tok := range extractSafeIdentifierTokens(s) {
			addTerm(tok)
		}
	}
	if len(terms) > 16 {
		terms = terms[:16]
	}
	return prof, terms
}

func scoreAndSelectSnippets(
	candidates []codeCandidate,
	cluster BlindSpotCluster,
	profile patternProfile,
	searchTerms []string,
	opts LookupOptions,
) []ReferenceSnippet {
	flaggedFiles := make(map[string]bool, len(cluster.Files))
	for _, f := range cluster.Files {
		flaggedFiles[filepathNormalize(f)] = true
	}

	var scored []ReferenceSnippet
	seenLoc := make(map[string]bool)

	for _, cand := range candidates {
		if (opts.Scope != "" || opts.ScopeMode == scope.ModeExact) &&
			!scope.Matches(cand.scope, opts.Scope, opts.ScopeMode) {
			continue
		}
		if opts.RepoName != "" && (cand.meta == nil || !strings.EqualFold(cand.meta["git_repo"], opts.RepoName)) {
			continue
		}

		body := stripChunkHeader(cand.content)
		if strings.TrimSpace(body) == "" {
			continue
		}

		// Fail-closed anti-pattern rejection: never surface broken/vulnerable code as a reference.
		if matchesAnyRegex(body, universalAntiPatterns) || matchesAnyRegex(body, profile.antiPatterns) {
			continue
		}

		// Sanitize snippet before scoring/returning (reject raw private keys/secrets).
		secRes, secErr := security.SanitizeMemory(body)
		if secErr != nil {
			continue
		}
		cleanBody := secRes.SanitizedText

		posHits := 0
		for _, re := range profile.positives {
			if re.MatchString(cleanBody) {
				posHits++
			}
		}

		lowerBody := strings.ToLower(cleanBody)
		kwHits := 0
		for _, term := range searchTerms {
			if strings.Contains(lowerBody, strings.ToLower(term)) {
				kwHits++
			}
		}

		// Require genuine relevance: either a domain positive match or >=2 keyword hits.
		if posHits == 0 && kwHits < 2 {
			continue
		}

		score := float64(posHits)*2.0 + float64(kwHits)*0.5
		var reasons []string
		if posHits > 0 {
			reasons = append(reasons, fmt.Sprintf("%d positive security pattern(s)", posHits))
		}
		if kwHits > 0 {
			reasons = append(reasons, fmt.Sprintf("%d keyword match(es)", kwHits))
		}
		if cand.ftsMatched {
			score += 0.75
			reasons = append(reasons, "fts5")
		}

		path := ""
		symbol := ""
		chunkKind := ""
		repo := ""
		lang := ""
		startLine, endLine := 0, 0
		if cand.meta != nil {
			path = cand.meta["path"]
			symbol = cand.meta["symbol"]
			chunkKind = cand.meta["chunk_kind"]
			repo = cand.meta["git_repo"]
			lang = cand.meta["lang"]
			startLine, _ = strconv.Atoi(cand.meta["start_line"])
			endLine, _ = strconv.Atoi(cand.meta["end_line"])
			if cand.meta["index_managed"] == "true" {
				score += 0.5
				reasons = append(reasons, "ast-indexed")
			}
		}
		if symbol != "" {
			score += 0.5
		}
		if chunkKind == "func" || chunkKind == "type" {
			score += 0.5
		}
		if (lang == ".go" || strings.HasSuffix(strings.ToLower(path), ".go")) && isParseableGoSnippet(cleanBody) {
			score += 0.5
			reasons = append(reasons, "go-ast-valid")
		}
		if path != "" && !flaggedFiles[filepathNormalize(path)] {
			score += 1.0
			reasons = append(reasons, "clean-sibling-file")
		}

		locKey := fmt.Sprintf("%s:%d:%s", path, startLine, symbol)
		if path == "" {
			locKey = cand.nodeID
		}
		if seenLoc[locKey] {
			continue
		}
		seenLoc[locKey] = true

		scored = append(scored, ReferenceSnippet{
			NodeID:    cand.nodeID,
			Repo:      repo,
			Path:      path,
			Symbol:    symbol,
			ChunkKind: chunkKind,
			StartLine: startLine,
			EndLine:   endLine,
			Scope:     cand.scope,
			Score:     score,
			Reason:    strings.Join(reasons, ", "),
			Content:   truncateUTF8(strings.TrimSpace(cleanBody), MaxSnippetContentBytes),
		})
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		if scored[i].Path != scored[j].Path {
			return scored[i].Path < scored[j].Path
		}
		if scored[i].StartLine != scored[j].StartLine {
			return scored[i].StartLine < scored[j].StartLine
		}
		return scored[i].NodeID < scored[j].NodeID
	})

	if len(scored) > opts.MaxSnippets {
		scored = scored[:opts.MaxSnippets]
	}
	return scored
}

func matchesAnyRegex(s string, patterns []*regexp.Regexp) bool {
	for _, re := range patterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func stripChunkHeader(content string) string {
	trimmed := strings.TrimSpace(content)
	if strings.HasPrefix(trimmed, "[") {
		if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 {
			return strings.TrimSpace(trimmed[idx+1:])
		}
	}
	return trimmed
}

func isParseableGoSnippet(body string) bool {
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "snippet.go", body, 0); err == nil {
		return true
	}
	wrapped := "package snippet\n" + body
	if _, err := parser.ParseFile(fset, "snippet.go", wrapped, 0); err == nil {
		return true
	}
	return false
}

func extractSafeIdentifierTokens(text string) []string {
	stop := map[string]bool{
		"the": true, "and": true, "for": true, "with": true, "that": true,
		"this": true, "from": true, "into": true, "when": true, "after": true,
		"session": true, "finding": true, "file": true, "files": true,
	}
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 3 {
			tok := cur.String()
			if !stop[strings.ToLower(tok)] {
				out = append(out, tok)
			}
		}
		cur.Reset()
	}
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func buildSafeFTSQuery(terms []string) string {
	var clean []string
	seen := make(map[string]bool)
	for _, t := range terms {
		var sb strings.Builder
		for _, r := range t {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
				sb.WriteRune(r)
			}
		}
		w := sb.String()
		if len(w) < 2 {
			continue
		}
		low := strings.ToLower(w)
		if seen[low] {
			continue
		}
		seen[low] = true
		clean = append(clean, `"`+low+`"`)
		if len(clean) >= 12 {
			break
		}
	}
	return strings.Join(clean, " OR ")
}

func filepathNormalize(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	return strings.TrimPrefix(p, "./")
}

func appendSQLScopePredicate(query string, args []any, targetScope string, mode scope.Mode) (string, []any) {
	if targetScope == "" && mode != scope.ModeExact {
		return query, args
	}
	if mode == "" {
		mode = scope.ModeAncestors
	}
	if mode == scope.ModeAll {
		return query, args
	}
	switch mode {
	case scope.ModeExact:
		return query + " AND scope = ?", append(args, targetScope)
	case scope.ModeAncestors:
		anc := scope.Ancestors(targetScope)
		placeholders := strings.TrimRight(strings.Repeat("?,", len(anc)), ",")
		for _, a := range anc {
			args = append(args, a)
		}
		return query + " AND scope IN (" + placeholders + ")", args
	case scope.ModeSubtree:
		if targetScope == "" {
			return query, args
		}
		lo, hi := scope.SubtreeBounds(targetScope)
		return query + " AND (scope = ? OR (scope >= ? AND scope < ?))", append(args, targetScope, lo, hi)
	case scope.ModeLineage:
		if targetScope == "" {
			return query, args
		}
		anc := scope.Ancestors(targetScope)
		placeholders := strings.TrimRight(strings.Repeat("?,", len(anc)), ",")
		for _, a := range anc {
			args = append(args, a)
		}
		lo, hi := scope.SubtreeBounds(targetScope)
		return query + " AND (scope IN (" + placeholders + ") OR (scope >= ? AND scope < ?))", append(args, lo, hi)
	default:
		return query, args
	}
}
