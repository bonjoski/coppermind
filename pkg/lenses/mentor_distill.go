package lenses

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/capsule"
	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/security"
	"github.com/bonjoski/coppermind/pkg/storage"
)

const (
	// DistilledMentorCapsuleName is the canonical local capsule name for auto-distilled guardrails.
	DistilledMentorCapsuleName = capsule.DistilledMentorCapsuleName
	// DistilledMentorCapsuleVersion is the schema content version stamped on distilled capsules.
	DistilledMentorCapsuleVersion = "1.0.0"
	// MinDistillClusterOccurrences enforces the >=2 recurrence threshold to prevent one-off noise.
	MinDistillClusterOccurrences = 2
	// DefaultMaxDistilledCards bounds cards emitted by a single distillation run.
	DefaultMaxDistilledCards = 50
	maxDistillScanLimit      = 10000
)

var (
	// ErrDistillMinOccurrences rejects thresholds below 2 distinct resolved occurrences.
	ErrDistillMinOccurrences = errors.New("mentor distill min_occurrences must be >= 2")
	// ErrDistillInvalidCapsuleName prevents overwriting non-distilled or signed curated capsules.
	ErrDistillInvalidCapsuleName = errors.New("mentor distill capsule_name must match local-distilled-<slug>")

	reDistilledCapsuleName = regexp.MustCompile(`^local-distilled-[a-z0-9]+(?:-[a-z0-9]+)*$`)
	reCWEToken             = regexp.MustCompile(`(?i)\bCWE-(\d{1,4})\b`)
	reNonSlug              = regexp.MustCompile(`[^a-z0-9-]+`)
	reMultiDash            = regexp.MustCompile(`-{2,}`)
)

// DistillMentorsOptions configures deterministic clustering of resolved CRITICAL/HIGH observations
// into draft TIER_2_MENTOR_CAPSULE guardrail cards.
type DistillMentorsOptions struct {
	Project        string
	CapsuleName    string
	Scope          string
	ScopeMode      scope.Mode
	MinOccurrences int
	MaxCards       int
	DryRun         bool
	Now            time.Time
}

// DistilledCardSummary describes one distilled TIER_2_MENTOR_CAPSULE guardrail card.
type DistilledCardSummary struct {
	CardID        string   `json:"card_id"`
	ScopeOrOrg    string   `json:"scope_or_org"`
	PatternKey    string   `json:"pattern_key"`
	Domain        string   `json:"domain"`
	Title         string   `json:"title"`
	SecureDefault string   `json:"secure_default"`
	WhyOneLiner   string   `json:"why_one_liner"`
	CWEOrOWASP    string   `json:"cwe_or_owasp,omitempty"`
	Triggers      []string `json:"triggers"`
	Occurrences   int      `json:"occurrences"`
	CriticalCount int      `json:"critical_count"`
	HighCount     int      `json:"high_count"`
	SourceIDs     []string `json:"source_ids"`
	AuthorityTier string   `json:"authority_tier"`
	Provenance    string   `json:"provenance"`
	Derived       bool     `json:"derived"`
	CapsuleTag    string   `json:"capsule_tag"`
	EstTokens     int      `json:"est_tokens"`
}

// DistillMentorsReport summarizes the outcome of a mentor distill run.
type DistillMentorsReport struct {
	Project               string                 `json:"project"`
	CapsuleName           string                 `json:"capsule_name"`
	CapsuleVersion        string                 `json:"capsule_version"`
	AuthorityTier         string                 `json:"authority_tier"`
	Provenance            string                 `json:"provenance"`
	Derived               bool                   `json:"derived"`
	DryRun                bool                   `json:"dry_run"`
	Persisted             bool                   `json:"persisted"`
	MerkleRoot            string                 `json:"merkle_root,omitempty"`
	ScannedCount          int                    `json:"scanned_count"`
	EligibleCount         int                    `json:"eligible_count"`
	SkippedInjectionCount int                    `json:"skipped_injection_count"`
	SkippedSecretCount    int                    `json:"skipped_secret_count"`
	SkippedDuplicateCount int                    `json:"skipped_duplicate_count"`
	ClusterCount          int                    `json:"cluster_count"`
	DistilledCount        int                    `json:"distilled_count"`
	Truncated             bool                   `json:"truncated,omitempty"`
	Cards                 []DistilledCardSummary `json:"cards"`
}

type patternTemplate struct {
	key           string
	domain        string
	title         string
	secureDefault string
	whyOneLiner   string
	cweOrOWASP    string
	triggers      []string
}

var canonicalPatternTemplates = map[string]patternTemplate{
	"command-injection": {
		key:           "command-injection",
		domain:        "mcp-tools",
		title:         "Avoid shell interpolation in subprocess calls",
		secureDefault: "Pass argv slices directly to exec.Command with option terminators (--), never sh -c.",
		whyOneLiner:   "Untrusted args in shell strings or flags enable arbitrary command execution.",
		cweOrOWASP:    "CWE-78",
		triggers:      []string{"exec", "exec.command", "subprocess", "command", "shell", "cli", "go"},
	},
	"path-traversal": {
		key:           "path-traversal",
		domain:        "filesystem",
		title:         "Confine file reads and writes inside root",
		secureDefault: "Validate relative paths and open files via os.OpenRoot with no-symlink guards.",
		whyOneLiner:   "Unchecked join paths and symlinks let callers read or overwrite host files.",
		cweOrOWASP:    "CWE-22",
		triggers:      []string{"path", "filepath", "open", "os.open", "openroot", "file", "traversal", "go"},
	},
	"symlink-toctou": {
		key:           "symlink-toctou",
		domain:        "filesystem",
		title:         "Prevent symlink and TOCTOU file races",
		secureDefault: "Use O_NOFOLLOW|O_NONBLOCK open flags and verify f.Stat().Mode().IsRegular() on the fd.",
		whyOneLiner:   "Checking Lstat before Open lets attackers swap regular files for symlinks or FIFOs.",
		cweOrOWASP:    "CWE-59",
		triggers:      []string{"symlink", "lstat", "toctou", "fifo", "o_nofollow", "openroot", "file"},
	},
	"sql-injection": {
		key:           "sql-injection",
		domain:        "deterministic-web",
		title:         "Use parameterized SQL queries and allowlists",
		secureDefault: "Bind all user values with ?/$N placeholders; allowlist dynamic columns or sort keys.",
		whyOneLiner:   "String-concatenated SQL allows query manipulation, cross-scope reads, or data loss.",
		cweOrOWASP:    "CWE-89",
		triggers:      []string{"sql", "sqlite", "postgres", "query", "database", "db", "migration"},
	},
	"ssrf": {
		key:           "ssrf",
		domain:        "deterministic-web",
		title:         "Restrict outbound URLs and block private IPs",
		secureDefault: "Allowlist schemes/hosts and dial resolved public IPs only (reject loopback/RFC1918).",
		whyOneLiner:   "Unvalidated outbound fetches expose internal metadata and local services.",
		cweOrOWASP:    "CWE-918",
		triggers:      []string{"ssrf", "http", "url", "fetch", "client", "network", "redirect"},
	},
	"prompt-injection": {
		key:           "prompt-injection",
		domain:        "ai-app-rag",
		title:         "Fence untrusted inputs from model directives",
		secureDefault: "Normalize with NFKC, strip bidi/zero-width runes, and fence external data in untrusted-artifact delimiters.",
		whyOneLiner:   "Unfenced external text can hijack tool calls or poison persistent agent memory.",
		cweOrOWASP:    "OWASP-LLM01",
		triggers:      []string{"prompt", "llm", "rag", "xml", "fence", "mcp", "injection", "memory"},
	},
	"hardcoded-secret": {
		key:           "hardcoded-secret",
		domain:        "secrets",
		title:         "Quarantine credentials before logs or storage",
		secureDefault: "Run SanitizeMemory before persistence and load secrets via short-lived scoped leases.",
		whyOneLiner:   "Persisted keys and tokens survive rotation gaps and leak through recall or diffs.",
		cweOrOWASP:    "CWE-798",
		triggers:      []string{"secret", "token", "key", "password", "credential", "sanitize", "redact"},
	},
	"differential-auth": {
		key:           "differential-auth",
		domain:        "deterministic-web",
		title:         "Enforce consistent auth and scope checks",
		secureDefault: "Verify caller identity, policy, and scope in shared middleware matching sibling routes.",
		whyOneLiner:   "Handlers missing sibling scope or auth checks create IDOR and boundary bypasses.",
		cweOrOWASP:    "CWE-862",
		triggers:      []string{"auth", "authz", "scope", "handler", "router", "api", "mcp", "policy"},
	},
	"crypto-verification": {
		key:           "crypto-verification",
		domain:        "crypto",
		title:         "Fail closed on signature and HMAC verification",
		secureDefault: "Use constant-time hmac.Equal/AEAD verification and bind context, scope, and expiry.",
		whyOneLiner:   "Unbound or non-constant-time checks enable replay, downgrade, or forgery attacks.",
		cweOrOWASP:    "CWE-347",
		triggers:      []string{"crypto", "hmac", "signature", "verify", "token", "merkle", "aead", "tls"},
	},
	"concurrency-race": {
		key:           "concurrency-race",
		domain:        "concurrency",
		title:         "Serialize shared writes and guard lock lifetimes",
		secureDefault: "Route SQLite writes through the single-writer ring and run go test -race on changes.",
		whyOneLiner:   "Unsynchronized shared state causes data races, WAL busy failures, or channel panics.",
		cweOrOWASP:    "CWE-362",
		triggers:      []string{"race", "mutex", "chan", "goroutine", "concurrent", "wal", "sqlite", "lock"},
	},
	"resource-exhaustion": {
		key:           "resource-exhaustion",
		domain:        "mcp-tools",
		title:         "Bound input sizes, loops, and SQL limits",
		secureDefault: "Wrap untrusted streams in io.LimitReader and push scope/filter predicates before LIMIT.",
		whyOneLiner:   "Unbounded decompression, reads, or scans exhaust RAM, FDs, or query budgets.",
		cweOrOWASP:    "CWE-400",
		triggers:      []string{"limit", "io.limitreader", "gzip", "tar", "stream", "buffer", "dos", "timeout"},
	},
	"xss-injection": {
		key:           "xss-injection",
		domain:        "deterministic-web",
		title:         "Context-encode untrusted HTML and template output",
		secureDefault: "Use auto-escaping templates and reject javascript:/data: URLs before rendering.",
		whyOneLiner:   "Raw untrusted markup enables script execution and local UI session theft.",
		cweOrOWASP:    "CWE-79",
		triggers:      []string{"html", "xss", "template", "ui", "web", "script", "dom", "render"},
	},
	"unsafe-deserialization": {
		key:           "unsafe-deserialization",
		domain:        "mcp-tools",
		title:         "Validate schemas strictly when decoding inputs",
		secureDefault: "Decode into typed structs with size caps, strict allowlists, and fail-closed defaults.",
		whyOneLiner:   "Loose dynamic decoding lets unexpected fields escalate authority or trigger panics.",
		cweOrOWASP:    "CWE-502",
		triggers:      []string{"json", "yaml", "decode", "unmarshal", "parse", "parser", "schema"},
	},
	"cross-os-path": {
		key:           "cross-os-path",
		domain:        "filesystem",
		title:         "Handle cross-OS path separators and build tags",
		secureDefault: "Normalize wire paths with filepath.ToSlash and guard Unix-only flags with build tags.",
		whyOneLiner:   "POSIX-only assumptions break confinement and builds on Windows or alternate OSes.",
		cweOrOWASP:    "CWE-706",
		triggers:      []string{"filepath", "windows", "posix", "unix", "goos", "path", "symlink"},
	},
	"scope-leak": {
		key:           "scope-leak",
		domain:        "ai-app-rag",
		title:         "Isolate recall and queries by canonical scope",
		secureDefault: "Push (scope, scope_mode) predicates into SQL before LIMIT and re-check ScopeAllowed.",
		whyOneLiner:   "Missing scope filters leak sibling repository context or starve scoped results.",
		cweOrOWASP:    "CWE-200",
		triggers:      []string{"scope", "brief", "recall", "tenant", "filter", "isolation", "sqlite"},
	},
	"sandbox-escape": {
		key:           "sandbox-escape",
		domain:        "filesystem",
		title:         "Default-deny sandbox rules and canonical paths",
		secureDefault: "Use allowlists over denylists and resolve symlinks before applying path/policy rules.",
		whyOneLiner:   "Denylist or uncanonicalized rules invite bypasses around confinement boundaries.",
		cweOrOWASP:    "CWE-284",
		triggers:      []string{"sandbox", "seatbelt", "landlock", "seccomp", "confinement", "allowlist", "denylist"},
	},
	"merkle-integrity": {
		key:           "merkle-integrity",
		domain:        "crypto",
		title:         "Preserve tamper-evident hash chain invariants",
		secureDefault: "Validate chain links inside the write tx and update append-only without rewriting history.",
		whyOneLiner:   "Out-of-tx checks or direct row rewrites create TOCTOU gaps and break chain proofs.",
		cweOrOWASP:    "CWE-354",
		triggers:      []string{"merkle", "hash", "chain", "ledger", "tx", "sqlite", "integrity", "audit"},
	},
	"input-validation": {
		key:           "input-validation",
		domain:        "mcp-tools",
		title:         "Validate untrusted fields via strict allowlists",
		secureDefault: "Reject malformed ASCII, control runes, and out-of-range arguments fail closed up front.",
		whyOneLiner:   "Permissive parsing lets smuggling or edge-case inputs reach privileged sinks.",
		cweOrOWASP:    "CWE-20",
		triggers:      []string{"validate", "parser", "allowlist", "input", "cli", "flag", "mcp"},
	},
}

var cweToPatternKey = map[string]string{
	"20":  "input-validation",
	"22":  "path-traversal",
	"59":  "symlink-toctou",
	"73":  "path-traversal",
	"77":  "command-injection",
	"78":  "command-injection",
	"79":  "xss-injection",
	"88":  "command-injection",
	"89":  "sql-injection",
	"200": "scope-leak",
	"284": "sandbox-escape",
	"287": "differential-auth",
	"295": "crypto-verification",
	"306": "differential-auth",
	"327": "crypto-verification",
	"345": "crypto-verification",
	"347": "crypto-verification",
	"354": "merkle-integrity",
	"362": "concurrency-race",
	"367": "symlink-toctou",
	"400": "resource-exhaustion",
	"502": "unsafe-deserialization",
	"706": "cross-os-path",
	"770": "resource-exhaustion",
	"798": "hardcoded-secret",
	"862": "differential-auth",
	"863": "differential-auth",
	"918": "ssrf",
}

// safeDistillSinkVocab strictly allowlists technical sink keywords extracted from observations
// so arbitrary untrusted prose can never slip into emitted guardrail trigger lists.
var safeDistillSinkVocab = []string{
	"go", "python", "typescript", "rust", "swift", "kotlin", "sql", "sqlite", "postgres",
	"mcp", "http", "router", "handler", "api", "cli", "hook", "git", "exec", "subprocess",
	"filepath", "openroot", "symlink", "lstat", "fifo", "toctou", "path", "sandbox",
	"seatbelt", "landlock", "seccomp", "crypto", "hmac", "signature", "merkle", "tls",
	"auth", "authz", "oauth", "scope", "policy", "secret", "redact", "sanitize",
	"prompt", "rag", "llm", "xml", "json", "yaml", "schema", "parser",
	"mutex", "chan", "goroutine", "race", "wal", "lock", "ssrf", "xss", "html", "limitreader",
	"gzip", "tar", "docker", "actions", "brief", "recall",
}

type distillCluster struct {
	scopeKey      string
	patternKey    string
	distinctRepos map[string]struct{}
	sourceIDs     []string
	critCount     int
	highCount     int
	sinkHits      map[string]int
}

// DistillMentors clusters recurring resolved CRITICAL/HIGH observations (strictly >=2 distinct
// occurrences per (scope_or_org, normalized_pattern_key)) into sanitized, injection-hardened,
// <=120-token draft TIER_2_MENTOR_CAPSULE guardrail cards tagged derived=true and local-distilled-v1.
// Distilled cards never modify or promote above TIER_2_MENTOR_CAPSULE.
func DistillMentors(ctx context.Context, mgr *brain.Manager, opts DistillMentorsOptions) (*DistillMentorsReport, error) {
	if mgr == nil || mgr.Store() == nil {
		return nil, fmt.Errorf("mentor distill requires an initialized memory store")
	}

	capsuleName := strings.ToLower(strings.TrimSpace(opts.CapsuleName))
	if capsuleName == "" {
		capsuleName = DistilledMentorCapsuleName
	}
	if !reDistilledCapsuleName.MatchString(capsuleName) || len(capsuleName) > capsule.MaxDistilledCapsuleNameLen {
		return nil, fmt.Errorf("%w: got %q (max %d chars)", ErrDistillInvalidCapsuleName, opts.CapsuleName, capsule.MaxDistilledCapsuleNameLen)
	}

	minOcc := opts.MinOccurrences
	if minOcc == 0 {
		minOcc = MinDistillClusterOccurrences
	}
	if minOcc < MinDistillClusterOccurrences {
		return nil, fmt.Errorf("%w: got %d", ErrDistillMinOccurrences, opts.MinOccurrences)
	}

	maxCards := opts.MaxCards
	if maxCards < 0 {
		return nil, fmt.Errorf("%w: max_cards must be >= 0, got %d", capsule.ErrMentorValidation, opts.MaxCards)
	}
	if maxCards == 0 {
		maxCards = DefaultMaxDistilledCards
	}
	if maxCards > capsule.MaxMentorCardsPerCapsule {
		maxCards = capsule.MaxMentorCardsPerCapsule
	}

	normScope, err := scope.Normalize(opts.Scope)
	if err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}
	effectiveMode := opts.ScopeMode
	if effectiveMode == "" {
		if normScope != "" {
			effectiveMode = scope.ModeAncestors
		} else {
			effectiveMode = scope.ModeAll
		}
	} else {
		parsed, pErr := scope.ParseMode(string(effectiveMode))
		if pErr != nil {
			return nil, fmt.Errorf("validation failed: %w", pErr)
		}
		effectiveMode = parsed
	}

	pol, hasPol := mgr.Policy()
	if hasPol {
		if normScope != "" && !pol.ScopeAllowed(normScope) {
			return nil, fmt.Errorf("%w: scope %q is not in allowed_vault_scopes", brain.ErrPolicyDenied, normScope)
		}
		if effectiveMode == scope.ModeAll && !pol.ScopeAllowed("") {
			return nil, fmt.Errorf("%w: scope_mode=all is denied under restricted allowed_vault_scopes", brain.ErrPolicyDenied)
		}
	}

	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	proj := strings.TrimSpace(opts.Project)
	if proj == "" {
		proj = "active"
	}

	rep := &DistillMentorsReport{
		Project:        proj,
		CapsuleName:    capsuleName,
		CapsuleVersion: DistilledMentorCapsuleVersion,
		AuthorityTier:  capsule.TierMentorCapsule,
		Provenance:     capsule.ProvenanceUnverifiedDraft,
		Derived:        true,
		DryRun:         opts.DryRun,
		Cards:          []DistilledCardSummary{},
	}

	// Fetch resolved HIGH/CRITICAL observations (SQL-pushed scope/severity/status before LIMIT when supported).
	var obsNodes []*brain.MemoryNode
	if scopedStore, ok := mgr.Store().(storage.ScopeModeObservationStore); ok {
		obsNodes, err = scopedStore.ListObservationsByScopeMode(ctx, "", normScope, effectiveMode, "", "resolved", "high", maxDistillScanLimit)
	} else {
		obsNodes, err = mgr.ListObservations(ctx, "", "", "resolved", "high", maxDistillScanLimit)
	}
	if err != nil {
		return nil, fmt.Errorf("failed listing resolved observations: %w", err)
	}
	rep.ScannedCount = len(obsNodes)
	if len(obsNodes) >= maxDistillScanLimit {
		rep.Truncated = true
	}

	seenID := make(map[string]struct{}, len(obsNodes))
	seenDedup := make(map[string]struct{}, len(obsNodes))
	seenContent := make(map[string]struct{}, len(obsNodes))
	clusters := make(map[string]*distillCluster)

	for _, obs := range obsNodes {
		if obs == nil || !obs.Derived {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(obs.Category), "observation") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(obs.Status), "resolved") {
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(obs.Severity))
		if sev != "critical" && sev != "high" {
			continue
		}
		lc := strings.ToUpper(strings.TrimSpace(obs.LifecycleStatus))
		if lc != "" && lc != "ACTIVE" {
			continue
		}
		if hasPol && !pol.ScopeAllowed(obs.Scope) {
			continue
		}
		if normScope != "" || effectiveMode == scope.ModeExact {
			if effectiveMode != scope.ModeAll && !scope.Matches(obs.Scope, normScope, effectiveMode) {
				continue
			}
		}

		// Deduplicate distinct occurrences strictly.
		if obs.ID != "" {
			if _, dup := seenID[obs.ID]; dup {
				rep.SkippedDuplicateCount++
				continue
			}
			seenID[obs.ID] = struct{}{}
		}
		if dh := strings.TrimSpace(obs.DedupHash); dh != "" {
			if _, dup := seenDedup[dh]; dup {
				rep.SkippedDuplicateCount++
				continue
			}
			seenDedup[dh] = struct{}{}
		}
		obsScopeNorm, _ := scope.Normalize(obs.Scope)
		entryPt := ""
		if obs.Metadata != nil {
			entryPt = strings.ToLower(strings.TrimSpace(obs.Metadata["entry_point"]))
		}
		if obs.ContentSHA256 != "" {
			ck := obsScopeNorm + "\x00" + entryPt + "\x00" + obs.ContentSHA256
			if _, dup := seenContent[ck]; dup {
				rep.SkippedDuplicateCount++
				continue
			}
			seenContent[ck] = struct{}{}
		}

		// 1. Fail-closed prompt-injection & invisible/bidi/homoglyph screening before clustering.
		rawCandidate := obs.Content
		if obs.Metadata != nil {
			for _, k := range []string{"entry_point", "sibling_inconsistency", "finding_category", "cwe_or_owasp", "poc"} {
				if v := strings.TrimSpace(obs.Metadata[k]); v != "" {
					rawCandidate += "\n" + v
				}
			}
		}
		if blocked, _ := capsule.HasMentorInjectionThreat(rawCandidate); blocked {
			rep.SkippedInjectionCount++
			continue
		}

		// 2. Sanitize secrets via security.SanitizeMemory before classification (drop rejected private keys/raw secrets).
		secRes, secErr := security.SanitizeMemory(obs.Content)
		if secErr != nil {
			rep.SkippedSecretCount++
			continue
		}
		sanitized := secRes.SanitizedText
		rep.EligibleCount++

		scopeKey := "global"
		if obsScopeNorm != "" {
			scopeKey = firstScopeSegment(obsScopeNorm)
		}
		patternKey := normalizeObservationPatternKey(sanitized, obs.Metadata)
		clusterKey := scopeKey + "\x00" + patternKey

		cl, exists := clusters[clusterKey]
		if !exists {
			cl = &distillCluster{
				scopeKey:      scopeKey,
				patternKey:    patternKey,
				distinctRepos: make(map[string]struct{}),
				sinkHits:      make(map[string]int),
			}
			clusters[clusterKey] = cl
		}
		if obsScopeNorm != "" {
			cl.distinctRepos[obsScopeNorm] = struct{}{}
		}
		cl.sourceIDs = append(cl.sourceIDs, obs.ID)
		if sev == "critical" {
			cl.critCount++
		} else {
			cl.highCount++
		}
		lowerText := strings.ToLower(sanitized)
		for _, tok := range safeDistillSinkVocab {
			if strings.Contains(lowerText, tok) {
				cl.sinkHits[tok]++
			}
		}
	}

	// Build candidate cards strictly for clusters with >= minOcc distinct resolved occurrences.
	type builtEntry struct {
		card    capsule.MentorCard
		summary DistilledCardSummary
	}
	var built []builtEntry
	for _, cl := range clusters {
		occ := len(cl.sourceIDs)
		if occ < minOcc {
			continue
		}
		rep.ClusterCount++

		cardScope := ""
		if cl.scopeKey != "global" {
			if len(cl.distinctRepos) == 1 {
				for onlyScope := range cl.distinctRepos {
					cardScope = onlyScope
				}
			} else {
				cardScope = cl.scopeKey
			}
		}

		tmpl := templateForPattern(cl.patternKey)
		idScope := cl.scopeKey
		if cardScope != "" {
			idScope = cardScope
		}
		cardID := buildDistilledCardID(idScope, cl.patternKey)
		why := fmt.Sprintf("%s (seen %dx resolved CRIT/HIGH).", strings.TrimSuffix(tmpl.whyOneLiner, "."), occ)
		if len(why) > capsule.MaxMentorWhyOneLinerLen {
			why = tmpl.whyOneLiner
		}

		triggers := buildDistilledTriggers(capsuleName, cardScope, tmpl.triggers, cl.sinkHits)
		card := capsule.MentorCard{
			ID:            cardID,
			Domain:        tmpl.domain,
			Triggers:      triggers,
			Title:         tmpl.title,
			SecureDefault: tmpl.secureDefault,
			WhyOneLiner:   why,
			CWEOrOWASP:    tmpl.cweOrOWASP,
			// AuthorityTier intentionally left empty so manifest hard-locks TIER_2_MENTOR_CAPSULE.
		}

		// Re-run SanitizeMemory defensively on every emitted text field.
		for _, field := range []string{card.Title, card.SecureDefault, card.WhyOneLiner, card.CWEOrOWASP} {
			if field == "" {
				continue
			}
			res, sErr := security.SanitizeMemory(field)
			if sErr != nil || res.RedactedCount > 0 {
				rep.SkippedSecretCount++
				card.ID = ""
				break
			}
		}
		if card.ID == "" {
			continue
		}

		// Enforce <=120 tokens per card via existing MentorNudge budgeting formatter.
		nudge := buildBudgetedNudge(capsule.MentorCardRecord{
			Card:           card,
			CapsuleName:    capsuleName,
			CapsuleVersion: DistilledMentorCapsuleVersion,
			MerklePrefix:   "localdistill",
			AuthorityTier:  capsule.TierMentorCapsule,
			Provenance:     capsule.ProvenanceUnverifiedDraft,
			Derived:        true,
			CapsuleTag:     capsuleName,
			Scope:          cardScope,
		}, 1.0)
		card.SecureDefault = nudge.SecureDefault
		card.WhyOneLiner = nudge.WhyOneLiner
		estTok := EstimateTokens(FormatMentorNudge(nudge))
		for estTok > MaxMentorNudgeTokens && len([]rune(card.WhyOneLiner)) > 24 {
			card.WhyOneLiner = truncateToTokenBudget(card.WhyOneLiner, max(6, EstimateTokens(card.WhyOneLiner)-8))
			nudge.WhyOneLiner = card.WhyOneLiner
			estTok = EstimateTokens(FormatMentorNudge(nudge))
		}
		for estTok > MaxMentorNudgeTokens && len([]rune(card.SecureDefault)) > 24 {
			card.SecureDefault = truncateToTokenBudget(card.SecureDefault, max(6, EstimateTokens(card.SecureDefault)-8))
			nudge.SecureDefault = card.SecureDefault
			estTok = EstimateTokens(FormatMentorNudge(nudge))
		}
		if estTok > MaxMentorNudgeTokens {
			return nil, fmt.Errorf("%w: distilled card %q exceeds %d-token ceiling (%d)", capsule.ErrMentorValidation, card.ID, MaxMentorNudgeTokens, estTok)
		}

		sort.Strings(cl.sourceIDs)
		built = append(built, builtEntry{
			card: card,
			summary: DistilledCardSummary{
				CardID:        card.ID,
				ScopeOrOrg:    cardScope,
				PatternKey:    cl.patternKey,
				Domain:        card.Domain,
				Title:         card.Title,
				SecureDefault: card.SecureDefault,
				WhyOneLiner:   card.WhyOneLiner,
				CWEOrOWASP:    card.CWEOrOWASP,
				Triggers:      card.Triggers,
				Occurrences:   occ,
				CriticalCount: cl.critCount,
				HighCount:     cl.highCount,
				SourceIDs:     cl.sourceIDs,
				AuthorityTier: capsule.TierMentorCapsule,
				Provenance:    capsule.ProvenanceUnverifiedDraft,
				Derived:       true,
				CapsuleTag:    capsuleName,
				EstTokens:     estTok,
			},
		})
	}

	sort.Slice(built, func(i, j int) bool {
		if built[i].summary.Occurrences != built[j].summary.Occurrences {
			return built[i].summary.Occurrences > built[j].summary.Occurrences
		}
		if built[i].summary.CriticalCount != built[j].summary.CriticalCount {
			return built[i].summary.CriticalCount > built[j].summary.CriticalCount
		}
		return built[i].card.ID < built[j].card.ID
	})
	if len(built) > maxCards {
		built = built[:maxCards]
	}

	if len(built) == 0 {
		return rep, nil
	}

	cards := make([]capsule.MentorCard, len(built))
	summaries := make([]DistilledCardSummary, len(built))
	for i, b := range built {
		cards[i] = b.card
		summaries[i] = b.summary
	}

	manifest := &capsule.MentorCapsuleManifest{
		SchemaVersion: capsule.MentorSchemaVersion,
		Name:          capsuleName,
		Version:       DistilledMentorCapsuleVersion,
		Author:        capsuleName,
		CreatedAt:     now,
		AuthorityTier: capsule.TierMentorCapsule,
		MerkleRoot:    capsule.ComputeMerkleRoot(cards),
		Cards:         cards,
	}
	// Verify every generated card through Coppermind's full Two-Gate validation & tier lock.
	if _, err := capsule.VerifyMentorManifest(manifest, capsule.MentorImportOptions{AllowUnsigned: true}); err != nil {
		return nil, fmt.Errorf("distilled mentor manifest failed verification: %w", err)
	}

	rep.MerkleRoot = manifest.MerkleRoot
	rep.DistilledCount = len(cards)
	rep.Cards = summaries

	if opts.DryRun {
		return rep, nil
	}

	accessor, ok := mgr.Store().(capsule.SQLiteAccessor)
	if !ok {
		return nil, fmt.Errorf("mentor distill persistence requires a local SQLite WAL store")
	}
	var keepExisting func(capsule.MentorCard) bool
	if normScope != "" || effectiveMode == scope.ModeExact {
		if effectiveMode != scope.ModeAll {
			keepExisting = func(existing capsule.MentorCard) bool {
				_, _, existingScope := capsule.ParseMentorMetadataTags(capsuleName, existing.Triggers)
				// Under subtree/lineage refreshes, drop only cards inside the target subtree.
				// Under ancestors/exact refreshes, drop only cards matching exact normScope so
				// unscanned org-level ancestor and global cards are never wiped.
				switch effectiveMode {
				case scope.ModeSubtree, scope.ModeLineage:
					return !scope.Matches(existingScope, normScope, scope.ModeSubtree)
				default:
					return existingScope != normScope
				}
			}
		}
	}
	imported, err := capsule.PersistVerifiedMentorManifestWithKeep(ctx, accessor, manifest, capsule.MentorImportOptions{AllowUnsigned: true}, keepExisting)
	if err != nil {
		return nil, err
	}
	if imported != nil && imported.MerkleRoot != "" {
		rep.MerkleRoot = imported.MerkleRoot
	}
	rep.Persisted = true
	return rep, nil
}

func firstScopeSegment(normScope string) string {
	if idx := strings.IndexByte(normScope, '/'); idx > 0 {
		return normScope[:idx]
	}
	return normScope
}

func slugPattern(s string) string {
	lower := strings.ToLower(strings.TrimSpace(s))
	lower = strings.ReplaceAll(lower, "_", "-")
	lower = reNonSlug.ReplaceAllString(lower, "-")
	lower = reMultiDash.ReplaceAllString(lower, "-")
	lower = strings.Trim(lower, "-")
	if len(lower) > 32 {
		lower = strings.Trim(lower[:32], "-")
	}
	return lower
}

func buildDistilledCardID(scopeKey, patternKey string) string {
	rawScope := strings.ToLower(strings.TrimSpace(scopeKey))
	if rawScope == "" {
		rawScope = "global"
	}
	sSlug := slugPattern(rawScope)
	if sSlug == "" {
		sSlug = "global"
	}
	pSlug := slugPattern(patternKey)
	if pSlug == "" {
		pSlug = "input-validation"
	}
	id := "distilled-" + sSlug + "-" + pSlug
	if len(id) > 64 || strings.Contains(rawScope, "/") || len(strings.ReplaceAll(rawScope, "_", "-")) > 32 {
		sum := sha512.Sum512([]byte(rawScope + "\x00" + strings.ToLower(strings.TrimSpace(patternKey))))
		suffix := "-" + hex.EncodeToString(sum[:4])
		maxPrefix := 64 - len(suffix)
		id = strings.TrimRight(id[:min(len(id), maxPrefix)], "-") + suffix
	}
	return id
}

func buildDistilledTriggers(capsuleName, cardScope string, baseTriggers []string, sinkHits map[string]int) []string {
	out := []string{capsule.ReservedMentorDerivedTag, capsuleName}
	seen := map[string]struct{}{
		capsule.ReservedMentorDerivedTag: {},
		capsuleName:                      {},
	}
	if cardScope != "" {
		scTag := capsule.ReservedMentorScopePrefix + cardScope
		out = append(out, scTag)
		seen[scTag] = struct{}{}
	}
	for _, t := range baseTriggers {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt == "" || capsule.IsReservedMentorMetadataTag(lt) {
			continue
		}
		if _, dup := seen[lt]; dup {
			continue
		}
		seen[lt] = struct{}{}
		out = append(out, lt)
		if len(out) >= capsule.MaxMentorTriggersPerCard {
			return out
		}
	}
	// Append top allowlisted sink keywords observed in the cluster.
	type kv struct {
		k string
		v int
	}
	var ranked []kv
	for k, v := range sinkHits {
		if _, dup := seen[k]; !dup {
			ranked = append(ranked, kv{k, v})
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].v != ranked[j].v {
			return ranked[i].v > ranked[j].v
		}
		return ranked[i].k < ranked[j].k
	})
	for _, item := range ranked {
		out = append(out, item.k)
		if len(out) >= capsule.MaxMentorTriggersPerCard {
			break
		}
	}
	return out
}

func templateForPattern(patternKey string) patternTemplate {
	if tmpl, ok := canonicalPatternTemplates[patternKey]; ok {
		return tmpl
	}
	slug := slugPattern(patternKey)
	if slug == "" {
		slug = "recurring-defect"
	}
	return patternTemplate{
		key:           slug,
		domain:        "general",
		title:         "Guard against recurring " + strings.ReplaceAll(slug, "-", " "),
		secureDefault: "Enforce fail-closed allowlists, boundary checks, and focused regression tests.",
		whyOneLiner:   "This severe defect pattern recurred across resolved findings in this scope.",
		triggers:      []string{"security", "validation", "boundary", "audit", slug},
	}
}

// NormalizeObservationPatternKey maps sanitized finding content and metadata deterministically
// to a canonical security/reliability pattern key shared across mentor distillation and test gap audits.
func NormalizeObservationPatternKey(sanitizedContent string, meta map[string]string) string {
	return normalizeObservationPatternKey(sanitizedContent, meta)
}

func normalizeObservationPatternKey(sanitizedContent string, meta map[string]string) string {
	// 1. Prefer explicit CWE tag in metadata or content.
	if meta != nil {
		if cwe := strings.TrimSpace(meta["cwe_or_owasp"]); cwe != "" {
			if pk := matchCWEPattern(cwe); pk != "" {
				return pk
			}
			if strings.Contains(strings.ToUpper(cwe), "LLM01") {
				return "prompt-injection"
			}
		}
	}
	if pk := matchCWEPattern(sanitizedContent); pk != "" {
		return pk
	}

	// 2. Deterministic sink-class classifier over sanitized content.
	lower := strings.ToLower(sanitizedContent)
	switch {
	case strings.Contains(lower, "llm01") || strings.Contains(lower, "prompt injection") || strings.Contains(lower, "delimiter smuggling"):
		return "prompt-injection"
	case strings.Contains(lower, "symlink") || strings.Contains(lower, "o_nofollow") || strings.Contains(lower, "fifo") || strings.Contains(lower, "toctou"):
		return "symlink-toctou"
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "zip slip") || strings.Contains(lower, "openroot") || strings.Contains(lower, "dot-dot"):
		return "path-traversal"
	case strings.Contains(lower, "command injection") || strings.Contains(lower, "exec.command") || strings.Contains(lower, "shell injection") || strings.Contains(lower, "argument injection"):
		return "command-injection"
	case strings.Contains(lower, "sql injection") || strings.Contains(lower, "sqli") || strings.Contains(lower, "string concatenation in sql"):
		return "sql-injection"
	case strings.Contains(lower, "ssrf") || strings.Contains(lower, "dns rebinding") || strings.Contains(lower, "private ip"):
		return "ssrf"
	case strings.Contains(lower, "merkle") || strings.Contains(lower, "chain integrity") || strings.Contains(lower, "rechain"):
		return "merkle-integrity"
	case strings.Contains(lower, "hardcoded") || strings.Contains(lower, "private key") || strings.Contains(lower, "api key") || strings.Contains(lower, "secret leak") || strings.Contains(lower, "credential leak"):
		return "hardcoded-secret"
	case strings.Contains(lower, "hmac") || strings.Contains(lower, "signature verif") || strings.Contains(lower, "verify signature") || strings.Contains(lower, "forged signature") || strings.Contains(lower, "replay") || strings.Contains(lower, "downgrade"):
		return "crypto-verification"
	case strings.Contains(lower, "data race") || strings.Contains(lower, "race condition") || strings.Contains(lower, "deadlock") || strings.Contains(lower, "sqlite_busy") || strings.Contains(lower, "channel panic"):
		return "concurrency-race"
	case strings.Contains(lower, "xss") || strings.Contains(lower, "script injection") || strings.Contains(lower, "javascript:"):
		return "xss-injection"
	case strings.Contains(lower, "unbounded") || strings.Contains(lower, "zip bomb") || strings.Contains(lower, "denial of service") || strings.Contains(lower, "memory exhaustion"):
		return "resource-exhaustion"
	case strings.Contains(lower, "sibling") && strings.Contains(lower, "scope") || strings.Contains(lower, "scope leak") || strings.Contains(lower, "cross-scope") || strings.Contains(lower, "cross-tenant"):
		return "scope-leak"
	case strings.Contains(lower, "sandbox") || strings.Contains(lower, "seatbelt") || strings.Contains(lower, "landlock") || strings.Contains(lower, "seccomp"):
		return "sandbox-escape"
	case strings.Contains(lower, "idor") || strings.Contains(lower, "auth bypass") || strings.Contains(lower, "privilege escalation"):
		return "differential-auth"
	case strings.Contains(lower, "windows") || strings.Contains(lower, "cross-os") || strings.Contains(lower, "filepath.toslash"):
		return "cross-os-path"
	case strings.Contains(lower, "deserializ") || strings.Contains(lower, "yaml") || strings.Contains(lower, "unmarshal") || strings.Contains(lower, "json schema"):
		return "unsafe-deserialization"
	}

	// 3. Canonical finding_category metadata mapping.
	if meta != nil {
		switch strings.ToLower(strings.TrimSpace(meta["finding_category"])) {
		case "differential_auth":
			return "differential-auth"
		case "sink_injection":
			return "command-injection"
		case "concurrency_race":
			return "concurrency-race"
		case "cross_os_bug":
			return "cross-os-path"
		case "boundary_leak":
			return "scope-leak"
		case "exploit":
			return "sandbox-escape"
		case "unintended_side_effect", "adr_violation", "layer_inversion", "circular_dependency", "hygiene":
			return slugPattern(meta["finding_category"])
		}
	}

	return "input-validation"
}

func matchCWEPattern(s string) string {
	m := reCWEToken.FindStringSubmatch(s)
	if len(m) < 2 {
		return ""
	}
	return cweToPatternKey[m[1]]
}
