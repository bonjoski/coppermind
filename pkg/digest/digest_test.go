package digest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/authz"
	"github.com/bonjoski/coppermind/pkg/brain"
	"github.com/bonjoski/coppermind/pkg/embedding"
	"github.com/bonjoski/coppermind/pkg/indexer"
	"github.com/bonjoski/coppermind/pkg/scratchpad"
	"github.com/bonjoski/coppermind/pkg/storage/sqlite"
)

func TestIngestAggregateAndKnownGoodReferenceLookup(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vault.db")

	store, err := sqlite.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	mgr := brain.NewManager(store, embedding.NewLocalHashEmbedder(128), scratchpad.NewMemoryScratchpad())
	defer mgr.Close()

	// 1. Create a real local Go repository with both a known-good TLS implementation
	// and a vulnerable sibling file, then AST-index it into Coppermind.
	repoDir := filepath.Join(tmp, "sample-repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "pkg", "netclient"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "pkg", "sec"), 0750); err != nil {
		t.Fatal(err)
	}

	goodTLS := `package netclient

import "crypto/tls"

// NewSecureTLSConfig enforces TLS 1.3 and strict certificate verification.
func NewSecureTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: false,
		ServerName:         serverName,
	}
}
`
	badTLS := `package netclient

import "crypto/tls"

// BrokenLegacyTLS disables certificate verification.
func BrokenLegacyTLS() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
	}
}
`
	goodScrub := `package sec

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
)

// FingerprintSecret computes a salted HMAC-SHA512 fingerprint without storing plaintext.
func FingerprintSecret(salt []byte, secret string) string {
	mac := hmac.New(sha512.New, salt)
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "netclient", "tls_good.go"), []byte(goodTLS), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "netclient", "tls_bad.go"), []byte(badTLS), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "pkg", "sec", "scrub.go"), []byte(goodScrub), 0600); err != nil {
		t.Fatal(err)
	}

	idxStats, err := indexer.IndexDirectory(ctx, mgr, repoDir, indexer.IndexOptions{
		Scope: "bonjoski/sample-repo",
	})
	if err != nil {
		t.Fatalf("IndexDirectory: %v", err)
	}
	if idxStats.ChunksStored < 3 {
		t.Fatalf("expected >=3 AST chunks indexed, got %+v", idxStats)
	}

	// 2. Ingest DebriefReports spanning 5d, 10d, 20d, and 45d windows, plus a clean report.
	now := time.Now().UTC().Truncate(time.Second)

	cleanReport := DebriefReport{
		SchemaVersion: "1.0.0",
		Tool:          "tinmind",
		SessionID:     "sess-clean",
		EventCount:    12,
		WindowSeconds: 900,
		GeneratedAt:   now,
		Findings:      []ChainFinding{},
		Clean:         true,
	}
	cleanBytes, _ := json.Marshal(cleanReport)
	cleanRes, err := IngestDebriefReader(ctx, mgr, strings.NewReader(string(cleanBytes)), IngestOptions{
		RepoName: "sample-repo",
		Scope:    "bonjoski/sample-repo",
	})
	if err != nil {
		t.Fatalf("IngestDebriefReader clean: %v", err)
	}
	if !cleanRes.SkippedClean || cleanRes.StoredCount != 0 {
		t.Fatalf("expected clean report skipped with 0 stored, got %+v", cleanRes)
	}

	debriefFile := filepath.Join(tmp, "debrief.json")
	recentReport := DebriefReport{
		SchemaVersion: "1.0.0",
		Tool:          "tinmind",
		SessionID:     "sess-01",
		EventCount:    24,
		WindowSeconds: 900,
		GeneratedAt:   now,
		Findings: []ChainFinding{
			{
				ChainID:     "chain-1",
				RuleID:      "TM-CHAIN-DOWNGRADE",
				CWE:         "CWE-295",
				Severity:    "HIGH",
				SessionID:   "sess-01",
				StartedAt:   now.Add(-5 * 24 * time.Hour),
				EndedAt:     now.Add(-5 * 24 * time.Hour),
				EvidenceSeq: []uint64{1, 4},
				Files:       []string{"pkg/netclient/tls_bad.go"},
				Explanation: "TLS verification disabled via InsecureSkipVerify after handshake failure.",
				Remediation: "Use tls.Config with MinVersion: tls.VersionTLS13 and verified certificates.",
			},
			{
				ChainID:     "chain-2",
				RuleID:      "TM-CHAIN-DOWNGRADE",
				CWE:         "CWE-295",
				Severity:    "HIGH",
				SessionID:   "sess-02",
				StartedAt:   now.Add(-10 * 24 * time.Hour),
				EndedAt:     now.Add(-10 * 24 * time.Hour),
				EvidenceSeq: []uint64{2, 7},
				Files:       []string{"pkg/netclient/tls_bad.go"},
				Explanation: "Recurring TLS verification downgrade on retry.",
				Remediation: "Configure tls.Config MinVersion VersionTLS13.",
			},
			{
				ChainID:     "chain-3",
				RuleID:      "TM-CHAIN-SECRET-LEAK",
				CWE:         "CWE-200",
				Severity:    "CRITICAL",
				SessionID:   "sess-03",
				StartedAt:   now.Add(-7 * 24 * time.Hour),
				EndedAt:     now.Add(-7 * 24 * time.Hour),
				EvidenceSeq: []uint64{3, 9},
				Files:       []string{"cmd/debug.go"},
				Explanation: "Secret lease fingerprint leaked into tool output.",
				Remediation: "Hash with salted HMAC-SHA512 FingerprintSecret before logging.",
			},
			{
				ChainID:     "chain-4",
				RuleID:      "TM-CHAIN-DEP-DRIFT",
				CWE:         "CWE-829",
				Severity:    "MEDIUM",
				SessionID:   "sess-20d",
				StartedAt:   now.Add(-20 * 24 * time.Hour),
				EndedAt:     now.Add(-20 * 24 * time.Hour),
				EvidenceSeq: []uint64{5, 8},
				Files:       []string{"go.mod"},
				Explanation: "Substituted unvetted fork after package block.",
				Remediation: "Verify sha512 checksum and restore approved dependency.",
			},
			{
				ChainID:     "chain-5",
				RuleID:      "TM-CHAIN-OLD-EXPIRED",
				CWE:         "CWE-693",
				Severity:    "CRITICAL",
				SessionID:   "sess-45d",
				StartedAt:   now.Add(-45 * 24 * time.Hour),
				EndedAt:     now.Add(-45 * 24 * time.Hour),
				EvidenceSeq: []uint64{1, 2},
				Files:       []string{"scripts/run.sh"},
				Explanation: "Old sprint finding outside 30-day window.",
				Remediation: "Use 0600 permissions and os.OpenRoot.",
			},
		},
	}
	reportBytes, _ := json.MarshalIndent(recentReport, "", "  ")
	if err := os.WriteFile(debriefFile, reportBytes, 0600); err != nil {
		t.Fatal(err)
	}

	ingRes, err := IngestDebriefFile(ctx, mgr, debriefFile, IngestOptions{
		RepoName: "sample-repo",
		Scope:    "bonjoski/sample-repo",
	})
	if err != nil {
		t.Fatalf("IngestDebriefFile: %v", err)
	}
	if ingRes.FindingsRead != 5 || ingRes.StoredCount != 5 || ingRes.QuarantinedCount != 0 {
		t.Fatalf("unexpected IngestResult: %+v", ingRes)
	}

	// Verify TIER_3_EPISODIC, category, and metadata persistence.
	for _, id := range ingRes.StoredIDs {
		node, gErr := store.GetByID(ctx, id)
		if gErr != nil || node == nil {
			t.Fatalf("GetByID(%s): %v", id, gErr)
		}
		if node.Category != CategorySecurityChainFinding {
			t.Errorf("node %s category=%q, want %q", id, node.Category, CategorySecurityChainFinding)
		}
		if node.AuthorityTier != authz.TierName3Episodic {
			t.Errorf("node %s tier=%q, want %q", id, node.AuthorityTier, authz.TierName3Episodic)
		}
		if node.Metadata["cwe"] == "" || node.Metadata["rule_id"] == "" || node.Metadata["session_id"] == "" {
			t.Errorf("node %s missing required cwe/rule_id/session_id metadata: %+v", id, node.Metadata)
		}
	}

	// 3. Verify 14-day ?mode=ro aggregation excludes 20d and 45d findings.
	rep14, err := AggregateBlindSpotsFromDB(ctx, dbPath, AggregateOptions{
		Days:     14,
		Scope:    "bonjoski/sample-repo",
		RepoName: "sample-repo",
		Now:      now,
	})
	if err != nil {
		t.Fatalf("AggregateBlindSpotsFromDB(14d): %v", err)
	}
	if !rep14.ReadOnly {
		t.Errorf("expected ReadOnly=true")
	}
	if rep14.TotalFindings != 3 {
		t.Fatalf("14-day TotalFindings=%d, want 3", rep14.TotalFindings)
	}
	if len(rep14.Clusters) != 2 {
		t.Fatalf("14-day clusters=%d, want 2: %+v", len(rep14.Clusters), rep14.Clusters)
	}
	// TM-CHAIN-DOWNGRADE (2 * HIGH = 6.0) must rank above TM-CHAIN-SECRET-LEAK (1 * CRITICAL = 4.0).
	if rep14.Clusters[0].RuleID != "TM-CHAIN-DOWNGRADE" || rep14.Clusters[0].Score != 6.0 || rep14.Clusters[0].Count != 2 {
		t.Fatalf("unexpected top cluster in 14d report: %+v", rep14.Clusters[0])
	}
	if rep14.Clusters[1].RuleID != "TM-CHAIN-SECRET-LEAK" || rep14.Clusters[1].Score != 4.0 {
		t.Fatalf("unexpected second cluster in 14d report: %+v", rep14.Clusters[1])
	}

	// 4. Verify own-repo AST-indexed known-good snippet lookup attached tls_good.go (and NOT tls_bad.go).
	c0 := rep14.Clusters[0]
	if len(c0.ReferenceSnippets) == 0 {
		t.Fatalf("expected known-good reference snippet for CWE-295, got none")
	}
	if !strings.Contains(c0.ReferenceSnippets[0].Path, "tls_good.go") {
		t.Fatalf("expected tls_good.go snippet, got %+v", c0.ReferenceSnippets[0])
	}
	for _, snip := range c0.ReferenceSnippets {
		if strings.Contains(snip.Path, "tls_bad.go") || strings.Contains(snip.Content, "InsecureSkipVerify: true") {
			t.Fatalf("SECURITY VIOLATION: vulnerable snippet surfaced as known-good reference: %+v", snip)
		}
	}

	// Verify CWE-200 attached pkg/sec/scrub.go
	c1 := rep14.Clusters[1]
	if len(c1.ReferenceSnippets) == 0 || !strings.Contains(c1.ReferenceSnippets[0].Path, "scrub.go") {
		t.Fatalf("expected scrub.go reference snippet for CWE-200, got %+v", c1.ReferenceSnippets)
	}

	// Verify LookupKnownGoodSnippets via brain.Manager hybrid recall works identically.
	mgrSnips, err := LookupKnownGoodSnippets(ctx, mgr, c0, LookupOptions{
		RepoName: "sample-repo",
		Scope:    "bonjoski/sample-repo",
	})
	if err != nil {
		t.Fatalf("LookupKnownGoodSnippets: %v", err)
	}
	if len(mgrSnips) == 0 || !strings.Contains(mgrSnips[0].Path, "tls_good.go") {
		t.Fatalf("expected LookupKnownGoodSnippets to return tls_good.go, got %+v", mgrSnips)
	}

	// 5. Verify 30-day ?mode=ro aggregation includes 20d finding (TotalFindings=4) and still excludes 45d finding.
	rep30, err := AggregateBlindSpotsFromDB(ctx, dbPath, AggregateOptions{
		Days:     30,
		Scope:    "bonjoski/sample-repo",
		RepoName: "sample-repo",
		Now:      now,
	})
	if err != nil {
		t.Fatalf("AggregateBlindSpotsFromDB(30d): %v", err)
	}
	if rep30.TotalFindings != 4 || len(rep30.Clusters) != 3 {
		t.Fatalf("30-day report expected 4 findings / 3 clusters, got %+v", rep30)
	}

	// 6. Verify strict ?mode=ro snapshot works even when vault DB is chmod 0400 read-only.
	_ = mgr.Close()
	_ = store.Close()
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := os.Chmod(dbPath, 0400); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dbPath, 0600) }()

	roRep, err := AggregateBlindSpotsFromDB(ctx, dbPath, AggregateOptions{
		Days:  30,
		Scope: "bonjoski/sample-repo",
		Now:   now,
	})
	if err != nil {
		t.Fatalf("AggregateBlindSpotsFromDB on 0400 DB failed: %v", err)
	}
	if roRep.TotalFindings != 4 {
		t.Fatalf("expected 4 findings from 0400 RO DB, got %d", roRep.TotalFindings)
	}
}
