package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/coppermind/pkg/scope"
	"github.com/bonjoski/coppermind/pkg/storage"
)

func TestSQLiteTestProofs_UpsertScopeIsolationAndValidation(t *testing.T) {
	store, err := NewSQLiteStore(filepath.Join(t.TempDir(), "proofs.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()

	// Seed 12 newer sibling proofs FIRST so LIMIT 5 would starve target scope if SQL pushdown failed.
	for i := 0; i < 12; i++ {
		if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{
			ObservationID:  "sib_obs_" + string(rune('a'+i)),
			Scope:          "bonjoski/other-repo",
			RepoRootSHA256: "sib-sha",
			TestRef:        "pkg/sib/s_test.go:TestSib",
			Status:         "verified",
			UpdatedAt:      time.Now().UTC().Add(time.Duration(i) * time.Minute),
		}}); err != nil {
			t.Fatalf("UpsertTestProofs sibling: %v", err)
		}
	}

	// Seed target + ancestor proofs.
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{
		{
			ObservationID:  "demo_obs_1",
			Scope:          "bonjoski/demo",
			RepoRootSHA256: "demo-sha",
			TestRef:        "pkg/fs/open_test.go:TestOpen_RejectsTraversal",
			Status:         "missing",
			Reason:         "initial missing",
			UpdatedAt:      time.Now().UTC().Add(-time.Hour),
		},
		{
			ObservationID:  "org_obs_1",
			Scope:          "bonjoski",
			RepoRootSHA256: "org-sha",
			WaiverReason:   "documentation only RFC update",
			Status:         "waived",
			UpdatedAt:      time.Now().UTC().Add(-2 * time.Hour),
		},
	}); err != nil {
		t.Fatalf("UpsertTestProofs target: %v", err)
	}

	// Upsert same observation_id updates status idempotently.
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{
		ObservationID:  "demo_obs_1",
		Scope:          "bonjoski/demo",
		RepoRootSHA256: "demo-sha",
		TestRef:        "pkg/fs/open_test.go:TestOpen_RejectsTraversal",
		Status:         "verified",
		UpdatedAt:      time.Now().UTC().Add(-30 * time.Minute),
	}}); err != nil {
		t.Fatalf("UpsertTestProofs update: %v", err)
	}

	exact, err := store.ListTestProofs(ctx, "bonjoski/demo", scope.ModeExact, 5)
	if err != nil {
		t.Fatalf("ListTestProofs(exact): %v", err)
	}
	if len(exact) != 1 || exact[0].ObservationID != "demo_obs_1" || exact[0].Status != "verified" {
		t.Fatalf("unexpected exact proofs (sibling leak or missing upsert): %+v", exact)
	}

	anc, err := store.ListTestProofs(ctx, "bonjoski/demo", scope.ModeAncestors, 5)
	if err != nil {
		t.Fatalf("ListTestProofs(ancestors): %v", err)
	}
	if len(anc) != 2 {
		t.Fatalf("expected 2 proofs in ancestors mode (zero sibling leak), got %d: %+v", len(anc), anc)
	}

	// Fail-closed validation checks.
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{ObservationID: "", Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", Status: "verified", TestRef: "a_test.go:TestA"}}); err == nil {
		t.Fatalf("expected empty observation_id rejected")
	}
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{ObservationID: "x", Scope: "bonjoski/demo", RepoRootSHA256: "", Status: "missing"}}); err == nil {
		t.Fatalf("expected empty repo_root_sha256 rejected")
	}
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{ObservationID: "x", Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", Status: "bogus"}}); err == nil {
		t.Fatalf("expected invalid proof status rejected")
	}
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{ObservationID: "x", Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", Status: "verified"}}); err == nil {
		t.Fatalf("expected verified status without test_ref rejected")
	}
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{{ObservationID: "x", Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", Status: "waived"}}); err == nil {
		t.Fatalf("expected waived status without waiver_reason rejected")
	}

	// Cross-scope overwrite and verified -> missing downgrade MUST be blocked.
	if err := store.UpsertTestProofs(ctx, []storage.TestProofRecord{
		{ObservationID: "demo_obs_1", Scope: "bonjoski/other-repo", RepoRootSHA256: "sib-sha", Status: "missing"},
		{ObservationID: "demo_obs_1", Scope: "bonjoski/demo", RepoRootSHA256: "demo-sha", Status: "missing"},
	}); err != nil {
		t.Fatalf("guarded UpsertTestProofs returned error: %v", err)
	}
	byIDs, err := store.GetTestProofsByIDs(ctx, "bonjoski/demo", scope.ModeExact, []string{"demo_obs_1", "sib_obs_a"})
	if err != nil {
		t.Fatalf("GetTestProofsByIDs: %v", err)
	}
	if len(byIDs) != 1 || byIDs[0].ObservationID != "demo_obs_1" || byIDs[0].Status != "verified" || byIDs[0].Scope != "bonjoski/demo" {
		t.Fatalf("SECURITY VIOLATION: cross-scope overwrite or verified downgrade occurred: %+v", byIDs)
	}
}
