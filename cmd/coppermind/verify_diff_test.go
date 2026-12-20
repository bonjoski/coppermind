package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateVerifyDiffRef_Adversarial(t *testing.T) {
	validCases := []struct {
		ref     string
		isRange bool
	}{
		{"HEAD", false},
		{"ORIG_HEAD..HEAD", true},
		{"HEAD~1..HEAD", true},
		{"main...feature/cnsa-2", true},
		{"v0.12.2", false},
		{"a1b2c3d4e5f67890", false},
		{"HEAD^1", false},
	}
	for _, tc := range validCases {
		got, isRange, err := validateVerifyDiffRef(tc.ref)
		if err != nil {
			t.Fatalf("expected valid ref %q to pass, got error: %v", tc.ref, err)
		}
		if got != tc.ref || isRange != tc.isRange {
			t.Fatalf("ref %q: got (%q, %v), want (%q, %v)", tc.ref, got, isRange, tc.ref, tc.isRange)
		}
	}

	hostileCases := []string{
		"",
		"   ",
		"--output=/tmp/pwn",
		"--output=/tmp/pwn..HEAD",
		"HEAD..--output=/tmp/pwn",
		"--ext-diff",
		"-p",
		"HEAD..main..extra",
		"HEAD....main",
		"..HEAD",
		"HEAD..",
		"...HEAD",
		"HEAD...",
		"HEAD@{0}",
		"HEAD:secret.txt",
		"HEAD\n--output=/tmp/pwn",
		"HEAD --output=/tmp/pwn",
		"refs/heads/foo.lock",
		"refs/heads//bad",
		".hidden",
		"bad.",
		"dir/",
	}
	for _, bad := range hostileCases {
		if _, _, err := validateVerifyDiffRef(bad); err == nil {
			t.Fatalf("FAIL-OPEN: hostile verify-diff ref %q was accepted", bad)
		}
	}
}

func TestReadVerifyDiffFromGit_BlocksOutputInjectionAndHostileDiffExternal(t *testing.T) {
	tmp := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", tmp}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(tmp, "file.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "file.txt")
	runGit("commit", "--no-gpg-sign", "-m", "initial")

	if err := os.WriteFile(filepath.Join(tmp, "file.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "file.txt")
	runGit("commit", "--no-gpg-sign", "-m", "second")

	// Plant hostile diff.external in local .git/config
	pwnMarker := filepath.Join(tmp, "pwn_ext_diff")
	runGit("config", "diff.external", "touch "+pwnMarker)

	// 1. Valid range diff must succeed WITHOUT executing diff.external
	diffText, err := readVerifyDiffFromGit(context.Background(), tmp, "HEAD~1..HEAD")
	if err != nil {
		t.Fatalf("readVerifyDiffFromGit(HEAD~1..HEAD) failed: %v", err)
	}
	if !strings.Contains(diffText, "+v2") {
		t.Fatalf("expected '+v2' in diff output, got:\n%s", diffText)
	}
	if _, err := os.Stat(pwnMarker); err == nil {
		t.Fatalf("CRITICAL: hostile diff.external executed and created %s", pwnMarker)
	}

	// 2. GHSA-2grc-qr7q-6m36 class --output= argument injection must fail closed
	outputMarker := filepath.Join(tmp, "pwn_output")
	for _, injected := range []string{"--output=" + outputMarker, "--output=" + outputMarker + "..HEAD"} {
		if _, err := readVerifyDiffFromGit(context.Background(), tmp, injected); err == nil {
			t.Fatalf("FAIL-OPEN: injected ref %q succeeded", injected)
		}
		if _, err := os.Stat(outputMarker); err == nil {
			t.Fatalf("CRITICAL: --output injection created %s", outputMarker)
		}
	}

	// 3. Oversized diff exceeding maxVerifyDiffBytes MUST fail closed (prevent padding bypass)
	if err := os.WriteFile(filepath.Join(tmp, "big.txt"), []byte(strings.Repeat("A", 4096)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "big.txt")
	runGit("commit", "--no-gpg-sign", "-m", "add big file")

	origLimit := maxVerifyDiffBytes
	maxVerifyDiffBytes = 256
	t.Cleanup(func() { maxVerifyDiffBytes = origLimit })

	if _, err := readVerifyDiffFromGit(context.Background(), tmp, "HEAD~1..HEAD"); err == nil {
		t.Fatalf("FAIL-OPEN: oversized diff >maxVerifyDiffBytes succeeded instead of failing closed")
	}
}

func TestBuildHardenedVerifyDiffEnv_LocksPromisorProtocols(t *testing.T) {
	env := buildHardenedVerifyDiffEnv(nil)
	got := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			got[k] = v
		}
	}
	if got["GIT_NO_LAZY_FETCH"] != "1" {
		t.Fatalf("expected GIT_NO_LAZY_FETCH=1, got %q", got["GIT_NO_LAZY_FETCH"])
	}
	if got["GIT_ALLOW_PROTOCOL"] != "none" {
		t.Fatalf("expected GIT_ALLOW_PROTOCOL=none, got %q", got["GIT_ALLOW_PROTOCOL"])
	}
	if got["GIT_ASKPASS"] != "false" {
		t.Fatalf("expected GIT_ASKPASS=false, got %q", got["GIT_ASKPASS"])
	}

	_, args, err := buildVerifyDiffGitArgs(t.TempDir(), "HEAD~1..HEAD")
	if err != nil {
		t.Fatalf("buildVerifyDiffGitArgs failed: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"diff.submodule=short", "core.sshCommand=false", "core.askPass=false", "--no-ext-diff", "--no-textconv"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in git args: %s", want, joined)
		}
	}
}

func TestVerifyResolvedDiffAllSigned_UnsignedRangeAndHostileGPGProgramFailClosed(t *testing.T) {
	tmp := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", tmp}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(tmp, "a.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "--no-gpg-sign", "-m", "base")

	if err := os.WriteFile(filepath.Join(tmp, "a.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "--no-gpg-sign", "-m", "tip")

	// Resolve ref once to immutable 40-hex SHAs (no TOCTOU).
	singleSpec, err := resolveVerifyDiffSpec(context.Background(), tmp, "HEAD")
	if err != nil {
		t.Fatalf("resolveVerifyDiffSpec(HEAD) failed: %v", err)
	}
	if singleSpec.isRange || len(singleSpec.tipSHA) != 40 {
		t.Fatalf("unexpected single spec: %+v", singleSpec)
	}
	rangeSpec, err := resolveVerifyDiffSpec(context.Background(), tmp, "HEAD~1..HEAD")
	if err != nil {
		t.Fatalf("resolveVerifyDiffSpec(HEAD~1..HEAD) failed: %v", err)
	}
	if !rangeSpec.isRange || len(rangeSpec.baseSHA) != 40 || len(rangeSpec.tipSHA) != 40 {
		t.Fatalf("unexpected range spec: %+v", rangeSpec)
	}

	// Plant hostile repo-local gpg.program that creates a marker file if executed.
	marker := filepath.Join(tmp, "pwn_gpg")
	fakeGPG := filepath.Join(tmp, "fake_gpg.sh")
	if err := os.WriteFile(fakeGPG, []byte("#!/bin/sh\ntouch "+marker+"\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	runGit("config", "gpg.program", fakeGPG)

	if verifyResolvedDiffAllSigned(context.Background(), singleSpec) {
		t.Fatalf("FAIL-OPEN: unsigned commit reported as signed")
	}
	if verifyResolvedDiffAllSigned(context.Background(), rangeSpec) {
		t.Fatalf("FAIL-OPEN: range with unsigned commit reported as all-signed")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("CRITICAL: repo-local gpg.program executed and created %s", marker)
	}
	if _, err := resolveVerifyDiffSpec(context.Background(), tmp, "--output=/tmp/x"); err == nil {
		t.Fatalf("FAIL-OPEN: injected ref accepted by resolveVerifyDiffSpec")
	}
}
