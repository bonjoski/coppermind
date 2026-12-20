package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/coppermind/pkg/hook"
	"github.com/bonjoski/coppermind/pkg/lenses"
)

const (
	defaultMaxVerifyDiffBytes = 2 * 1024 * 1024 // 2 MiB ceiling matching --stdin (fail-closed)
	maxVerifyDiffStderrBytes  = 64 * 1024       // 64 KiB bounded stderr ceiling
	verifyDiffGitTimeout      = 15 * time.Second
	verifyDiffGitWaitDelay    = 2 * time.Second
)

// maxVerifyDiffBytes is a var so adversarial unit tests can exercise fail-closed
// truncation without writing >2 MiB fixtures to disk.
var maxVerifyDiffBytes int64 = defaultMaxVerifyDiffBytes

type verifyDiffLimitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *verifyDiffLimitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		l.truncated = true
	}
	_, _ = l.buf.Write(p)
	return origLen, nil
}

func (l *verifyDiffLimitedBuffer) String() string {
	return l.buf.String()
}

// verifyDiffRefEndpointRe strictly permits safe git revision tokens (e.g. HEAD,
// ORIG_HEAD, HEAD~1, HEAD^2, main, origin/main, v0.12.2, 40-hex SHA) while
// blocking leading '-' flag injection (--output=..., --ext-diff), whitespace,
// colons, control bytes, and shell/reflog metacharacters.
var verifyDiffRefEndpointRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/~^-]{0,127}$`)

func isSafeVerifyDiffEndpoint(endpoint string) bool {
	if !verifyDiffRefEndpointRe.MatchString(endpoint) {
		return false
	}
	if strings.Contains(endpoint, "..") ||
		strings.Contains(endpoint, "@{") ||
		strings.Contains(endpoint, "//") ||
		strings.HasPrefix(endpoint, ".") ||
		strings.HasSuffix(endpoint, ".") ||
		strings.HasSuffix(endpoint, "/") ||
		strings.HasSuffix(endpoint, ".lock") {
		return false
	}
	return true
}

// validateVerifyDiffRef validates a single git revision (e.g. "HEAD") or a
// two/three-dot range (e.g. "ORIG_HEAD..HEAD", "main...feature/x") against
// git argument injection (GHSA-2grc-qr7q-6m36 class).
func validateVerifyDiffRef(raw string) (cleaned string, isRange bool, err error) {
	cleaned = strings.TrimSpace(raw)
	if cleaned == "" {
		return "", false, fmt.Errorf("git ref cannot be empty")
	}
	if strings.HasPrefix(cleaned, "-") || strings.ContainsAny(cleaned, " \t\r\n\x00:\\") {
		return "", false, fmt.Errorf("unsafe git ref rejected (flag or control character): %q", raw)
	}

	if strings.Contains(cleaned, "...") {
		parts := strings.Split(cleaned, "...")
		if len(parts) != 2 || !isSafeVerifyDiffEndpoint(parts[0]) || !isSafeVerifyDiffEndpoint(parts[1]) {
			return "", false, fmt.Errorf("unsafe git ref range rejected: %q", raw)
		}
		return cleaned, true, nil
	}
	if strings.Contains(cleaned, "..") {
		parts := strings.Split(cleaned, "..")
		if len(parts) != 2 || !isSafeVerifyDiffEndpoint(parts[0]) || !isSafeVerifyDiffEndpoint(parts[1]) {
			return "", false, fmt.Errorf("unsafe git ref range rejected: %q", raw)
		}
		return cleaned, true, nil
	}

	if !isSafeVerifyDiffEndpoint(cleaned) {
		return "", false, fmt.Errorf("unsafe git ref rejected: %q", raw)
	}
	return cleaned, false, nil
}

// buildVerifyDiffGitArgs constructs a hardened, non-shell git argument list that
// neutralizes untrusted .git/config execution vectors and blocks flag injection.
func buildVerifyDiffGitArgs(repo, ref string) (absRepo string, args []string, err error) {
	if strings.TrimSpace(repo) == "" || strings.ContainsRune(repo, '\x00') {
		return "", nil, fmt.Errorf("invalid repository path")
	}
	absRepo, err = filepath.Abs(repo)
	if err != nil {
		return "", nil, fmt.Errorf("failed resolving repository path: %w", err)
	}
	cleanRef, isRange, err := validateVerifyDiffRef(ref)
	if err != nil {
		return "", nil, err
	}

	args = []string{
		"--no-pager",
		"-C", absRepo,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.pager=cat",
		"-c", "core.quotepath=false",
		"-c", "core.sshCommand=false",
		"-c", "core.askPass=false",
		"-c", "credential.helper=",
		"-c", "diff.external=",
		"-c", "diff.submodule=short",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"-c", "log.showSignature=false",
		"-c", "gpg.program=",
		"-c", "gpg.openpgp.program=",
		"-c", "gpg.ssh.program=",
		"-c", "gpg.x509.program=",
		"-c", "protocol.ext.allow=never",
	}
	if isRange {
		args = append(args, "diff", "--no-color", "--no-ext-diff", "--no-textconv", cleanRef, "--")
	} else {
		args = append(args, "show", "--no-color", "--no-ext-diff", "--no-textconv", "--format=", cleanRef, "--")
	}
	return absRepo, args, nil
}

// buildHardenedVerifyDiffEnv merges any dynamic filter-neutralizing env vars with
// mandatory promisor/protocol lockdown overrides (blocking partial-clone uploadpack RCE).
func buildHardenedVerifyDiffEnv(base []string) []string {
	src := base
	if len(src) == 0 {
		src = os.Environ()
	}
	out := make([]string, 0, len(src)+4)
	for _, kv := range src {
		if strings.HasPrefix(kv, "GIT_NO_LAZY_FETCH=") ||
			strings.HasPrefix(kv, "GIT_ALLOW_PROTOCOL=") ||
			strings.HasPrefix(kv, "GIT_TERMINAL_PROMPT=") ||
			strings.HasPrefix(kv, "GIT_ASKPASS=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=none",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=false",
	)
}

// readVerifyDiffFromGit executes hardened, timeout- and size-bounded git diff/show,
// failing closed if output exceeds maxVerifyDiffBytes.
func readVerifyDiffFromGit(ctx context.Context, repo, ref string) (string, error) {
	absRepo, gitArgs, err := buildVerifyDiffGitArgs(repo, ref)
	if err != nil {
		return "", err
	}

	gctx, cancel := context.WithTimeout(ctx, verifyDiffGitTimeout)
	defer cancel()

	filterEnv, fkErr := lenses.DiscoverGitFilterNeutralizeEnv(gctx, absRepo)
	if fkErr != nil {
		return "", fmt.Errorf("failed scanning git filter config fail-closed: %w", fkErr)
	}

	cmd := exec.CommandContext(gctx, "git", gitArgs...)
	cmd.Env = buildHardenedVerifyDiffEnv(filterEnv)
	cmd.WaitDelay = verifyDiffGitWaitDelay

	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	stderr := &verifyDiffLimitedBuffer{limit: maxVerifyDiffStderrBytes}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return "", err
	}

	limit := maxVerifyDiffBytes
	var stdout bytes.Buffer
	n, readErr := io.Copy(&stdout, io.LimitReader(pipe, limit+1))
	if n > limit {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return "", fmt.Errorf("git diff exceeded %d byte safety ceiling (fail-closed)", limit)
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return "", fmt.Errorf("failed reading git diff output: %w", readErr)
	}
	if waitErr != nil {
		if gctx.Err() != nil {
			return "", fmt.Errorf("git timed out (%s): %w: %v", strings.TrimSpace(stderr.String()), gctx.Err(), waitErr)
		}
		return "", fmt.Errorf("git exited with error (%s): %w", strings.TrimSpace(stderr.String()), waitErr)
	}
	return stdout.String(), nil
}

// verifyDiffSpec binds a validated ref expression to immutable 40-hex commit SHAs
// resolved once so diff reading and signature verification operate on the exact same commits.
type verifyDiffSpec struct {
	absRepo     string
	resolvedRef string
	baseSHA     string
	tipSHA      string
	isRange     bool
}

const maxVerifyRangeCommits = 64

var hexCommitSHARe = regexp.MustCompile(`^[0-9a-f]{40}$`)

func resolveCommitSHA(ctx context.Context, absRepo, endpoint string) (string, error) {
	if !isSafeVerifyDiffEndpoint(endpoint) {
		return "", fmt.Errorf("unsafe git ref endpoint rejected: %q", endpoint)
	}
	gctx, cancel := context.WithTimeout(ctx, verifyDiffGitTimeout)
	defer cancel()

	args := []string{
		"--no-pager",
		"-C", absRepo,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.pager=cat",
		"-c", "core.quotepath=false",
		"-c", "core.sshCommand=false",
		"-c", "core.askPass=false",
		"-c", "credential.helper=",
		"-c", "protocol.ext.allow=never",
		"rev-parse", "--verify", "--end-of-options", endpoint + "^{commit}",
	}
	cmd := exec.CommandContext(gctx, "git", args...)
	cmd.Env = buildHardenedVerifyDiffEnv(nil)
	cmd.WaitDelay = verifyDiffGitWaitDelay
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed resolving commit %q: %w", endpoint, err)
	}
	sha := strings.TrimSpace(string(out))
	if !hexCommitSHARe.MatchString(sha) {
		return "", fmt.Errorf("unexpected commit SHA format for %q", endpoint)
	}
	return sha, nil
}

// resolveVerifyDiffSpec validates ref and resolves endpoints once to immutable 40-hex SHAs.
func resolveVerifyDiffSpec(ctx context.Context, repo, ref string) (verifyDiffSpec, error) {
	if strings.TrimSpace(repo) == "" || strings.ContainsRune(repo, '\x00') {
		return verifyDiffSpec{}, fmt.Errorf("invalid repository path")
	}
	absRepo, err := filepath.Abs(repo)
	if err != nil {
		return verifyDiffSpec{}, fmt.Errorf("failed resolving repository path: %w", err)
	}
	cleanRef, isRange, err := validateVerifyDiffRef(ref)
	if err != nil {
		return verifyDiffSpec{}, err
	}
	if !isRange {
		tip, err := resolveCommitSHA(ctx, absRepo, cleanRef)
		if err != nil {
			return verifyDiffSpec{}, err
		}
		return verifyDiffSpec{
			absRepo:     absRepo,
			resolvedRef: tip,
			tipSHA:      tip,
			isRange:     false,
		}, nil
	}

	sep := ".."
	if strings.Contains(cleanRef, "...") {
		sep = "..."
	}
	parts := strings.Split(cleanRef, sep)
	if len(parts) != 2 {
		return verifyDiffSpec{}, fmt.Errorf("unsafe git ref range rejected: %q", ref)
	}
	baseSHA, err := resolveCommitSHA(ctx, absRepo, parts[0])
	if err != nil {
		return verifyDiffSpec{}, err
	}
	tipSHA, err := resolveCommitSHA(ctx, absRepo, parts[1])
	if err != nil {
		return verifyDiffSpec{}, err
	}
	return verifyDiffSpec{
		absRepo:     absRepo,
		resolvedRef: baseSHA + sep + tipSHA,
		baseSHA:     baseSHA,
		tipSHA:      tipSHA,
		isRange:     true,
	}, nil
}

// verifyResolvedDiffAllSigned verifies that the commit (or EVERY commit in baseSHA..tipSHA,
// capped at maxVerifyRangeCommits) carries a valid host-verified OpenPGP or SSH signature
// via hook.VerifyCommitSignatureSafe (blocking repo-local gpg.* config overrides).
// Returns false fail-closed on empty/oversized ranges, errors, or any unsigned commit.
func verifyResolvedDiffAllSigned(ctx context.Context, spec verifyDiffSpec) bool {
	if !hexCommitSHARe.MatchString(spec.tipSHA) {
		return false
	}
	if !spec.isRange {
		sig := hook.VerifyCommitSignatureSafe(ctx, spec.absRepo, spec.tipSHA)
		return sig == "G" || sig == "U"
	}
	if !hexCommitSHARe.MatchString(spec.baseSHA) {
		return false
	}

	gctx, cancel := context.WithTimeout(ctx, verifyDiffGitTimeout)
	defer cancel()

	args := []string{
		"--no-pager",
		"-C", spec.absRepo,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.pager=cat",
		"-c", "core.quotepath=false",
		"-c", "core.sshCommand=false",
		"-c", "core.askPass=false",
		"-c", "credential.helper=",
		"-c", "protocol.ext.allow=never",
		"rev-list", fmt.Sprintf("--max-count=%d", maxVerifyRangeCommits+1),
		spec.baseSHA + ".." + spec.tipSHA, "--",
	}
	cmd := exec.CommandContext(gctx, "git", args...)
	cmd.Env = buildHardenedVerifyDiffEnv(nil)
	cmd.WaitDelay = verifyDiffGitWaitDelay
	out, err := cmd.Output()
	if err != nil {
		return false
	}

	var commits []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		sha := strings.TrimSpace(line)
		if sha == "" {
			continue
		}
		if !hexCommitSHARe.MatchString(sha) {
			return false
		}
		commits = append(commits, sha)
	}
	if len(commits) == 0 || len(commits) > maxVerifyRangeCommits {
		return false
	}
	for _, sha := range commits {
		sig := hook.VerifyCommitSignatureSafe(ctx, spec.absRepo, sha)
		if sig != "G" && sig != "U" {
			return false
		}
	}
	return true
}
