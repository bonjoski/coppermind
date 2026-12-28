package coverage

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// OpenConfinedProfile opens profilePath inside os.OpenRoot(parent) with O_NOFOLLOW | O_NONBLOCK,
// refusing ancestor symlinks, target symlinks, non-regular files, and files larger than maxBytes.
func OpenConfinedProfile(profilePath string, maxBytes int64) (*os.Root, *os.File, os.FileInfo, string, error) {
	trimmed := strings.TrimSpace(profilePath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return nil, nil, nil, "", fmt.Errorf("%w: empty or invalid profile path", ErrUnsafePath)
	}
	maxCap := clampMaxBytes(maxBytes)

	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	parent := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	if base == "" || base == "." || base == ".." {
		return nil, nil, nil, "", fmt.Errorf("%w: invalid filename %q", ErrUnsafePath, profilePath)
	}

	if err := verifyNoAncestorSymlinks(parent); err != nil {
		return nil, nil, nil, "", err
	}
	pfi, err := os.Stat(parent)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if !pfi.IsDir() {
		return nil, nil, nil, "", fmt.Errorf("%w: parent %s is not a directory", ErrNonRegularFile, parent)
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
	if sfi.Size() > maxCap {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, "", fmt.Errorf("%w (%d bytes > %d)", ErrProfileTooLarge, sfi.Size(), maxCap)
	}

	return root, f, sfi, absPath, nil
}

func clampMaxBytes(maxBytes int64) int64 {
	if maxBytes <= 0 || maxBytes > MaxProfileBytes {
		return MaxProfileBytes
	}
	return maxBytes
}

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

// ReadGoModulePath reads the module path from go.mod inside repoRoot via os.OpenRoot + O_NOFOLLOW.
// Returns ("", nil) when go.mod is absent.
func ReadGoModulePath(repoRoot string) (string, error) {
	trimmed := strings.TrimSpace(repoRoot)
	if trimmed == "" {
		return "", nil
	}
	root, err := os.OpenRoot(trimmed)
	if err != nil {
		return "", nil
	}
	defer root.Close()

	fi, err := root.Lstat("go.mod")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: go.mod", ErrSymlinkRefused)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%w: go.mod", ErrNonRegularFile)
	}
	f, err := openRootFileNoFollow(root, "go.mod")
	if err != nil {
		return "", err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxGoModBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > MaxGoModBytes {
		return "", fmt.Errorf("go.mod exceeds %d bytes", MaxGoModBytes)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "module ") || strings.HasPrefix(line, "module\t") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "module"))
			if idx := strings.Index(rest, "//"); idx >= 0 {
				rest = strings.TrimSpace(rest[:idx])
			}
			rest = strings.Trim(rest, `"'`)
			return rest, nil
		}
	}
	return "", scanner.Err()
}

type pathCanonicalizer struct {
	repoRootAbs  string
	repoRootEval string
	modulePath   string
	rootFS       *os.Root
}

func newPathCanonicalizer(repoRoot, modulePath string) (*pathCanonicalizer, error) {
	pc := &pathCanonicalizer{
		modulePath: strings.TrimSuffix(strings.TrimSpace(modulePath), "/"),
	}
	trimmedRepo := strings.TrimSpace(repoRoot)
	if trimmedRepo != "" {
		abs, err := filepath.Abs(trimmedRepo)
		if err != nil {
			return nil, fmt.Errorf("invalid repo_root: %w", err)
		}
		pc.repoRootAbs = filepath.Clean(abs)
		pc.repoRootEval = pc.repoRootAbs
		if eval, err := filepath.EvalSymlinks(abs); err == nil && strings.TrimSpace(eval) != "" {
			pc.repoRootEval = filepath.Clean(eval)
		}
		rootFS, err := os.OpenRoot(pc.repoRootEval)
		if err != nil {
			return nil, fmt.Errorf("open repo_root: %w", err)
		}
		pc.rootFS = rootFS
	}
	return pc, nil
}

func (pc *pathCanonicalizer) close() {
	if pc != nil && pc.rootFS != nil {
		_ = pc.rootFS.Close()
	}
}

func hasTraversalOrControl(raw string) error {
	if raw == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafePath)
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7f {
			return fmt.Errorf("%w: control or NUL byte in path %q", ErrUnsafePath, raw)
		}
	}
	slash := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: parent traversal in path %q", ErrUnsafePath, raw)
		}
	}
	return nil
}

func isWindowsDrivePath(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && s[1] == ':'
}

// canonicalize converts a Go coverprofile or LCOV SF: file path into a canonical
// repo-relative POSIX path, rejecting traversal, absolute escapes, NUL bytes, and symlinks.
// Returns external=true only for third-party Go module import paths outside ModulePath.
func (pc *pathCanonicalizer) canonicalize(raw string, format CoverageFormat) (rel string, external bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if err := hasTraversalOrControl(trimmed); err != nil {
		return "", false, err
	}

	slash := strings.ReplaceAll(trimmed, "\\", "/")
	if format == FormatGo {
		if strings.HasPrefix(slash, "/") || isWindowsDrivePath(slash) {
			return "", false, fmt.Errorf("%w: absolute path %q in Go coverprofile", ErrUnsafePath, raw)
		}
		if pc.modulePath != "" {
			prefix := pc.modulePath + "/"
			if strings.HasPrefix(slash, prefix) {
				slash = strings.TrimPrefix(slash, prefix)
			} else if slashIdx := strings.IndexByte(slash, '/'); slashIdx > 0 {
				firstSeg := slash[:slashIdx]
				// External module or stdlib package when -coverpkg=all is used (never drop single-segment files like main.go).
				if strings.Contains(firstSeg, ".") {
					return "", true, nil
				}
			}
		}
		cleaned := path.Clean(slash)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
			return "", false, fmt.Errorf("%w: %q", ErrUnsafePath, raw)
		}
		if err := pc.rejectSymlinkComponents(cleaned); err != nil {
			return "", false, err
		}
		return cleaned, false, nil
	}

	// LCOV SF: path handling.
	if filepath.IsAbs(trimmed) || strings.HasPrefix(slash, "/") || isWindowsDrivePath(slash) {
		if pc.repoRootAbs == "" {
			return "", false, fmt.Errorf("%w: absolute LCOV path %q without repo_root", ErrUnsafePath, raw)
		}
		relPath, ok := pc.relativizeAbs(trimmed)
		if !ok {
			return "", false, fmt.Errorf("%w: absolute path %q escapes repo_root", ErrUnsafePath, raw)
		}
		if err := pc.rejectSymlinkComponents(relPath); err != nil {
			return "", false, err
		}
		return relPath, false, nil
	}

	cleaned := path.Clean(slash)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false, fmt.Errorf("%w: %q", ErrUnsafePath, raw)
	}
	if err := pc.rejectSymlinkComponents(cleaned); err != nil {
		return "", false, err
	}
	return cleaned, false, nil
}

func (pc *pathCanonicalizer) relativizeAbs(absTarget string) (string, bool) {
	cleanTarget := filepath.Clean(absTarget)
	for _, base := range []string{pc.repoRootEval, pc.repoRootAbs} {
		if base == "" {
			continue
		}
		rel, err := filepath.Rel(base, cleanTarget)
		if err != nil {
			continue
		}
		slashRel := path.Clean(filepath.ToSlash(rel))
		if slashRel != "." && slashRel != ".." && !strings.HasPrefix(slashRel, "../") && !strings.HasPrefix(slashRel, "/") && !isWindowsDrivePath(slashRel) {
			return slashRel, true
		}
	}
	return "", false
}

func (pc *pathCanonicalizer) rejectSymlinkComponents(relSlash string) error {
	if pc.rootFS == nil {
		return nil
	}
	parts := strings.Split(relSlash, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		fi, err := pc.rootFS.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// File or directory may not exist in synthetic fixtures or cleaned build paths.
				return nil
			}
			// os.Root returns an error if a path escapes via symlink.
			return fmt.Errorf("%w: %s (%v)", ErrUnsafePath, cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlinkRefused, cur)
		}
	}
	return nil
}
