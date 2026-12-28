package coverage

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// ParseProfileFile safely opens profilePath via os.OpenRoot + O_NOFOLLOW + 16 MiB cap
// and parses Go coverprofile or LCOV coverage records.
func ParseProfileFile(profilePath string, opts ParseOptions) (*ParsedProfile, error) {
	maxCap := clampMaxBytes(opts.MaxBytes)
	root, f, _, _, err := OpenConfinedProfile(profilePath, maxCap)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
		_ = root.Close()
	}()
	return ParseProfileReader(f, opts)
}

// ParseProfileReader parses a bounded coverage stream (<=16 MiB, <=200k records)
// in Go coverprofile or universal LCOV format.
func ParseProfileReader(r io.Reader, opts ParseOptions) (*ParsedProfile, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader", ErrMalformedProfile)
	}
	maxCap := clampMaxBytes(opts.MaxBytes)
	raw, err := io.ReadAll(io.LimitReader(r, maxCap+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxCap {
		return nil, fmt.Errorf("%w (exceeded %d bytes)", ErrProfileTooLarge, maxCap)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty profile", ErrUnsupportedFormat)
	}

	maxRecords := opts.MaxRecords
	if maxRecords <= 0 || maxRecords > MaxProfileRecords {
		maxRecords = MaxProfileRecords
	}

	format := opts.Format
	if format == "" || format == FormatAuto {
		detected, dErr := detectFormat(raw)
		if dErr != nil {
			return nil, dErr
		}
		format = detected
	} else if format != FormatGo && format != FormatLCOV {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedFormat, format)
	}

	modPath := strings.TrimSpace(opts.ModulePath)
	if modPath == "" && format == FormatGo && strings.TrimSpace(opts.RepoRoot) != "" {
		detectedMod, mErr := ReadGoModulePath(opts.RepoRoot)
		if mErr != nil {
			return nil, mErr
		}
		modPath = detectedMod
	}

	pc, err := newPathCanonicalizer(opts.RepoRoot, modPath)
	if err != nil {
		return nil, err
	}
	defer pc.close()

	sum := sha512.Sum512(raw)
	contentDigest := hex.EncodeToString(sum[:])

	var fileMap map[string]*ParsedFile
	switch format {
	case FormatGo:
		fileMap, err = parseGoCoverProfile(raw, pc, maxRecords)
	case FormatLCOV:
		fileMap, err = parseLCOVProfile(raw, pc, maxRecords)
	}
	if err != nil {
		return nil, err
	}

	return finalizeParsedProfile(format, contentDigest, fileMap), nil
}

func detectFormat(raw []byte) (CoverageFormat, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)
	linesChecked := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		linesChecked++
		if strings.HasPrefix(line, "mode:") {
			return FormatGo, nil
		}
		if isLCOVLinePrefix(line) {
			return FormatLCOV, nil
		}
		if linesChecked >= 8 {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrMalformedProfile, err)
	}
	return "", ErrUnsupportedFormat
}

func isLCOVLinePrefix(line string) bool {
	if line == "end_of_record" {
		return true
	}
	for _, prefix := range []string{"TN:", "SF:", "FN:", "FNDA:", "FNF:", "FNH:", "BRDA:", "BRF:", "BRH:", "DA:", "LH:", "LF:", "VER:"} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func parseGoCoverProfile(raw []byte, pc *pathCanonicalizer, maxRecords int) (map[string]*ParsedFile, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	fileMap := make(map[string]*ParsedFile)
	sawMode := false
	records := 0
	totalLinesTracked := 0
	totalLineExpansions := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !sawMode {
			if !strings.HasPrefix(line, "mode:") {
				return nil, fmt.Errorf("%w: missing Go coverprofile mode header", ErrMalformedProfile)
			}
			modeVal := strings.TrimSpace(strings.TrimPrefix(line, "mode:"))
			switch modeVal {
			case "set", "count", "atomic":
				sawMode = true
			default:
				return nil, fmt.Errorf("%w: unsupported Go coverprofile mode %q", ErrMalformedProfile, modeVal)
			}
			continue
		}

		records++
		if records > maxRecords {
			return nil, fmt.Errorf("%w (exceeded %d records)", ErrTooManyRecords, maxRecords)
		}

		colonIdx := strings.LastIndexByte(line, ':')
		if colonIdx <= 0 || colonIdx >= len(line)-1 {
			return nil, fmt.Errorf("%w: invalid Go coverprofile record %q", ErrMalformedProfile, line)
		}
		rawPath := line[:colonIdx]
		rest := strings.TrimSpace(line[colonIdx+1:])

		relPath, external, err := pc.canonicalize(rawPath, FormatGo)
		if err != nil {
			return nil, err
		}
		startLine, endLine, numStmt, count, err := parseGoCoverBlock(rest)
		if err != nil {
			return nil, err
		}
		if external {
			continue
		}

		pf := getOrCreateParsedFile(fileMap, relPath)
		pf.Summary.StatementsTotal += numStmt
		if count > 0 {
			pf.Summary.StatementsHit += numStmt
		}
		span := endLine - startLine + 1
		if span > MaxTotalInstrumentedLines-totalLineExpansions {
			return nil, fmt.Errorf("%w (exceeded %d line expansions)", ErrTooManyRecords, MaxTotalInstrumentedLines)
		}
		totalLineExpansions += span
		for ln := startLine; ln <= endLine; ln++ {
			prev, exists := pf.LineHits[ln]
			if !exists {
				totalLinesTracked++
				if totalLinesTracked > MaxTotalInstrumentedLines {
					return nil, fmt.Errorf("%w (exceeded %d tracked lines)", ErrTooManyRecords, MaxTotalInstrumentedLines)
				}
				pf.LineHits[ln] = count
			} else if count > prev {
				pf.LineHits[ln] = count
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedProfile, err)
	}
	if !sawMode {
		return nil, fmt.Errorf("%w: missing mode header", ErrMalformedProfile)
	}
	return fileMap, nil
}

func parseGoCoverBlock(rest string) (startLine, endLine, numStmt, count int, err error) {
	fields := strings.Fields(rest)
	if len(fields) != 3 {
		return 0, 0, 0, 0, fmt.Errorf("%w: malformed Go block %q", ErrMalformedProfile, rest)
	}
	spanParts := strings.SplitN(fields[0], ",", 2)
	if len(spanParts) != 2 {
		return 0, 0, 0, 0, fmt.Errorf("%w: malformed Go range %q", ErrMalformedProfile, fields[0])
	}
	startLine, err = parseDotLine(spanParts[0])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	endLine, err = parseDotLine(spanParts[1])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if endLine < startLine {
		return 0, 0, 0, 0, fmt.Errorf("%w: endLine %d < startLine %d", ErrMalformedProfile, endLine, startLine)
	}
	numStmt, err = strconv.Atoi(fields[1])
	if err != nil || numStmt < 0 {
		return 0, 0, 0, 0, fmt.Errorf("%w: invalid statement count %q", ErrMalformedProfile, fields[1])
	}
	count, err = strconv.Atoi(fields[2])
	if err != nil || count < 0 {
		return 0, 0, 0, 0, fmt.Errorf("%w: invalid hit count %q", ErrMalformedProfile, fields[2])
	}
	return startLine, endLine, numStmt, count, nil
}

func parseDotLine(tok string) (int, error) {
	dot := strings.IndexByte(tok, '.')
	if dot <= 0 || dot >= len(tok)-1 {
		return 0, fmt.Errorf("%w: invalid line.col %q", ErrMalformedProfile, tok)
	}
	ln, err := strconv.Atoi(tok[:dot])
	if err != nil || ln < 1 || ln > MaxLineNumber {
		return 0, fmt.Errorf("%w: invalid line number in %q", ErrMalformedProfile, tok)
	}
	col, err := strconv.Atoi(tok[dot+1:])
	if err != nil || col < 0 {
		return 0, fmt.Errorf("%w: invalid column in %q", ErrMalformedProfile, tok)
	}
	return ln, nil
}

func parseLCOVProfile(raw []byte, pc *pathCanonicalizer, maxRecords int) (map[string]*ParsedFile, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	fileMap := make(map[string]*ParsedFile)
	fallbackTotals := make(map[string][2]int) // relPath -> [hit, total]

	var currentPath string
	var sawSF bool
	var curLF, curLH int
	records := 0
	totalLinesTracked := 0

	flushCurrentSummary := func() {
		if currentPath == "" {
			return
		}
		pf := getOrCreateParsedFile(fileMap, currentPath)
		if len(pf.LineHits) == 0 && curLF > 0 {
			hit := curLH
			if hit < 0 {
				hit = 0
			}
			if hit > curLF {
				hit = curLF
			}
			prev := fallbackTotals[currentPath]
			if curLF > prev[1] {
				prev[1] = curLF
			}
			if hit > prev[0] {
				prev[0] = hit
			}
			fallbackTotals[currentPath] = prev
		}
		currentPath = ""
		curLF = 0
		curLH = 0
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		records++
		if records > maxRecords {
			return nil, fmt.Errorf("%w (exceeded %d records)", ErrTooManyRecords, maxRecords)
		}

		if line == "end_of_record" {
			flushCurrentSummary()
			continue
		}

		switch {
		case strings.HasPrefix(line, "TN:"), strings.HasPrefix(line, "VER:"):
			continue
		case strings.HasPrefix(line, "SF:"):
			if currentPath != "" {
				flushCurrentSummary()
			}
			rawPath := strings.TrimPrefix(line, "SF:")
			relPath, _, err := pc.canonicalize(rawPath, FormatLCOV)
			if err != nil {
				return nil, err
			}
			currentPath = relPath
			sawSF = true
			getOrCreateParsedFile(fileMap, currentPath)
		case strings.HasPrefix(line, "DA:"):
			if currentPath == "" {
				return nil, fmt.Errorf("%w: LCOV DA record before SF:", ErrMalformedProfile)
			}
			parts := strings.SplitN(strings.TrimPrefix(line, "DA:"), ",", 3)
			if len(parts) < 2 {
				return nil, fmt.Errorf("%w: malformed LCOV DA record %q", ErrMalformedProfile, line)
			}
			ln, err := strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil || ln < 1 || ln > MaxLineNumber {
				return nil, fmt.Errorf("%w: invalid LCOV line number in %q", ErrMalformedProfile, line)
			}
			hits, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil || hits < 0 {
				return nil, fmt.Errorf("%w: invalid LCOV hit count in %q", ErrMalformedProfile, line)
			}
			pf := getOrCreateParsedFile(fileMap, currentPath)
			prev, exists := pf.LineHits[ln]
			if !exists {
				totalLinesTracked++
				if totalLinesTracked > MaxTotalInstrumentedLines {
					return nil, fmt.Errorf("%w (exceeded %d tracked lines)", ErrTooManyRecords, MaxTotalInstrumentedLines)
				}
				pf.LineHits[ln] = hits
			} else if hits > prev {
				pf.LineHits[ln] = hits
			}
		case strings.HasPrefix(line, "LF:"):
			if currentPath == "" {
				return nil, fmt.Errorf("%w: LCOV LF record before SF:", ErrMalformedProfile)
			}
			lf, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "LF:")))
			if err != nil || lf < 0 || lf > MaxTotalInstrumentedLines {
				return nil, fmt.Errorf("%w: invalid LCOV LF record %q", ErrMalformedProfile, line)
			}
			curLF = lf
		case strings.HasPrefix(line, "LH:"):
			if currentPath == "" {
				return nil, fmt.Errorf("%w: LCOV LH record before SF:", ErrMalformedProfile)
			}
			lh, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "LH:")))
			if err != nil || lh < 0 || lh > MaxTotalInstrumentedLines {
				return nil, fmt.Errorf("%w: invalid LCOV LH record %q", ErrMalformedProfile, line)
			}
			curLH = lh
		case strings.HasPrefix(line, "FN:"),
			strings.HasPrefix(line, "FNDA:"),
			strings.HasPrefix(line, "FNF:"),
			strings.HasPrefix(line, "FNH:"),
			strings.HasPrefix(line, "BRDA:"),
			strings.HasPrefix(line, "BRF:"),
			strings.HasPrefix(line, "BRH:"):
			if currentPath == "" {
				return nil, fmt.Errorf("%w: LCOV record before SF: %q", ErrMalformedProfile, line)
			}
		default:
			return nil, fmt.Errorf("%w: unexpected LCOV line %q", ErrMalformedProfile, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedProfile, err)
	}
	flushCurrentSummary()
	if !sawSF {
		return nil, fmt.Errorf("%w: no LCOV SF: records found", ErrMalformedProfile)
	}

	for relPath, fb := range fallbackTotals {
		pf := fileMap[relPath]
		if pf != nil && len(pf.LineHits) == 0 && fb[1] > 0 {
			if fb[1] > MaxTotalInstrumentedLines-totalLinesTracked {
				return nil, fmt.Errorf("%w (exceeded %d tracked lines)", ErrTooManyRecords, MaxTotalInstrumentedLines)
			}
			totalLinesTracked += fb[1]
			pf.Summary.LinesTotal = fb[1]
			pf.Summary.LinesHit = fb[0]
		}
	}
	return fileMap, nil
}

func getOrCreateParsedFile(fileMap map[string]*ParsedFile, relPath string) *ParsedFile {
	pf, ok := fileMap[relPath]
	if !ok {
		pf = &ParsedFile{
			Summary:  FileCoverage{RelPath: relPath},
			LineHits: make(map[int]int),
		}
		fileMap[relPath] = pf
	}
	return pf
}

func finalizeParsedProfile(format CoverageFormat, contentSHA string, fileMap map[string]*ParsedFile) *ParsedProfile {
	paths := make([]string, 0, len(fileMap))
	for p := range fileMap {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	files := make([]FileCoverage, 0, len(paths))
	totalHit := 0
	totalLines := 0

	for _, p := range paths {
		pf := fileMap[p]
		if len(pf.LineHits) > 0 {
			lines := make([]int, 0, len(pf.LineHits))
			for ln := range pf.LineHits {
				lines = append(lines, ln)
			}
			sort.Ints(lines)

			hitCount := 0
			var uncov []int
			for _, ln := range lines {
				if pf.LineHits[ln] > 0 {
					hitCount++
				} else if len(uncov) < MaxUncoveredLinesPerFile {
					uncov = append(uncov, ln)
				}
			}
			pf.Summary.LinesTotal = len(lines)
			pf.Summary.LinesHit = hitCount
			pf.Summary.UncoveredLines = uncov
		}
		totalHit += pf.Summary.LinesHit
		totalLines += pf.Summary.LinesTotal
		files = append(files, pf.Summary)
	}

	var totalPct float64
	if totalLines > 0 {
		totalPct = roundPct(float64(totalHit) * 100.0 / float64(totalLines))
	}

	return &ParsedProfile{
		Format:          format,
		TotalLinesHit:   totalHit,
		TotalLinesTotal: totalLines,
		TotalLinePct:    totalPct,
		ContentSHA256:   contentSHA,
		Files:           files,
		FileMap:         fileMap,
	}
}

func roundPct(v float64) float64 {
	return math.Round(v*100) / 100
}
