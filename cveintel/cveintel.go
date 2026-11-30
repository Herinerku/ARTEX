// Package cveintel embeds a dated snapshot of two volatile exploit-intelligence
// feeds — the CISA Catalog of Known Exploited Vulnerabilities (KEV) and the
// FIRST.org Exploit Prediction Scoring System (EPSS) — and resolves a CVE id to
// that intelligence offline.
//
// It is deliberately NOT part of the knowledge/ taxonomy pack: KEV and EPSS
// change daily, so they are a separate, refreshable snapshot (regenerate with
// scripts/cveintel/build.py). The snapshot is committed so the binary needs no
// network at runtime. The data is advisory: it prioritizes a scanner's CVE
// facts (which already matter or not on their own); it never turns a fact into a
// finding by itself.
package cveintel

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

//go:embed data/kev.json data/epss.csv.gz data/sources.json
var dataFS embed.FS

// Intel is the exploit intelligence known for one CVE. A zero Intel (Found from
// Lookup is false) means the CVE is in neither feed snapshot.
type Intel struct {
	// KEV: the CVE is in CISA's known-exploited catalog.
	InKEV              bool   `json:"in_kev"`
	KEVDateAdded       string `json:"kev_date_added,omitempty"`
	KEVKnownRansomware bool   `json:"kev_known_ransomware,omitempty"`
	// EPSS: exploit-probability score in [0,1] and its percentile in [0,1].
	HasEPSS        bool    `json:"has_epss"`
	EPSS           float64 `json:"epss,omitempty"`
	EPSSPercentile float64 `json:"epss_percentile,omitempty"`
}

// SourceInfo is the provenance of one embedded feed (from data/sources.json).
type SourceInfo struct {
	Source         string `json:"source"`
	Title          string `json:"title"`
	License        string `json:"license"`
	LicenseURL     string `json:"license_url"`
	SourceURL      string `json:"source_url"`
	CatalogVersion string `json:"catalog_version,omitempty"`
	ModelVersion   string `json:"model_version,omitempty"`
	ScoreDate      string `json:"score_date,omitempty"`
	Entries        int    `json:"entries"`
}

type kevEntry struct {
	dateAdded  string
	ransomware bool
}

type epssScore struct {
	score      float32
	percentile float32
}

// Index is the loaded, queryable snapshot.
type Index struct {
	kev       map[string]kevEntry
	epss      map[string]epssScore
	retrieved string
	sources   []SourceInfo
}

var (
	defaultOnce sync.Once
	defaultIdx  *Index
	defaultErr  error
)

// Default returns the embedded index, loading it once. A malformed embedded
// snapshot is a build error, not a runtime condition; the error is returned so a
// caller can fail at startup.
func Default() (*Index, error) {
	defaultOnce.Do(func() { defaultIdx, defaultErr = Load() })
	return defaultIdx, defaultErr
}

// Load parses the embedded snapshot. Exported for tests and for callers that
// want to fail before the first lookup.
func Load() (*Index, error) {
	idx := &Index{kev: map[string]kevEntry{}, epss: map[string]epssScore{}}

	kevRaw, err := dataFS.ReadFile("data/kev.json")
	if err != nil {
		return nil, fmt.Errorf("cveintel: read kev: %w", err)
	}
	var kevDoc struct {
		Source  string `json:"source"`
		Entries []struct {
			ID         string `json:"id"`
			DateAdded  string `json:"date_added"`
			Ransomware bool   `json:"ransomware"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(kevRaw, &kevDoc); err != nil {
		return nil, fmt.Errorf("cveintel: parse kev: %w", err)
	}
	if kevDoc.Source != "kev" {
		return nil, fmt.Errorf("cveintel: kev.json declares source %q", kevDoc.Source)
	}
	if len(kevDoc.Entries) == 0 {
		return nil, fmt.Errorf("cveintel: kev snapshot has no entries")
	}
	for _, e := range kevDoc.Entries {
		id := normalizeCVE(e.ID)
		if id == "" {
			continue
		}
		idx.kev[id] = kevEntry{dateAdded: e.DateAdded, ransomware: e.Ransomware}
	}

	epssGz, err := dataFS.ReadFile("data/epss.csv.gz")
	if err != nil {
		return nil, fmt.Errorf("cveintel: read epss: %w", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(epssGz))
	if err != nil {
		return nil, fmt.Errorf("cveintel: open epss gzip: %w", err)
	}
	defer gr.Close()
	sc := bufio.NewScanner(gr)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "cve,") { // header
			continue
		}
		cve, rest, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		scoreStr, pctStr, _ := strings.Cut(rest, ",")
		id := normalizeCVE(cve)
		if id == "" {
			continue
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(scoreStr), 32)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(pctStr), 32)
		if err1 != nil {
			continue
		}
		if err2 != nil {
			pct = 0
		}
		idx.epss[id] = epssScore{score: float32(score), percentile: float32(pct)}
	}
	if err := sc.Err(); err != nil && err != io.EOF {
		return nil, fmt.Errorf("cveintel: read epss rows: %w", err)
	}
	if len(idx.epss) == 0 {
		return nil, fmt.Errorf("cveintel: epss snapshot has no scores")
	}

	srcRaw, err := dataFS.ReadFile("data/sources.json")
	if err != nil {
		return nil, fmt.Errorf("cveintel: read sources: %w", err)
	}
	var srcDoc struct {
		RetrievedAt string       `json:"retrieved_at"`
		Sources     []SourceInfo `json:"sources"`
	}
	if err := json.Unmarshal(srcRaw, &srcDoc); err != nil {
		return nil, fmt.Errorf("cveintel: parse sources: %w", err)
	}
	idx.retrieved = srcDoc.RetrievedAt
	idx.sources = srcDoc.Sources
	return idx, nil
}

// Lookup returns the intelligence for a CVE id. The bool is false when the id is
// not a CVE or is in neither feed. The id is matched case-insensitively.
func (x *Index) Lookup(cve string) (Intel, bool) {
	if x == nil {
		return Intel{}, false
	}
	id := normalizeCVE(cve)
	if id == "" {
		return Intel{}, false
	}
	var it Intel
	if k, ok := x.kev[id]; ok {
		it.InKEV = true
		it.KEVDateAdded = k.dateAdded
		it.KEVKnownRansomware = k.ransomware
	}
	if e, ok := x.epss[id]; ok {
		it.HasEPSS = true
		it.EPSS = float64(e.score)
		it.EPSSPercentile = float64(e.percentile)
	}
	return it, it.InKEV || it.HasEPSS
}

// RetrievedAt is the UTC timestamp the snapshot was generated.
func (x *Index) RetrievedAt() string {
	if x == nil {
		return ""
	}
	return x.retrieved
}

// Sources returns the provenance of each embedded feed.
func (x *Index) Sources() []SourceInfo {
	if x == nil {
		return nil
	}
	out := make([]SourceInfo, len(x.sources))
	copy(out, x.sources)
	return out
}

// Counts returns the number of KEV entries and EPSS scores loaded.
func (x *Index) Counts() (kev, epss int) {
	if x == nil {
		return 0, 0
	}
	return len(x.kev), len(x.epss)
}

// normalizeCVE upper-cases and trims id and returns it only when it has the
// shape CVE-YYYY-N… ; anything else returns "". Keeps non-CVE scanner ids
// (GHSA, rule names, AVD) out of the feed lookups, which are CVE-keyed.
func normalizeCVE(id string) string {
	s := strings.ToUpper(strings.TrimSpace(id))
	if !strings.HasPrefix(s, "CVE-") {
		return ""
	}
	rest := s[len("CVE-"):]
	year, seq, ok := strings.Cut(rest, "-")
	if !ok || len(year) != 4 || seq == "" {
		return ""
	}
	for _, r := range year {
		if r < '0' || r > '9' {
			return ""
		}
	}
	for _, r := range seq {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return s
}

// IsCVE reports whether id is a well-formed CVE identifier.
func IsCVE(id string) bool { return normalizeCVE(id) != "" }

// Normalize returns the canonical upper-case CVE id, or "" when id is not a CVE.
func Normalize(id string) string { return normalizeCVE(id) }
