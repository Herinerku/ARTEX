package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/cveintel"
	actool "github.com/Autumn-27/norma/tool"
)

// cveIntelLookup is a read-only exploit-intelligence lookup shared by the planner
// and the workers. It resolves a CVE id to its CISA KEV (known-exploited) and
// FIRST EPSS (exploit probability) standing from the embedded, offline snapshot.
// It has no task store dependency: the snapshot is embedded in the binary.
func (t *ToolSet) cveIntelLookup() actool.CoreTool {
	return readTool("cve_intel",
		"Look up a CVE's real-world exploitation signal to prioritize it: CISA KEV (is it a Known Exploited Vulnerability, when CISA added it, and whether it is used in ransomware campaigns) and FIRST EPSS (the probability 0-1 it will be exploited in the next 30 days, and its percentile). Use it while triaging scanner output to decide which CVEs matter: a KEV-listed or high-EPSS CVE outranks a high-CVSS one that nothing is exploiting. Returns {cve, found, in_kev, kev_date_added, kev_known_ransomware, has_epss, epss, epss_percentile}; found=false means the CVE is in neither feed snapshot. Advisory only — still verify before reporting. Offline (embedded snapshot); read-only.",
		obj(map[string]any{
			"cve": str("a CVE identifier, for example CVE-2021-44228"),
		}, "cve"),
		cveIntelLookupRun)
}

func cveIntelLookupRun(_ context.Context, in json.RawMessage) (actool.Result, error) {
	var a struct {
		CVE string `json:"cve"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("invalid input: " + err.Error()), nil
	}
	id := cveintel.Normalize(a.CVE)
	if id == "" {
		return actool.Errorf("not a CVE identifier: " + strings.TrimSpace(a.CVE)), nil
	}
	idx, err := cveintel.Default()
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	it, found := idx.Lookup(id)
	out := map[string]any{
		"cve":           id,
		"found":         found,
		"in_kev":        it.InKEV,
		"has_epss":      it.HasEPSS,
		"snapshot_date": idx.RetrievedAt(),
	}
	if it.InKEV {
		out["kev_date_added"] = it.KEVDateAdded
		out["kev_known_ransomware"] = it.KEVKnownRansomware
	}
	if it.HasEPSS {
		out["epss"] = it.EPSS
		out["epss_percentile"] = it.EPSSPercentile
	}
	return jsonResult(out)
}
