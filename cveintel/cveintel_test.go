package cveintel

import "testing"

// These CVEs are permanent fixtures of the KEV catalog (Log4Shell, Heartbleed,
// EternalBlue) and always carry an EPSS score, so the snapshot can refresh
// without breaking the assertions. Exact EPSS values change daily and are not
// asserted — only presence and range.
func TestDefaultLoadsAndLooksUp(t *testing.T) {
	idx, err := Default()
	if err != nil {
		t.Fatalf("Default: %v", err)
	}
	kev, epss := idx.Counts()
	if kev < 1000 {
		t.Fatalf("expected >=1000 KEV entries, got %d", kev)
	}
	if epss < 100000 {
		t.Fatalf("expected >=100000 EPSS scores, got %d", epss)
	}
	if idx.RetrievedAt() == "" {
		t.Fatal("retrieved_at is empty")
	}
	if len(idx.Sources()) != 2 {
		t.Fatalf("expected 2 sources, got %d", len(idx.Sources()))
	}

	it, ok := idx.Lookup("CVE-2021-44228") // Log4Shell
	if !ok {
		t.Fatal("Log4Shell not found")
	}
	if !it.InKEV {
		t.Fatal("Log4Shell should be in KEV")
	}
	if it.KEVDateAdded == "" {
		t.Fatal("KEV date_added should be set")
	}
	if !it.HasEPSS {
		t.Fatal("Log4Shell should have an EPSS score")
	}
	if it.EPSS < 0 || it.EPSS > 1 || it.EPSSPercentile < 0 || it.EPSSPercentile > 1 {
		t.Fatalf("EPSS out of range: score=%v pct=%v", it.EPSS, it.EPSSPercentile)
	}
}

func TestLookupCaseInsensitiveAndMisses(t *testing.T) {
	idx, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idx.Lookup("cve-2021-44228"); !ok {
		t.Fatal("lookup should be case-insensitive")
	}
	// A non-CVE scanner id (GHSA) must not resolve — the feeds are CVE-keyed.
	if _, ok := idx.Lookup("GHSA-xxxx-yyyy-zzzz"); ok {
		t.Fatal("GHSA id must not resolve as a CVE")
	}
	// A well-formed but absent CVE returns false.
	if _, ok := idx.Lookup("CVE-1800-0001"); ok {
		t.Fatal("absent CVE must return false")
	}
	if _, ok := idx.Lookup("not-a-cve"); ok {
		t.Fatal("non-CVE string must return false")
	}
}

func TestNormalizeAndIsCVE(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"CVE-2021-44228", "CVE-2021-44228"},
		{"  cve-2021-44228 ", "CVE-2021-44228"},
		{"CVE-2021-4", "CVE-2021-4"},
		{"CVE-21-44228", ""},   // year not 4 digits
		{"CVE-2021-", ""},      // empty sequence
		{"CVE-2021-44a28", ""}, // non-digit sequence
		{"GHSA-1234-5678", ""}, // not a CVE
		{"", ""},
	}
	for _, c := range cases {
		if got := Normalize(c.in); got != c.want {
			t.Fatalf("Normalize(%q)=%q want %q", c.in, got, c.want)
		}
		if IsCVE(c.in) != (c.want != "") {
			t.Fatalf("IsCVE(%q)=%v want %v", c.in, IsCVE(c.in), c.want != "")
		}
	}
}
