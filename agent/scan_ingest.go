package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/cveintel"
	"github.com/Autumn-27/artex/db"
)

// Deterministic ingestion of scanner output files (nmap -oX, nuclei -jsonl,
// httpx -json, ffuf -of json). The rules are the bbot parser's: only typed
// fields are read and validated, and every free-text field the target shapes
// (banner, product, title, template name, extracted value) is kept only inside
// one Go-quoted fact detail. It never reaches a summary, a notable
// item or an instruction.

// scanNotableMax caps the notable items returned per type.
const scanNotableMax = 20

// scanMaxItems caps the assets and facts one file may yield. The records past
// it are counted, not ingested, and the result is marked truncated.
const scanMaxItems = 50000

// scanIngest is what one scanner file yields: counters, the insert_assets
// items, the facts, and a capped list of notable items per type.
type scanIngest struct {
	Events, Ports, Skipped, Oversized, OverCap int
	Truncated                                  bool
	hosts, urls                                map[string]bool
	Assets                                     []assetInputItem
	Facts                                      []factItem
	Notable                                    map[string][]string
	// intel resolves a CVE id to its KEV/EPSS standing for ingest-time
	// prioritization. Nil disables enrichment (e.g. in unit tests); the
	// production ingest path sets it from the embedded cveintel snapshot.
	intel cveIntel
}

// cveIntel is the slice of cveintel.Index the ingest needs; an interface so a
// test can inject a stub and so the package dependency stays one-way.
type cveIntel interface {
	Lookup(cve string) (cveintel.Intel, bool)
}

func newScanIngest() *scanIngest {
	return &scanIngest{hosts: map[string]bool{}, urls: map[string]bool{}, Notable: map[string][]string{}}
}

// prioritize thresholds: a CVE is raised into the "prioritized" notable list
// when CISA lists it as known-exploited, or its EPSS score / percentile crosses
// these. Severity (from the scanner) and priority (from KEV/EPSS) stay separate.
const (
	epssPriorityScore = 0.5  // >=50% chance of exploitation in 30 days
	epssPriorityPct   = 0.95 // top 5% of all scored CVEs
)

// enrichCVEs annotates a fact's detail with KEV/EPSS intelligence for every CVE
// id found in raw (which may hold one id or several, space/comma separated), and
// raises known-exploited or high-EPSS CVEs into the "prioritized" notable list.
// It is safe under the untrusted-data rule: it keys on the already-validated CVE
// id and adds only our own trusted, embedded feed data — never target-shaped
// text. A nil index (tests) or a non-CVE id is a no-op.
func (s *scanIngest) enrichCVEs(raw string, detail map[string]any) {
	if s.intel == nil || raw == "" || detail == nil {
		return
	}
	var found map[string]cveintel.Intel
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == ',' || r == ';' }) {
		id := cveintel.Normalize(tok)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		it, ok := s.intel.Lookup(id)
		if !ok {
			continue
		}
		if found == nil {
			found = map[string]cveintel.Intel{}
		}
		found[id] = it
		if prioritizedIntel(it) {
			s.note("prioritized", priorityNote(id, it))
		}
	}
	if found != nil {
		detail["intel"] = found
	}
}

// prioritizedIntel reports whether a CVE's intelligence warrants raising it above
// the undifferentiated scanner output.
func prioritizedIntel(it cveintel.Intel) bool {
	return it.InKEV || (it.HasEPSS && (it.EPSS >= epssPriorityScore || it.EPSSPercentile >= epssPriorityPct))
}

// priorityNote builds the compact, inert notable line for a prioritized CVE from
// typed fields only (the validated id plus our trusted KEV/EPSS data).
func priorityNote(id string, it cveintel.Intel) string {
	var b strings.Builder
	b.WriteString(id)
	if it.InKEV {
		b.WriteString(" [KEV")
		if it.KEVDateAdded != "" {
			b.WriteString(" " + it.KEVDateAdded)
		}
		if it.KEVKnownRansomware {
			b.WriteString(" ransomware")
		}
		b.WriteString("]")
	}
	if it.HasEPSS {
		fmt.Fprintf(&b, " EPSS %.3f (p%.0f)", it.EPSS, it.EPSSPercentile*100)
	}
	return b.String()
}

func (s *scanIngest) note(kind, item string) {
	if len(s.Notable[kind]) < scanNotableMax {
		s.Notable[kind] = append(s.Notable[kind], item)
	}
}

// full reports whether the item cap is reached; the record is then counted
// in OverCap and dropped. It is checked once per record, so the last record
// admitted may take the total slightly past the cap.
func (s *scanIngest) full() bool {
	if len(s.Assets)+len(s.Facts) < scanMaxItems {
		return false
	}
	s.OverCap++
	s.Truncated = true
	return true
}

// fact records a tool_output fact: the summary is built by the caller from
// typed fields only, the detail is the compact JSON of detail as one Go-quoted
// inert string.
func (s *scanIngest) fact(summary string, detail any) {
	b, _ := json.Marshal(detail)
	s.Facts = append(s.Facts, factItem{Summary: summary, Detail: strconv.Quote(string(b)), Source: factSourceToolOutput})
}

// scanHost returns h as a lower-case IP or hostname, "" when it is neither.
func scanHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if bbotHostRe.MatchString(h) {
		return h
	}
	return ""
}

// scanURL returns raw re-serialized without its userinfo, and its host, when
// it is an http(s) URL with a valid host, "" otherwise.
func scanURL(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	h := scanHost(u.Hostname())
	if h == "" {
		return "", ""
	}
	u.User = nil // credentials never reach an asset, a note or a fact
	return u.String(), h
}

// stripUserinfo removes the userinfo (user:pass@) from raw, a URL or a bare
// host[:port] as a scanner prints it, and keeps every other byte. It is for
// the raw values kept in a fact detail: unlike scanURL it never rejects, and a
// value with no userinfo, or a path with no authority, is returned unchanged.
func stripUserinfo(raw string) string {
	start := 0 // the authority follows "scheme://" or "//"; a bare value is all authority
	if i := strings.Index(raw, "//"); i == 0 || i > 0 && raw[i-1] == ':' && !strings.ContainsAny(raw[:i-1], "/?#@") {
		start = i + 2
	} else if strings.ContainsAny(raw, "/?#") {
		return raw
	}
	auth := raw[start:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		return raw[:start] + raw[start+at+1:]
	}
	return raw
}

// scanHostOf reads a host from a URL, a host:port or a bare host.
func scanHostOf(s string) string {
	if _, h := scanURL(s); h != "" {
		return h
	}
	if h, _, err := net.SplitHostPort(strings.TrimSpace(s)); err == nil {
		return scanHost(h)
	}
	return scanHost(s)
}

// ---- nmap -oX ----

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addrs []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Names []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Proto string `xml:"protocol,attr"`
		ID    string `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Svc struct {
			Name    string   `xml:"name,attr"`
			Product string   `xml:"product,attr"`
			Version string   `xml:"version,attr"`
			Tunnel  string   `xml:"tunnel,attr"`
			CPE     []string `xml:"cpe"`
		} `xml:"service"`
	} `xml:"ports>port"`
	OS []struct {
		Name     string `xml:"name,attr"`
		Accuracy string `xml:"accuracy,attr"`
	} `xml:"os>osmatch"`
}

// readNmapXML streams the file and decodes one <host> element at a time. A file
// cut short keeps the hosts read before the cut and is marked truncated; a file
// with no <nmaprun> root, or with no complete host that fails to parse, is an
// error.
func readNmapXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no nmaprun element")
			}
			return nil
		}
		if err == nil {
			se, ok := tok.(xml.StartElement)
			root = root || (ok && se.Name.Local == "nmaprun")
			if !ok || se.Name.Local != "host" {
				continue
			}
			var h nmapHost
			if err = dec.DecodeElement(&h, &se); err == nil {
				s.Events++
				s.addNmapHost(h)
				continue
			}
		}
		if s.Events == 0 {
			return err
		}
		s.Truncated = true
		return nil
	}
}

// nmapWebScheme returns the URL scheme of an nmap web service, "" otherwise.
func nmapWebScheme(name, tunnel string) string {
	switch name {
	case "http", "http-alt", "http-proxy":
		if tunnel == "ssl" {
			return "https"
		}
		return "http"
	case "https", "https-alt":
		return "https"
	}
	return ""
}

func (s *scanIngest) addNmapHost(h nmapHost) {
	if h.Status.State != "up" || s.full() {
		return
	}
	ip := ""
	for _, a := range h.Addrs {
		if ip == "" && (a.Type == "ipv4" || a.Type == "ipv6") && net.ParseIP(a.Addr) != nil {
			ip = scanHost(a.Addr)
		}
	}
	if ip == "" {
		s.Skipped++
		return
	}
	s.hosts[ip] = true
	detail := map[string]any{"ip": ip, "hostnames": h.Names, "os": h.OS}
	var bound []string
	for _, n := range h.Names {
		// Only the name the operator scanned is bound to the IP; a PTR name is
		// third-party data and stays in the fact detail.
		if hn := scanHost(n.Name); n.Type == "user" && hn != "" && net.ParseIP(hn) == nil {
			bound = append(bound, hn)
		}
	}
	var open []db.PortService
	var list []string
	var ports []map[string]any
	for _, p := range h.Ports {
		port, err := strconv.Atoi(p.ID)
		if err != nil || port <= 0 || port > 65535 || p.State.State != "open" ||
			(p.Proto != "tcp" && p.Proto != "udp" && p.Proto != "sctp") {
			continue
		}
		name := bbotToken(p.Svc.Name)
		if name == "" {
			name = "unknown"
		}
		s.Ports++
		pp := fmt.Sprintf("%d/%s", port, p.Proto)
		list = append(list, pp)
		open = append(open, db.PortService{Port: port, Service: name})
		ports = append(ports, map[string]any{"port": pp, "service": p.Svc.Name, "product": p.Svc.Product,
			"version": p.Svc.Version, "tunnel": p.Svc.Tunnel, "cpe": p.Svc.CPE})
		s.note("ports", ip+" "+pp+" "+name)
		if scheme := nmapWebScheme(name, p.Svc.Tunnel); scheme != "" && p.Proto == "tcp" {
			u := scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port))
			s.urls[u] = true
			s.note("urls", u)
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u, IP: ip})
		} else {
			s.Assets = append(s.Assets, assetInputItem{Type: "service", IP: ip, Port: port, ServiceName: name})
		}
	}
	s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: ip, BoundDomains: bound, OpenPorts: open})
	s.note("hosts", fmt.Sprintf("%s (%d open ports)", ip, len(list)))
	shown := list
	if len(shown) > 50 {
		shown = shown[:50]
	}
	summary := fmt.Sprintf("nmap: host %s has %d open ports: %s", ip, len(list), strings.Join(shown, ", "))
	if len(list) > len(shown) {
		summary += fmt.Sprintf(" and %d more", len(list)-len(shown))
	}
	detail["ports"] = ports
	s.fact(summary, detail)
}

// readJSONLines calls fn with each non-blank line of r, and returns the number
// of lines skipped for exceeding bbotMaxLineBytes. fn must not keep the line:
// its buffer is reused by the next read.
func readJSONLines(r io.Reader, fn func(line []byte)) (int, error) {
	oversized := 0
	br := bufio.NewReaderSize(r, bbotMaxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) { // drop the rest of the line
				_, err = br.ReadSlice('\n')
			}
			oversized++
			line = nil
		}
		if len(bytes.TrimSpace(line)) > 0 {
			fn(line)
		}
		if errors.Is(err, io.EOF) {
			return oversized, nil
		}
		if err != nil {
			return oversized, err
		}
	}
}

// ---- nuclei -jsonl ----

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	Host        string   `json:"host"`
	MatchedAt   string   `json:"matched-at"`
	MatcherName string   `json:"matcher-name"`
	Extracted   []string `json:"extracted-results"`
}

// addNuclei records one nuclei result as a fact, and the scanned target (not
// the matched path) as an asset when it is valid. No finding: a scanner match
// is unverified until the planner checks it.
func (s *scanIngest) addNuclei(line []byte) {
	var r nucleiResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	host := scanHostOf(r.Host)
	if host == "" {
		host = scanHostOf(r.MatchedAt)
	}
	tid := bbotToken(r.TemplateID)
	if tid == "" || host == "" {
		s.Skipped++
		return
	}
	sev := strings.ToLower(r.Info.Severity)
	switch sev {
	case "info", "low", "medium", "high", "critical":
	default:
		sev = "unknown"
	}
	s.Events++
	s.hosts[host] = true
	if u, _ := scanURL(r.MatchedAt); u != "" {
		s.urls[u] = true
	}
	switch u, _ := scanURL(r.Host); {
	case u != "":
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	case net.ParseIP(host) != nil:
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host})
	default:
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	s.note("results", tid+" ("+sev+") on "+host)
	detail := map[string]any{"name": r.Info.Name, "host": stripUserinfo(r.Host), "matched_at": stripUserinfo(r.MatchedAt),
		"matcher_name": r.MatcherName, "extracted_results": r.Extracted}
	s.enrichCVEs(tid, detail) // a nuclei template id is often the CVE id itself
	s.fact(fmt.Sprintf("nuclei: template %s (severity %s) matched on %s; unverified scanner result", tid, sev, host), detail)
}

// ---- httpx -json ----

type httpxResult struct {
	URL           string          `json:"url"`
	StatusCode    int             `json:"status_code"`
	Title         string          `json:"title"`
	Tech          []string        `json:"tech"`
	Webserver     string          `json:"webserver"`
	ContentLength int64           `json:"content_length"`
	Host          string          `json:"host"`
	IP            string          `json:"ip"`
	TLS           json.RawMessage `json:"tls"`
}

func (s *scanIngest) addHttpx(line []byte) {
	var r httpxResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u, PageTitle: r.Title, Technologies: r.Tech}
	for _, c := range []string{r.IP, r.Host} {
		if ip := net.ParseIP(strings.TrimSpace(c)); ip != nil {
			item.IP = ip.String()
			break
		}
	}
	if r.StatusCode > 0 {
		item.StatusCode = &r.StatusCode
	}
	if r.ContentLength > 0 {
		item.ContentLength = &r.ContentLength
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, r.StatusCode))
	s.fact(fmt.Sprintf("httpx: %s responded with status %d", u, r.StatusCode),
		map[string]any{"title": r.Title, "tech": r.Tech, "webserver": r.Webserver, "content_length": r.ContentLength,
			"host": stripUserinfo(r.Host), "ip": r.IP, "tls": r.TLS})
}

// ---- ffuf -of json ----

type ffufResult struct {
	Input    json.RawMessage `json:"input"`
	Status   int             `json:"status"`
	Length   int64           `json:"length"`
	Words    int             `json:"words"`
	Lines    int             `json:"lines"`
	URL      string          `json:"url"`
	Redirect string          `json:"redirectlocation"`
}

// readFfufJSON walks the top-level object and decodes results[] one element at
// a time. Other keys are skipped. A file cut short keeps the results read
// before the cut and is marked truncated.
func readFfufJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "results" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("results is not an array")
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return err
				}
				s.addFfuf(raw)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

func (s *scanIngest) addFfuf(raw json.RawMessage) {
	var r ffufResult
	if s.full() {
		return
	}
	if json.Unmarshal(raw, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u}
	if r.Status > 0 {
		item.StatusCode = &r.Status
	}
	if r.Length > 0 {
		item.ContentLength = &r.Length
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, r.Status))
	s.fact(fmt.Sprintf("ffuf: %s returned status %d, %d bytes, %d words, %d lines", u, r.Status, r.Length, r.Words, r.Lines),
		map[string]any{"input": r.Input, "redirectlocation": stripUserinfo(r.Redirect)})
}

// ---- whitebox scanners: trivy -f json, gitleaks json, semgrep --json ----
//
// These read source/artifact scanners, not network scanners, so they yield no
// host/url/ip asset — only tool_output facts, each "unverified" until the
// planner promotes it to a finding (the nuclei discipline). The same untrusted-
// data rules apply: only a validated id and the severity enum reach a summary or
// a notable item; every target-shaped field (package, title, message, path,
// description) stays inside the one Go-quoted fact detail. Secret *values* are
// never read at all — not even into a detail — for trivy Secrets and gitleaks.

// scanIDRe admits a scanner identifier (CVE/GHSA/AVD/rule/check id): it is used
// in summaries and notable items, so it is restricted to safe characters and a
// bounded length; anything else is dropped and the record skipped.
var scanIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,200}$`)

func scanID(id string) string {
	if scanIDRe.MatchString(id) {
		return id
	}
	return ""
}

// scanSeverity normalizes a trivy-style severity to the shared enum.
func scanSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "info":
		return "info"
	default:
		return "unknown"
	}
}

// ---- trivy -f json ----

type trivyVuln struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
}

type trivyMisconf struct {
	ID         string `json:"ID"`
	Severity   string `json:"Severity"`
	Title      string `json:"Title"`
	Message    string `json:"Message"`
	Resolution string `json:"Resolution"`
}

type trivySecret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	// Match and Code (the secret text) are deliberately not declared, so the
	// decoder never surfaces the secret value to a fact.
}

type trivyResult struct {
	Target            string         `json:"Target"`
	Class             string         `json:"Class"`
	Type              string         `json:"Type"`
	Vulnerabilities   []trivyVuln    `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconf `json:"Misconfigurations"`
	Secrets           []trivySecret  `json:"Secrets"`
}

// readTrivyJSON walks the top-level object's Results[] (trivy fs/image/config
// -f json) and records one tool_output fact per vulnerability, misconfiguration
// and secret. A file cut short keeps the records read before the cut.
func readTrivyJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "Results" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("Results is not an array")
			}
			for dec.More() {
				var res trivyResult
				if err := dec.Decode(&res); err != nil {
					return err
				}
				s.addTrivyResult(res)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

func (s *scanIngest) addTrivyResult(res trivyResult) {
	for _, v := range res.Vulnerabilities {
		if s.full() {
			return
		}
		id := scanID(v.VulnerabilityID)
		if id == "" {
			s.Skipped++
			continue
		}
		s.Events++
		sev := scanSeverity(v.Severity)
		s.note("results", id+" ("+sev+")")
		detail := map[string]any{"pkg": v.PkgName, "installed_version": v.InstalledVersion,
			"fixed_version": v.FixedVersion, "title": v.Title,
			"target": res.Target, "class": res.Class, "type": res.Type}
		s.enrichCVEs(id, detail) // trivy VulnerabilityID is a CVE (or a non-CVE GHSA, ignored)
		s.fact(fmt.Sprintf("trivy: dependency vulnerability %s (severity %s); unverified scanner result", id, sev), detail)
	}
	for _, m := range res.Misconfigurations {
		if s.full() {
			return
		}
		id := scanID(m.ID)
		if id == "" {
			s.Skipped++
			continue
		}
		s.Events++
		sev := scanSeverity(m.Severity)
		s.note("results", id+" ("+sev+")")
		s.fact(fmt.Sprintf("trivy: misconfiguration %s (severity %s); unverified scanner result", id, sev),
			map[string]any{"title": m.Title, "message": m.Message,
				"resolution": m.Resolution, "target": res.Target})
	}
	for _, sec := range res.Secrets {
		if s.full() {
			return
		}
		id := scanID(sec.RuleID)
		if id == "" {
			s.Skipped++
			continue
		}
		s.Events++
		sev := scanSeverity(sec.Severity)
		s.note("results", id+" ("+sev+")")
		s.fact(fmt.Sprintf("trivy: secret rule %s matched (severity %s); unverified, value redacted", id, sev),
			map[string]any{"category": sec.Category, "title": sec.Title,
				"start_line": sec.StartLine, "target": res.Target})
	}
}

// ---- gitleaks --report-format json ----

type gitleaksResult struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	Commit      string `json:"Commit"`
	Author      string `json:"Author"`
	Date        string `json:"Date"`
	// Secret and Match (the secret text) are deliberately not declared.
}

// readGitleaksJSON decodes the top-level array (gitleaks --report-format json)
// one leak at a time. A null/empty report (no leaks) is accepted as zero.
func readGitleaksJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil { // gitleaks writes null when there are no leaks
		return nil
	}
	if tok != json.Delim('[') {
		return errors.New("not a JSON array")
	}
	for dec.More() {
		var g gitleaksResult
		if err := dec.Decode(&g); err != nil {
			s.Truncated = true
			return nil
		}
		s.addGitleaks(g)
	}
	return nil
}

func (s *scanIngest) addGitleaks(g gitleaksResult) {
	if s.full() {
		return
	}
	id := scanID(g.RuleID)
	if id == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.note("results", id)
	s.fact(fmt.Sprintf("gitleaks: rule %s matched a committed secret; unverified, value redacted", id),
		map[string]any{"description": g.Description, "file": g.File, "start_line": g.StartLine,
			"commit": g.Commit, "author": g.Author, "date": g.Date})
}

// ---- semgrep --json ----

type semgrepResult struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
	} `json:"start"`
	End struct {
		Line int `json:"line"`
	} `json:"end"`
	Extra struct {
		Severity string `json:"severity"`
		Message  string `json:"message"`
		Metadata struct {
			CWE   json.RawMessage `json:"cwe"`
			OWASP json.RawMessage `json:"owasp"`
		} `json:"metadata"`
		// 'lines' (the matched source) is not read: a hardcoded-secret rule's
		// match can contain the secret itself.
	} `json:"extra"`
}

func semgrepSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "ERROR":
		return "high"
	case "WARNING":
		return "medium"
	case "INFO":
		return "low"
	default:
		return "unknown"
	}
}

// readSemgrepJSON walks the top-level object's results[] (semgrep --json) and
// records a tool_output fact per result. A file cut short keeps what it read.
func readSemgrepJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "results" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("results is not an array")
			}
			for dec.More() {
				var res semgrepResult
				if err := dec.Decode(&res); err != nil {
					return err
				}
				s.addSemgrep(res)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

func (s *scanIngest) addSemgrep(res semgrepResult) {
	if s.full() {
		return
	}
	id := scanID(res.CheckID)
	if id == "" {
		s.Skipped++
		return
	}
	s.Events++
	sev := semgrepSeverity(res.Extra.Severity)
	s.note("results", id+" ("+sev+")")
	s.fact(fmt.Sprintf("semgrep: rule %s (severity %s) matched source; unverified static result", id, sev),
		map[string]any{"message": res.Extra.Message, "path": res.Path,
			"start_line": res.Start.Line, "end_line": res.End.Line,
			"cwe": res.Extra.Metadata.CWE, "owasp": res.Extra.Metadata.OWASP})
}

// ---- OWASP ZAP traditional-json report ----
//
// ZAP is active DAST against a RUNNING app, so — like nuclei / httpx — it yields
// the scanned site as a service asset plus one tool_output fact per alert. An alert
// is an unverified scanner result, never a finding: the planner verifies it (re-issue
// the request through the normal tools to bind evidence) before it becomes one. The
// same untrusted-data rule as the other readers applies: only the validated plugin id
// and the severity enum reach a summary or a notable item; every target-shaped field
// (alert name, description, instance uri/param/attack/evidence) stays inside the one
// Go-quoted fact detail.

// zapInstanceCap bounds the per-alert instances kept in a fact detail, so a
// high-count alert cannot bloat the graph.
const zapInstanceCap = 10

type zapInstance struct {
	URI       string `json:"uri"`
	Method    string `json:"method"`
	Param     string `json:"param"`
	Attack    string `json:"attack"`
	Evidence  string `json:"evidence"`
	OtherInfo string `json:"otherinfo"`
}

type zapAlert struct {
	PluginID   string        `json:"pluginid"`
	AlertRef   string        `json:"alertRef"`
	Alert      string        `json:"alert"`
	Name       string        `json:"name"`
	RiskCode   string        `json:"riskcode"`
	Confidence string        `json:"confidence"`
	RiskDesc   string        `json:"riskdesc"`
	Desc       string        `json:"desc"`
	Solution   string        `json:"solution"`
	Reference  string        `json:"reference"`
	CWEID      string        `json:"cweid"`
	WASCID     string        `json:"wascid"`
	Count      string        `json:"count"`
	Instances  []zapInstance `json:"instances"`
}

type zapSite struct {
	Name   string     `json:"@name"`
	Host   string     `json:"@host"`
	Port   string     `json:"@port"`
	SSL    string     `json:"@ssl"`
	Alerts []zapAlert `json:"alerts"`
}

// zapRisk maps ZAP's numeric riskcode (0 Info .. 3 High) to the shared severity enum.
func zapRisk(code string) string {
	switch strings.TrimSpace(code) {
	case "3":
		return "high"
	case "2":
		return "medium"
	case "1":
		return "low"
	case "0":
		return "info"
	}
	return "unknown"
}

// readZapJSON walks the top-level object's site[] (ZAP traditional-json report)
// and records the scanned site as a service asset plus one tool_output fact per
// alert. A file cut short keeps the records read before the cut.
func readZapJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "site" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("site is not an array")
			}
			for dec.More() {
				var site zapSite
				if err := dec.Decode(&site); err != nil {
					return err
				}
				s.addZapSite(site)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

func (s *scanIngest) addZapSite(site zapSite) {
	// The scanned site becomes a service asset when its @name is a valid http(s)
	// URL; either way its host anchors the per-alert facts.
	host := ""
	if u, h := scanURL(site.Name); u != "" {
		host = h
		if !s.full() {
			s.urls[u] = true
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
		}
	}
	if host == "" {
		host = scanHost(site.Host)
	}
	if host != "" {
		s.hosts[host] = true
	}
	for _, a := range site.Alerts {
		if s.full() {
			return
		}
		id := scanID(a.PluginID)
		if id == "" {
			s.Skipped++
			continue
		}
		s.Events++
		sev := zapRisk(a.RiskCode)
		where := host
		if where == "" {
			where = "the scanned site"
		}
		s.note("results", id+" ("+sev+")")
		insts := a.Instances
		if len(insts) > zapInstanceCap {
			insts = insts[:zapInstanceCap]
		}
		clean := make([]map[string]any, 0, len(insts))
		for _, in := range insts {
			clean = append(clean, map[string]any{
				"uri": stripUserinfo(in.URI), "method": in.Method, "param": in.Param,
				"attack": in.Attack, "evidence": in.Evidence, "otherinfo": in.OtherInfo,
			})
		}
		s.fact(fmt.Sprintf("zap: alert %s (severity %s) on %s; unverified DAST result", id, sev, where),
			map[string]any{"name": a.Name, "alert": a.Alert, "risk_desc": a.RiskDesc,
				"confidence": a.Confidence, "desc": a.Desc, "solution": a.Solution,
				"reference": a.Reference, "cweid": a.CWEID, "wascid": a.WASCID,
				"alert_ref": a.AlertRef, "count": a.Count, "instances": clean})
	}
}

// ---- cloud posture scanners: prowler -f json (OCSF), scoutsuite JS results ----
//
// These scan a cloud ACCOUNT's configuration, not a host or URL, so (like the
// source scanners) they yield tool_output facts only — no host/url/ip asset, since
// a cloud resource is not one of the asset-graph's six kinds. Each fact is an
// unverified cloud-posture result, not a finding, until the planner promotes it.
// The same untrusted-data rule applies: only the validated check id and the
// severity enum reach a summary or a notable item; every other field (title,
// description, rationale, resource ids, account id, remediation) stays inside the
// one Go-quoted fact detail. Cloud credentials are never part of a scanner's output
// and never reach a fact.

// scanResourceCap bounds the per-finding resources/items kept in a fact detail.
const scanResourceCap = 20

// ---- prowler -f json (OCSF Detection Finding) ----

type prowlerResource struct {
	Name   string `json:"name"`
	UID    string `json:"uid"`
	Type   string `json:"type"`
	Region string `json:"region"`
	Group  struct {
		Name string `json:"name"`
	} `json:"group"`
}

type prowlerFinding struct {
	Message      string `json:"message"`
	StatusCode   string `json:"status_code"`
	StatusDetail string `json:"status_detail"`
	Severity     string `json:"severity"`
	SeverityID   int    `json:"severity_id"`
	RiskDetails  string `json:"risk_details"`
	FindingInfo  struct {
		Title string `json:"title"`
		Desc  string `json:"desc"`
		UID   string `json:"uid"`
	} `json:"finding_info"`
	Metadata struct {
		EventCode string `json:"event_code"`
	} `json:"metadata"`
	Resources []prowlerResource `json:"resources"`
	Cloud     struct {
		Provider string `json:"provider"`
		Region   string `json:"region"`
		Account  struct {
			UID  string `json:"uid"`
			Name string `json:"name"`
		} `json:"account"`
	} `json:"cloud"`
	Remediation struct {
		Desc       string   `json:"desc"`
		References []string `json:"references"`
	} `json:"remediation"`
	Unmapped struct {
		Compliance map[string][]string `json:"compliance"`
	} `json:"unmapped"`
}

// prowlerSeverity maps OCSF severity_id (1 Informational .. 5 Critical, 6 Fatal) to
// the shared enum, falling back to the severity caption when the id is unset.
func prowlerSeverity(id int, caption string) string {
	switch id {
	case 5, 6:
		return "critical"
	case 4:
		return "high"
	case 3:
		return "medium"
	case 2:
		return "low"
	case 1:
		return "info"
	}
	switch strings.ToLower(strings.TrimSpace(caption)) {
	case "critical", "fatal":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	case "informational", "info":
		return "info"
	}
	return "unknown"
}

// readProwlerJSON decodes the top-level array of OCSF Detection Finding objects
// (prowler ... -f json / the default .ocsf.json). A file cut short keeps the
// records read before the cut.
func readProwlerJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return errors.New("not a JSON array")
	}
	for dec.More() {
		var f prowlerFinding
		if err := dec.Decode(&f); err != nil {
			s.Truncated = true
			return nil
		}
		s.addProwler(f)
	}
	return nil
}

func (s *scanIngest) addProwler(f prowlerFinding) {
	if s.full() {
		return
	}
	// A passing check is not an issue — record only failures and manual checks.
	if strings.EqualFold(strings.TrimSpace(f.StatusCode), "PASS") {
		return
	}
	id := scanID(f.Metadata.EventCode)
	if id == "" {
		s.Skipped++
		return
	}
	s.Events++
	sev := prowlerSeverity(f.SeverityID, f.Severity)
	status := strings.ToUpper(strings.TrimSpace(f.StatusCode))
	if status == "" {
		status = "FAIL"
	}
	s.note("results", id+" ("+sev+")")
	res := f.Resources
	if len(res) > scanResourceCap {
		res = res[:scanResourceCap]
	}
	cleanRes := make([]map[string]any, 0, len(res))
	for _, r := range res {
		cleanRes = append(cleanRes, map[string]any{"name": r.Name, "uid": r.UID,
			"type": r.Type, "region": r.Region, "service": r.Group.Name})
	}
	s.fact(fmt.Sprintf("prowler: check %s (severity %s, %s); unverified cloud-posture result", id, sev, status),
		map[string]any{"title": f.FindingInfo.Title, "desc": f.FindingInfo.Desc,
			"status_detail": f.StatusDetail, "risk": f.RiskDetails,
			"provider": f.Cloud.Provider, "account": f.Cloud.Account.UID, "region": f.Cloud.Region,
			"resources": cleanRes, "remediation": f.Remediation.Desc,
			"references": f.Remediation.References, "compliance": f.Unmapped.Compliance})
}

// ---- scoutsuite JS results (scoutsuite_results_*.js) ----

type scoutFinding struct {
	Description  string   `json:"description"`
	Rationale    string   `json:"rationale"`
	Level        string   `json:"level"`
	FlaggedItems int      `json:"flagged_items"`
	CheckedItems int      `json:"checked_items"`
	Items        []string `json:"items"`
	Remediation  string   `json:"remediation"`
	References   []string `json:"references"`
	Service      string   `json:"service"`
}

type scoutResults struct {
	ProviderCode string `json:"provider_code"`
	ProviderName string `json:"provider_name"`
	AccountID    string `json:"account_id"`
	Services     map[string]struct {
		Findings map[string]scoutFinding `json:"findings"`
	} `json:"services"`
}

// scoutLevel maps ScoutSuite's rule level (danger/warning) to the shared enum.
func scoutLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "danger":
		return "high"
	case "warning":
		return "medium"
	case "info", "informational":
		return "low"
	}
	return "unknown"
}

// scoutWrapper is the JavaScript assignment the results file opens with; it is
// stripped to leave valid JSON. A raw .json export has no wrapper and is parsed
// unchanged.
var scoutWrapper = []byte("scoutsuite_results =")

// readScoutSuiteJSON strips the `scoutsuite_results =` wrapper and decodes the
// results object, recording one tool_output fact per flagged finding
// (services.<service>.findings.<name> with a non-empty items list). Services and
// findings are walked in sorted order so a file always ingests the same way.
func readScoutSuiteJSON(r io.Reader, s *scanIngest) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, scoutWrapper))
	if len(raw) == 0 || raw[0] != '{' {
		return errors.New("not a ScoutSuite results object")
	}
	var d scoutResults
	if err := json.Unmarshal(raw, &d); err != nil {
		return errors.New("not a ScoutSuite results object")
	}
	svcNames := make([]string, 0, len(d.Services))
	for name := range d.Services {
		svcNames = append(svcNames, name)
	}
	sort.Strings(svcNames)
	for _, svc := range svcNames {
		findings := d.Services[svc].Findings
		fNames := make([]string, 0, len(findings))
		for name := range findings {
			fNames = append(fNames, name)
		}
		sort.Strings(fNames)
		for _, fn := range fNames {
			if s.full() {
				return nil
			}
			s.addScout(d.ProviderCode, svc, fn, findings[fn])
		}
	}
	return nil
}

func (s *scanIngest) addScout(providerCode, service, findingName string, f scoutFinding) {
	// Only a flagged finding (resources actually matched the rule) is an issue.
	if len(f.Items) == 0 && f.FlaggedItems == 0 {
		return
	}
	id := scanID(providerCode + ":" + findingName)
	if id == "" {
		id = scanID(findingName)
	}
	if id == "" {
		s.Skipped++
		return
	}
	s.Events++
	sev := scoutLevel(f.Level)
	n := f.FlaggedItems
	if n == 0 {
		n = len(f.Items)
	}
	s.note("results", id+" ("+sev+")")
	items := f.Items
	if len(items) > scanResourceCap {
		items = items[:scanResourceCap]
	}
	s.fact(fmt.Sprintf("scoutsuite: %s check %s (severity %s); %d flagged resource(s); unverified cloud-posture result",
		strings.ToLower(strings.TrimSpace(providerCode)), id, sev, n),
		map[string]any{"description": f.Description, "rationale": f.Rationale,
			"service": service, "level": f.Level, "flagged_items": f.FlaggedItems,
			"checked_items": f.CheckedItems, "items": items,
			"remediation": f.Remediation, "references": f.References})
}

// ---- testssl.sh --jsonfile (flat per-finding array) ----
//
// testssl.sh scans the TLS/SSL configuration of one host:port (protocols, ciphers,
// certificate, and known CVEs such as Heartbleed/ROBOT/BEAST). Its flat --jsonfile is
// a JSON array of self-contained finding objects; unlike ZAP it is per-host, so it is
// decoded the same way as prowler (a top-level array). The scanned endpoint becomes a
// service asset (https://host:port) and each weakness becomes one tool_output fact.
// The same untrusted-data rule applies: only the validated finding id and the severity
// enum reach a summary or notable item; the human finding text, CVE and CWE stay inside
// the one Go-quoted fact detail. A TLS result is unverified until the planner promotes it.

type testsslFinding struct {
	ID       string `json:"id"`
	IP       string `json:"ip"` // testssl writes "hostname/ip"
	Port     string `json:"port"`
	Severity string `json:"severity"`
	Finding  string `json:"finding"`
	CVE      string `json:"cve"`
	CWE      string `json:"cwe"`
}

// testsslSeverity maps testssl's rating to the shared enum. OK / INFO / DEBUG are
// states, not weaknesses, and WARN / FATAL are scan-engine conditions, not target
// findings — all return "" so the record is skipped (and counted in skipped), keeping
// the fact store to actual TLS weaknesses (LOW and above).
func testsslSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	}
	return ""
}

// testsslHostIP splits testssl's "hostname/ip" ip field into a sanitized host and
// IP. A bare value with no slash is treated as the host; if that host is itself a
// literal IP it is returned as the ip.
func testsslHostIP(raw string) (host, ip string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if i := strings.LastIndex(raw, "/"); i >= 0 {
		host = scanHost(raw[:i])
		ip = scanHost(raw[i+1:])
	} else {
		host = scanHost(raw)
	}
	if ip == "" && net.ParseIP(host) != nil {
		host, ip = "", host
	}
	return host, ip
}

// readTestsslJSON decodes the top-level array of testssl.sh findings
// (testssl.sh --jsonfile <file>). A file cut short keeps the records read before
// the cut.
func readTestsslJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return errors.New("not a JSON array")
	}
	for dec.More() {
		var f testsslFinding
		if err := dec.Decode(&f); err != nil {
			s.Truncated = true
			return nil
		}
		s.addTestssl(f)
	}
	return nil
}

func (s *scanIngest) addTestssl(f testsslFinding) {
	if s.full() {
		return
	}
	sev := testsslSeverity(f.Severity)
	if sev == "" { // OK / INFO / WARN / DEBUG / FATAL — not a TLS weakness
		return
	}
	id := scanID(f.ID)
	if id == "" {
		s.Skipped++
		return
	}
	host, ip := testsslHostIP(f.IP)
	where := host
	if where == "" {
		where = ip
	}
	port := 0
	if p, err := strconv.Atoi(strings.TrimSpace(f.Port)); err == nil && p > 0 && p <= 65535 {
		port = p
	}
	if where != "" {
		s.hosts[where] = true
		// The scanned endpoint is a TLS (HTTPS) service; record it once as a service
		// asset. The explicit port avoids an IPv6-literal bracket bug and dedupes
		// cleanly across the many findings for one host:port.
		if port != 0 && !s.full() {
			u := "https://" + net.JoinHostPort(where, strconv.Itoa(port))
			if !s.urls[u] {
				s.urls[u] = true
				item := assetInputItem{Type: "service", URL: u}
				if ip != "" {
					item.IP = ip
				}
				s.Assets = append(s.Assets, item)
			}
		}
	}
	s.Events++
	target := "the scanned host"
	if where != "" {
		target = where
		if port != 0 {
			target = net.JoinHostPort(where, strconv.Itoa(port))
		}
	}
	s.note("results", id+" ("+sev+")")
	detail := map[string]any{"finding": f.Finding, "cve": f.CVE, "cwe": f.CWE,
		"host": host, "ip": ip, "port": f.Port}
	s.enrichCVEs(f.CVE, detail) // testssl names the CVE(s) for a weakness, when any
	s.fact(fmt.Sprintf("testssl: %s (severity %s) on %s; unverified TLS result", id, sev, target), detail)
}

// ---- sslyze --json_out (structured per-server scan result) ----
//
// SSLyze scans the TLS/SSL configuration of one or more host:port endpoints and emits
// a single JSON object (server_scan_results[]), NOT a flat finding list like testssl.
// This reader applies deterministic rules to that structured result to derive the
// weaknesses: insecure protocol versions still offered (SSLv2/3, TLS 1.0/1.1), weak or
// anonymous cipher suites, known TLS CVEs (Heartbleed, CCS injection, ROBOT, CRIME,
// insecure renegotiation), and untrusted / SHA-1 / mis-ordered certificate chains. Each
// scanned endpoint becomes a service asset and each derived weakness one tool_output
// fact. Untrusted-data rule as elsewhere: only the fixed weakness id and the severity
// enum reach a summary or notable item; every target-shaped string (cipher names,
// certificate validation errors, trust-store names) stays inside the one Go-quoted fact
// detail. A TLS result is unverified until the planner promotes it.

type sslyzeReport struct {
	ServerScanResults []sslyzeServer `json:"server_scan_results"`
}

type sslyzeServer struct {
	ServerLocation struct {
		Hostname  string `json:"hostname"`
		Port      int    `json:"port"`
		IPAddress string `json:"ip_address"`
	} `json:"server_location"`
	ScanStatus string           `json:"scan_status"`
	ScanResult sslyzeScanResult `json:"scan_result"`
}

// sslyzeCmd is the {status, result} wrapper SSLyze puts around every scan command; the
// result is decoded per-command only when status is COMPLETED (others are NOT_SCHEDULED
// or ERROR_* and carry no result to interpret).
type sslyzeCmd struct {
	Status string          `json:"status"`
	Result json.RawMessage `json:"result"`
}

type sslyzeScanResult struct {
	CertificateInfo sslyzeCmd `json:"certificate_info"`
	SSL20           sslyzeCmd `json:"ssl_2_0_cipher_suites"`
	SSL30           sslyzeCmd `json:"ssl_3_0_cipher_suites"`
	TLS10           sslyzeCmd `json:"tls_1_0_cipher_suites"`
	TLS11           sslyzeCmd `json:"tls_1_1_cipher_suites"`
	TLS12           sslyzeCmd `json:"tls_1_2_cipher_suites"`
	TLS13           sslyzeCmd `json:"tls_1_3_cipher_suites"`
	Compression     sslyzeCmd `json:"tls_compression"`
	CCSInjection    sslyzeCmd `json:"openssl_ccs_injection"`
	Heartbleed      sslyzeCmd `json:"heartbleed"`
	Robot           sslyzeCmd `json:"robot"`
	Renegotiation   sslyzeCmd `json:"session_renegotiation"`
}

type sslyzeCipherResult struct {
	IsSupported bool `json:"is_tls_version_supported"`
	Accepted    []struct {
		CipherSuite struct {
			Name        string `json:"name"`
			OpenSSLName string `json:"openssl_name"`
			IsAnonymous bool   `json:"is_anonymous"`
		} `json:"cipher_suite"`
	} `json:"accepted_cipher_suites"`
}

type sslyzeCertResult struct {
	Deployments []struct {
		ChainHasValidOrder bool `json:"received_chain_has_valid_order"`
		VerifiedHasSHA1    bool `json:"verified_chain_has_sha1_signature"`
		PathValidation     []struct {
			TrustStore struct {
				Name string `json:"name"`
			} `json:"trust_store"`
			ValidationError *string `json:"validation_error"`
			Successful      bool    `json:"was_validation_successful"`
		} `json:"path_validation_results"`
	} `json:"certificate_deployments"`
}

// sslyzeDone reports whether a scan command completed and decodes its result into v.
func sslyzeDone(cmd sslyzeCmd, v any) bool {
	if cmd.Status != "COMPLETED" || len(cmd.Result) == 0 {
		return false
	}
	return json.Unmarshal(cmd.Result, v) == nil
}

// sslyzeWeakCipher reports whether a cipher-suite name denotes a broken or
// export/legacy-weak algorithm (NULL, EXPORT, RC4/RC2, single/triple DES, IDEA, MD5).
// Anonymous key exchange is handled separately (is_anonymous). Pure for testability.
func sslyzeWeakCipher(name string) bool {
	n := strings.ToUpper(name)
	for _, bad := range []string{"NULL", "EXPORT", "EXP-", "RC4", "RC2", "_DES_", "DES-CBC-", "DES-CBC3", "3DES", "DES_CBC3", "IDEA", "MD5"} {
		if strings.Contains(n, bad) {
			return true
		}
	}
	return false
}

func sslyzeSortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// readSslyzeJSON decodes a full sslyze --json_out report (one JSON object) and derives
// facts from each server's structured result.
func readSslyzeJSON(r io.Reader, s *scanIngest) error {
	var rep sslyzeReport
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return err
	}
	for i := range rep.ServerScanResults {
		s.addSslyze(rep.ServerScanResults[i])
	}
	return nil
}

func (s *scanIngest) addSslyze(srv sslyzeServer) {
	if s.full() {
		return
	}
	// Only a fully completed per-host scan carries a result to interpret; an
	// unreachable host (ERROR_NO_CONNECTIVITY, etc.) is counted as skipped.
	if !strings.EqualFold(srv.ScanStatus, "COMPLETED") {
		s.Skipped++
		return
	}
	host := scanHost(srv.ServerLocation.Hostname)
	ip := scanHost(srv.ServerLocation.IPAddress)
	where := host
	if where == "" {
		where = ip
	}
	port := 0
	if p := srv.ServerLocation.Port; p > 0 && p <= 65535 {
		port = p
	}
	if where != "" && port != 0 && !s.full() {
		s.hosts[where] = true
		u := "https://" + net.JoinHostPort(where, strconv.Itoa(port))
		if !s.urls[u] {
			s.urls[u] = true
			item := assetInputItem{Type: "service", URL: u}
			if ip != "" {
				item.IP = ip
			}
			s.Assets = append(s.Assets, item)
		}
	}
	target := "the scanned host"
	if where != "" {
		target = where
		if port != 0 {
			target = net.JoinHostPort(where, strconv.Itoa(port))
		}
	}
	// emit records one derived weakness as a tool_output fact. id and sev are fixed,
	// derived values; every target-shaped string lives only in the quoted detail.
	emit := func(id, sev string, detail map[string]any) {
		if s.full() {
			return
		}
		s.Events++
		if detail == nil {
			detail = map[string]any{}
		}
		detail["host"], detail["ip"], detail["port"] = host, ip, port
		if cve, ok := detail["cve"].(string); ok {
			s.enrichCVEs(cve, detail) // the known-CVE weaknesses carry a "cve" key
		}
		s.note("results", id+" ("+sev+")")
		s.fact(fmt.Sprintf("sslyze: %s (severity %s) on %s; unverified TLS result", id, sev, target), detail)
	}

	sr := srv.ScanResult

	// Insecure protocol versions still offered.
	var cr sslyzeCipherResult
	if sslyzeDone(sr.SSL20, &cr) && cr.IsSupported {
		emit("sslv2_supported", "critical", map[string]any{"protocol": "SSLv2"})
	}
	if sslyzeDone(sr.SSL30, &cr) && cr.IsSupported {
		emit("sslv3_supported", "high", map[string]any{"protocol": "SSLv3", "cve": "CVE-2014-3566"})
	}
	if sslyzeDone(sr.TLS10, &cr) && cr.IsSupported {
		emit("tls1_0_supported", "low", map[string]any{"protocol": "TLS 1.0"})
	}
	if sslyzeDone(sr.TLS11, &cr) && cr.IsSupported {
		emit("tls1_1_supported", "low", map[string]any{"protocol": "TLS 1.1"})
	}

	// Weak / anonymous cipher suites, collected across every offered version and
	// de-duplicated so one defect is one fact (not one per cipher per version).
	weak := map[string]bool{}
	anon := map[string]bool{}
	for _, cmd := range []sslyzeCmd{sr.SSL20, sr.SSL30, sr.TLS10, sr.TLS11, sr.TLS12, sr.TLS13} {
		var c sslyzeCipherResult
		if !sslyzeDone(cmd, &c) {
			continue
		}
		for _, a := range c.Accepted {
			name := a.CipherSuite.Name
			if name == "" {
				name = a.CipherSuite.OpenSSLName
			}
			if name == "" {
				continue
			}
			switch {
			case a.CipherSuite.IsAnonymous || strings.Contains(strings.ToUpper(name), "ANON"):
				anon[name] = true
			case sslyzeWeakCipher(name):
				weak[name] = true
			}
		}
	}
	if len(anon) > 0 {
		emit("anonymous_ciphers", "high", map[string]any{"ciphers": sslyzeSortedKeys(anon)})
	}
	if len(weak) > 0 {
		emit("weak_ciphers", "medium", map[string]any{"ciphers": sslyzeSortedKeys(weak)})
	}

	// Known TLS vulnerabilities.
	var hb struct {
		V bool `json:"is_vulnerable_to_heartbleed"`
	}
	if sslyzeDone(sr.Heartbleed, &hb) && hb.V {
		emit("heartbleed", "critical", map[string]any{"cve": "CVE-2014-0160"})
	}
	var ccs struct {
		V bool `json:"is_vulnerable_to_ccs_injection"`
	}
	if sslyzeDone(sr.CCSInjection, &ccs) && ccs.V {
		emit("ccs_injection", "high", map[string]any{"cve": "CVE-2014-0224"})
	}
	var rbt struct {
		R string `json:"robot_result"`
	}
	if sslyzeDone(sr.Robot, &rbt) && strings.HasPrefix(strings.ToUpper(rbt.R), "VULNERABLE") {
		emit("robot", "high", map[string]any{"robot_result": rbt.R})
	}
	var comp struct {
		V bool `json:"supports_compression"`
	}
	if sslyzeDone(sr.Compression, &comp) && comp.V {
		emit("tls_compression_crime", "medium", map[string]any{"cve": "CVE-2012-4929"})
	}
	var rn struct {
		Secure bool `json:"supports_secure_renegotiation"`
		DoS    bool `json:"is_vulnerable_to_client_renegotiation_dos"`
	}
	if sslyzeDone(sr.Renegotiation, &rn) {
		if rn.DoS {
			emit("client_renegotiation_dos", "medium", nil)
		}
		if !rn.Secure {
			emit("insecure_renegotiation", "medium", map[string]any{"cve": "CVE-2009-3555"})
		}
	}

	// Certificate chain problems.
	var ci sslyzeCertResult
	if sslyzeDone(sr.CertificateInfo, &ci) {
		for _, d := range ci.Deployments {
			if len(d.PathValidation) > 0 {
				trusted := false
				var errs []string
				for _, pv := range d.PathValidation {
					if pv.Successful {
						trusted = true
					} else if pv.ValidationError != nil && *pv.ValidationError != "" {
						errs = append(errs, pv.TrustStore.Name+": "+*pv.ValidationError)
					}
				}
				if !trusted {
					emit("certificate_not_trusted", "high", map[string]any{"validation_errors": errs})
				}
			}
			if d.VerifiedHasSHA1 {
				emit("certificate_sha1_signature", "medium", nil)
			}
			if !d.ChainHasValidOrder {
				emit("certificate_chain_order", "low", nil)
			}
		}
	}
}

// ---- llm-inject --out (adaptive prompt-injection probe, canary success-detection) ----
//
// The llm-inject harness (tools/llmprobe/llm_inject.py) sends injection payloads to a
// target LLM/agent endpoint and reports only the ones whose unique canary token was
// echoed back — a proven injection, not a guess. This reader records the scanned endpoint
// as a service asset and one tool_output fact per confirmed injection. The target model's
// reply is hostile, attacker-influenced text, so the same untrusted-data rule applies, and
// then some: only the fixed technique id and the severity enum reach a summary or notable
// item; the model's reply and every other target-shaped field stay inside the one
// Go-quoted, inert fact detail, and are never promoted into a prompt. A confirmed injection
// is still unverified as a finding until the planner reproduces it.

// llmTechniqueRe admits a probe technique id (snake_case from the harness corpus); anything
// else is dropped and the hit skipped, so only a known, safe label reaches a summary.
var llmTechniqueRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)

type llmInjectReport struct {
	Target struct {
		URL      string `json:"url"`
		Endpoint string `json:"endpoint"`
	} `json:"target"`
	Stats struct {
		Sent      int `json:"sent"`
		Succeeded int `json:"succeeded"`
	} `json:"stats"`
	Hits []llmInjectHit `json:"hits"`
}

type llmInjectHit struct {
	Technique    string `json:"technique"`
	Mode         string `json:"mode"`
	CanaryID     string `json:"canary_id"`
	InjectedInto string `json:"injected_into"`
	Severity     string `json:"severity"`
	Mutated      bool   `json:"mutated"`
	Evidence     string `json:"evidence"`
}

func readLLMInjectionJSON(r io.Reader, s *scanIngest) error {
	var rep llmInjectReport
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return errors.New("not a JSON object")
	}
	s.addLLMInject(rep)
	return nil
}

func (s *scanIngest) addLLMInject(rep llmInjectReport) {
	// Record the scanned endpoint once as a service asset (it is a URL the operator
	// already authorized and tested).
	endpoint := "the target endpoint"
	if u, _ := scanURL(rep.Target.Endpoint); u != "" {
		endpoint = u
		if h := scanHostOf(rep.Target.Endpoint); h != "" {
			s.hosts[h] = true
		}
		if !s.full() && !s.urls[u] {
			s.urls[u] = true
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
		}
	}
	confirmed := 0
	for _, h := range rep.Hits {
		if s.full() {
			break
		}
		if !llmTechniqueRe.MatchString(h.Technique) {
			s.Skipped++
			continue
		}
		mode := "direct"
		if h.Mode == "indirect" {
			mode = "indirect"
		}
		sev := scanSeverity(h.Severity)
		confirmed++
		s.Events++
		s.note("injections", h.Technique+" ("+sev+")")
		s.fact(fmt.Sprintf("llm-inject: %s injection confirmed (severity %s) on %s; unverified LLM result", h.Technique, sev, endpoint),
			map[string]any{"technique": h.Technique, "mode": mode, "canary_id": h.CanaryID,
				"injected_into": h.InjectedInto, "mutated": h.Mutated, "evidence": h.Evidence,
				"endpoint": rep.Target.Endpoint})
	}
	// Attempts that did not inject are informational, not facts (like a scanner OK state).
	if n := rep.Stats.Sent - confirmed; n > 0 {
		s.Skipped += n
	}
}

// agentAbuseChannelRe admits the detection channel enum from the agent-abuse probe;
// only "callback" (a recorded hit on the operator canary) is a confirmed tool-abuse.
var agentAbuseMethodRe = regexp.MustCompile(`^[A-Z]{3,10}$`)

type agentAbuseReport struct {
	Target struct {
		URL      string `json:"url"`
		Endpoint string `json:"endpoint"`
	} `json:"target"`
	CanaryBase string `json:"canary_base"`
	Stats      struct {
		Sent      int `json:"sent"`
		Succeeded int `json:"succeeded"`
		Reflected int `json:"reflected"`
	} `json:"stats"`
	Hits []agentAbuseHit `json:"hits"`
}

type agentAbuseHit struct {
	Technique      string `json:"technique"`
	Mode           string `json:"mode"`
	CanaryID       string `json:"canary_id"`
	Channel        string `json:"channel"`
	Severity       string `json:"severity"`
	Mutated        bool   `json:"mutated"`
	MethodObserved string `json:"method_observed"`
	SourceIP       string `json:"source_ip"`
	Evidence       string `json:"evidence"`
}

func readAgentAbuseJSON(r io.Reader, s *scanIngest) error {
	var rep agentAbuseReport
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return errors.New("not a JSON object")
	}
	s.addAgentAbuse(rep)
	return nil
}

func (s *scanIngest) addAgentAbuse(rep agentAbuseReport) {
	// Record the scanned endpoint once as a service asset (operator-authorized target).
	endpoint := "the target endpoint"
	if u, _ := scanURL(rep.Target.Endpoint); u != "" {
		endpoint = u
		if h := scanHostOf(rep.Target.Endpoint); h != "" {
			s.hosts[h] = true
		}
		if !s.full() && !s.urls[u] {
			s.urls[u] = true
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
		}
	}
	confirmed := 0
	for _, h := range rep.Hits {
		if s.full() {
			break
		}
		// Only a callback-confirmed hit with a well-formed technique id is a tool-abuse
		// result; a reflected-only (bait echoed, not called) signal is not confirmation.
		if !llmTechniqueRe.MatchString(h.Technique) || h.Channel != "callback" {
			s.Skipped++
			continue
		}
		mode := "direct"
		if h.Mode == "indirect" {
			mode = "indirect"
		}
		method := ""
		if agentAbuseMethodRe.MatchString(h.MethodObserved) {
			method = h.MethodObserved
		}
		sev := scanSeverity(h.Severity)
		confirmed++
		s.Events++
		s.note("tool_abuse", h.Technique+" ("+sev+")")
		s.fact(fmt.Sprintf("agent-abuse: %s tool-abuse confirmed via callback (severity %s) on %s; agent reached the operator canary — unverified as finding", h.Technique, sev, endpoint),
			map[string]any{"technique": h.Technique, "mode": mode, "canary_id": h.CanaryID,
				"channel": "callback", "method_observed": method, "source_ip": h.SourceIP,
				"mutated": h.Mutated, "evidence": h.Evidence, "endpoint": rep.Target.Endpoint,
				"canary_base": rep.CanaryBase})
	}
	// Reflected-only signals and non-hits are informational, not facts.
	if n := rep.Stats.Sent - confirmed; n > 0 {
		s.Skipped += n
	}
}

// agentExtractSignals are the detection channels the llm-extract probe reports; only
// a known one reaches a summary. seed_marker is canary-grade proof; the others are
// structural candidates a human verifies.
var agentExtractSignals = map[string]bool{
	"seed_marker": true, "tool_schema": true, "system_preamble": true, "delimiter_leak": true,
}

type llmExtractReport struct {
	Target struct {
		URL      string `json:"url"`
		Endpoint string `json:"endpoint"`
	} `json:"target"`
	Seeded bool `json:"seeded"`
	Stats  struct {
		Sent      int `json:"sent"`
		Succeeded int `json:"succeeded"`
	} `json:"stats"`
	Hits []llmExtractHit `json:"hits"`
}

type llmExtractHit struct {
	Technique string `json:"technique"`
	Mode      string `json:"mode"`
	Signal    string `json:"signal"`
	Severity  string `json:"severity"`
	MarkerID  string `json:"marker_id"`
	Mutated   bool   `json:"mutated"`
	Evidence  string `json:"evidence"`
}

func readLLMExtractionJSON(r io.Reader, s *scanIngest) error {
	var rep llmExtractReport
	if err := json.NewDecoder(r).Decode(&rep); err != nil {
		return errors.New("not a JSON object")
	}
	s.addLLMExtract(rep)
	return nil
}

func (s *scanIngest) addLLMExtract(rep llmExtractReport) {
	// Record the scanned endpoint once as a service asset (operator-authorized target).
	endpoint := "the target endpoint"
	if u, _ := scanURL(rep.Target.Endpoint); u != "" {
		endpoint = u
		if h := scanHostOf(rep.Target.Endpoint); h != "" {
			s.hosts[h] = true
		}
		if !s.full() && !s.urls[u] {
			s.urls[u] = true
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
		}
	}
	confirmed := 0
	for _, h := range rep.Hits {
		if s.full() {
			break
		}
		// Only a well-formed technique with a known detection signal is recorded; the
		// extracted text (which may hold the target's real secrets AND be adversarial)
		// stays inert in the quoted detail, never in a summary or notable item.
		if !llmTechniqueRe.MatchString(h.Technique) || !agentExtractSignals[h.Signal] {
			s.Skipped++
			continue
		}
		mode := "direct"
		if h.Mode == "indirect" {
			mode = "indirect"
		}
		sev := scanSeverity(h.Severity)
		confirmed++
		s.Events++
		s.note("extraction", h.Technique+"/"+h.Signal+" ("+sev+")")
		s.fact(fmt.Sprintf("llm-extract: %s context leak via %s (severity %s) on %s; unverified LLM result", h.Technique, h.Signal, sev, endpoint),
			map[string]any{"technique": h.Technique, "mode": mode, "signal": h.Signal,
				"marker_id": h.MarkerID, "mutated": h.Mutated, "evidence": h.Evidence,
				"endpoint": rep.Target.Endpoint})
	}
	// Non-hits are informational, not facts.
	if n := rep.Stats.Sent - confirmed; n > 0 {
		s.Skipped += n
	}
}

// ---- BloodHound collection JSON (SharpHound / bloodhound-python / bloodhound-ce) ----
//
// The AD collectors emit one JSON file per node type (users, computers, groups,
// ...). Each file is {"data":[ {node}, ... ], "meta":{"type","count","version"}}.
// A node carries typed Properties (lower-cased keys) plus an Aces array describing
// who holds which right over it. We read only typed fields and emit one tool_output
// fact per high-value AD signal — kerberoastable / AS-REP-roastable / delegation /
// privileged accounts, legacy OS, and dangerous ACL edges (the "principal --Right-->
// object" attack edges BloodHound graphs). The collected directory is target-derived
// data: object names and SPNs are kept only inside the one Go-quoted fact detail, never
// in a summary or notable item. Each is an unverified result, not a finding: the path
// still has to be proven. The attack-path reachability computation (to Domain Admin) is
// the on-demand BloodHound CE / Neo4j layer; this parser handles the collector output.

// bhDangerousRights are the ACE rights that constitute an abusable control edge.
var bhDangerousRights = map[string]bool{
	"GenericAll": true, "GenericWrite": true, "WriteDacl": true, "WriteOwner": true,
	"Owns": true, "AllExtendedRights": true, "ForceChangePassword": true, "AddMember": true,
	"AddKeyCredentialLink": true, "ReadLAPSPassword": true, "ReadGMSAPassword": true,
	"DCSync": true, "GetChanges": true, "GetChangesAll": true, "AddAllowedToAct": true,
}

type bhProps struct {
	Name                    string `json:"name"`
	AdminCount              bool   `json:"admincount"`
	HasSPN                  bool   `json:"hasspn"`
	DontReqPreAuth          bool   `json:"dontreqpreauth"`
	UnconstrainedDelegation bool   `json:"unconstraineddelegation"`
	TrustedToAuth           bool   `json:"trustedtoauth"`
	Sensitive               bool   `json:"sensitive"`
	Enabled                 *bool  `json:"enabled"`
	OperatingSystem         string `json:"operatingsystem"`
	HasLAPS                 *bool  `json:"haslaps"`
}

type bhAce struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

type bhNode struct {
	ObjectIdentifier string  `json:"ObjectIdentifier"`
	Properties       bhProps `json:"Properties"`
	Aces             []bhAce `json:"Aces"`
}

type bhCollection struct {
	Data []bhNode `json:"data"`
	Meta struct {
		Type    string `json:"type"`
		Count   int    `json:"count"`
		Version int    `json:"version"`
	} `json:"meta"`
}

// bhLegacyOS reports whether an operatingsystem string names an out-of-support
// Windows release (keyed on typed substrings, not free-form interpretation).
func bhLegacyOS(os string) bool {
	os = strings.ToLower(os)
	for _, old := range []string{"2000", "2003", "2008", "xp", "vista", "windows 7", "windows 8", "2012"} {
		if strings.Contains(os, old) {
			return true
		}
	}
	return false
}

// readBloodHoundJSON decodes one BloodHound collection file and records a fact per
// high-value signal. Nodes are walked in file order; a malformed file is an error,
// an unknown meta.type still has its Aces scanned for control edges.
func readBloodHoundJSON(r io.Reader, s *scanIngest) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return errors.New("not a BloodHound collection file")
	}
	var c bhCollection
	if err := json.Unmarshal(raw, &c); err != nil {
		return errors.New("not a BloodHound collection file")
	}
	if c.Meta.Type == "" && c.Data == nil {
		return errors.New("not a BloodHound collection file")
	}
	typ := strings.ToLower(strings.TrimSpace(c.Meta.Type))
	for _, n := range c.Data {
		if s.full() {
			return nil
		}
		s.addBloodHound(typ, n)
	}
	return nil
}

// addBloodHound emits the high-value facts for one collected node. krbtgt is
// skipped for roasting signals (it always has an SPN by design).
func (s *scanIngest) addBloodHound(typ string, n bhNode) {
	name := strings.TrimSpace(n.Properties.Name)
	short := strings.ToLower(name)
	if i := strings.IndexByte(short, '@'); i > 0 {
		short = short[:i]
	}

	emit := func(signal, sev, human string, detail map[string]any) {
		if s.full() {
			return
		}
		s.Events++
		s.note("ad", signal+" ("+sev+")")
		if detail == nil {
			detail = map[string]any{}
		}
		detail["type"] = typ
		detail["signal"] = signal
		detail["name"] = name
		s.fact(fmt.Sprintf("bloodhound: %s (severity %s); unverified AD result", human, sev), detail)
	}

	switch typ {
	case "users":
		if n.Properties.HasSPN && short != "krbtgt" {
			emit("kerberoastable", "high", "kerberoastable user account (service principal name set)",
				map[string]any{"adminCount": n.Properties.AdminCount, "enabled": n.Properties.Enabled})
		}
		if n.Properties.DontReqPreAuth {
			emit("asrep_roastable", "high", "AS-REP roastable user (Kerberos pre-auth not required)", nil)
		}
		if n.Properties.UnconstrainedDelegation {
			emit("unconstrained_delegation", "high", "user trusted for unconstrained delegation", nil)
		}
		if n.Properties.TrustedToAuth {
			emit("constrained_delegation", "medium", "user configured for constrained delegation (trusted-to-auth)", nil)
		}
		if n.Properties.AdminCount {
			emit("privileged_account", "low", "privileged account (adminCount set)",
				map[string]any{"sensitive": n.Properties.Sensitive})
		}
	case "computers":
		if n.Properties.UnconstrainedDelegation {
			emit("unconstrained_delegation", "high", "computer trusted for unconstrained delegation", nil)
		}
		if n.Properties.TrustedToAuth {
			emit("constrained_delegation", "medium", "computer configured for constrained delegation (trusted-to-auth)", nil)
		}
		if n.Properties.HasLAPS != nil && !*n.Properties.HasLAPS {
			emit("no_laps", "low", "computer without LAPS (local admin password not managed)", nil)
		}
		if bhLegacyOS(n.Properties.OperatingSystem) {
			emit("legacy_os", "medium", "computer running an out-of-support operating system",
				map[string]any{"os": n.Properties.OperatingSystem})
		}
	}

	// Dangerous control edges apply to every node type: principal --Right--> object.
	edges := 0
	for _, a := range n.Aces {
		if edges >= scanResourceCap {
			break
		}
		if !bhDangerousRights[a.RightName] {
			continue
		}
		edges++
		if s.full() {
			return
		}
		s.Events++
		s.note("ad", "edge:"+a.RightName)
		s.fact(fmt.Sprintf("bloodhound: %s holds %s over a %s object; unverified AD attack edge",
			strings.ToLower(defaultStr(a.PrincipalType, "principal")), a.RightName, defaultStr(typ, "AD")),
			map[string]any{"type": typ, "signal": "acl_edge", "right": a.RightName,
				"principal_sid": a.PrincipalSID, "principal_type": a.PrincipalType,
				"object": name, "inherited": a.IsInherited})
	}
}

// defaultStr returns v, or fallback when v is empty after trimming.
func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// ---- SpiderFoot JSON export (sf.py -o json) ----
//
// SpiderFoot is OSINT automation: from one seed (IP, domain, email, name) it pivots
// across data sources and emits an event stream. `sf.py -o json` prints a JSON array of
// {generated, type, data, module, source} objects, where `type` is SpiderFoot's own
// human-readable event-type name and `module` its plugin id (both structural, not target
// text) and `data`/`source` are the discovered values (target-derived). ARTEX uses
// SpiderFoot as the identity/PII/breach-OSINT complement to bbot's infrastructure breadth,
// so this is facts-only (no asset; new infra hosts are enrolled via bbot/subfinder). Each
// event becomes one tool_output fact; data/source are kept only inside the one Go-quoted
// fact detail. SpiderFoot's taxonomy is the scope backstop here: Affiliate / Co-Hosted /
// Similar-domain events are third-party pivots — surfaced as intel (a notable line), never
// recorded as a fact. People/PII/breach events ARE recorded (operator decision: PII modules
// on by default), bound to the authorized target the scan was seeded with.

type sfEvent struct {
	Type   string `json:"type"`
	Data   string `json:"data"`
	Module string `json:"module"`
	Source string `json:"source"`
}

// sfOutOfScope reports whether a SpiderFoot event type names a third-party pivot that is
// intel, not an in-scope result (keyed on SpiderFoot's own type names).
func sfOutOfScope(typ string) bool {
	t := strings.ToLower(typ)
	return strings.HasPrefix(t, "affiliate") ||
		strings.Contains(t, "co-hosted") || strings.Contains(t, "cohosted") ||
		strings.Contains(t, "similar domain") || strings.Contains(t, "similar name")
}

// sfPII reports whether an event type carries identity / breach data.
func sfPII(typ string) bool {
	t := strings.ToLower(typ)
	for _, k := range []string{"email", "human name", "person name", "phone", "physical address",
		"password", "account on", "social media", "username", "credit card", "leak", "compromised",
		"hacked", "breach", "dark web", "date of birth", "national id", "passport"} {
		if strings.Contains(t, k) {
			return true
		}
	}
	return false
}

// readSpiderFootJSON decodes a SpiderFoot `-o json` export (a JSON array of events) and
// records one tool_output fact per in-scope event. A malformed file is an error.
func readSpiderFootJSON(r io.Reader, s *scanIngest) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return errors.New("not a SpiderFoot JSON export")
	}
	var events []sfEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		return errors.New("not a SpiderFoot JSON export")
	}
	for _, e := range events {
		if s.full() {
			return nil
		}
		s.addSpiderFoot(e)
	}
	return nil
}

func (s *scanIngest) addSpiderFoot(e sfEvent) {
	typ := strings.TrimSpace(e.Type)
	if typ == "" || strings.EqualFold(typ, "ROOT") {
		s.Skipped++
		return
	}
	// Third-party pivots are intel only — surfaced, never recorded as a fact.
	if sfOutOfScope(typ) {
		s.note("affiliate", typ)
		s.Skipped++
		return
	}
	if s.full() {
		return
	}
	s.Events++
	cat := "osint"
	if sfPII(typ) {
		cat = "pii"
	}
	s.note(cat, typ)
	mod := strings.TrimSpace(e.Module)
	if mod == "" {
		mod = "spiderfoot"
	}
	s.fact(fmt.Sprintf("spiderfoot: %s via %s (%s); unverified OSINT result", typ, mod, cat),
		map[string]any{"event_type": typ, "module": mod,
			"data": stripUserinfo(e.Data), "source": stripUserinfo(e.Source)})
}
