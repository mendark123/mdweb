package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// PolicyFile is /etc/mdweb/filter/policy.json, written by mdweb-admin.
type PolicyFile struct {
	Groups   []Group                `json:"groups"`
	Policies map[string]*PolicySpec `json:"policies"`
}

// Group maps clients (networks and/or user names) to a policy. Groups are
// checked in order; the first match wins. Clients matching no group use "default".
type Group struct {
	Name     string   `json:"name"`
	Networks []string `json:"networks"`
	Users    []string `json:"users"`
	Policy   string   `json:"policy"`
}

type PolicySpec struct {
	// Name is shown on the block page (the map key is the ID).
	Name string `json:"name,omitempty"`
	// Unrestricted disables all filtering for the policy.
	Unrestricted    bool       `json:"unrestricted"`
	BlockCategories []string   `json:"block_categories"`
	BlockExtensions []string   `json:"block_extensions"` // "exe", "msi"
	BlockMIME       []string   `json:"block_mime"`       // "application/x-msdownload" or prefix "video/"
	AllowDomains    []string   `json:"allow_domains"`    // never filtered
	BlockDomains    []string   `json:"block_domains"`
	Schedules       []Schedule `json:"schedules"`

	// Content analysis: built-in phrase categories (adult, gambling, drugs),
	// the score that blocks a page, and custom "weight phrase" lines.
	ContentCategories []string `json:"content_categories"`
	ContentThreshold  int      `json:"content_threshold"`
	ContentPhrases    []string `json:"content_phrases"`

	// SafeSearch on Google, Bing and DuckDuckGo; YouTube restricted mode
	// ("strict" or "moderate"). Both need decrypted HTTPS.
	SafeSearch      bool   `json:"safe_search"`
	YouTubeRestrict string `json:"youtube_restrict"`
}

// Schedule blocks extra categories during a time window, e.g. social networks
// during working hours. Days: mon..sun; times "HH:MM" (To may be earlier than
// From for windows that cross midnight).
type Schedule struct {
	Days            []string `json:"days"`
	From            string   `json:"from"`
	To              string   `json:"to"`
	BlockCategories []string `json:"block_categories"`
}

// DefaultPolicyFile is used when no policy file exists yet: block only
// security threats, for everyone.
func DefaultPolicyFile() *PolicyFile {
	return &PolicyFile{Policies: map[string]*PolicySpec{
		"default": {BlockCategories: []string{"malware", "phishing", "cryptojacking", "ddos"}},
	}}
}

func LoadPolicyFile(p string) (*PolicyFile, []byte, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, err
	}
	var pf PolicyFile
	if err := json.Unmarshal(b, &pf); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", p, err)
	}
	return &pf, b, nil
}

// --- Compiled form ----------------------------------------------------------------

type compiledGroup struct {
	name   string
	nets   []*net.IPNet
	users  map[string]bool
	policy *compiledPolicy
}

type window struct {
	days     map[time.Weekday]bool
	from, to int // minutes since midnight
	cats     []string
}

type compiledPolicy struct {
	name         string
	display      string
	unrestricted bool
	cats         []string
	exts         map[string]bool
	mimes        []string
	allow, block *domainSet
	windows      []window
	content      *contentRules
	safeSearch   bool
	youtube      string // "", "Strict", "Moderate"
}

type Policy struct {
	groups []compiledGroup
	def    *compiledPolicy
	tag    string
	loc    *time.Location
}

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func parseClock(s string) (int, error) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("bad time %q (want HH:MM)", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(h, "*."), "."), ".")
}

func compileSpec(name string, s *PolicySpec) (*compiledPolicy, error) {
	cp := &compiledPolicy{name: name, display: s.Name, unrestricted: s.Unrestricted, exts: map[string]bool{}}
	if cp.display == "" {
		cp.display = name
	}
	cp.cats = uniq(s.BlockCategories)
	for _, e := range s.BlockExtensions {
		e = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), "."))
		if e != "" {
			cp.exts[e] = true
		}
	}
	for _, m := range s.BlockMIME {
		if m = strings.ToLower(strings.TrimSpace(m)); m != "" {
			cp.mimes = append(cp.mimes, m)
		}
	}
	var allow, block []string
	for _, d := range s.AllowDomains {
		if d = normalizeHost(d); d != "" {
			allow = append(allow, d)
		}
	}
	for _, d := range s.BlockDomains {
		if d = normalizeHost(d); d != "" {
			block = append(block, d)
		}
	}
	cp.allow, cp.block = newDomainSet(allow), newDomainSet(block)
	content, err := compileContent(s.ContentCategories, s.ContentPhrases, s.ContentThreshold)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", name, err)
	}
	cp.content = content
	cp.safeSearch = s.SafeSearch
	switch strings.ToLower(strings.TrimSpace(s.YouTubeRestrict)) {
	case "":
	case "strict":
		cp.youtube = "Strict"
	case "moderate":
		cp.youtube = "Moderate"
	default:
		return nil, fmt.Errorf("policy %s: youtube_restrict must be strict or moderate", name)
	}
	for i, sc := range s.Schedules {
		w := window{days: map[time.Weekday]bool{}, cats: uniq(sc.BlockCategories)}
		for _, d := range sc.Days {
			dd := strings.ToLower(strings.TrimSpace(d))
			if len(dd) > 3 {
				dd = dd[:3]
			}
			wd, ok := weekdays[dd]
			if !ok {
				return nil, fmt.Errorf("policy %s, schedule %d: bad day %q", name, i+1, d)
			}
			w.days[wd] = true
		}
		var err error
		if w.from, err = parseClock(sc.From); err != nil {
			return nil, fmt.Errorf("policy %s, schedule %d: %w", name, i+1, err)
		}
		if w.to, err = parseClock(sc.To); err != nil {
			return nil, fmt.Errorf("policy %s, schedule %d: %w", name, i+1, err)
		}
		cp.windows = append(cp.windows, w)
	}
	return cp, nil
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Compile validates the policy file and prepares it for fast lookups.
func Compile(pf *PolicyFile, raw []byte, loc *time.Location) (*Policy, error) {
	if pf.Policies == nil || pf.Policies["default"] == nil {
		return nil, fmt.Errorf("the policy file must define a \"default\" policy")
	}
	compiled := map[string]*compiledPolicy{}
	for name, spec := range pf.Policies {
		cp, err := compileSpec(name, spec)
		if err != nil {
			return nil, err
		}
		compiled[name] = cp
	}
	p := &Policy{def: compiled["default"], loc: loc}
	for _, g := range pf.Groups {
		cp := compiled[g.Policy]
		if cp == nil {
			return nil, fmt.Errorf("group %q uses unknown policy %q", g.Name, g.Policy)
		}
		cg := compiledGroup{name: g.Name, users: map[string]bool{}, policy: cp}
		for _, n := range g.Networks {
			n = strings.TrimSpace(n)
			if !strings.Contains(n, "/") {
				if ip := net.ParseIP(n); ip != nil && ip.To4() != nil {
					n += "/32"
				} else {
					n += "/128"
				}
			}
			_, ipn, err := net.ParseCIDR(n)
			if err != nil {
				return nil, fmt.Errorf("group %q: bad network %q", g.Name, n)
			}
			cg.nets = append(cg.nets, ipn)
		}
		for _, u := range g.Users {
			if u = normalizeUser(u); u != "" {
				cg.users[u] = true
			}
		}
		p.groups = append(p.groups, cg)
	}
	sum := sha256.Sum256(raw)
	p.tag = "mdweb-" + hex.EncodeToString(sum[:6])
	return p, nil
}

// WantedCategories lists every category any policy may block (to load only those).
func (pf *PolicyFile) WantedCategories() map[string]bool {
	w := map[string]bool{}
	for _, s := range pf.Policies {
		if s == nil {
			continue
		}
		for _, c := range s.BlockCategories {
			w[c] = true
		}
		for _, sc := range s.Schedules {
			for _, c := range sc.BlockCategories {
				w[c] = true
			}
		}
	}
	return w
}

// normalizeUser turns "DOMAIN\user" and "user@REALM" into "user".
func normalizeUser(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	if i := strings.LastIndex(u, `\`); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.Index(u, "@"); i >= 0 {
		u = u[:i]
	}
	return u
}

func (p *Policy) policyFor(ip net.IP, user string) (*compiledPolicy, string) {
	user = normalizeUser(user)
	for _, g := range p.groups {
		if user != "" && g.users[user] {
			return g.policy, g.name
		}
		if ip != nil {
			for _, n := range g.nets {
				if n.Contains(ip) {
					return g.policy, g.name
				}
			}
		}
	}
	return p.def, "default"
}

func (cp *compiledPolicy) activeCategories(now time.Time) []string {
	cats := append([]string(nil), cp.cats...)
	mins := now.Hour()*60 + now.Minute()
	for _, w := range cp.windows {
		day := now.Weekday()
		in := false
		if w.from <= w.to {
			in = w.days[day] && mins >= w.from && mins < w.to
		} else { // crosses midnight: e.g. 22:00-06:00
			yesterday := (day + 6) % 7
			in = (w.days[day] && mins >= w.from) || (w.days[yesterday] && mins < w.to)
		}
		if in {
			cats = append(cats, w.cats...)
		}
	}
	return uniq(cats)
}

// --- Decisions ----------------------------------------------------------------------

type Request struct {
	Method   string
	URL      *url.URL
	Host     string
	ClientIP net.IP
	User     string
	Time     time.Time
}

type Decision struct {
	Block      bool
	Reason     string // human readable
	Kind       string // "category", "domain", "file-type"
	Category   string
	Policy     string // ID
	PolicyName string // shown to users
	Group      string
}

func extensionOf(p string) string {
	ext := strings.ToLower(path.Ext(p))
	return strings.TrimPrefix(ext, ".")
}

func (p *Policy) CheckRequest(r Request, cats *Categories) Decision {
	cp, group := p.policyFor(r.ClientIP, r.User)
	d := Decision{Policy: cp.name, PolicyName: cp.display, Group: group}
	if cp.unrestricted {
		return d
	}
	host := normalizeHost(r.Host)
	if host == "" {
		return d
	}
	if cp.allow.HasDomainOrParent(host) {
		return d
	}
	if cp.block.HasDomainOrParent(host) {
		d.Block, d.Kind, d.Reason = true, "domain", "This site is on the block list."
		return d
	}
	now := r.Time
	if p.loc != nil {
		now = now.In(p.loc)
	}
	if cat, ok := cats.Lookup(host, cp.activeCategories(now)); ok {
		d.Block, d.Kind, d.Category = true, "category", cat
		d.Reason = fmt.Sprintf("This site belongs to the category \"%s\".", categoryLabel(cat))
		return d
	}
	if r.URL != nil && r.Method != "CONNECT" {
		if ext := extensionOf(r.URL.Path); ext != "" && cp.exts[ext] {
			d.Block, d.Kind = true, "file-type"
			d.Reason = fmt.Sprintf("Downloading .%s files is not allowed.", ext)
			return d
		}
	}
	return d
}

// CheckResponse looks at the response content type and file name.
func (p *Policy) CheckResponse(r Request, contentType, disposition string) Decision {
	cp, group := p.policyFor(r.ClientIP, r.User)
	d := Decision{Policy: cp.name, PolicyName: cp.display, Group: group}
	if cp.unrestricted {
		return d
	}
	if host := normalizeHost(r.Host); host != "" && cp.allow.HasDomainOrParent(host) {
		return d
	}
	mt := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	if mt != "" {
		for _, m := range cp.mimes {
			if mt == m || (strings.HasSuffix(m, "/") && strings.HasPrefix(mt, m)) || (strings.HasSuffix(m, "/*") && strings.HasPrefix(mt, strings.TrimSuffix(m, "*"))) {
				d.Block, d.Kind = true, "file-type"
				d.Reason = fmt.Sprintf("Content of type %s is not allowed.", mt)
				return d
			}
		}
	}
	if name := dispositionFilename(disposition); name != "" {
		if ext := extensionOf(name); ext != "" && cp.exts[ext] {
			d.Block, d.Kind = true, "file-type"
			d.Reason = fmt.Sprintf("Downloading .%s files is not allowed.", ext)
			return d
		}
	}
	if r.URL != nil {
		if ext := extensionOf(r.URL.Path); ext != "" && cp.exts[ext] {
			d.Block, d.Kind = true, "file-type"
			d.Reason = fmt.Sprintf("Downloading .%s files is not allowed.", ext)
			return d
		}
	}
	return d
}

// dispositionFilename extracts the file name from a Content-Disposition header.
func dispositionFilename(v string) string {
	if v == "" {
		return ""
	}
	var name string
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		val = strings.Trim(strings.TrimSpace(val), `"`)
		switch k {
		case "filename*": // RFC 5987: UTF-8''name.ext
			if i := strings.LastIndex(val, "''"); i >= 0 {
				val = val[i+2:]
			}
			if u, err := url.PathUnescape(val); err == nil {
				val = u
			}
			return val
		case "filename":
			name = val
		}
	}
	return name
}

// Summary is used for logging.
func (p *Policy) Summary() string {
	var names []string
	for _, g := range p.groups {
		names = append(names, g.name+"->"+g.policy.name)
	}
	sort.Strings(names)
	return fmt.Sprintf("tag=%s groups=[%s] default categories=%v", p.tag, strings.Join(names, ", "), p.def.cats)
}

// contentFor returns the content analysis rules that apply to a request, or
// nil (no rules, unrestricted policy or allowed site).
func (p *Policy) contentFor(r Request) (*contentRules, *compiledPolicy, string) {
	cp, group := p.policyFor(r.ClientIP, r.User)
	if cp.unrestricted || cp.content == nil {
		return nil, cp, group
	}
	if host := normalizeHost(r.Host); host != "" && cp.allow.HasDomainOrParent(host) {
		return nil, cp, group
	}
	return cp.content, cp, group
}

// CheckContent scores the visible text of a page.
func (p *Policy) CheckContent(r Request, text string) (Decision, ContentScore) {
	rules, cp, group := p.contentFor(r)
	d := Decision{Policy: cp.name, PolicyName: cp.display, Group: group}
	if rules == nil {
		return d, ContentScore{}
	}
	score, block := rules.Score(normalizeText(text))
	if block {
		label := contentLabels[score.Category]
		if label == "" {
			label = score.Category
		}
		d.Block, d.Kind, d.Category = true, "content", score.Category
		d.Reason = fmt.Sprintf("This page contains %s (content score %d).", strings.ToLower(label), score.Score)
	}
	return d, score
}
