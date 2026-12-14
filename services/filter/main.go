// mdweb-filter: ICAP content filter for mdweb.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // schedules work even without zoneinfo in the image
)

type config struct {
	listen      string
	httpListen  string
	policyPath  string
	listsDir    string
	logPath     string
	catURL      string
	catMaxAge   time.Duration
	timezone    *time.Location
	maxConns    int
	reloadEvery time.Duration
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func loadConfig() config {
	c := config{
		listen:      env("MDWEB_FILTER_LISTEN", ":1344"),
		httpListen:  env("MDWEB_FILTER_HTTP_LISTEN", ":1345"),
		policyPath:  env("MDWEB_FILTER_POLICY", "/etc/mdweb/filter/policy.json"),
		listsDir:    env("MDWEB_LISTS_DIR", "/var/lib/mdweb/lists"),
		logPath:     env("MDWEB_FILTER_LOG", "/var/log/mdweb/filter/blocked.log"),
		catURL:      env("MDWEB_CATEGORIES_URL", "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz"),
		catMaxAge:   24 * time.Hour,
		reloadEvery: 5 * time.Second,
	}
	if strings.EqualFold(c.catURL, "none") {
		c.catURL = ""
	}
	if h, err := strconv.Atoi(env("MDWEB_CATEGORIES_MAX_AGE_HOURS", "24")); err == nil && h > 0 {
		c.catMaxAge = time.Duration(h) * time.Hour
	}
	workers, _ := strconv.Atoi(env("FILTER_WORKERS", "4"))
	c.maxConns = max(workers, 1) * 100
	loc, err := time.LoadLocation(env("MDWEB_TIMEZONE", "UTC"))
	if err != nil {
		log.Printf("MDWEB_TIMEZONE: %v; using UTC", err)
		loc = time.UTC
	}
	c.timezone = loc
	time.Local = loc // block page and log times
	return c
}

// state is swapped atomically when the policy or the category lists change.
type state struct {
	policy *Policy
	cats   *Categories
}

type filter struct {
	cfg   config
	state atomic.Pointer[state]

	tracker sourceTracker

	logMu     sync.Mutex
	logF      *os.File
	logWrites int
}

func (f *filter) ISTag() string {
	if s := f.state.Load(); s != nil {
		return `"` + s.policy.tag + `"`
	}
	return `"mdweb-0"`
}

func (f *filter) Decide(req *icapRequest) Verdict {
	st := f.state.Load()
	if st == nil {
		return Verdict{}
	}
	hreq, r, ok := f.request(req)
	if !ok {
		// RESPMOD without request headers: nothing we can check reliably.
		return Verdict{}
	}
	if req.Method == "REQMOD" {
		d := st.policy.CheckRequest(r, st.cats)
		if d.Block {
			u := requestURL(hreq)
			f.logBlock(r, d, u)
			return Verdict{Block: blockResponse(d, u, r)}
		}
		// SafeSearch, YouTube restricted mode, and for content analysis an
		// Accept-Encoding the filter can decode (gzip instead of Brotli/Zstandard,
		// unless Brotli support is built in).
		rules, cp, _ := st.policy.contentFor(r)
		host := normalizeHost(r.Host)
		if cp != nil && host != "" && !cp.allow.HasDomainOrParent(host) {
			if h, changed := rewriteRequest(req.ReqHdr, host, cp, rules != nil, brotliReader != nil); changed {
				return Verdict{ReqHdr: h}
			}
		}
		return Verdict{}
	}
	resp, err := parseHTTPResponse(req.ResHdr, hreq)
	if err != nil {
		return Verdict{}
	}
	d := st.policy.CheckResponse(r, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"))
	if d.Block {
		u := requestURL(hreq)
		f.logBlock(r, d, u)
		return Verdict{Block: blockResponse(d, u, r)}
	}
	if rules, _, _ := st.policy.contentFor(r); rules != nil && inspectable(resp) {
		return Verdict{Inspect: true}
	}
	return Verdict{}
}

// request parses the encapsulated HTTP request of an ICAP request.
func (f *filter) request(req *icapRequest) (*http.Request, Request, bool) {
	hreq, err := parseHTTPRequest(req.ReqHdr)
	if err != nil {
		return nil, Request{}, false
	}
	r := Request{
		Method:   hreq.Method,
		URL:      hreq.URL,
		Host:     hreq.Host,
		ClientIP: net.ParseIP(strings.TrimSpace(req.Header.Get("X-Client-Ip"))),
		User:     req.Header.Get("X-Authenticated-User"),
		Time:     time.Now(),
	}
	if r.Host == "" && hreq.URL != nil {
		r.Host = hreq.URL.Host
	}
	return hreq, r, true
}

// inspectable: successful HTML pages of a reasonable size.
func inspectable(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "text/html") && !strings.HasPrefix(ct, "application/xhtml+xml") {
		return false
	}
	if resp.ContentLength > maxInspectBody {
		return false
	}
	return true
}

func (f *filter) Inspect(req *icapRequest, body []byte) *BlockResponse {
	st := f.state.Load()
	if st == nil || len(body) == 0 {
		return nil
	}
	hreq, r, ok := f.request(req)
	if !ok {
		return nil
	}
	resp, err := parseHTTPResponse(req.ResHdr, hreq)
	if err != nil {
		return nil
	}
	doc, ok := decodeBody(body, resp.Header.Get("Content-Encoding"), 4*maxInspectBody)
	if !ok {
		return nil // an encoding we cannot read: allow
	}
	d, score := st.policy.CheckContent(r, extractText(doc))
	if !d.Block {
		return nil
	}
	u := requestURL(hreq)
	d.Reason += " " + topPhrases(score)
	f.logBlock(r, d, u)
	return blockResponse(d, u, r)
}

func topPhrases(s ContentScore) string {
	if len(s.Top) == 0 {
		return ""
	}
	return "Matched: " + strings.Join(s.Top, ", ") + "."
}

// rewriteAcceptEncoding keeps only the encodings the filter can decode.
func rewriteAcceptEncoding(raw []byte, brotli bool) ([]byte, bool) {
	lines := strings.Split(string(raw), "\r\n")
	changed := false
	for i, l := range lines {
		k, v, ok := strings.Cut(l, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "Accept-Encoding") {
			continue
		}
		var keep []string
		for _, e := range strings.Split(v, ",") {
			name := strings.ToLower(strings.TrimSpace(strings.Split(e, ";")[0]))
			switch name {
			case "gzip", "x-gzip", "deflate", "identity", "*":
				keep = append(keep, strings.TrimSpace(e))
			case "br":
				if brotli {
					keep = append(keep, strings.TrimSpace(e))
				} else {
					changed = true
				}
			default: // zstd, compress, ...
				changed = true
			}
		}
		if !changed {
			return raw, false
		}
		if len(keep) == 0 {
			keep = []string{"gzip", "deflate"}
		}
		lines[i] = "Accept-Encoding: " + strings.Join(keep, ", ")
	}
	if !changed {
		return raw, false
	}
	return []byte(strings.Join(lines, "\r\n")), true
}

func requestURL(r *http.Request) string {
	if r.Method == "CONNECT" {
		return "https://" + r.Host + "/"
	}
	u := *r.URL
	if u.Host == "" {
		u.Host = r.Host
	}
	if u.Scheme == "" {
		u.Scheme = "http"
	}
	return u.String()
}

type blockEntry struct {
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`
	User     string    `json:"user,omitempty"`
	URL      string    `json:"url"`
	Kind     string    `json:"kind"`
	Category string    `json:"category,omitempty"`
	Reason   string    `json:"reason"`
	Group    string    `json:"group"`
	Policy   string    `json:"policy"`
}

func (f *filter) logBlock(r Request, d Decision, u string) {
	e := blockEntry{Time: r.Time, URL: u, User: normalizeUser(r.User), Kind: d.Kind, Category: d.Category,
		Reason: d.Reason, Group: d.Group, Policy: d.Policy}
	if r.ClientIP != nil {
		e.Client = r.ClientIP.String()
	}
	b, _ := json.Marshal(e)
	f.logMu.Lock()
	defer f.logMu.Unlock()
	if f.logF == nil {
		return
	}
	f.logF.Write(append(b, '\n'))
	f.logWrites++
	if f.logWrites%1000 == 0 {
		f.rotateLogLocked()
	}
}

// rotateLogLocked keeps the block log under maxLogSize (one previous file is kept).
func (f *filter) rotateLogLocked() {
	st, err := f.logF.Stat()
	if err != nil || st.Size() < maxLogSize {
		return
	}
	f.logF.Close()
	os.Rename(f.cfg.logPath, f.cfg.logPath+".1")
	lf, err := os.OpenFile(f.cfg.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Printf("block log: %v", err)
		f.logF = nil
		return
	}
	f.logF = lf
}

const maxLogSize = 50 << 20

var blockTmpl = template.Must(template.New("block").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access blocked</title>
<style>
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#f4f5f7;color:#1f2933}
.box{max-width:560px;margin:12vh auto;background:#fff;border-radius:12px;padding:32px 36px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{margin:0 0 8px;font-size:24px;color:#b42318}p{line-height:1.5}
.url{word-break:break-all;background:#f4f5f7;padding:8px 10px;border-radius:6px;font-family:ui-monospace,monospace;font-size:14px}
.meta{color:#616e7c;font-size:13px;margin-top:24px}
</style></head><body><div class="box">
<h1>Access blocked</h1>
<p>{{.Reason}}</p>
<div class="url">{{.URL}}</div>
<p>If you need this page for work, please contact your IT department.</p>
<div class="meta">{{if .Client}}IP: {{.Client}} &middot; {{end}}{{if .User}}User: {{.User}} &middot; {{end}}Filter: {{.Policy}} &middot; {{.Time}} &middot; mdweb</div>
</div></body></html>`))

func blockResponse(d Decision, u string, r Request) *BlockResponse {
	var buf bytes.Buffer
	data := map[string]string{
		"Reason": d.Reason, "URL": u, "User": normalizeUser(r.User), "Policy": d.PolicyName,
		"Time": r.Time.Format("2006-01-02 15:04:05"),
	}
	if r.ClientIP != nil {
		data["Client"] = r.ClientIP.String()
	}
	blockTmpl.Execute(&buf, data)
	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Mdweb-Block", d.Kind)
	return &BlockResponse{Status: http.StatusForbidden, Header: h, Body: buf.Bytes()}
}

// --- Loading and reloading ---------------------------------------------------------------

func (f *filter) archivePath() string { return filepath.Join(f.cfg.listsDir, "blacklists.tar.gz") }

func (f *filter) sourcesPath() string {
	return filepath.Join(filepath.Dir(f.cfg.policyPath), "sources.json")
}

// listsFingerprint changes when the archive, sources.json or a source list changes.
func (f *filter) listsFingerprint() string {
	var b strings.Builder
	for _, p := range []string{f.archivePath(), f.sourcesPath()} {
		if st, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", p, st.ModTime().UnixNano(), st.Size())
		}
	}
	if sources, err := LoadSources(f.sourcesPath()); err == nil {
		for _, s := range sources {
			if !s.Enabled {
				continue
			}
			if st, err := os.Stat(sourceFile(f.cfg.listsDir, s.ID)); err == nil {
				fmt.Fprintf(&b, "%s:%d;", s.ID, st.ModTime().UnixNano())
			}
		}
	}
	return b.String()
}

// reload compiles the policy and (re)loads the categories it needs.
func (f *filter) reload(pf *PolicyFile, raw []byte, forceCats bool, prevWanted map[string]bool) (map[string]bool, error) {
	pol, err := Compile(pf, raw, f.cfg.timezone)
	if err != nil {
		return prevWanted, err
	}
	wanted := pf.WantedCategories()
	cur := f.state.Load()
	cats := (*Categories)(nil)
	if cur != nil {
		cats = cur.cats
	}
	if forceCats || cats == nil || !sameSet(wanted, prevWanted) {
		sources, err := LoadSources(f.sourcesPath())
		if err != nil {
			log.Printf("sources: %v", err)
		}
		start := time.Now()
		c, catalog, err := LoadCategories(f.archivePath(), sources, f.cfg.listsDir, wanted, &f.tracker)
		if err != nil {
			log.Printf("categories: %v (keeping the previous lists)", err)
		} else {
			cats = c
			if err := writeCatalog(f.cfg.listsDir, catalog); err != nil {
				log.Printf("categories: writing catalog: %v", err)
			}
			if len(catalog.Categories) == 0 && len(wanted) > 0 {
				log.Print("categories: no lists available yet; category rules are inactive")
			} else {
				log.Printf("categories: loaded %v in %s", c.Loaded(), time.Since(start).Round(time.Millisecond))
			}
		}
	}
	f.state.Store(&state{policy: pol, cats: cats})
	log.Printf("policy loaded: %s", pol.Summary())
	return wanted, nil
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func (f *filter) watch(ctx context.Context) {
	var lastMod time.Time
	var lastSize int64 = -1
	var wanted map[string]bool
	var lastLists string
	loaded := false

	load := func(forceCats bool) {
		pf, raw, err := LoadPolicyFile(f.cfg.policyPath)
		if errors.Is(err, os.ErrNotExist) {
			if !loaded {
				log.Printf("%s not found: using the built-in default policy (security categories only)", f.cfg.policyPath)
			}
			pf = DefaultPolicyFile()
			raw, _ = json.Marshal(pf)
		} else if err != nil {
			log.Printf("policy: %v (keeping the previous policy)", err)
			return
		}
		w, err := f.reload(pf, raw, forceCats, wanted)
		if err != nil {
			log.Printf("policy: %v (keeping the previous policy)", err)
			if !loaded {
				// Never run without a policy: fall back to the default.
				def := DefaultPolicyFile()
				b, _ := json.Marshal(def)
				wanted, _ = f.reload(def, b, true, nil)
				loaded = true
			}
			return
		}
		wanted, loaded = w, true
	}

	tick := time.NewTicker(f.cfg.reloadEvery)
	defer tick.Stop()
	for {
		st, err := os.Stat(f.cfg.policyPath)
		var mod time.Time
		size := int64(-1)
		if err == nil {
			mod, size = st.ModTime(), st.Size()
		}
		lists := f.listsFingerprint()
		listsChanged := lists != lastLists
		if !loaded || !mod.Equal(lastMod) || size != lastSize || listsChanged {
			lastMod, lastSize, lastLists = mod, size, lists
			load(listsChanged)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (f *filter) downloader(ctx context.Context) {
	if f.cfg.catURL == "" {
		log.Print("categories: UT1 download disabled (MDWEB_CATEGORIES_URL=none)")
	}
	for {
		if f.cfg.catURL != "" {
			if _, err := DownloadArchive(ctx, f.cfg.catURL, f.archivePath(), f.cfg.catMaxAge); err != nil {
				log.Printf("categories: %v", err)
			}
		}
		if sources, err := LoadSources(f.sourcesPath()); err == nil {
			downloadSources(ctx, f.cfg.listsDir, sources, f.cfg.catMaxAge, &f.tracker)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute): // new sources are picked up quickly; files are refreshed after catMaxAge
		}
	}
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[mdweb-filter] ")
	cfg := loadConfig()
	if env("MDWEB_ROLE", "filter") == "blockpage" {
		log.SetPrefix("[mdweb-blockpage] ")
		blockPageMain(cfg)
		return
	}
	f := &filter{cfg: cfg}

	if err := os.MkdirAll(cfg.listsDir, 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.logPath), 0o755); err == nil {
		if lf, err := os.OpenFile(cfg.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			f.logF = lf
		} else {
			log.Printf("block log: %v", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Load the policy once before accepting connections.
	go f.downloader(ctx)
	go f.watch(ctx)
	for i := 0; i < 100 && f.state.Load() == nil; i++ {
		time.Sleep(50 * time.Millisecond)
	}

	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		log.Fatal(err)
	}
	go func() { <-ctx.Done(); ln.Close() }()
	hs := &http.Server{Addr: cfg.httpListen, Handler: f.checkAPI(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("check API: %v", err)
		}
	}()
	go func() { <-ctx.Done(); hs.Close() }()
	log.Printf("check API listening on %s (used by Squid for HTTPS that is not decrypted)", cfg.httpListen)
	log.Printf("ICAP server listening on %s (services: reqmod, respmod; timezone %s)", cfg.listen, cfg.timezone)
	srv := &Server{Handler: f, MaxConnections: cfg.maxConns}
	if err := srv.Serve(ln); err != nil {
		log.Fatal(err)
	}
}

// checkAPI answers GET /v1/check?host=&client=&user= for the Squid SNI helper:
// HTTPS that is not decrypted only reveals the server name, so it is checked
// against the same policy (groups, allowed sites, categories, schedules).
func (f *filter) checkAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/check", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		host := normalizeHost(q.Get("host"))
		st := f.state.Load()
		resp := map[string]any{"block": false}
		if st != nil && host != "" && host != "-" {
			req := Request{Method: "CONNECT", Host: host, ClientIP: net.ParseIP(q.Get("client")), User: q.Get("user"), Time: time.Now()}
			if req.User == "-" {
				req.User = ""
			}
			d := st.policy.CheckRequest(req, st.cats)
			if d.Block {
				f.logBlock(req, d, "https://"+host+"/")
				resp = map[string]any{"block": true, "reason": d.Reason, "kind": d.Kind, "category": d.Category}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	return mux
}

// blockPageMain runs the DNS block page (same image, MDWEB_ROLE=blockpage).
func blockPageMain(cfg config) {
	f := &filter{cfg: cfg}
	if err := os.MkdirAll(filepath.Dir(cfg.logPath), 0o755); err == nil {
		// a separate file: two processes must not write the same log
		p := filepath.Join(filepath.Dir(cfg.logPath), "dns-blocked.log")
		f.cfg.logPath = p
		if lf, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			f.logF = lf
		}
	}
	logf := func(r *http.Request, host string) {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		client, _, _ := net.SplitHostPort(r.RemoteAddr)
		req := Request{Host: host, ClientIP: net.ParseIP(client), Time: time.Now()}
		f.logBlock(req, Decision{Block: true, Kind: "dns", Reason: "Blocked by the DNS filter.", Policy: "dns", Group: "-"}, scheme+"://"+host+r.URL.RequestURI())
	}
	ssl := env("MDWEB_CA_DIR", "/var/lib/mdweb/ssl/private")
	err := runBlockPage(env("MDWEB_BLOCKPAGE_HTTP", ":8080"), env("MDWEB_BLOCKPAGE_HTTPS", ":8443"),
		filepath.Join(ssl, "ca.crt"), filepath.Join(ssl, "ca.key"), logf)
	log.Fatal(err)
}
