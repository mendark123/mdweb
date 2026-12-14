// mdweb-admin: the web management interface for mdweb.
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the image has no zoneinfo files
)

//go:embed web
var webFS embed.FS

// Domains excluded from decryption by default: banks, payment services, public
// institutions and updates with pinned certificates. Editable from the UI.
// Sites never blocked by the web filter by default: operating system updates,
// which download .exe/.msi files (often over plain HTTP). The antivirus still
// scans them. Editable from the UI ("Allowed").
var defaultAllowed = []string{
	"windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com",
	"download.microsoft.com", "officecdn.microsoft.com", "swcdn.apple.com",
}

var defaultNoBump = []string{
	"paypal.com", "revolut.com", "wise.com", "stripe.com",
	"windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com",
	"apple.com", "icloud.com",
}

type config struct {
	listen      string
	adminUser   string
	adminPass   string
	dataDir     string
	policyDir   string
	logDir      string
	caPublic    string
	dnsAPI      string
	dnsPass     string
	certHosts   []string
	weakPass    bool
	catalogPath string
	filterLog   string
	sslBump     bool
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func loadConfig() config {
	c := config{
		listen:    env("MDWEB_ADMIN_LISTEN", ":8443"),
		adminUser: env("MDWEB_ADMIN_USER", "admin"),
		adminPass: os.Getenv("MDWEB_ADMIN_PASSWORD"),
		dataDir:   env("MDWEB_DATA_DIR", "/var/lib/mdweb/admin"),
		policyDir: env("MDWEB_POLICY_DIR", "/etc/mdweb/squid"),
		logDir:    env("MDWEB_LOG_DIR", "/var/log/mdweb"),
		caPublic:  env("MDWEB_CA_PUBLIC", "/var/lib/mdweb/ca-public/mdweb-ca.crt"),
		dnsAPI:    env("MDWEB_DNS_API", "http://dns:5380"),
		dnsPass:   os.Getenv("MDWEB_DNS_ADMIN_PASSWORD"),
		certHosts: []string{os.Getenv("MDWEB_MGMT_IP"), os.Getenv("MDWEB_ADMIN_FQDN")},
	}
	c.catalogPath = env("MDWEB_CATALOG", "/var/lib/mdweb/lists/catalog.json")
	switch strings.ToLower(env("MDWEB_SSL_BUMP", "true")) {
	case "false", "0", "no", "off":
	default:
		c.sslBump = true
	}
	c.filterLog = env("MDWEB_FILTER_LOG", filepath.Join(c.logDir, "filter", "blocked.log"))
	if c.adminPass == "" {
		log.Fatal("MDWEB_ADMIN_PASSWORD is not set in .env")
	}
	c.weakPass = c.adminPass == "change-me" || len(c.adminPass) < 10
	return c
}

type app struct {
	cfg   config
	auth  *Auth
	store *Store
	dns   *Technitium
	pages map[string]*template.Template
}

type pageData struct {
	Title    string
	Active   string
	Nav      string
	CSRF     string
	User     string
	WeakPass bool
	OK       string
	Err      string
	Data     any
}

func (a *app) render(w http.ResponseWriter, r *http.Request, s *session, page, title string, data any) {
	a.renderNav(w, r, s, page, page, title, data)
}

func (a *app) renderNav(w http.ResponseWriter, r *http.Request, s *session, page, nav, title string, data any) {
	t, ok := a.pages[page]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	pd := pageData{Title: title, Active: page, Nav: nav, Data: data, WeakPass: a.cfg.weakPass,
		OK: r.URL.Query().Get("ok"), Err: r.URL.Query().Get("err")}
	if s != nil {
		pd.CSRF, pd.User = s.csrf, s.user
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "layout", pd); err != nil {
		log.Printf("template %s: %v", page, err)
	}
}

func redirectMsg(w http.ResponseWriter, r *http.Request, path, key, msg string) {
	http.Redirect(w, r, path+"?"+key+"="+url.QueryEscape(msg), http.StatusSeeOther)
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[mdweb-admin] ")
	// Times in the UI (logs, last sync) are shown in MDWEB_TIMEZONE.
	if tz := env("MDWEB_TIMEZONE", "UTC"); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			time.Local = loc
		} else {
			log.Printf("MDWEB_TIMEZONE: %v; using UTC", err)
		}
	}
	cfg := loadConfig()

	store, err := NewStore(cfg.dataDir, cfg.policyDir, defaultNoBump)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	if err := store.SeedAllowed(defaultAllowed); err != nil {
		log.Fatalf("store: %v", err)
	}
	if err := store.SeedSources(); err != nil {
		log.Fatalf("store: %v", err)
	}

	a := newApp(cfg, store)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.dnsPass != "" {
		a.dns = NewTechnitium(cfg.dnsAPI, "admin", cfg.dnsPass)
		trigger := make(chan struct{}, 1)
		store.onChange = func() {
			select {
			case trigger <- struct{}{}:
			default:
			}
		}
		go RunSync(ctx, a.dns, store, trigger, dnsSettings())
	} else {
		log.Print("MDWEB_DNS_ADMIN_PASSWORD is not set: Technitium synchronization is disabled")
	}

	cert, err := loadOrCreateCert(cfg.dataDir, cfg.certHosts)
	if err != nil {
		log.Fatalf("TLS certificate: %v", err)
	}
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           a.routes(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx) //nolint:errcheck
	}()
	if cfg.weakPass {
		log.Print("WARNING: the administrator password is the default or too short. Change MDWEB_ADMIN_PASSWORD.")
	}
	log.Printf("Admin UI listening on https://%s", cfg.listen)
	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func newApp(cfg config, store *Store) *app {
	a := &app{cfg: cfg, auth: NewAuth(cfg.adminUser, cfg.adminPass), store: store, pages: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "never"
			}
			return t.Local().Format("2006-01-02 15:04:05")
		},
	}
	funcs["has"] = func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	funcs["join"] = strings.Join
	funcs["add"] = func(a, b int) int { return a + b }
	for _, p := range []string{"login", "dashboard", "domains", "logs", "filters", "filter", "groups", "filterlog", "https", "sources"} {
		a.pages[p] = template.Must(template.New("").Funcs(funcs).ParseFS(webFS, "web/layout.html", "web/"+p+".html"))
	}
	return a
}

func (a *app) routes() http.Handler {
	static, _ := fs.Sub(webFS, "web/static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.loginPost)
	mux.HandleFunc("POST /logout", a.auth.Require(a.logout))
	mux.HandleFunc("GET /{$}", a.auth.Require(a.dashboard))
	mux.HandleFunc("GET /domains/{list}", a.auth.Require(a.domains))
	mux.HandleFunc("POST /domains/{list}/add", a.auth.Require(a.domainsAdd))
	mux.HandleFunc("POST /domains/{list}/remove", a.auth.Require(a.domainsRemove))
	mux.HandleFunc("GET /logs", a.auth.Require(a.logs))
	mux.HandleFunc("GET /ca.crt", a.auth.Require(a.caCert))
	mux.HandleFunc("GET /filter", a.auth.Require(a.filtersPage))
	mux.HandleFunc("POST /filter/create", a.auth.Require(a.filterCreate))
	mux.HandleFunc("GET /filter/{id}", a.auth.Require(a.filterPage))
	mux.HandleFunc("POST /filter/{id}/settings", a.auth.Require(a.filterSettings))
	mux.HandleFunc("POST /filter/{id}/delete", a.auth.Require(a.filterDelete))
	mux.HandleFunc("POST /filter/{id}/schedules/add", a.auth.Require(a.scheduleAdd))
	mux.HandleFunc("POST /filter/{id}/schedules/remove", a.auth.Require(a.scheduleRemove))
	mux.HandleFunc("GET /groups", a.auth.Require(a.groupsPage))
	mux.HandleFunc("POST /groups/add", a.auth.Require(a.groupAdd))
	mux.HandleFunc("POST /groups/remove", a.auth.Require(a.groupRemove))
	mux.HandleFunc("POST /groups/move", a.auth.Require(a.groupMove))
	mux.HandleFunc("GET /logs/filter", a.auth.Require(a.filterLogPage))
	mux.HandleFunc("GET /sources", a.auth.Require(a.sourcesPage))
	mux.HandleFunc("POST /sources/add", a.auth.Require(a.sourceAdd))
	mux.HandleFunc("POST /sources/toggle", a.auth.Require(a.sourceToggle))
	mux.HandleFunc("POST /sources/remove", a.auth.Require(a.sourceRemove))
	mux.HandleFunc("GET /https", a.auth.Require(a.httpsPage))
	mux.HandleFunc("POST /https/networks/add", a.auth.Require(a.bumpNetAdd))
	mux.HandleFunc("POST /https/networks/remove", a.auth.Require(a.bumpNetRemove))
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			// Always show the current settings: no cached pages, no restored form state.
			w.Header().Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

// --- Handlers ----------------------------------------------------------------

func (a *app) loginPage(w http.ResponseWriter, r *http.Request) {
	if s, _ := a.auth.Session(r); s != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	a.render(w, r, nil, "login", "Sign in", nil)
}

func (a *app) loginPost(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if a.auth.Locked(ip) {
		redirectMsg(w, r, "/login", "err", "Too many failed attempts. Try again in 5 minutes.")
		return
	}
	token := a.auth.Login(ip, r.FormValue("user"), r.FormValue("password"))
	if token == "" {
		log.Printf("failed login from %s", ip)
		time.Sleep(time.Second)
		redirectMsg(w, r, "/login", "err", "Wrong user name or password.")
		return
	}
	log.Printf("successful login: %s from %s", r.FormValue("user"), ip)
	setSessionCookie(w, token, int(sessionTTL.Seconds()))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) logout(w http.ResponseWriter, r *http.Request, s *session) {
	if _, token := a.auth.Session(r); token != "" {
		a.auth.Logout(token)
	}
	setSessionCookie(w, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type dashboardData struct {
	Blocked, NoBump int
	DNS             DNSStatus
	CAReady         bool
	Recent          []LogEntry
	Requests        int
	Denied          int
	FilterBlocks    int
	Categories      int
	Filters         int
	LogErr          string
}

func (a *app) accessLog() string { return filepath.Join(a.cfg.logDir, "squid", "access.log") }

func (a *app) dashboard(w http.ResponseWriter, r *http.Request, s *session) {
	p := a.store.Snapshot()
	d := dashboardData{Blocked: len(p.Blocked), NoBump: len(p.NoBump), DNS: a.dns.Status()}
	if _, err := os.Stat(a.cfg.caPublic); err == nil {
		d.CAReady = true
	}
	all, err := tailLog(a.accessLog(), 2<<20, "", false, 100000)
	if err != nil {
		d.LogErr = "Squid logs are not available yet."
	}
	if fb, err := tailFilterLogs([]string{a.cfg.filterLog, a.dnsBlockLog()}, 2<<20, "", 100000); err == nil {
		d.FilterBlocks = len(fb)
	}
	if p.Filter != nil {
		d.Filters = len(p.Filter.Policies)
		if def := p.Filter.Policy(defaultPolicyID); def != nil {
			d.Categories = len(def.Categories)
		}
	}
	d.Requests = len(all)
	for _, e := range all {
		if e.Blocked {
			d.Denied++
		}
	}
	if len(all) > 10 {
		d.Recent = all[:10]
	} else {
		d.Recent = all
	}
	a.render(w, r, s, "dashboard", "Dashboard", d)
}

type domainsData struct {
	List        string
	Heading     string
	Description string
	Domains     []string
}

func listInfo(list string) (heading, desc string, ok bool) {
	switch list {
	case "blocked":
		return "Blocked domains", "Blocked both in DNS (Technitium) and in the proxy. A domain includes all of its subdomains.", true
	case "allowed":
		return "Allowed sites", "For every filter and every client, for HTTP and HTTPS: never blocked by the web filter (categories, time rules, file types) nor by the DNS block lists. The antivirus still scans them, and domains on the blocked list are still blocked. To allow a site for one filter only, use that filter's own list under Web filters.", true
	case "nobump":
		return "HTTPS inspection exceptions", "These domains pass through the proxy without decryption (banking, health, public institutions, apps with pinned certificates). The antivirus and the content filter cannot analyze them.", true
	}
	return "", "", false
}

func (a *app) domains(w http.ResponseWriter, r *http.Request, s *session) {
	list := r.PathValue("list")
	if list == "nobump" {
		http.Redirect(w, r, "/https", http.StatusSeeOther)
		return
	}
	heading, desc, ok := listInfo(list)
	if !ok {
		http.NotFound(w, r)
		return
	}
	p := a.store.Snapshot()
	domains := p.Blocked
	switch list {
	case "nobump":
		domains = p.NoBump
	case "allowed":
		domains = p.Allowed
	}
	a.renderNav(w, r, s, "domains", "domains-"+list, heading, domainsData{List: list, Heading: heading, Description: desc, Domains: domains})
}

func (a *app) domainsAdd(w http.ResponseWriter, r *http.Request, s *session) {
	list := r.PathValue("list")
	if _, _, ok := listInfo(list); !ok {
		http.NotFound(w, r)
		return
	}
	raw := strings.FieldsFunc(r.FormValue("domains"), func(c rune) bool {
		return c == '\n' || c == '\r' || c == ',' || c == ' ' || c == '\t' || c == ';'
	})
	rejected, err := a.store.Add(list, raw)
	back := listPage(list)
	switch {
	case err != nil:
		log.Printf("adding domains: %v", err)
		redirectMsg(w, r, back, "err", "Error while saving: "+err.Error())
	case len(rejected) > 0:
		redirectMsg(w, r, back, "err", "Not valid domains: "+strings.Join(rejected, ", "))
	default:
		log.Printf("%s: %s added %d entries to %s", clientIP(r), s.user, len(raw), list)
		redirectMsg(w, r, back, "ok", "Saved. The proxy applies the change within a few seconds.")
	}
}

func (a *app) domainsRemove(w http.ResponseWriter, r *http.Request, s *session) {
	list := r.PathValue("list")
	if _, _, ok := listInfo(list); !ok {
		http.NotFound(w, r)
		return
	}
	d := r.FormValue("domain")
	if err := a.store.Remove(list, d); err != nil {
		redirectMsg(w, r, listPage(list), "err", "Error while saving: "+err.Error())
		return
	}
	log.Printf("%s: %s removed %s from %s", clientIP(r), s.user, d, list)
	redirectMsg(w, r, listPage(list), "ok", "Removed: "+d)
}

type logsData struct {
	Query       string
	OnlyBlocked bool
	Entries     []LogEntry
	Err         string
}

func (a *app) logs(w http.ResponseWriter, r *http.Request, s *session) {
	q := r.URL.Query().Get("q")
	onlyBlocked := r.URL.Query().Get("blocked") == "1"
	entries, err := tailLog(a.accessLog(), 8<<20, q, onlyBlocked, 500)
	d := logsData{Query: q, OnlyBlocked: onlyBlocked, Entries: entries}
	if err != nil {
		d.Err = "Squid logs are not available yet."
	}
	a.render(w, r, s, "logs", "Logs", d)
}

func (a *app) caCert(w http.ResponseWriter, r *http.Request, s *session) {
	b, err := os.ReadFile(a.cfg.caPublic)
	if err != nil {
		http.Error(w, "The CA certificate has not been generated yet (start the squid container first).", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="mdweb-ca.crt"`)
	w.Write(b)
}

func listPage(list string) string {
	if list == "nobump" {
		return "/https"
	}
	return "/domains/" + list
}

// dnsSettings are applied to Technitium once at start-up:
//   - blocked domains resolve to the mdweb address, where the DNS block page
//     is served (MDWEB_DNS_BLOCK_PAGE, needs a specific MDWEB_LISTEN_IP);
//   - the web console also listens on HTTPS, port 53443 (MDWEB_DNS_CONSOLE_TLS).
func dnsSettings() url.Values {
	v := url.Values{}
	isTrue := func(k string) bool {
		switch strings.ToLower(env(k, "true")) {
		case "false", "0", "no", "off":
			return false
		}
		return true
	}
	if isTrue("MDWEB_DNS_BLOCK_PAGE") {
		ip := env("MDWEB_LISTEN_IP", "")
		if parsed := net.ParseIP(ip); parsed != nil && !parsed.IsUnspecified() && !parsed.IsLoopback() {
			v.Set("blockingType", "CustomAddress")
			v.Set("customBlockingAddresses", ip)
		} else {
			log.Print("DNS block page: MDWEB_LISTEN_IP is not a specific address; blocked domains keep the default DNS answer")
		}
	}
	if isTrue("MDWEB_DNS_CONSOLE_TLS") {
		v.Set("webServiceEnableTls", "true")
		v.Set("webServiceTlsPort", "53443")
		v.Set("webServiceUseSelfSignedTlsCertificate", "true")
	}
	return v
}
