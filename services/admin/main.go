// mdweb-admin: interfața web de administrare pentru mdweb.
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

//go:embed web
var webFS embed.FS

// Domenii excluse implicit de la decriptare: bănci, instituții publice, actualizări
// cu certificate fixate. Se pot modifica din interfață.
var defaultNoBump = []string{
	"bancatransilvania.ro", "bcr.ro", "brd.ro", "ing.ro", "raiffeisen.ro", "cec.ro",
	"unicredit.ro", "garantibbva.ro", "revolut.com", "paypal.com",
	"anaf.ro", "ghiseul.ro", "gov.ro", "cnas.ro",
	"windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com",
	"apple.com", "icloud.com",
}

type config struct {
	listen    string
	adminUser string
	adminPass string
	dataDir   string
	policyDir string
	logDir    string
	caPublic  string
	dnsAPI    string
	dnsPass   string
	certHosts []string
	weakPass  bool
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
	if c.adminPass == "" {
		log.Fatal("MDWEB_ADMIN_PASSWORD nu este setat în .env")
	}
	c.weakPass = c.adminPass == "schimba-ma" || len(c.adminPass) < 10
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
	CSRF     string
	User     string
	WeakPass bool
	OK       string
	Err      string
	Data     any
}

func (a *app) render(w http.ResponseWriter, r *http.Request, s *session, page, title string, data any) {
	t, ok := a.pages[page]
	if !ok {
		http.Error(w, "pagină inexistentă", http.StatusInternalServerError)
		return
	}
	pd := pageData{Title: title, Active: page, Data: data, WeakPass: a.cfg.weakPass,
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
	cfg := loadConfig()

	store, err := NewStore(cfg.dataDir, cfg.policyDir, defaultNoBump)
	if err != nil {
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
		go RunSync(ctx, a.dns, store, trigger)
	} else {
		log.Print("MDWEB_DNS_ADMIN_PASSWORD lipsește: sincronizarea cu Technitium este dezactivată")
	}

	cert, err := loadOrCreateCert(cfg.dataDir, cfg.certHosts)
	if err != nil {
		log.Fatalf("certificat TLS: %v", err)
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
		log.Print("ATENȚIE: parola de administrator este cea implicită sau prea scurtă. Schimbați MDWEB_ADMIN_PASSWORD.")
	}
	log.Printf("Interfața de administrare ascultă pe https://%s", cfg.listen)
	if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func newApp(cfg config, store *Store) *app {
	a := &app{cfg: cfg, auth: NewAuth(cfg.adminUser, cfg.adminPass), store: store, pages: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "niciodată"
			}
			return t.Local().Format("2006-01-02 15:04:05")
		},
	}
	for _, p := range []string{"login", "dashboard", "domains", "logs"} {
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
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		h.ServeHTTP(w, r)
	})
}

// --- Handlere ----------------------------------------------------------------

func (a *app) loginPage(w http.ResponseWriter, r *http.Request) {
	if s, _ := a.auth.Session(r); s != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	a.render(w, r, nil, "login", "Autentificare", nil)
}

func (a *app) loginPost(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if a.auth.Locked(ip) {
		redirectMsg(w, r, "/login", "err", "Prea multe încercări greșite. Reîncercați peste 5 minute.")
		return
	}
	token := a.auth.Login(ip, r.FormValue("user"), r.FormValue("password"))
	if token == "" {
		log.Printf("autentificare eșuată de la %s", ip)
		time.Sleep(time.Second)
		redirectMsg(w, r, "/login", "err", "Utilizator sau parolă greșită.")
		return
	}
	log.Printf("autentificare reușită: %s de la %s", r.FormValue("user"), ip)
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
		d.LogErr = "Logurile Squid nu sunt încă disponibile."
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
	a.render(w, r, s, "dashboard", "Panou", d)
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
		return "Domenii blocate", "Blocate atât în DNS (Technitium), cât și în proxy. Un domeniu include toate subdomeniile lui.", true
	case "nobump":
		return "Excepții de la inspecția HTTPS", "Aceste domenii trec prin proxy fără decriptare (bănci, sănătate, instituții publice, aplicații cu certificate fixate). Antivirusul și filtrul de conținut nu le pot analiza.", true
	}
	return "", "", false
}

func (a *app) domains(w http.ResponseWriter, r *http.Request, s *session) {
	list := r.PathValue("list")
	heading, desc, ok := listInfo(list)
	if !ok {
		http.NotFound(w, r)
		return
	}
	p := a.store.Snapshot()
	domains := p.Blocked
	if list == "nobump" {
		domains = p.NoBump
	}
	a.render(w, r, s, "domains", heading, domainsData{List: list, Heading: heading, Description: desc, Domains: domains})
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
	back := "/domains/" + list
	switch {
	case err != nil:
		log.Printf("adăugare domenii: %v", err)
		redirectMsg(w, r, back, "err", "Eroare la salvare: "+err.Error())
	case len(rejected) > 0:
		redirectMsg(w, r, back, "err", "Nu sunt domenii valide: "+strings.Join(rejected, ", "))
	default:
		log.Printf("%s: %s a adăugat %d intrări în %s", clientIP(r), s.user, len(raw), list)
		redirectMsg(w, r, back, "ok", "Salvat. Proxy-ul aplică schimbarea în câteva secunde.")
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
		redirectMsg(w, r, "/domains/"+list, "err", "Eroare la salvare: "+err.Error())
		return
	}
	log.Printf("%s: %s a șters %s din %s", clientIP(r), s.user, d, list)
	redirectMsg(w, r, "/domains/"+list, "ok", "Șters: "+d)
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
		d.Err = "Logurile Squid nu sunt încă disponibile."
	}
	a.render(w, r, s, "logs", "Loguri", d)
}

func (a *app) caCert(w http.ResponseWriter, r *http.Request, s *session) {
	b, err := os.ReadFile(a.cfg.caPublic)
	if err != nil {
		http.Error(w, "Certificatul CA nu a fost generat încă (pornește întâi containerul squid).", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="mdweb-ca.crt"`)
	w.Write(b)
}
