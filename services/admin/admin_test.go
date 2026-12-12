package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"Exemplu.RO":                      "exemplu.ro",
		"https://www.exemplu.ro/cale?x=1": "www.exemplu.ro",
		"*.exemplu.ro":                    "exemplu.ro",
		".exemplu.ro":                     "exemplu.ro",
		"exemplu.ro:8080":                 "exemplu.ro",
		"user@exemplu.ro":                 "exemplu.ro",
		"xn--mnchen-3ya.de":               "xn--mnchen-3ya.de",
	}
	for in, want := range cases {
		got, ok := NormalizeDomain(in)
		if !ok || got != want {
			t.Errorf("NormalizeDomain(%q) = %q,%v; vrem %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "localhost", "exem_plu.ro", "-a.ro", "a..ro", "exemplu.1", "ăbc.ro", "1.2.3.4"} {
		if got, ok := NormalizeDomain(bad); ok {
			t.Errorf("NormalizeDomain(%q) = %q; trebuia respins", bad, got)
		}
	}
}

func TestNormalizeListCoversSubdomains(t *testing.T) {
	got := normalizeList([]string{"www.exemplu.ro", "exemplu.ro", "a.b.exemplu.ro", "alt.ro", "alt.ro"})
	want := []string{"alt.ro", "exemplu.ro"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("normalizeList = %v; vrem %v", got, want)
	}
}

func TestStoreRendersSquidFiles(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "squid")
	s, err := NewStore(filepath.Join(dir, "data"), policy, []string{"bcr.ro"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(policy, "blocked_domains.txt"))
	if !strings.Contains(string(b), ".invalid") {
		t.Fatalf("lista goală trebuie să conțină .invalid, am: %s", b)
	}
	rej, err := s.Add("blocked", []string{"facebook.com", "nu e domeniu", "www.facebook.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rej) != 1 {
		t.Fatalf("respinse = %v", rej)
	}
	b, _ = os.ReadFile(filepath.Join(policy, "blocked_domains.txt"))
	if !strings.Contains(string(b), "\n.facebook.com\n") || strings.Contains(string(b), "www.") || strings.Contains(string(b), ".invalid") {
		t.Fatalf("fișier greșit: %s", b)
	}
	nb, _ := os.ReadFile(filepath.Join(policy, "nobump_domains.txt"))
	if !strings.Contains(string(nb), ".bcr.ro") {
		t.Fatalf("nobump implicit lipsă: %s", nb)
	}
	// repornire: politica se încarcă de pe disc
	s2, err := NewStore(filepath.Join(dir, "data"), policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p := s2.Snapshot(); len(p.Blocked) != 1 || p.Blocked[0] != "facebook.com" {
		t.Fatalf("după repornire: %+v", p)
	}
	if err := s2.Remove("blocked", "facebook.com"); err != nil {
		t.Fatal(err)
	}
	if p := s2.Snapshot(); len(p.Blocked) != 0 {
		t.Fatalf("după ștergere: %+v", p)
	}
}

// fakeTechnitium imită API-ul Technitium pentru blocked zone.
type fakeTechnitium struct {
	mu      sync.Mutex
	blocked map[string]bool
	calls   []string
}

func (f *fakeTechnitium) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r.ParseForm()
	f.calls = append(f.calls, r.URL.Path)
	ok := func(extra map[string]any) {
		m := map[string]any{"status": "ok"}
		for k, v := range extra {
			m[k] = v
		}
		json.NewEncoder(w).Encode(m)
	}
	if r.URL.Path != "/api/user/login" && r.Header.Get("Authorization") != "Bearer tok123" {
		json.NewEncoder(w).Encode(map[string]any{"status": "invalid-token"})
		return
	}
	switch r.URL.Path {
	case "/api/user/login":
		if r.FormValue("user") == "admin" && r.FormValue("pass") == "secret" {
			ok(map[string]any{"token": "tok123"})
		} else {
			json.NewEncoder(w).Encode(map[string]any{"status": "error", "errorMessage": "Invalid username or password"})
		}
	case "/api/blocked/import":
		for _, d := range strings.Split(r.FormValue("blockedZones"), ",") {
			f.blocked[d] = true
		}
		ok(nil)
	case "/api/blocked/delete":
		delete(f.blocked, r.FormValue("domain"))
		ok(nil)
	case "/api/user/logout":
		ok(nil)
	default:
		http.NotFound(w, r)
	}
}

func TestTechnitiumSync(t *testing.T) {
	fake := &fakeTechnitium{blocked: map[string]bool{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	tc := NewTechnitium(srv.URL, "admin", "secret")

	applied, err := tc.Sync(context.Background(), []string{"a.ro", "b.ro"}, nil)
	if err != nil || len(applied) != 2 || !fake.blocked["a.ro"] || !fake.blocked["b.ro"] {
		t.Fatalf("sync 1: %v %v %v", applied, err, fake.blocked)
	}
	applied, err = tc.Sync(context.Background(), []string{"b.ro"}, applied)
	if err != nil || len(applied) != 1 || fake.blocked["a.ro"] {
		t.Fatalf("sync 2: %v %v %v", applied, err, fake.blocked)
	}
	n := len(fake.calls)
	if _, err := tc.Sync(context.Background(), []string{"b.ro"}, applied); err != nil || len(fake.calls) != n {
		t.Fatalf("fără schimbări nu trebuie să apeleze API-ul: %v", fake.calls[n:])
	}
	bad := NewTechnitium(srv.URL, "admin", "gresit")
	if _, err := bad.Sync(context.Background(), []string{"c.ro"}, nil); err == nil || bad.Status().LastErr == "" {
		t.Fatal("parola greșită trebuie raportată")
	}
}

func TestParseSquidLine(t *testing.T) {
	e, ok := parseSquidLine("1765547000.123    45 192.168.1.10 TCP_DENIED/403 3900 CONNECT facebook.com:443 ion.popescu HIER_NONE/- text/html")
	if !ok || !e.Blocked || e.User != "ion.popescu" || e.Client != "192.168.1.10" {
		t.Fatalf("%+v %v", e, ok)
	}
	e, ok = parseSquidLine("1765547001.000   120 192.168.1.11 TCP_TUNNEL/200 5000 CONNECT bcr.ro:443 - HIER_DIRECT/1.2.3.4 -")
	if !ok || e.Blocked || e.User != "" {
		t.Fatalf("%+v %v", e, ok)
	}
}

func TestHTTPFlow(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), defaultNoBump)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "squid-logs", "squid"), 0o755)
	os.WriteFile(filepath.Join(dir, "squid-logs", "squid", "access.log"),
		[]byte("1765547000.123 45 192.168.1.10 TCP_DENIED/403 3900 CONNECT facebook.com:443 ion HIER_NONE/- text/html\n"), 0o644)
	a := newApp(config{adminUser: "admin", adminPass: "parola-lunga-123", logDir: filepath.Join(dir, "squid-logs"),
		caPublic: filepath.Join(dir, "ca.crt")}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar

	// fără sesiune -> redirect la login
	resp, _ := c.Get(srv.URL + "/")
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("trebuia redirect la /login, am %s", resp.Request.URL)
	}
	// parolă greșită
	resp, _ = c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"x"}})
	if body := readBody(resp); !strings.Contains(body, "greșită") {
		t.Fatal("lipsește mesajul de eroare la login")
	}
	// login corect
	resp, _ = c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"parola-lunga-123"}})
	body := readBody(resp)
	if !strings.Contains(body, "Panou") || !strings.Contains(body, "facebook.com") {
		t.Fatalf("panoul nu s-a afișat corect: %s", body)
	}
	csrf := between(body, `name="csrf" value="`, `"`)
	if csrf == "" {
		t.Fatal("token CSRF lipsă")
	}
	// POST fără CSRF -> 403
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/add", url.Values{"domains": {"tiktok.com"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("fără CSRF: %d", resp.StatusCode)
	}
	// POST cu CSRF
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/add", url.Values{"csrf": {csrf}, "domains": {"tiktok.com\nhttps://www.youtube.com/x"}})
	body = readBody(resp)
	if !strings.Contains(body, "Salvat") || !strings.Contains(body, "tiktok.com") || !strings.Contains(body, "www.youtube.com") {
		t.Fatalf("adăugare: %s", body)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "squid", "blocked_domains.txt"))
	if !strings.Contains(string(b), ".tiktok.com") {
		t.Fatalf("fișierul Squid nu a fost actualizat: %s", b)
	}
	// XSS: textul introdus e afișat escapat
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/add", url.Values{"csrf": {csrf}, "domains": {"<script>alert(1)</script>"}})
	if body = readBody(resp); strings.Contains(body, "<script>alert") {
		t.Fatal("conținut neescapat în pagină")
	}
	// ștergere
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/remove", url.Values{"csrf": {csrf}, "domain": {"tiktok.com"}})
	if body = readBody(resp); !strings.Contains(body, "Șters") {
		t.Fatalf("ștergere: %s", body)
	}
	// pagini
	for _, p := range []string{"/domains/nobump", "/logs?q=facebook&blocked=1", "/static/style.css"} {
		resp, _ = c.Get(srv.URL + p)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
	resp, _ = c.Get(srv.URL + "/domains/altceva")
	if resp.StatusCode != 404 {
		t.Fatalf("listă inexistentă: %d", resp.StatusCode)
	}
	// CA încă negenerat -> 404, apoi disponibil
	resp, _ = c.Get(srv.URL + "/ca.crt")
	if resp.StatusCode != 404 {
		t.Fatalf("ca.crt: %d", resp.StatusCode)
	}
	os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("CERT"), 0o644)
	resp, _ = c.Get(srv.URL + "/ca.crt")
	if readBody(resp) != "CERT" {
		t.Fatal("ca.crt nu a fost servit")
	}
	// logout
	resp, _ = c.PostForm(srv.URL+"/logout", url.Values{"csrf": {csrf}})
	if resp.Request.URL.Path != "/login" {
		t.Fatal("logout")
	}
	resp, _ = c.Get(srv.URL + "/")
	if resp.Request.URL.Path != "/login" {
		t.Fatal("sesiunea trebuia închisă")
	}
}

func TestLoginLockout(t *testing.T) {
	a := NewAuth("admin", "parola")
	for i := 0; i < maxFailures; i++ {
		a.Login("10.0.0.1", "admin", "gresit")
	}
	if !a.Locked("10.0.0.1") || a.Locked("10.0.0.2") {
		t.Fatal("blocarea temporară nu funcționează")
	}
}

func readBody(r *http.Response) string {
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return ""
	}
	return s[:j]
}
