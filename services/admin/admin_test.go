package main

import (
	"context"
	"encoding/json"
	"fmt"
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
		"Example.COM":                   "example.com",
		"https://www.example.com/p?x=1": "www.example.com",
		"*.example.com":                 "example.com",
		".example.com":                  "example.com",
		"example.com:8080":              "example.com",
		"user@example.com":              "example.com",
		"xn--mnchen-3ya.de":             "xn--mnchen-3ya.de",
	}
	for in, want := range cases {
		got, ok := NormalizeDomain(in)
		if !ok || got != want {
			t.Errorf("NormalizeDomain(%q) = %q,%v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "localhost", "exam_ple.com", "-a.com", "a..com", "example.1", "ăbc.com", "1.2.3.4"} {
		if got, ok := NormalizeDomain(bad); ok {
			t.Errorf("NormalizeDomain(%q) = %q; should be rejected", bad, got)
		}
	}
}

func TestNormalizeListCoversSubdomains(t *testing.T) {
	got := normalizeList([]string{"www.example.com", "example.com", "a.b.example.com", "other.org", "other.org"})
	want := []string{"example.com", "other.org"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("normalizeList = %v; want %v", got, want)
	}
}

func TestStoreRendersSquidFiles(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "squid")
	s, err := NewStore(filepath.Join(dir, "data"), policy, []string{"paypal.com"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(policy, "blocked_domains.txt"))
	if !strings.Contains(string(b), ".invalid") {
		t.Fatalf("an empty list must contain .invalid, got: %s", b)
	}
	rej, err := s.Add("blocked", []string{"facebook.com", "nu e domeniu", "www.facebook.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rej) != 1 {
		t.Fatalf("rejected = %v", rej)
	}
	b, _ = os.ReadFile(filepath.Join(policy, "blocked_domains.txt"))
	if !strings.Contains(string(b), "\n.facebook.com\n") || strings.Contains(string(b), "www.") || strings.Contains(string(b), ".invalid") {
		t.Fatalf("wrong file: %s", b)
	}
	nb, _ := os.ReadFile(filepath.Join(policy, "nobump_domains.txt"))
	if !strings.Contains(string(nb), ".paypal.com") {
		t.Fatalf("missing default nobump: %s", nb)
	}
	// restart: the policy is loaded from disk
	s2, err := NewStore(filepath.Join(dir, "data"), policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p := s2.Snapshot(); len(p.Blocked) != 1 || p.Blocked[0] != "facebook.com" {
		t.Fatalf("after restart: %+v", p)
	}
	if err := s2.Remove("blocked", "facebook.com"); err != nil {
		t.Fatal(err)
	}
	if p := s2.Snapshot(); len(p.Blocked) != 0 {
		t.Fatalf("after removal: %+v", p)
	}
}

// fakeTechnitium mimics the Technitium blocked zone API.
type fakeTechnitium struct {
	mu       sync.Mutex
	blocked  map[string]bool
	allowed  map[string]bool
	calls    []string
	settings url.Values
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
	case "/api/allowed/import":
		if f.allowed == nil {
			f.allowed = map[string]bool{}
		}
		for _, d := range strings.Split(r.FormValue("allowedZones"), ",") {
			f.allowed[d] = true
		}
		ok(nil)
	case "/api/allowed/delete":
		delete(f.allowed, r.FormValue("domain"))
		ok(nil)
	case "/api/user/logout":
		ok(nil)
	case "/api/settings/set":
		f.settings = r.Form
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

	applied, err := tc.Sync(context.Background(), []string{"a.com", "b.com"}, nil)
	if err != nil || len(applied) != 2 || !fake.blocked["a.com"] || !fake.blocked["b.com"] {
		t.Fatalf("sync 1: %v %v %v", applied, err, fake.blocked)
	}
	applied, err = tc.Sync(context.Background(), []string{"b.com"}, applied)
	if err != nil || len(applied) != 1 || fake.blocked["a.com"] {
		t.Fatalf("sync 2: %v %v %v", applied, err, fake.blocked)
	}
	n := len(fake.calls)
	if _, err := tc.Sync(context.Background(), []string{"b.com"}, applied); err != nil || len(fake.calls) != n {
		t.Fatalf("no changes must not call the API: %v", fake.calls[n:])
	}
	bad := NewTechnitium(srv.URL, "admin", "wrong")
	if _, err := bad.Sync(context.Background(), []string{"c.com"}, nil); err == nil || bad.Status().LastErr == "" {
		t.Fatal("a wrong password must be reported")
	}
}

func TestParseSquidLine(t *testing.T) {
	e, ok := parseSquidLine("1765547000.123    45 192.168.1.10 TCP_DENIED/403 3900 CONNECT facebook.com:443 john.smith HIER_NONE/- text/html")
	if !ok || !e.Blocked || e.User != "john.smith" || e.Client != "192.168.1.10" {
		t.Fatalf("%+v %v", e, ok)
	}
	e, ok = parseSquidLine("1765547001.000   120 192.168.1.11 TCP_TUNNEL/200 5000 CONNECT paypal.com:443 - HIER_DIRECT/1.2.3.4 -")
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
		[]byte("1765547000.123 45 192.168.1.10 TCP_DENIED/403 3900 CONNECT facebook.com:443 john HIER_NONE/- text/html\n"), 0o644)
	a := newApp(config{adminUser: "admin", adminPass: "long-password-123", logDir: filepath.Join(dir, "squid-logs"),
		caPublic: filepath.Join(dir, "ca.crt")}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar

	// no session -> redirect to login
	resp, _ := c.Get(srv.URL + "/")
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("expected redirect to /login, got %s", resp.Request.URL)
	}
	// wrong password
	resp, _ = c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"x"}})
	if body := readBody(resp); !strings.Contains(body, "Wrong user name") {
		t.Fatal("missing login error message")
	}
	// correct login
	resp, _ = c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"long-password-123"}})
	body := readBody(resp)
	if !strings.Contains(body, "Dashboard") || !strings.Contains(body, "facebook.com") {
		t.Fatalf("dashboard not rendered correctly: %s", body)
	}
	csrf := between(body, `name="csrf" value="`, `"`)
	if csrf == "" {
		t.Fatal("missing CSRF token")
	}
	// POST without CSRF -> 403
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/add", url.Values{"domains": {"tiktok.com"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("without CSRF: %d", resp.StatusCode)
	}
	// POST with CSRF
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/add", url.Values{"csrf": {csrf}, "domains": {"tiktok.com\nhttps://www.youtube.com/x"}})
	body = readBody(resp)
	if !strings.Contains(body, "Saved") || !strings.Contains(body, "tiktok.com") || !strings.Contains(body, "www.youtube.com") {
		t.Fatalf("add: %s", body)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "squid", "blocked_domains.txt"))
	if !strings.Contains(string(b), ".tiktok.com") {
		t.Fatalf("Squid file not updated: %s", b)
	}
	// XSS: user input is rendered escaped
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/add", url.Values{"csrf": {csrf}, "domains": {"<script>alert(1)</script>"}})
	if body = readBody(resp); strings.Contains(body, "<script>alert") {
		t.Fatal("unescaped content in page")
	}
	// removal
	resp, _ = c.PostForm(srv.URL+"/domains/blocked/remove", url.Values{"csrf": {csrf}, "domain": {"tiktok.com"}})
	if body = readBody(resp); !strings.Contains(body, "Removed") {
		t.Fatalf("remove: %s", body)
	}
	// pages
	for _, p := range []string{"/domains/nobump", "/logs?q=facebook&blocked=1", "/static/style.css"} {
		resp, _ = c.Get(srv.URL + p)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
	resp, _ = c.Get(srv.URL + "/domains/altceva")
	if resp.StatusCode != 404 {
		t.Fatalf("unknown list: %d", resp.StatusCode)
	}
	// CA not generated yet -> 404, then available
	resp, _ = c.Get(srv.URL + "/ca.crt")
	if resp.StatusCode != 404 {
		t.Fatalf("ca.crt: %d", resp.StatusCode)
	}
	os.WriteFile(filepath.Join(dir, "ca.crt"), []byte("CERT"), 0o644)
	resp, _ = c.Get(srv.URL + "/ca.crt")
	if readBody(resp) != "CERT" {
		t.Fatal("ca.crt not served")
	}
	// logout
	resp, _ = c.PostForm(srv.URL+"/logout", url.Values{"csrf": {csrf}})
	if resp.Request.URL.Path != "/login" {
		t.Fatal("logout")
	}
	resp, _ = c.Get(srv.URL + "/")
	if resp.Request.URL.Path != "/login" {
		t.Fatal("the session should be closed")
	}
}

func TestLoginLockout(t *testing.T) {
	a := NewAuth("admin", "password")
	for i := 0; i < maxFailures; i++ {
		a.Login("10.0.0.1", "admin", "wrong")
	}
	if !a.Locked("10.0.0.1") || a.Locked("10.0.0.2") {
		t.Fatal("lockout does not work")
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

func TestFilterPages(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), defaultNoBump)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "catalog.json"), []byte(`{"categories":[{"name":"adult","label":"Adult content","domains":5},{"name":"social_networks","label":"Social networks","domains":2},{"name":"malware","label":"Malware","domains":1}]}`), 0o644)
	a := newApp(config{adminUser: "admin", adminPass: "long-password-123", logDir: dir, catalogPath: filepath.Join(dir, "catalog.json"),
		filterLog: filepath.Join(dir, "blocked.log"), caPublic: filepath.Join(dir, "ca.crt")}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	resp, _ := c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"long-password-123"}})
	csrf := between(readBody(resp), `name="csrf" value="`, `"`)

	policy := func() map[string]any {
		b, err := os.ReadFile(filepath.Join(dir, "filter", "policy.json"))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	def := func() map[string]any { return policy()["policies"].(map[string]any)["default"].(map[string]any) }

	// defaults: security categories
	if cats := def()["block_categories"].([]any); len(cats) != 5 {
		t.Fatalf("default categories: %v", cats)
	}
	// page shows the catalog
	if body := readBody(mustGet(t, c, srv.URL+"/filter/default")); !strings.Contains(body, "Adult content") || !strings.Contains(body, "(5)") {
		t.Fatalf("filter page: %s", body)
	}
	// save settings
	resp, _ = c.PostForm(srv.URL+"/filter/default/settings", url.Values{"csrf": {csrf}, "category": {"adult", "malware"},
		"extensions": {".EXE, msi *.scr"}, "mime": {"application/x-msdownload video/"}})
	if body := readBody(resp); !strings.Contains(body, "Saved") {
		t.Fatalf("save: %s", body)
	}
	d := def()
	if fmt.Sprint(d["block_categories"]) != "[adult malware]" || fmt.Sprint(d["block_extensions"]) != "[exe msi scr]" || fmt.Sprint(d["block_mime"]) != "[application/x-msdownload video/]" {
		t.Fatalf("policy after save: %v", d)
	}
	// invalid values are rejected and nothing changes
	resp, _ = c.PostForm(srv.URL+"/filter/default/settings", url.Values{"csrf": {csrf}, "category": {"adult"}, "extensions": {"e x e!"}})
	if body := readBody(resp); !strings.Contains(body, "Invalid values") {
		t.Fatalf("invalid: %s", body)
	}
	if fmt.Sprint(def()["block_categories"]) != "[adult malware]" {
		t.Fatal("an invalid form must not change the policy")
	}
	// schedules
	resp, _ = c.PostForm(srv.URL+"/filter/default/schedules/add", url.Values{"csrf": {csrf}, "day": {"mon", "fri"}, "from": {"09:00"}, "to": {"17:00"}, "schedule_category": {"social_networks"}})
	if body := readBody(resp); !strings.Contains(body, "Schedule added") || !strings.Contains(body, "Social networks") {
		t.Fatalf("schedule add: %s", body)
	}
	resp, _ = c.PostForm(srv.URL+"/filter/default/schedules/add", url.Values{"csrf": {csrf}, "day": {"mon"}, "from": {"9"}, "to": {"17:00"}, "schedule_category": {"games"}})
	if body := readBody(resp); !strings.Contains(body, "HH:MM") {
		t.Fatalf("bad schedule: %s", body)
	}
	if s := def()["schedules"].([]any); len(s) != 1 {
		t.Fatalf("schedules: %v", s)
	}
	c.PostForm(srv.URL+"/filter/default/schedules/remove", url.Values{"csrf": {csrf}, "index": {"0"}})
	if _, ok := def()["schedules"]; ok {
		t.Fatal("schedule not removed")
	}
	// groups
	resp, _ = c.PostForm(srv.URL+"/groups/add", url.Values{"csrf": {csrf}, "name": {"IT"}, "networks": {"10.0.5.0/24 10.0.6.7"}, "policy": {"unrestricted"}})
	if body := readBody(resp); !strings.Contains(body, "Group added") || !strings.Contains(body, "10.0.6.7/32") {
		t.Fatalf("group add: %s", body)
	}
	c.PostForm(srv.URL+"/groups/add", url.Values{"csrf": {csrf}, "name": {"Boss"}, "users": {"jsmith"}, "policy": {"default"}})
	for _, bad := range []url.Values{
		{"csrf": {csrf}, "name": {"it"}, "networks": {"10.1.0.0/16"}, "policy": {"default"}},       // duplicate name
		{"csrf": {csrf}, "name": {"X"}, "networks": {"10.300.0.0/16"}, "policy": {"default"}},      // bad network
		{"csrf": {csrf}, "name": {"Y"}, "networks": {"10.2.0.0/16"}, "policy": {"superuser"}},      // bad policy
		{"csrf": {csrf}, "name": {"Z"}, "policy": {"default"}},                                     // empty
		{"csrf": {csrf}, "name": {"<b>x</b>"}, "networks": {"10.3.0.0/16"}, "policy": {"default"}}, // bad name
	} {
		resp, _ = c.PostForm(srv.URL+"/groups/add", bad)
		if body := readBody(resp); !strings.Contains(body, "Not added") {
			t.Fatalf("group %v should be rejected: %s", bad, body)
		}
	}
	groups := policy()["groups"].([]any)
	if len(groups) != 2 || groups[0].(map[string]any)["name"] != "IT" {
		t.Fatalf("groups: %v", groups)
	}
	c.PostForm(srv.URL+"/groups/move", url.Values{"csrf": {csrf}, "name": {"Boss"}, "dir": {"up"}})
	if g := policy()["groups"].([]any); g[0].(map[string]any)["name"] != "Boss" {
		t.Fatalf("move: %v", g)
	}
	c.PostForm(srv.URL+"/groups/remove", url.Values{"csrf": {csrf}, "name": {"IT"}})
	if g := policy()["groups"].([]any); len(g) != 1 {
		t.Fatalf("remove: %v", g)
	}
	// allowed sites end up in the filter policy
	c.PostForm(srv.URL+"/domains/allowed/add", url.Values{"csrf": {csrf}, "domains": {"wrongly-blocked.example"}})
	if fmt.Sprint(def()["allow_domains"]) != "[wrongly-blocked.example]" {
		t.Fatalf("allowed: %v", def())
	}
	// Contract test: the file is copied to the filter's testdata and compiled there.
	if dst := os.Getenv("MDWEB_DUMP_POLICY"); dst != "" {
		b, _ := os.ReadFile(filepath.Join(dir, "filter", "policy.json"))
		os.WriteFile(dst, b, 0o644)
	}
	// filter block log page
	os.WriteFile(filepath.Join(dir, "blocked.log"), []byte(`{"time":"2026-12-12T10:00:00Z","client":"192.168.1.10","url":"https://porn.example/","kind":"category","category":"adult","reason":"This site belongs to the category \"Adult content\".","group":"default","policy":"default"}`+"\n"), 0o644)
	if body := readBody(mustGet(t, c, srv.URL+"/logs/filter?q=porn")); !strings.Contains(body, "porn.example") {
		t.Fatalf("filter log: %s", body)
	}
	if body := readBody(mustGet(t, c, srv.URL+"/")); !strings.Contains(body, "blocked by the web filter") {
		t.Fatalf("dashboard: %s", body)
	}
	// the policy survives a restart
	s2, err := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if p := s2.Snapshot(); len(p.Filter.Policy("default").Categories) != 2 || len(p.Filter.Groups) != 1 {
		t.Fatalf("after restart: %+v", p.Filter)
	}
}

func mustGet(t *testing.T, c *http.Client, u string) *http.Response {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d", u, resp.StatusCode)
	}
	return resp
}

func TestHTTPSPage(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), defaultNoBump)
	if err != nil {
		t.Fatal(err)
	}
	a := newApp(config{adminUser: "admin", adminPass: "long-password-123", logDir: dir, sslBump: true,
		catalogPath: filepath.Join(dir, "c.json"), filterLog: filepath.Join(dir, "b.log"), caPublic: filepath.Join(dir, "ca.crt")}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	resp, _ := c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"long-password-123"}})
	csrf := between(readBody(resp), `name="csrf" value="`, `"`)
	bump := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "squid", "bump_networks.txt"))
		return string(b)
	}
	if !strings.Contains(bump(), "0.0.0.0/0") {
		t.Fatalf("empty list must mean all clients: %s", bump())
	}
	if body := readBody(mustGet(t, c, srv.URL+"/https")); !strings.Contains(body, "All clients") || !strings.Contains(body, "paypal.com") {
		t.Fatalf("https page: %s", body)
	}
	resp, _ = c.PostForm(srv.URL+"/https/networks/add", url.Values{"csrf": {csrf}, "networks": {"192.168.10.0/24 10.0.5.7 192.168.10.0/24"}})
	if body := readBody(resp); !strings.Contains(body, "Saved") {
		t.Fatalf("add: %s", body)
	}
	if b := bump(); strings.Contains(b, "0.0.0.0/0") || !strings.Contains(b, "192.168.10.0/24\n") || !strings.Contains(b, "10.0.5.7/32\n") || strings.Count(b, "192.168.10.0/24") != 1 {
		t.Fatalf("bump file: %q", b)
	}
	resp, _ = c.PostForm(srv.URL+"/https/networks/add", url.Values{"csrf": {csrf}, "networks": {"999.1.1.1/24"}})
	if body := readBody(resp); !strings.Contains(body, "Invalid networks") {
		t.Fatalf("bad network: %s", body)
	}
	c.PostForm(srv.URL+"/https/networks/remove", url.Values{"csrf": {csrf}, "network": {"10.0.5.7/32"}})
	if b := bump(); strings.Contains(b, "10.0.5.7") {
		t.Fatalf("remove: %q", b)
	}
	// HTTPS exceptions are edited on the same page
	resp, _ = c.PostForm(srv.URL+"/domains/nobump/add", url.Values{"csrf": {csrf}, "domains": {"mybank.example"}})
	if body := readBody(resp); resp.Request.URL.Path != "/https" || !strings.Contains(body, "mybank.example") {
		t.Fatalf("nobump add should return to /https: %s", resp.Request.URL)
	}
}

func TestNoStoreHeader(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	a := newApp(config{adminUser: "admin", adminPass: "long-password-123", logDir: dir}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	resp, _ := srv.Client().Get(srv.URL + "/login")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("pages must not be cached: %q", resp.Header.Get("Cache-Control"))
	}
	resp, _ = srv.Client().Get(srv.URL + "/static/style.css")
	if resp.Header.Get("Cache-Control") == "no-store" {
		t.Fatal("static files may be cached")
	}
}

func TestSeedAllowed(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	if err := s.SeedAllowed(defaultAllowed); err != nil {
		t.Fatal(err)
	}
	if p := s.Snapshot(); len(p.Allowed) != len(defaultAllowed) {
		t.Fatalf("seed: %v", p.Allowed)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "filter", "policy.json"))
	if !strings.Contains(string(b), "windowsupdate.com") {
		t.Fatalf("allowed sites must reach the filter policy: %s", b)
	}
	// a list the user emptied stays empty after a restart
	for _, d := range s.Snapshot().Allowed {
		s.Remove("allowed", d)
	}
	s2, _ := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	s2.SeedAllowed(defaultAllowed)
	if p := s2.Snapshot(); len(p.Allowed) != 0 {
		t.Fatalf("an emptied list must not be re-seeded: %v", p.Allowed)
	}
	// an existing install with "allowed": null gets the defaults
	os.WriteFile(filepath.Join(dir, "data", "policy.json"), []byte(`{"blocked":["example.org"],"allowed":null}`), 0o600)
	s3, _ := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	s3.SeedAllowed(defaultAllowed)
	if p := s3.Snapshot(); len(p.Allowed) == 0 || len(p.Blocked) != 1 {
		t.Fatalf("migration: %+v", p)
	}
}

func TestMultipleFilters(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	if err != nil {
		t.Fatal(err)
	}
	store.SeedAllowed([]string{"windowsupdate.com"})
	a := newApp(config{adminUser: "admin", adminPass: "long-password-123", logDir: dir,
		catalogPath: filepath.Join(dir, "c.json"), filterLog: filepath.Join(dir, "b.log"), caPublic: filepath.Join(dir, "ca.crt")}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	resp, _ := c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"long-password-123"}})
	csrf := between(readBody(resp), `name="csrf" value="`, `"`)
	policies := func() map[string]any {
		b, _ := os.ReadFile(filepath.Join(dir, "filter", "policy.json"))
		var m map[string]any
		json.Unmarshal(b, &m)
		return m["policies"].(map[string]any)
	}

	// the list shows Default and Unrestricted
	if body := readBody(mustGet(t, c, srv.URL+"/filter")); !strings.Contains(body, "Default") || !strings.Contains(body, "Unrestricted") {
		t.Fatalf("list: %s", body)
	}
	// create "Accounting" (Romanian letters in the name are fine) from scratch
	resp, _ = c.PostForm(srv.URL+"/filter/create", url.Values{"csrf": {csrf}, "name": {"Contabilitate și HR"}, "description": {"2nd floor"}})
	body := readBody(resp)
	if !strings.Contains(body, "Filter created") || resp.Request.URL.Path != "/filter/contabilitate-si-hr" {
		t.Fatalf("create: %s %s", resp.Request.URL, body)
	}
	// edit it: categories, file types, its own sites
	resp, _ = c.PostForm(srv.URL+"/filter/contabilitate-si-hr/settings", url.Values{"csrf": {csrf}, "name": {"Contabilitate și HR"},
		"category": {"social_networks", "games"}, "extensions": {"exe"}, "allowed": {"facebook.com/business"}, "blocked": {"youtube.com\nhttps://www.netflix.com/x"}})
	if body = readBody(resp); !strings.Contains(body, "Saved") {
		t.Fatalf("save: %s", body)
	}
	p := policies()["contabilitate-si-hr"].(map[string]any)
	if fmt.Sprint(p["block_categories"]) != "[games social_networks]" || fmt.Sprint(p["block_domains"]) != "[www.netflix.com youtube.com]" ||
		fmt.Sprint(p["allow_domains"]) != "[facebook.com windowsupdate.com]" {
		t.Fatalf("rendered: %v", p)
	}
	// duplicate name and reserved name are refused
	for _, n := range []string{"contabilitate și hr", "Unrestricted", "<x>"} {
		resp, _ = c.PostForm(srv.URL+"/filter/create", url.Values{"csrf": {csrf}, "name": {n}})
		if body = readBody(resp); !strings.Contains(body, "Not created") {
			t.Fatalf("name %q should be refused: %s", n, body)
		}
	}
	// copy it
	resp, _ = c.PostForm(srv.URL+"/filter/create", url.Values{"csrf": {csrf}, "name": {"Guests"}, "copy_from": {"contabilitate-si-hr"}})
	readBody(resp)
	if g := policies()["guests"].(map[string]any); fmt.Sprint(g["block_categories"]) != "[games social_networks]" {
		t.Fatalf("copy: %v", g)
	}
	// assign to a group; a filter in use cannot be deleted
	resp, _ = c.PostForm(srv.URL+"/groups/add", url.Values{"csrf": {csrf}, "name": {"Accounting"}, "networks": {"10.0.7.0/24"}, "policy": {"contabilitate-si-hr"}})
	if body = readBody(resp); !strings.Contains(body, "Group added") || !strings.Contains(body, "Contabilitate și HR") {
		t.Fatalf("group: %s", body)
	}
	resp, _ = c.PostForm(srv.URL+"/groups/add", url.Values{"csrf": {csrf}, "name": {"X"}, "networks": {"10.0.8.0/24"}, "policy": {"nope"}})
	if body = readBody(resp); !strings.Contains(body, "unknown filter") {
		t.Fatalf("unknown filter: %s", body)
	}
	resp, _ = c.PostForm(srv.URL+"/filter/contabilitate-si-hr/delete", url.Values{"csrf": {csrf}})
	if body = readBody(resp); !strings.Contains(body, "used by the groups Accounting") {
		t.Fatalf("delete in use: %s", body)
	}
	resp, _ = c.PostForm(srv.URL+"/filter/default/delete", url.Values{"csrf": {csrf}})
	if body = readBody(resp); !strings.Contains(body, "cannot be deleted") {
		t.Fatalf("delete default: %s", body)
	}
	resp, _ = c.PostForm(srv.URL+"/filter/guests/delete", url.Values{"csrf": {csrf}})
	if body = readBody(resp); !strings.Contains(body, "Filter deleted") {
		t.Fatalf("delete: %s", body)
	}
	if _, ok := policies()["guests"]; ok {
		t.Fatal("deleted filter still rendered")
	}
	if _, ok := policies()["unrestricted"]; !ok {
		t.Fatal("unrestricted must always be rendered")
	}
	// unknown filter page
	if resp, _ = c.Get(srv.URL + "/filter/nope"); resp.StatusCode != 404 {
		t.Fatalf("unknown filter page: %d", resp.StatusCode)
	}
	// schedules on a named filter
	c.PostForm(srv.URL+"/filter/contabilitate-si-hr/schedules/add", url.Values{"csrf": {csrf}, "day": {"mon"}, "from": {"09:00"}, "to": {"12:00"}, "schedule_category": {"shopping"}})
	if p := policies()["contabilitate-si-hr"].(map[string]any); len(p["schedules"].([]any)) != 1 {
		t.Fatalf("schedule: %v", p)
	}
	if dst := os.Getenv("MDWEB_DUMP_POLICY_MULTI"); dst != "" {
		b, _ := os.ReadFile(filepath.Join(dir, "filter", "policy.json"))
		os.WriteFile(dst, b, 0o644)
	}
}

func TestMigrateSingleFilter(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "data"), 0o700)
	old := `{"blocked":["example.org"],"filter":{"categories":["malware","social_networks"],"extensions":["exe"],"schedules":[{"days":["mon"],"from":"09:00","to":"10:00","categories":["games"]}],"groups":[{"name":"IT","networks":["10.0.5.0/24"],"policy":"unrestricted"}]}}`
	os.WriteFile(filepath.Join(dir, "data", "policy.json"), []byte(old), 0o600)
	s, err := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	if err != nil {
		t.Fatal(err)
	}
	f := s.Snapshot().Filter
	def := f.Policy("default")
	if def == nil || fmt.Sprint(def.Categories) != "[malware social_networks]" || fmt.Sprint(def.Extensions) != "[exe]" || len(def.Schedules) != 1 {
		t.Fatalf("migration: %+v", f)
	}
	if f.Categories != nil || len(f.Groups) != 1 {
		t.Fatalf("legacy fields must be cleared, groups kept: %+v", f)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "data", "policy.json"))
	if !strings.Contains(string(b), `"policies"`) {
		t.Fatalf("migration must be saved: %s", b)
	}
}

func TestTechnitiumSyncZones(t *testing.T) {
	fake := &fakeTechnitium{blocked: map[string]bool{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	tc := NewTechnitium(srv.URL, "admin", "secret")
	out, err := tc.SyncZones(context.Background(), map[string][2][]string{
		zoneBlocked: {{"bad.com"}, nil},
		zoneAllowed: {{"windowsupdate.com", "eicar.org"}, nil},
	})
	if err != nil || len(out[zoneBlocked]) != 1 || len(out[zoneAllowed]) != 2 || !fake.allowed["eicar.org"] || !fake.blocked["bad.com"] {
		t.Fatalf("sync: %v %v %v %v", out, err, fake.allowed, fake.blocked)
	}
	logins := 0
	for _, c := range fake.calls {
		if c == "/api/user/login" {
			logins++
		}
	}
	if logins != 1 {
		t.Fatalf("one login for both zones, got %d", logins)
	}
	out, err = tc.SyncZones(context.Background(), map[string][2][]string{
		zoneBlocked: {{"bad.com"}, out[zoneBlocked]},
		zoneAllowed: {{"windowsupdate.com"}, out[zoneAllowed]},
	})
	if err != nil || fake.allowed["eicar.org"] || !fake.allowed["windowsupdate.com"] || len(out[zoneAllowed]) != 1 {
		t.Fatalf("removal: %v %v %v", out, err, fake.allowed)
	}
}

func TestDNSSettings(t *testing.T) {
	t.Setenv("MDWEB_LISTEN_IP", "192.168.93.28")
	v := dnsSettings()
	if v.Get("blockingType") != "CustomAddress" || v.Get("customBlockingAddresses") != "192.168.93.28" || v.Get("webServiceEnableTls") != "true" {
		t.Fatalf("settings: %v", v)
	}
	t.Setenv("MDWEB_LISTEN_IP", "0.0.0.0")
	t.Setenv("MDWEB_DNS_CONSOLE_TLS", "false")
	if v := dnsSettings(); len(v) != 0 {
		t.Fatalf("0.0.0.0 cannot be a block address and TLS is off: %v", v)
	}
	fake := &fakeTechnitium{blocked: map[string]bool{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	if err := NewTechnitium(srv.URL, "admin", "secret").Configure(context.Background(), url.Values{"blockingType": {"CustomAddress"}}); err != nil {
		t.Fatal(err)
	}
	if fake.settings.Get("blockingType") != "CustomAddress" {
		t.Fatalf("not sent: %v", fake.settings)
	}
}

func TestCategorySources(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	if err := store.SeedSources(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "catalog.json"), []byte(`{"categories":[{"name":"gambling","label":"Gambling","domains":700000},{"name":"adult","label":"Adult content","domains":5000000}],
		"sources":[{"id":"hagezi-gambling","domains":600000,"updated_at":"2026-12-14T08:00:00Z"},{"id":"hagezi-nsfw","domains":0,"error":"HTTP 503"}]}`), 0o644)
	a := newApp(config{adminUser: "admin", adminPass: "long-password-123", logDir: dir, catalogPath: filepath.Join(dir, "catalog.json"),
		filterLog: filepath.Join(dir, "b.log"), caPublic: filepath.Join(dir, "ca.crt")}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	resp, _ := c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"long-password-123"}})
	csrf := between(readBody(resp), `name="csrf" value="`, `"`)
	sources := func() []map[string]any {
		b, _ := os.ReadFile(filepath.Join(dir, "filter", "sources.json"))
		var m struct{ Sources []map[string]any }
		json.Unmarshal(b, &m)
		return m.Sources
	}
	if got := sources(); len(got) != len(presetSources) || got[0]["enabled"] != true {
		t.Fatalf("presets: %v", got)
	}
	body := readBody(mustGet(t, c, srv.URL+"/sources"))
	if !strings.Contains(body, "HaGeZi Gambling") || !strings.Contains(body, "600000") || !strings.Contains(body, "HTTP 503") || !strings.Contains(body, "(built in)") {
		t.Fatalf("page: %s", body)
	}
	// add a custom list with a new category
	resp, _ = c.PostForm(srv.URL+"/sources/add", url.Values{"csrf": {csrf}, "name": {"My streaming list"}, "url": {"https://lists.example/streaming.txt"}, "new_category": {"Streaming Sites"}})
	if body = readBody(resp); !strings.Contains(body, "Added") {
		t.Fatalf("add: %s", body)
	}
	got := sources()
	last := got[len(got)-1]
	if last["id"] != "custom-my-streaming-list" || last["category"] != "streaming_sites" {
		t.Fatalf("custom: %v", last)
	}
	// invalid input
	for _, v := range []url.Values{
		{"csrf": {csrf}, "name": {"X"}, "url": {"ftp://x.example/a"}, "category": {"adult"}},
		{"csrf": {csrf}, "name": {"Y"}, "url": {"https://lists.example/streaming.txt"}, "category": {"adult"}},
		{"csrf": {csrf}, "name": {"<b>"}, "url": {"https://x.example/b"}, "category": {"adult"}},
	} {
		resp, _ = c.PostForm(srv.URL+"/sources/add", v)
		if body = readBody(resp); !strings.Contains(body, "Not added") {
			t.Fatalf("%v should be refused: %s", v, body)
		}
	}
	// disable a preset; presets cannot be removed, custom lists can
	c.PostForm(srv.URL+"/sources/toggle", url.Values{"csrf": {csrf}, "id": {"hagezi-social"}})
	for _, s := range sources() {
		if s["id"] == "hagezi-social" && s["enabled"] != false {
			t.Fatal("toggle")
		}
	}
	resp, _ = c.PostForm(srv.URL+"/sources/remove", url.Values{"csrf": {csrf}, "id": {"hagezi-tif"}})
	if body = readBody(resp); !strings.Contains(body, "disabled, not removed") {
		t.Fatalf("preset removal: %s", body)
	}
	c.PostForm(srv.URL+"/sources/remove", url.Values{"csrf": {csrf}, "id": {"custom-my-streaming-list"}})
	if len(sources()) != len(presetSources) {
		t.Fatal("custom removal")
	}
	// seeding again does not re-enable or duplicate
	store.SeedSources()
	n := 0
	for _, s := range sources() {
		if s["id"] == "hagezi-social" {
			n++
			if s["enabled"] != false {
				t.Fatal("seeding must keep the user's choice")
			}
		}
	}
	if n != 1 {
		t.Fatal("seeding must not duplicate")
	}
	if dst := os.Getenv("MDWEB_DUMP_SOURCES"); dst != "" {
		b, _ := os.ReadFile(filepath.Join(dir, "filter", "sources.json"))
		os.WriteFile(dst, b, 0o644)
	}
}

func TestContentAnalysisSettings(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewStore(filepath.Join(dir, "data"), filepath.Join(dir, "squid"), nil)
	a := newApp(config{adminUser: "admin", adminPass: "long-password-123", logDir: dir, catalogPath: filepath.Join(dir, "c.json"),
		filterLog: filepath.Join(dir, "b.log"), caPublic: filepath.Join(dir, "ca.crt")}, store)
	srv := httptest.NewTLSServer(a.routes())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	resp, _ := c.PostForm(srv.URL+"/login", url.Values{"user": {"admin"}, "password": {"long-password-123"}})
	csrf := between(readBody(resp), `name="csrf" value="`, `"`)
	if body := readBody(mustGet(t, c, srv.URL+"/filter/default")); !strings.Contains(body, "Content analysis") || !strings.Contains(body, `value="100"`) {
		t.Fatalf("page: %s", body)
	}
	resp, _ = c.PostForm(srv.URL+"/filter/default/settings", url.Values{"csrf": {csrf}, "category": {"malware"},
		"content_category": {"gambling", "adult"}, "content_threshold": {"80"}, "content_phrases": {"40   cazino  online\n# comment\n-50 stiri\n"}})
	if body := readBody(resp); !strings.Contains(body, "Saved") {
		t.Fatalf("save: %s", body)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "filter", "policy.json"))
	var m map[string]map[string]map[string]any
	json.Unmarshal(b, &m)
	d := m["policies"]["default"]
	if fmt.Sprint(d["content_categories"]) != "[adult gambling]" || d["content_threshold"] != float64(80) || fmt.Sprint(d["content_phrases"]) != "[40 cazino online -50 stiri]" {
		t.Fatalf("rendered: %v", d)
	}
	for _, bad := range []url.Values{
		{"csrf": {csrf}, "content_category": {"violence"}},
		{"csrf": {csrf}, "content_threshold": {"5"}},
		{"csrf": {csrf}, "content_phrases": {"cazino online"}},
		{"csrf": {csrf}, "content_phrases": {"0 zero"}},
	} {
		resp, _ = c.PostForm(srv.URL+"/filter/default/settings", bad)
		if body := readBody(resp); !strings.Contains(body, "Invalid values") {
			t.Fatalf("%v should be refused: %s", bad, body)
		}
	}
	resp, _ = c.PostForm(srv.URL+"/filter/default/settings", url.Values{"csrf": {csrf}, "safe_search": {"on"}, "youtube_restrict": {"strict"}, "content_category": {"gambling", "adult"}, "content_threshold": {"80"}, "content_phrases": {"40 cazino online\n-50 stiri"}})
	readBody(resp)
	b, _ = os.ReadFile(filepath.Join(dir, "filter", "policy.json"))
	json.Unmarshal(b, &m)
	if d := m["policies"]["default"]; d["safe_search"] != true || d["youtube_restrict"] != "strict" {
		t.Fatalf("safe search / youtube: %v", d)
	}
	resp, _ = c.PostForm(srv.URL+"/filter/default/settings", url.Values{"csrf": {csrf}, "youtube_restrict": {"kids"}})
	if body := readBody(resp); !strings.Contains(body, "Invalid values") {
		t.Fatalf("bad youtube mode: %s", body)
	}
	if dst := os.Getenv("MDWEB_DUMP_POLICY_CONTENT"); dst != "" {
		os.WriteFile(dst, b, 0o644)
	}
}
