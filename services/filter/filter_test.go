package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- helpers -------------------------------------------------------------------

func writeArchive(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	p := filepath.Join(dir, "blacklists.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	f.Close()
	return p
}

func testPolicy(t *testing.T, pf *PolicyFile) *Policy {
	t.Helper()
	raw, _ := json.Marshal(pf)
	p, err := Compile(pf, raw, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// --- categories ------------------------------------------------------------------

func TestDomainSet(t *testing.T) {
	ds := newDomainSet([]string{"b.com", "a.com", "x.y.org", "a.com"})
	if ds.Len() != 3 {
		t.Fatalf("len = %d", ds.Len())
	}
	for _, h := range []string{"a.com", "www.a.com", "deep.x.y.org"} {
		if !ds.HasDomainOrParent(h) {
			t.Errorf("%s should match", h)
		}
	}
	for _, h := range []string{"y.org", "aa.com", "com", "c.com"} {
		if ds.HasDomainOrParent(h) {
			t.Errorf("%s should not match", h)
		}
	}
	if newDomainSet(nil).HasDomainOrParent("a.com") {
		t.Error("empty set")
	}
}

func TestLoadCategories(t *testing.T) {
	dir := t.TempDir()
	arch := writeArchive(t, dir, map[string]string{
		"blacklists/adult/domains":           "porn.example\n# comment\n\nXXX.Example\n",
		"blacklists/adult/urls":              "porn.example/x\n",
		"blacklists/social_networks/domains": "facebook.com\ntiktok.com\n",
		"blacklists/malware/domains":         "evil.example\n",
		"blacklists/README":                  "readme",
	})
	cats, catalog, err := LoadCategories(arch, nil, "", map[string]bool{"adult": true, "malware": true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := cats.Loaded(); got["adult"] != 2 || got["malware"] != 1 || got["social_networks"] != 0 {
		t.Fatalf("loaded = %v", got)
	}
	if c, ok := cats.Lookup("www.xxx.example", []string{"malware", "adult"}); !ok || c != "adult" {
		t.Fatalf("lookup = %q %v", c, ok)
	}
	if _, ok := cats.Lookup("facebook.com", []string{"social_networks"}); ok {
		t.Fatal("social_networks was not requested, it must not be loaded")
	}
	if len(catalog.Categories) != 3 {
		t.Fatalf("catalog = %+v", catalog.Categories)
	}
	for _, c := range catalog.Categories {
		if c.Name == "social_networks" && (c.Domains != 2 || c.Label != "Social networks") {
			t.Fatalf("catalog entry = %+v", c)
		}
	}
}

// --- policy ------------------------------------------------------------------------

func TestPolicyDecisions(t *testing.T) {
	dir := t.TempDir()
	arch := writeArchive(t, dir, map[string]string{
		"blacklists/adult/domains":           "porn.example\n",
		"blacklists/social_networks/domains": "facebook.com\n",
		"blacklists/games/domains":           "games.example\n",
	})
	cats, _, err := LoadCategories(arch, nil, "", map[string]bool{"adult": true, "social_networks": true, "games": true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := testPolicy(t, &PolicyFile{
		Groups: []Group{
			{Name: "IT", Networks: []string{"10.0.5.0/24"}, Policy: "unrestricted"},
			{Name: "Managers", Users: []string{"COMPANY\\Boss"}, Policy: "relaxed"},
		},
		Policies: map[string]*PolicySpec{
			"default": {
				BlockCategories: []string{"adult"},
				BlockExtensions: []string{".EXE", "msi"},
				BlockMIME:       []string{"application/x-msdownload", "video/"},
				AllowDomains:    []string{"good.porn.example"},
				BlockDomains:    []string{"*.bad.example"},
				Schedules: []Schedule{
					{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00", BlockCategories: []string{"social_networks"}},
					{Days: []string{"Saturday"}, From: "22:00", To: "06:00", BlockCategories: []string{"games"}},
				},
			},
			"relaxed":      {BlockCategories: []string{"adult"}},
			"unrestricted": {Unrestricted: true},
		},
	})
	monday10 := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) // Monday
	monday18 := time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
	sat23 := time.Date(2026, 12, 12, 23, 0, 0, 0, time.UTC) // Saturday
	sun3 := time.Date(2026, 12, 13, 3, 0, 0, 0, time.UTC)   // Sunday early, window from Saturday
	sun23 := time.Date(2026, 12, 13, 23, 0, 0, 0, time.UTC) // Sunday late: no window
	user := net.ParseIP("192.168.1.10")

	cases := []struct {
		name  string
		req   Request
		block bool
		kind  string
	}{
		{"adult blocked", Request{Method: "GET", Host: "www.porn.example", ClientIP: user, Time: monday18}, true, "category"},
		{"allow list wins", Request{Method: "GET", Host: "good.porn.example", ClientIP: user, Time: monday18}, false, ""},
		{"custom block", Request{Method: "GET", Host: "x.bad.example:8080", ClientIP: user, Time: monday18}, true, "domain"},
		{"social in hours", Request{Method: "CONNECT", Host: "facebook.com:443", ClientIP: user, Time: monday10}, true, "category"},
		{"social after hours", Request{Method: "CONNECT", Host: "facebook.com:443", ClientIP: user, Time: monday18}, false, ""},
		{"overnight window sat", Request{Method: "GET", Host: "games.example", ClientIP: user, Time: sat23}, true, "category"},
		{"overnight window sun morning", Request{Method: "GET", Host: "games.example", ClientIP: user, Time: sun3}, true, "category"},
		{"overnight window off", Request{Method: "GET", Host: "games.example", ClientIP: user, Time: sun23}, false, ""},
		{"exe by URL", Request{Method: "GET", Host: "dl.example", URL: mustURL("http://dl.example/setup.EXE?x=1"), ClientIP: user, Time: monday18}, true, "file-type"},
		{"IT unrestricted", Request{Method: "GET", Host: "porn.example", ClientIP: net.ParseIP("10.0.5.7"), Time: monday18}, false, ""},
		{"manager by user", Request{Method: "CONNECT", Host: "facebook.com:443", ClientIP: user, User: "boss@COMPANY.LOCAL", Time: monday10}, false, ""},
		{"manager still no adult", Request{Method: "GET", Host: "porn.example", ClientIP: user, User: "boss", Time: monday10}, true, "category"},
		{"clean site", Request{Method: "GET", Host: "example.com", URL: mustURL("http://example.com/index.html"), ClientIP: user, Time: monday10}, false, ""},
	}
	for _, c := range cases {
		d := p.CheckRequest(c.req, cats)
		if d.Block != c.block || d.Kind != c.kind {
			t.Errorf("%s: got block=%v kind=%q (%s), want block=%v kind=%q", c.name, d.Block, d.Kind, d.Reason, c.block, c.kind)
		}
	}

	resp := []struct {
		name, ct, disp, u string
		block             bool
	}{
		{"exe mime", "application/x-msdownload", "", "http://x.example/download", true},
		{"video prefix", "video/mp4; codecs=avc1", "", "http://x.example/v", true},
		{"filename", "application/octet-stream", `attachment; filename="tool.msi"`, "http://x.example/get?id=1", true},
		{"filename*", "application/octet-stream", `attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.exe`, "http://x.example/get", true},
		{"html ok", "text/html; charset=utf-8", "", "http://x.example/", false},
		{"pdf ok", "application/pdf", `inline; filename="doc.pdf"`, "http://x.example/doc", false},
	}
	for _, c := range resp {
		d := p.CheckResponse(Request{Method: "GET", Host: "x.example", URL: mustURL(c.u), ClientIP: user, Time: monday10}, c.ct, c.disp)
		if d.Block != c.block {
			t.Errorf("%s: block=%v (%s), want %v", c.name, d.Block, d.Reason, c.block)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	bad := []*PolicyFile{
		{Policies: map[string]*PolicySpec{}},
		{Policies: map[string]*PolicySpec{"default": {}}, Groups: []Group{{Name: "x", Policy: "missing"}}},
		{Policies: map[string]*PolicySpec{"default": {}}, Groups: []Group{{Name: "x", Networks: []string{"300.1.1.1/8"}, Policy: "default"}}},
		{Policies: map[string]*PolicySpec{"default": {Schedules: []Schedule{{Days: []string{"funday"}, From: "09:00", To: "10:00"}}}}},
		{Policies: map[string]*PolicySpec{"default": {Schedules: []Schedule{{Days: []string{"mon"}, From: "9", To: "10:00"}}}}},
	}
	for i, pf := range bad {
		if _, err := Compile(pf, nil, time.UTC); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
}

// --- ICAP protocol ---------------------------------------------------------------------

type testServer struct {
	addr string
	f    *filter
}

func startServer(t *testing.T, pf *PolicyFile, files map[string]string) *testServer {
	t.Helper()
	dir := t.TempDir()
	f := &filter{cfg: config{listsDir: dir, timezone: time.UTC}}
	if files != nil {
		writeArchive(t, dir, files)
	}
	raw, _ := json.Marshal(pf)
	if _, err := f.reload(pf, raw, true, nil); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&Server{Handler: f, MaxConnections: 10}).Serve(ln)
	return &testServer{addr: ln.Addr().String(), f: f}
}

type icapResp struct {
	status int
	header map[string]string
	body   string // everything after the ICAP headers, raw
}

// roundTrip sends raw bytes and reads one ICAP response.
func roundTrip(t *testing.T, br *bufio.Reader, c net.Conn, msg string) icapResp {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var r icapResp
	fmt.Sscanf(line, "ICAP/1.0 %d", &r.status)
	r.header = map[string]string{}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		k, v, _ := strings.Cut(l, ":")
		r.header[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	enc := r.header["encapsulated"]
	if enc == "" || strings.HasPrefix(enc, "null-body") {
		return r
	}
	// read encapsulated headers + chunked body until the final 0 chunk
	var b strings.Builder
	secs, _ := parseEncapsulated(enc)
	hdrLen := secs[len(secs)-1].Offset
	buf := make([]byte, hdrLen)
	io.ReadFull(br, buf)
	b.Write(buf)
	if secs[len(secs)-1].Name != "null-body" {
		for {
			size, _, err := readChunkHeader(br)
			if err != nil {
				t.Fatal(err)
			}
			if size == 0 {
				br.ReadString('\n')
				break
			}
			chunk := make([]byte, size)
			io.ReadFull(br, chunk)
			b.Write(chunk)
			br.ReadString('\n')
		}
	}
	r.body = b.String()
	return r
}

func reqmod(httpReq string, extra string, body string, preview bool) string {
	var enc string
	var tail string
	switch {
	case body == "" && preview:
		enc = fmt.Sprintf("req-hdr=0, req-body=%d", len(httpReq))
		tail = "0; ieof\r\n\r\n"
	case body == "":
		enc = fmt.Sprintf("req-hdr=0, null-body=%d", len(httpReq))
	default:
		enc = fmt.Sprintf("req-hdr=0, req-body=%d", len(httpReq))
		tail = fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)
		if preview {
			tail = "0\r\n\r\n" // Preview: 0 -> empty preview, rest only after 100 Continue
		}
	}
	h := "REQMOD icap://127.0.0.1:1344/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\nX-Client-IP: 192.168.1.10\r\n" + extra
	if preview {
		h += "Preview: 0\r\n"
	}
	return h + "Encapsulated: " + enc + "\r\n\r\n" + httpReq + tail
}

func TestICAP(t *testing.T) {
	s := startServer(t, &PolicyFile{Policies: map[string]*PolicySpec{
		"default": {BlockCategories: []string{"adult"}, BlockExtensions: []string{"exe"}, BlockMIME: []string{"application/x-msdownload"}},
	}}, map[string]string{"blacklists/adult/domains": "porn.example\n"})

	c, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)

	// OPTIONS
	r := roundTrip(t, br, c, "OPTIONS icap://127.0.0.1:1344/reqmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
	if r.status != 200 || r.header["methods"] != "REQMOD" || r.header["preview"] != "0" || !strings.HasPrefix(r.header["istag"], `"mdweb-`) {
		t.Fatalf("OPTIONS reqmod: %+v", r)
	}
	r = roundTrip(t, br, c, "OPTIONS icap://127.0.0.1:1344/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
	if r.status != 200 || r.header["methods"] != "RESPMOD" {
		t.Fatalf("OPTIONS respmod: %+v", r)
	}
	r = roundTrip(t, br, c, "OPTIONS icap://127.0.0.1:1344/nothing ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
	if r.status != 404 {
		t.Fatalf("OPTIONS unknown: %+v", r)
	}

	// REQMOD allowed, with preview -> 204 (same connection: keep-alive)
	get := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
	r = roundTrip(t, br, c, reqmod(get, "Allow: 204\r\n", "", false))
	if r.status != 204 {
		t.Fatalf("allowed GET: %+v", r)
	}
	// REQMOD blocked by category -> 200 with an HTTP 403 page
	r = roundTrip(t, br, c, reqmod("GET http://www.porn.example/x HTTP/1.1\r\nHost: www.porn.example\r\n\r\n", "Allow: 204\r\n", "", true))
	if r.status != 200 || !strings.Contains(r.body, "HTTP/1.1 403 Forbidden") || !strings.Contains(r.body, "Adult content") || !strings.Contains(r.body, "X-Mdweb-Block: category") {
		t.Fatalf("blocked GET: %+v", r)
	}
	// CONNECT blocked (HTTPS without bump)
	r = roundTrip(t, br, c, reqmod("CONNECT porn.example:443 HTTP/1.1\r\nHost: porn.example:443\r\n\r\n", "Allow: 204\r\n", "", false))
	if r.status != 200 || !strings.Contains(r.body, "403") {
		t.Fatalf("blocked CONNECT: %+v", r)
	}
	// POST with body, preview 0, allowed -> 204 without needing the body
	post := "POST http://example.com/form HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\n"
	r = roundTrip(t, br, c, reqmod(post, "Allow: 204\r\n", "hello=world", true))
	if r.status != 204 {
		t.Fatalf("POST preview: %+v", r)
	}
	// No preview, no Allow: 204 -> the message must be echoed unchanged
	r = roundTrip(t, br, c, reqmod(post, "", "hello=world", false))
	if r.status != 200 || !strings.Contains(r.body, "POST http://example.com/form") || !strings.HasSuffix(r.body, "hello=world") {
		t.Fatalf("echo: %+v", r)
	}
	// No preview, body, Allow 204 -> body discarded, 204
	r = roundTrip(t, br, c, reqmod(post, "Allow: 204\r\n", "hello=world", false))
	if r.status != 204 {
		t.Fatalf("no-preview 204: %+v", r)
	}

	// RESPMOD: an .exe download is blocked by content type
	reqH := "GET http://dl.example/file HTTP/1.1\r\nHost: dl.example\r\n\r\n"
	resH := "HTTP/1.1 200 OK\r\nContent-Type: application/x-msdownload\r\nContent-Length: 4\r\n\r\n"
	msg := fmt.Sprintf("RESPMOD icap://127.0.0.1:1344/respmod ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nPreview: 0\r\nEncapsulated: req-hdr=0, res-hdr=%d, res-body=%d\r\n\r\n%s%s0\r\n\r\n",
		len(reqH), len(reqH)+len(resH), reqH, resH)
	r = roundTrip(t, br, c, msg)
	if r.status != 200 || !strings.Contains(r.body, "403") || !strings.Contains(r.body, "application/x-msdownload") {
		t.Fatalf("RESPMOD block: %+v", r)
	}
	// RESPMOD: HTML passes
	resH = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\n"
	msg = fmt.Sprintf("RESPMOD icap://127.0.0.1:1344/respmod ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nPreview: 0\r\nEncapsulated: req-hdr=0, res-hdr=%d, res-body=%d\r\n\r\n%s%s0\r\n\r\n",
		len(reqH), len(reqH)+len(resH), reqH, resH)
	if r = roundTrip(t, br, c, msg); r.status != 204 {
		t.Fatalf("RESPMOD allow: %+v", r)
	}
	// Still alive after all requests on one connection
	if r = roundTrip(t, br, c, reqmod(get, "Allow: 204\r\n", "", false)); r.status != 204 {
		t.Fatalf("keep-alive: %+v", r)
	}

	// Garbage -> 400 and the connection is closed
	c2, _ := net.Dial("tcp", s.addr)
	defer c2.Close()
	br2 := bufio.NewReader(c2)
	if r = roundTrip(t, br2, c2, "HELLO\r\n\r\n"); r.status != 400 {
		t.Fatalf("garbage: %+v", r)
	}
}

func TestPolicyReloadChangesISTag(t *testing.T) {
	s := startServer(t, &PolicyFile{Policies: map[string]*PolicySpec{"default": {}}}, nil)
	tag1 := s.f.ISTag()
	pf := &PolicyFile{Policies: map[string]*PolicySpec{"default": {BlockDomains: []string{"x.example"}}}}
	raw, _ := json.Marshal(pf)
	if _, err := s.f.reload(pf, raw, false, nil); err != nil {
		t.Fatal(err)
	}
	if s.f.ISTag() == tag1 {
		t.Fatal("ISTag must change when the policy changes")
	}
	c, _ := net.Dial("tcp", s.addr)
	defer c.Close()
	r := roundTrip(t, bufio.NewReader(c), c, reqmod("GET http://x.example/ HTTP/1.1\r\nHost: x.example\r\n\r\n", "Allow: 204\r\n", "", false))
	if r.status != 200 || !bytes.Contains([]byte(r.body), []byte("block list")) {
		t.Fatalf("new policy not applied: %+v", r)
	}
}

func TestWatchLoadsPolicyFile(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.json")
	f := &filter{cfg: config{listsDir: dir, policyPath: pol, timezone: time.UTC, reloadEvery: 20 * time.Millisecond}}
	ctx, cancel := contextWithCancel()
	defer cancel()
	go f.watch(ctx)
	waitFor(t, func() bool { return f.state.Load() != nil })
	def := f.ISTag()
	os.WriteFile(pol, []byte(`{"policies":{"default":{"block_domains":["a.example"]}}}`), 0o644)
	waitFor(t, func() bool { return f.ISTag() != def })
	// an invalid file keeps the previous policy
	good := f.ISTag()
	os.WriteFile(pol, []byte(`{"policies":{}}`), 0o644)
	time.Sleep(100 * time.Millisecond)
	if f.ISTag() != good {
		t.Fatal("an invalid policy must not replace the current one")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout")
}

func contextWithCancel() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

// TestAdminPolicyContract compiles a policy file generated by mdweb-admin
// (regenerate with: cd services/admin && MDWEB_DUMP_POLICY_MULTI=$PWD/../filter/testdata/admin-policy.json go test -run TestMultipleFilters).
func TestAdminPolicyContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/admin-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var pf PolicyFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		t.Fatal(err)
	}
	p, err := Compile(&pf, raw, time.UTC)
	if err != nil {
		t.Fatalf("the admin-generated policy does not compile: %v", err)
	}
	if w := pf.WantedCategories(); !w["social_networks"] || !w["games"] || !w["shopping"] || !w["malware"] {
		t.Fatalf("wanted = %v", w)
	}
	acct := net.ParseIP("10.0.7.20")
	other := net.ParseIP("192.168.1.5")
	now := time.Now()
	cases := []struct {
		ip    net.IP
		host  string
		u     string
		block bool
		group string
	}{
		{acct, "www.youtube.com", "", true, "Accounting"}, // blocked only for this filter
		{other, "www.youtube.com", "", false, "default"},  // not for others
		{acct, "facebook.com", "", false, "Accounting"},   // allowed for this filter (overrides the category)
		{acct, "dl.example", "http://dl.example/setup.exe", true, "Accounting"},
		{acct, "download.windowsupdate.com", "http://download.windowsupdate.com/x.exe", false, "Accounting"}, // global allowed
	}
	for _, c := range cases {
		r := Request{Method: "GET", Host: c.host, ClientIP: c.ip, Time: now}
		if c.u != "" {
			r.URL = mustURL(c.u)
		}
		d := p.CheckRequest(r, nil)
		if d.Block != c.block || d.Group != c.group {
			t.Errorf("%s from %s: block=%v group=%s (%s), want block=%v group=%s", c.host, c.ip, d.Block, d.Group, d.Reason, c.block, c.group)
		}
	}
}

func TestLoadNestedArchive(t *testing.T) {
	dir := t.TempDir()
	// inner archive: blacklists/adult/domains
	var inner bytes.Buffer
	gz := gzip.NewWriter(&inner)
	tw := tar.NewWriter(gz)
	body := "nested.example\n"
	tw.WriteHeader(&tar.Header{Name: "adult/domains", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write([]byte(body))
	tw.Close()
	gz.Close()
	writeArchive(t, dir, map[string]string{
		"blacklists/adult.tar.gz":  inner.String(),
		"blacklists/doh/domains":   "dns.example\n",
		"blacklists/adult/domains": "outer.example\n", // same category in both places: merged
	})
	cats, catalog, err := LoadCategories(filepath.Join(dir, "blacklists.tar.gz"), nil, "", map[string]bool{"adult": true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"nested.example", "outer.example"} {
		if _, ok := cats.Lookup(h, []string{"adult"}); !ok {
			t.Errorf("%s not found", h)
		}
	}
	found := false
	for _, c := range catalog.Categories {
		if c.Name == "doh" && c.Label == "DNS over HTTPS" {
			found = true
		}
		if c.Name == "adult" && c.Domains != 2 {
			t.Errorf("adult count = %d", c.Domains)
		}
	}
	if !found {
		t.Errorf("catalog = %+v", catalog.Categories)
	}
}

func TestCheckAPI(t *testing.T) {
	s := startServer(t, &PolicyFile{
		Groups:   []Group{{Name: "IT", Networks: []string{"10.0.5.0/24"}, Policy: "unrestricted"}},
		Policies: map[string]*PolicySpec{"default": {BlockCategories: []string{"social_networks"}}, "unrestricted": {Unrestricted: true}},
	}, map[string]string{"blacklists/social_networks/domains": "facebook.com\n"})
	api := httptest.NewServer(s.f.checkAPI())
	defer api.Close()
	get := func(q string) map[string]any {
		resp, err := http.Get(api.URL + "/v1/check?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return m
	}
	if m := get("host=www.facebook.com&client=192.168.1.10&user=-"); m["block"] != true || m["category"] != "social_networks" {
		t.Fatalf("expected block: %v", m)
	}
	if m := get("host=www.facebook.com&client=10.0.5.9"); m["block"] != false {
		t.Fatalf("IT group is unrestricted: %v", m)
	}
	if m := get("host=-&client=192.168.1.10"); m["block"] != false {
		t.Fatalf("no SNI must be allowed: %v", m)
	}
	if m := get("host=example.com&client=192.168.1.10"); m["block"] != false {
		t.Fatalf("clean site: %v", m)
	}
}

func TestRESPMODEchoWithoutRequestHeaders(t *testing.T) {
	s := startServer(t, &PolicyFile{Policies: map[string]*PolicySpec{"default": {}}}, nil)
	c, _ := net.Dial("tcp", s.addr)
	defer c.Close()
	reqH := "GET http://x.example/ HTTP/1.1\r\nHost: x.example\r\n\r\n"
	resH := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\n"
	// no preview, no Allow: 204 -> echo
	msg := fmt.Sprintf("RESPMOD icap://x/respmod ICAP/1.0\r\nHost: x\r\nEncapsulated: req-hdr=0, res-hdr=%d, res-body=%d\r\n\r\n%s%s5\r\nhello\r\n0\r\n\r\n",
		len(reqH), len(reqH)+len(resH), reqH, resH)
	r := roundTrip(t, bufio.NewReader(c), c, msg)
	if r.status != 200 || r.header["encapsulated"] != fmt.Sprintf("res-hdr=0, res-body=%d", len(resH)) || r.body != resH+"hello" {
		t.Fatalf("echo: %+v", r)
	}
}
