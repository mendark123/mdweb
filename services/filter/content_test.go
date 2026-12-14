package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNormalizeAndExtract(t *testing.T) {
	if got := normalizeText("Jocuri de NOROC, pariuri-sportive! Cazinou ONLINE"); got != " jocuri de noroc pariuri sportive cazinou online " {
		t.Fatalf("normalize: %q", got)
	}
	if got := normalizeText("Pariază acum în cazinoul ăsta, ţânţar"); got != " pariaza acum in cazinoul asta tantar " {
		t.Fatalf("diacritics: %q", got)
	}
	doc := []byte(`<html><head><title>Best Casino</title>
<meta name="description" content="Free spins &amp; welcome bonus">
<script>var casino = "casino casino casino";</script><style>.casino{}</style>
<!-- casino casino --></head>
<body><h1>Online <b>casino</b></h1><img src="x.png" alt="roulette table"><SCRIPT type="x">casino</SCRIPT><p>Play now</p></body></html>`)
	text := normalizeText(extractText(doc))
	for _, w := range []string{" best casino ", " free spins welcome bonus ", " online casino ", " roulette table ", " play now "} {
		if !strings.Contains(text, w) {
			t.Errorf("missing %q in %q", w, text)
		}
	}
	if strings.Count(text, "casino") != 2 {
		t.Errorf("scripts, styles and comments must be skipped: %q", text)
	}
}

func TestContentScore(t *testing.T) {
	rules, err := compileContent([]string{"gambling"}, []string{"50 super secret word", "# comment", ""}, 100)
	if err != nil {
		t.Fatal(err)
	}
	casino := "Cel mai bun cazino online din Romania. Pariuri sportive, rotiri gratuite si bonus fara depunere. Pariaza acum!"
	s, block := rules.Score(normalizeText(casino))
	if !block || s.Category != "gambling" || s.Score < 100 || len(s.Top) == 0 {
		t.Fatalf("casino page: %+v %v", s, block)
	}
	news := "Stiri: guvernul a discutat despre jocuri de noroc si despre dependenta de jocuri de noroc."
	if s, block := rules.Score(normalizeText(news)); block {
		t.Fatalf("news about gambling addiction must pass: %+v", s)
	}
	if s, block := rules.Score(normalizeText("hello super secret word super secret word")); !block || s.Category != "custom" {
		t.Fatalf("custom phrase: %+v %v", s, block)
	}
	// one phrase repeated many times counts at most maxPhraseHits times
	spam := strings.Repeat("odds ", 1000)
	if s, _ := rules.Score(normalizeText(spam)); s.Score != 15*maxPhraseHits {
		t.Fatalf("repeat cap: %+v", s)
	}
	// whole words only
	if s, _ := rules.Score(normalizeText("casinoroyale")); s.Score != 0 {
		t.Fatalf("partial word matched: %+v", s)
	}
	if _, err := compileContent([]string{"nope"}, nil, 0); err == nil {
		t.Fatal("unknown category must fail")
	}
	if _, err := compileContent(nil, []string{"abc casino"}, 0); err == nil {
		t.Fatal("custom line without weight must fail")
	}
	for _, c := range []string{"adult", "gambling", "drugs"} {
		ps, err := builtinPhrases(c)
		if err != nil || len(ps) < 20 {
			t.Fatalf("%s: %d phrases, %v", c, len(ps), err)
		}
	}
}

func TestDecodeBody(t *testing.T) {
	var gz, zl bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("hello gzip"))
	w.Close()
	z := zlib.NewWriter(&zl)
	z.Write([]byte("hello deflate"))
	z.Close()
	if b, ok := decodeBody(gz.Bytes(), "gzip", 1<<20); !ok || string(b) != "hello gzip" {
		t.Fatalf("gzip: %q %v", b, ok)
	}
	if b, ok := decodeBody(zl.Bytes(), "deflate", 1<<20); !ok || string(b) != "hello deflate" {
		t.Fatalf("deflate: %q %v", b, ok)
	}
	if b, ok := decodeBody([]byte("plain"), "", 1<<20); !ok || string(b) != "plain" {
		t.Fatal("identity")
	}
	if _, ok := decodeBody([]byte("x"), "zstd", 1<<20); ok {
		t.Fatal("zstd is not supported")
	}
	if brotliReader == nil {
		if _, ok := decodeBody([]byte("x"), "br", 1<<20); ok {
			t.Fatal("br without the brotli build tag")
		}
	}
	// a truncated gzip stream still gives the text read so far
	if b, ok := decodeBody(gz.Bytes()[:len(gz.Bytes())-6], "gzip", 1<<20); !ok || !strings.HasPrefix("hello gzip", string(b)) {
		t.Fatalf("truncated: %q %v", b, ok)
	}
}

func TestRewriteAcceptEncoding(t *testing.T) {
	raw := []byte("GET http://x.example/ HTTP/1.1\r\nHost: x.example\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nUser-Agent: t\r\n\r\n")
	out, changed := rewriteAcceptEncoding(raw, false)
	if !changed || !strings.Contains(string(out), "Accept-Encoding: gzip, deflate\r\n") || !strings.HasSuffix(string(out), "User-Agent: t\r\n\r\n") {
		t.Fatalf("rewrite: %q", out)
	}
	if out, changed := rewriteAcceptEncoding(raw, true); !changed || !strings.Contains(string(out), "gzip, deflate, br\r\n") {
		t.Fatalf("with brotli: %q", out)
	}
	plain := []byte("GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n")
	if _, changed := rewriteAcceptEncoding(plain, false); changed {
		t.Fatal("nothing to change")
	}
	only := []byte("GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\n\r\n")
	if out, _ := rewriteAcceptEncoding(only, false); !strings.Contains(string(out), "Accept-Encoding: gzip, deflate\r\n") {
		t.Fatalf("only br: %q", out)
	}
}

// respmodMsg builds a RESPMOD request with Preview: 0 (body sent after 100 Continue).
func respmodMsg(reqH, resH string, allow204 bool) string {
	h := "RESPMOD icap://127.0.0.1:1344/respmod ICAP/1.0\r\nHost: x\r\nX-Client-IP: 192.168.1.10\r\nPreview: 0\r\n"
	if allow204 {
		h += "Allow: 204\r\n"
	}
	return fmt.Sprintf("%sEncapsulated: req-hdr=0, res-hdr=%d, res-body=%d\r\n\r\n%s%s0\r\n\r\n", h, len(reqH), len(reqH)+len(resH), reqH, resH)
}

func gzipBytes(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestICAPContentAnalysis(t *testing.T) {
	s := startServer(t, &PolicyFile{
		Groups: []Group{{Name: "IT", Networks: []string{"10.0.5.0/24"}, Policy: "unrestricted"}},
		Policies: map[string]*PolicySpec{
			"default":      {ContentCategories: []string{"gambling"}, AllowDomains: []string{"trusted.example"}},
			"unrestricted": {Unrestricted: true},
		},
	}, nil)
	c, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)

	casinoHTML := "<html><title>Cazino online</title><body>Pariuri sportive, rotiri gratuite, bonus fara depunere, jackpot, ruleta, blackjack. Pariaza acum!</body></html>"
	cleanHTML := "<html><title>Stiri</title><body>Vremea de maine: soare.</body></html>"

	send := func(host string, html []byte, encoding string, allow204 bool) icapResp {
		reqH := "GET http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
		resH := "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
		if encoding != "" {
			resH += "Content-Encoding: " + encoding + "\r\n"
		}
		resH += fmt.Sprintf("Content-Length: %d\r\n\r\n", len(html))
		r := roundTripContinue(t, br, c, respmodMsg(reqH, resH, allow204), html)
		return r
	}
	// gambling page, gzip: blocked after reading the body
	if r := send("bets.example", gzipBytes(casinoHTML), "gzip", true); r.status != 200 || !strings.Contains(r.body, "gambling") || !strings.Contains(r.body, "content score") {
		t.Fatalf("gambling page: %+v", r)
	}
	// clean page: 204
	if r := send("news.example", []byte(cleanHTML), "", true); r.status != 204 {
		t.Fatalf("clean page: %+v", r)
	}
	// clean page, no Allow: 204: the body comes back unchanged
	if r := send("news.example", []byte(cleanHTML), "", false); r.status != 200 || !strings.HasSuffix(r.body, cleanHTML) ||
		!strings.HasPrefix(r.header["encapsulated"], "res-hdr=0, res-body=") || strings.HasPrefix(r.body, "GET ") {
		t.Fatalf("echo must contain only the response: %+v", r)
	}
	// allowed site: no inspection at all (204 right after the headers)
	if r := roundTrip(t, br, c, respmodMsg("GET http://trusted.example/ HTTP/1.1\r\nHost: trusted.example\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", true)); r.status != 204 {
		t.Fatalf("allowed: %+v", r)
	}
	// images are not inspected
	if r := roundTrip(t, br, c, respmodMsg("GET http://bets.example/a.png HTTP/1.1\r\nHost: bets.example\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n", true)); r.status != 204 {
		t.Fatalf("image: %+v", r)
	}
	// REQMOD: Accept-Encoding is rewritten for clients with content analysis
	r := roundTrip(t, br, c, reqmod("GET http://bets.example/ HTTP/1.1\r\nHost: bets.example\r\nAccept-Encoding: gzip, br, zstd\r\n\r\n", "Allow: 204\r\n", "", false))
	if r.status != 200 || !strings.Contains(r.body, "Accept-Encoding: gzip\r\n") {
		t.Fatalf("accept-encoding: %+v", r)
	}
	// ... but not for unrestricted clients
	c2, _ := net.Dial("tcp", s.addr)
	defer c2.Close()
	br2 := bufio.NewReader(c2)
	msg := strings.Replace(reqmod("GET http://bets.example/ HTTP/1.1\r\nHost: bets.example\r\nAccept-Encoding: gzip, br\r\n\r\n", "Allow: 204\r\n", "", false),
		"X-Client-IP: 192.168.1.10", "X-Client-IP: 10.0.5.9", 1)
	if r := roundTrip(t, br2, c2, msg); r.status != 204 {
		t.Fatalf("unrestricted: %+v", r)
	}
}

// roundTripContinue sends a RESPMOD with Preview: 0, expects "100 Continue"
// (or a final answer) and then sends the body.
func roundTripContinue(t *testing.T, br *bufio.Reader, c net.Conn, msg string, body []byte) icapResp {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	line, err := br.Peek(12)
	if err != nil && len(line) == 0 {
		t.Fatal(err)
	}
	if bytes.HasPrefix(line, []byte("ICAP/1.0 100")) {
		br.ReadString('\n')
		br.ReadString('\n') // empty line
		var b bytes.Buffer
		if len(body) > 0 {
			fmt.Fprintf(&b, "%x\r\n", len(body))
			b.Write(body)
			b.WriteString("\r\n")
		}
		b.WriteString("0\r\n\r\n")
		c.Write(b.Bytes())
	}
	return roundTrip(t, br, c, "")
}

// TestAdminContentContract compiles content analysis settings written by mdweb-admin
// (regenerate with: cd services/admin && MDWEB_DUMP_POLICY_CONTENT=$PWD/../filter/testdata/admin-policy-content.json go test -run TestContentAnalysisSettings).
func TestAdminContentContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/admin-policy-content.json")
	if err != nil {
		t.Fatal(err)
	}
	var pf PolicyFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		t.Fatal(err)
	}
	p, err := Compile(&pf, raw, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if out, changed := rewriteRequest([]byte("GET /search?q=x HTTP/1.1\r\nHost: www.google.com\r\n\r\n"), "www.google.com", p.def, false, false); !changed || !strings.Contains(string(out), "safe=active") {
		t.Fatalf("admin SafeSearch setting not applied: %q", out)
	}
	if p.def.youtube != "Strict" {
		t.Fatalf("youtube: %q", p.def.youtube)
	}
	d, s := p.CheckContent(Request{Host: "x.example", Time: time.Now()}, "cazino online cazino online jackpot")
	if !d.Block || s.Score < 80 {
		t.Fatalf("threshold 80 with custom phrases: %+v %+v", d, s)
	}
}
