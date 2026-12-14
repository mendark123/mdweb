package main

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestRewriteRequest(t *testing.T) {
	cp := &compiledPolicy{safeSearch: true, youtube: "Strict"}
	cases := []struct {
		host, req, want string
		changed         bool
	}{
		{"www.google.com", "GET https://www.google.com/search?q=test HTTP/1.1", "GET https://www.google.com/search?q=test&safe=active HTTP/1.1", true},
		{"www.google.ro", "GET /search?q=x&safe=off HTTP/1.1", "GET /search?q=x&safe=active HTTP/1.1", true},
		{"www.google.com", "GET /search?q=x&safe=active HTTP/1.1", "", false},
		{"www.google.com", "GET /maps HTTP/1.1", "", false},
		{"www.bing.com", "GET https://www.bing.com/images/search?q=x HTTP/1.1", "GET https://www.bing.com/images/search?adlt=strict&q=x HTTP/1.1", true},
		{"duckduckgo.com", "GET https://duckduckgo.com/?q=x HTTP/1.1", "GET https://duckduckgo.com/?kp=1&q=x HTTP/1.1", true},
		{"googleapis.com", "GET /search HTTP/1.1", "", false},
	}
	for _, c := range cases {
		raw := c.req + "\r\nHost: " + c.host + "\r\n\r\n"
		out, changed := rewriteRequest([]byte(raw), c.host, cp, false, false)
		if changed != c.changed {
			t.Errorf("%s: changed=%v", c.req, changed)
			continue
		}
		if changed && !strings.HasPrefix(string(out), c.want+"\r\n") {
			t.Errorf("%s:\n got  %q\n want %q", c.req, strings.SplitN(string(out), "\r\n", 2)[0], c.want)
		}
	}
	// YouTube header added or corrected, only for the documented hosts
	out, changed := rewriteRequest([]byte("GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n"), "www.youtube.com", cp, false, false)
	if !changed || !strings.HasSuffix(string(out), "YouTube-Restrict: Strict\r\n\r\n") {
		t.Fatalf("youtube: %q", out)
	}
	out, _ = rewriteRequest([]byte("GET / HTTP/1.1\r\nHost: m.youtube.com\r\nyoutube-restrict: Off\r\n\r\n"), "m.youtube.com", cp, false, false)
	if strings.Count(string(out), "YouTube-Restrict") != 1 || !strings.Contains(string(out), "YouTube-Restrict: Strict") {
		t.Fatalf("youtube override: %q", out)
	}
	if _, changed := rewriteRequest([]byte("GET / HTTP/1.1\r\nHost: i.ytimg.com\r\n\r\n"), "i.ytimg.com", cp, false, false); changed {
		t.Fatal("ytimg must not get the header")
	}
	if _, changed := rewriteRequest([]byte("GET /search?q=x HTTP/1.1\r\nHost: www.google.com\r\n\r\n"), "www.google.com", &compiledPolicy{}, false, false); changed {
		t.Fatal("policy without SafeSearch")
	}
}

func TestICAPYouTubePOST(t *testing.T) {
	s := startServer(t, &PolicyFile{Policies: map[string]*PolicySpec{"default": {YouTubeRestrict: "moderate", SafeSearch: true}}}, nil)
	c, _ := net.Dial("tcp", s.addr)
	defer c.Close()
	br := bufio.NewReader(c)
	body := `{"context":{}}`
	httpReq := fmt.Sprintf("POST https://youtubei.googleapis.com/youtubei/v1/search HTTP/1.1\r\nHost: youtubei.googleapis.com\r\nContent-Length: %d\r\n\r\n", len(body))
	// Preview: 0 -> the server asks for the body with 100 Continue
	msg := fmt.Sprintf("REQMOD icap://x/reqmod ICAP/1.0\r\nHost: x\r\nX-Client-IP: 192.168.1.10\r\nAllow: 204\r\nPreview: 0\r\nEncapsulated: req-hdr=0, req-body=%d\r\n\r\n%s0\r\n\r\n", len(httpReq), httpReq)
	r := roundTripContinue(t, br, c, msg, []byte(body))
	if r.status != 200 || !strings.Contains(r.body, "YouTube-Restrict: Moderate") || !strings.HasSuffix(r.body, body) {
		t.Fatalf("youtube POST: %+v", r)
	}
	// SafeSearch GET on the same connection
	r = roundTrip(t, br, c, reqmod("GET https://www.google.com/search?q=cats HTTP/1.1\r\nHost: www.google.com\r\n\r\n", "Allow: 204\r\n", "", false))
	if r.status != 200 || !strings.Contains(r.body, "safe=active") {
		t.Fatalf("safesearch: %+v", r)
	}
}

func TestCompileYouTube(t *testing.T) {
	if _, err := Compile(&PolicyFile{Policies: map[string]*PolicySpec{"default": {YouTubeRestrict: "kids"}}}, nil, nil); err == nil {
		t.Fatal("invalid youtube_restrict must fail")
	}
}
