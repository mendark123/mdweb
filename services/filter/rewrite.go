package main

// Request rewriting in REQMOD: SafeSearch, YouTube restricted mode and the
// Accept-Encoding header needed by content analysis.

import (
	"net/url"
	"strings"
)

// Hosts that take the YouTube-Restrict header (Google Workspace documentation).
var youtubeHosts = map[string]bool{
	"www.youtube.com": true, "m.youtube.com": true, "youtubei.googleapis.com": true,
	"youtube.googleapis.com": true, "www.youtube-nocookie.com": true,
}

// safeSearchParam returns the query parameter that enforces SafeSearch for a
// search request, or "" if the request is not a search.
func safeSearchParam(host, path string) (key, value string) {
	h := strings.TrimPrefix(host, "www.")
	switch {
	case isGoogleHost(h) && (path == "/search" || strings.HasPrefix(path, "/search/") || path == "/images" || path == "/webhp"):
		return "safe", "active"
	case (h == "bing.com" || h == "cn.bing.com") && strings.HasSuffix(path, "/search"):
		return "adlt", "strict"
	case h == "duckduckgo.com" || h == "html.duckduckgo.com" || h == "lite.duckduckgo.com":
		return "kp", "1"
	}
	return "", ""
}

// isGoogleHost: google.com, google.ro, google.co.uk, ...
func isGoogleHost(h string) bool {
	if !strings.HasPrefix(h, "google.") {
		return false
	}
	rest := strings.TrimPrefix(h, "google.")
	return rest != "" && !strings.Contains(rest, "googleapis") && len(rest) <= 6
}

// rewriteRequest applies the policy's rewrites to the raw HTTP request
// headers and returns the new headers and whether anything changed.
func rewriteRequest(raw []byte, host string, cp *compiledPolicy, gzipOnly, brotli bool) ([]byte, bool) {
	if cp == nil || cp.unrestricted {
		return raw, false
	}
	text := string(raw)
	end := strings.Index(text, "\r\n\r\n")
	if end < 0 {
		return raw, false
	}
	lines := strings.Split(text[:end], "\r\n")
	changed := false

	// Request line: METHOD URI VERSION
	if f := strings.SplitN(lines[0], " ", 3); len(f) == 3 && cp.safeSearch {
		if u, err := url.Parse(f[1]); err == nil {
			if k, v := safeSearchParam(host, u.Path); k != "" {
				q := u.Query()
				if q.Get(k) != v {
					q.Set(k, v)
					u.RawQuery = q.Encode()
					lines[0] = f[0] + " " + u.String() + " " + f[2]
					changed = true
				}
			}
		}
	}

	if cp.youtube != "" && youtubeHosts[host] {
		found := false
		for i, l := range lines[1:] {
			if k, _, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "YouTube-Restrict") {
				found = true
				if l != "YouTube-Restrict: "+cp.youtube {
					lines[i+1] = "YouTube-Restrict: " + cp.youtube
					changed = true
				}
			}
		}
		if !found {
			lines = append(lines, "YouTube-Restrict: "+cp.youtube)
			changed = true
		}
	}

	out := []byte(strings.Join(lines, "\r\n") + "\r\n\r\n")
	if gzipOnly {
		if h, ok := rewriteAcceptEncoding(out, brotli); ok {
			out, changed = h, true
		}
	}
	if !changed {
		return raw, false
	}
	return out, true
}
