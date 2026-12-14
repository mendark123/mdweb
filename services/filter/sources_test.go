package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDomainLine(t *testing.T) {
	ok := map[string]string{
		"example.com":                 "example.com",
		"  Example.COM  ":             "example.com",
		"*.casino.example":            "casino.example",
		"0.0.0.0 ads.example":         "ads.example",
		"127.0.0.1 track.example # x": "track.example",
		"||bet.example^":              "bet.example",
		"sub.domain.example.":         "sub.domain.example",
	}
	for in, want := range ok {
		if got, good := parseDomainLine(in); !good || got != want {
			t.Errorf("%q -> %q %v, want %q", in, got, good, want)
		}
	}
	for _, bad := range []string{"", "# comment", "! adblock comment", "[Adblock Plus]", "0.0.0.0 localhost", "localhost",
		"no-dot", "1.2.3", "http://x.example/path", "two words.example here", "||x.example^$third-party"} {
		if got, good := parseDomainLine(bad); good && bad != "||x.example^$third-party" {
			t.Errorf("%q should be rejected, got %q", bad, got)
		}
	}
	// adblock options are cut off, the domain stays
	if got, good := parseDomainLine("||x.example^$third-party"); !good || got != "x.example" {
		t.Errorf("adblock with options: %q %v", got, good)
	}
}

func writeSources(t *testing.T, dir string, sources []SourceSpec) string {
	t.Helper()
	p := filepath.Join(dir, "sources.json")
	b, _ := json.Marshal(map[string]any{"sources": sources})
	os.WriteFile(p, b, 0o644)
	return p
}

func TestSourcesMergeWithUT1(t *testing.T) {
	dir := t.TempDir()
	arch := writeArchive(t, dir, map[string]string{"blacklists/gambling/domains": "casino-ut1.example\nshared.example\n"})
	os.MkdirAll(filepath.Join(dir, "sources"), 0o755)
	os.WriteFile(sourceFile(dir, "hagezi-gambling"), []byte("# HaGeZi\nshared.example\n*.bet-hagezi.example\n"), 0o644)
	os.WriteFile(sourceFile(dir, "my-scam"), []byte("0.0.0.0 fake-shop.example\n"), 0o644)
	sources := []SourceSpec{
		{ID: "hagezi-gambling", Category: "gambling", URL: "https://x", Enabled: true},
		{ID: "my-scam", Category: "scam", URL: "https://y", Enabled: true},
		{ID: "disabled", Category: "adult", URL: "https://z", Enabled: false},
		{ID: "missing", Category: "games", URL: "https://w", Enabled: true},
	}
	tr := &sourceTracker{}
	tr.set("missing", errFake("HTTP 404"))
	cats, catalog, err := LoadCategories(arch, sources, dir, map[string]bool{"gambling": true, "scam": true}, tr)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"casino-ut1.example", "www.bet-hagezi.example", "shared.example"} {
		if _, ok := cats.Lookup(h, []string{"gambling"}); !ok {
			t.Errorf("%s not in gambling", h)
		}
	}
	if _, ok := cats.Lookup("fake-shop.example", []string{"scam"}); !ok {
		t.Error("scam source not loaded")
	}
	if got := cats.Loaded()["gambling"]; got != 3 {
		t.Errorf("duplicates must be merged: %d", got)
	}
	st := map[string]SourceStatus{}
	for _, s := range catalog.Sources {
		st[s.ID] = s
	}
	if st["hagezi-gambling"].Domains != 2 || st["missing"].Error != "HTTP 404" || len(catalog.Sources) != 3 {
		t.Fatalf("source status: %+v", catalog.Sources)
	}
	labels := map[string]string{}
	for _, c := range catalog.Categories {
		labels[c.Name] = c.Label
	}
	if labels["scam"] != "Scams and fake shops" {
		t.Fatalf("catalog: %+v", catalog.Categories)
	}
	// without the UT1 archive, sources alone still work
	cats, _, err = LoadCategories(filepath.Join(dir, "missing.tar.gz"), sources, dir, map[string]bool{"scam": true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cats.Lookup("fake-shop.example", []string{"scam"}); !ok {
		t.Error("sources without UT1")
	}
}

type errFake string

func (e errFake) Error() string { return string(e) }

func TestDownloadSources(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good.txt":
			w.Write([]byte("a.example\nb.example\n"))
		case "/html.txt":
			w.Write([]byte("<html><body>Rate limited</body></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	tr := &sourceTracker{}
	sources := []SourceSpec{
		{ID: "good", Category: "scam", URL: srv.URL + "/good.txt", Enabled: true},
		{ID: "html", Category: "scam", URL: srv.URL + "/html.txt", Enabled: true},
		{ID: "gone", Category: "scam", URL: srv.URL + "/gone.txt", Enabled: true},
		{ID: "off", Category: "scam", URL: srv.URL + "/good.txt", Enabled: false},
	}
	downloadSources(context.Background(), dir, sources, time.Hour, tr)
	if b, err := os.ReadFile(sourceFile(dir, "good")); err != nil || !strings.Contains(string(b), "a.example") {
		t.Fatalf("good: %v %s", err, b)
	}
	if _, err := os.Stat(sourceFile(dir, "html")); err == nil || !strings.Contains(tr.get("html"), "no domains") {
		t.Fatalf("an HTML page must not replace a list: %q", tr.get("html"))
	}
	if !strings.Contains(tr.get("gone"), "404") {
		t.Fatalf("gone: %q", tr.get("gone"))
	}
	if _, err := os.Stat(sourceFile(dir, "off")); err == nil {
		t.Fatal("a disabled source must not be downloaded")
	}
}

func TestWatchReloadsOnSourceChange(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.json")
	os.WriteFile(pol, []byte(`{"policies":{"default":{"block_categories":["scam"]}}}`), 0o644)
	f := &filter{cfg: config{listsDir: dir, policyPath: pol, timezone: time.UTC, reloadEvery: 20 * time.Millisecond}}
	ctx, cancel := contextWithCancel()
	defer cancel()
	go f.watch(ctx)
	waitFor(t, func() bool { return f.state.Load() != nil })
	if _, ok := f.state.Load().cats.Lookup("fake.example", []string{"scam"}); ok {
		t.Fatal("not yet")
	}
	writeSources(t, dir, []SourceSpec{{ID: "s1", Category: "scam", URL: "https://x", Enabled: true}})
	os.MkdirAll(filepath.Join(dir, "sources"), 0o755)
	os.WriteFile(sourceFile(dir, "s1"), []byte("fake.example\n"), 0o644)
	waitFor(t, func() bool {
		st := f.state.Load()
		_, ok := st.cats.Lookup("fake.example", []string{"scam"})
		return ok
	})
	b, _ := os.ReadFile(filepath.Join(dir, "catalog.json"))
	if !strings.Contains(string(b), `"id": "s1"`) {
		t.Fatalf("catalog must list the source: %s", b)
	}
}

// TestAdminSourcesContract reads a sources.json generated by mdweb-admin
// (regenerate with: cd services/admin && MDWEB_DUMP_SOURCES=$PWD/../filter/testdata/admin-sources.json go test -run TestCategorySources).
func TestAdminSourcesContract(t *testing.T) {
	sources, err := LoadSources("testdata/admin-sources.json")
	if err != nil {
		t.Fatal(err)
	}
	enabled := 0
	for _, s := range sources {
		if s.Enabled {
			enabled++
		}
		if !strings.HasPrefix(s.URL, "https://cdn.jsdelivr.net/gh/hagezi/") {
			t.Errorf("unexpected URL %s", s.URL)
		}
	}
	if len(sources) != 7 || enabled != 6 {
		t.Fatalf("sources: %d, enabled %d", len(sources), enabled)
	}
}
