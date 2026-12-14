package main

// Extra category sources: public domain lists (HaGeZi, the Block List
// Project, your own) downloaded at run time and merged with the UT1
// categories. mdweb-admin writes the list of sources to sources.json.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// SourceSpec is one entry of /etc/mdweb/filter/sources.json.
type SourceSpec struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	URL      string `json:"url"`
	Enabled  bool   `json:"enabled"`
}

// SourceStatus is reported to the admin UI through catalog.json.
type SourceStatus struct {
	ID        string    `json:"id"`
	Category  string    `json:"category"`
	Domains   int       `json:"domains"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

var sourceIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// LoadSources reads sources.json; a missing file means no extra sources.
func LoadSources(p string) ([]SourceSpec, error) {
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc struct {
		Sources []SourceSpec `json:"sources"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	var out []SourceSpec
	for _, s := range doc.Sources {
		if !sourceIDRe.MatchString(s.ID) || !categoryNameRe.MatchString(s.Category) ||
			!(strings.HasPrefix(s.URL, "https://") || strings.HasPrefix(s.URL, "http://")) {
			log.Printf("sources: ignoring invalid entry %q", s.ID)
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

var categoryNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func sourceFile(listsDir, id string) string {
	return filepath.Join(listsDir, "sources", id+".txt")
}

var listDomainRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,62}\.)+[a-z0-9-]{2,63}$`)

// parseDomainLine accepts the usual list formats:
//
//	example.com          (domains)
//	*.example.com        (wildcard domains)
//	0.0.0.0 example.com  (hosts)
//	||example.com^       (adblock)
func parseDomainLine(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
		return "", false
	}
	if i := strings.IndexAny(line, "#$"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if f := strings.Fields(line); len(f) >= 2 && (f[0] == "0.0.0.0" || f[0] == "127.0.0.1" || f[0] == "::" || f[0] == "::1") {
		line = f[1]
	} else if len(f) != 1 {
		return "", false
	}
	line = strings.TrimPrefix(line, "||")
	line = strings.TrimSuffix(line, "^")
	line = strings.TrimPrefix(strings.TrimPrefix(line, "*."), ".")
	d := strings.ToLower(strings.TrimSuffix(line, "."))
	if d == "localhost" || d == "localhost.localdomain" || !listDomainRe.MatchString(d) {
		return "", false
	}
	return d, true
}

// readDomainList calls add for every domain in a list file.
func readDomainList(r io.Reader, add func(string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if d, ok := parseDomainLine(sc.Text()); ok {
			add(d)
		}
	}
	return sc.Err()
}

// sourceTracker remembers download errors, for the catalog.
type sourceTracker struct {
	mu     sync.Mutex
	errors map[string]string
}

func (t *sourceTracker) set(id string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.errors == nil {
		t.errors = map[string]string{}
	}
	if err == nil {
		delete(t.errors, id)
	} else {
		t.errors[id] = err.Error()
	}
}

func (t *sourceTracker) get(id string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.errors[id]
}

// downloadSources fetches every enabled source that is missing or older than maxAge.
func downloadSources(ctx context.Context, listsDir string, sources []SourceSpec, maxAge time.Duration, tr *sourceTracker) {
	if err := os.MkdirAll(filepath.Join(listsDir, "sources"), 0o755); err != nil {
		log.Printf("sources: %v", err)
		return
	}
	for _, s := range sources {
		if !s.Enabled {
			continue
		}
		_, err := download(ctx, s.URL, sourceFile(listsDir, s.ID), maxAge, validateDomainList)
		if err != nil {
			log.Printf("sources: %s: %v", s.ID, err)
		}
		tr.set(s.ID, err)
	}
}

// validateDomainList rejects downloads that contain no domains at all (an
// error page, for example).
func validateDomainList(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	n := 0
	readDomainList(io.LimitReader(f, 4<<20), func(string) { n++ })
	if n == 0 {
		return errors.New("no domains found in the downloaded list")
	}
	return nil
}
