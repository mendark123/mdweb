package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// domainSet is a compact, sorted set of domain names: one byte blob plus offsets.
// It uses far less memory than map[string]bool for millions of entries.
type domainSet struct {
	blob []byte
	offs []uint32 // start of each entry; entry i is blob[offs[i]:offs[i+1]]
}

func newDomainSet(domains []string) *domainSet {
	sort.Strings(domains)
	ds := &domainSet{offs: make([]uint32, 0, len(domains)+1)}
	size := 0
	for _, d := range domains {
		size += len(d)
	}
	ds.blob = make([]byte, 0, size)
	prev := ""
	for _, d := range domains {
		if d == prev {
			continue
		}
		prev = d
		ds.offs = append(ds.offs, uint32(len(ds.blob)))
		ds.blob = append(ds.blob, d...)
	}
	ds.offs = append(ds.offs, uint32(len(ds.blob)))
	return ds
}

func (ds *domainSet) Len() int { return len(ds.offs) - 1 }

func (ds *domainSet) at(i int) string { return string(ds.blob[ds.offs[i]:ds.offs[i+1]]) }

func (ds *domainSet) Has(d string) bool {
	n := ds.Len()
	key := []byte(d)
	i := sort.Search(n, func(i int) bool {
		return bytes.Compare(ds.blob[ds.offs[i]:ds.offs[i+1]], key) >= 0
	})
	return i < n && ds.at(i) == d
}

// HasDomainOrParent reports whether host or one of its parent domains is in the set.
func (ds *domainSet) HasDomainOrParent(host string) bool {
	for h := host; h != ""; {
		if ds.Has(h) {
			return true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return false
}

// Categories holds the loaded URL category lists.
type Categories struct {
	sets map[string]*domainSet
}

// Lookup returns the first category (in the order of wanted) that contains host.
func (c *Categories) Lookup(host string, wanted []string) (string, bool) {
	if c == nil {
		return "", false
	}
	for _, cat := range wanted {
		if ds := c.sets[cat]; ds != nil && ds.HasDomainOrParent(host) {
			return cat, true
		}
	}
	return "", false
}

func (c *Categories) Loaded() map[string]int {
	out := map[string]int{}
	if c == nil {
		return out
	}
	for k, v := range c.sets {
		out[k] = v.Len()
	}
	return out
}

// CatalogEntry describes a category available in the archive (for the admin UI).
type CatalogEntry struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Domains int    `json:"domains"`
}

type Catalog struct {
	Source     string         `json:"source"`
	UpdatedAt  time.Time      `json:"updated_at"`
	Categories []CatalogEntry `json:"categories"`
	Sources    []SourceStatus `json:"sources,omitempty"`
}

// Friendly names for the most common UT1 categories (others keep their file name).
var categoryLabels = map[string]string{
	"adult": "Adult content", "agressif": "Aggressive / hate", "arjel": "Gambling (licensed, FR)",
	"associations_religieuses": "Religious associations", "astrology": "Astrology", "audio-video": "Audio and video",
	"bank": "Banking", "bitcoin": "Cryptocurrency", "blog": "Blogs", "celebrity": "Celebrities", "chat": "Chat",
	"child": "For children", "cleaning": "Cleaning tools", "cooking": "Cooking", "cryptojacking": "Cryptojacking",
	"dangerous_material": "Dangerous material", "dating": "Dating", "ddos": "DDoS services", "dialer": "Dialers", "doh": "DNS over HTTPS",
	"download": "Downloads", "drogue": "Drugs", "educational_games": "Educational games", "filehosting": "File hosting",
	"financial": "Finance", "forums": "Forums", "gambling": "Gambling", "games": "Games", "hacking": "Hacking",
	"jobsearch": "Job search", "lingerie": "Lingerie", "malware": "Malware", "manga": "Manga",
	"marketingware": "Marketing / spam", "mixed_adult": "Mixed adult content", "mobile-phone": "Mobile phones",
	"phishing": "Phishing", "press": "News and press", "publicite": "Advertising", "radio": "Radio",
	"redirector": "Redirectors / anonymizers", "remote-control": "Remote control", "sect": "Sects",
	"sexual_education": "Sexual education", "shopping": "Shopping", "shortener": "URL shorteners",
	"social_networks": "Social networks", "sports": "Sports", "strict_redirector": "Redirectors (strict)",
	"strong_redirector": "Redirectors (strong)", "translation": "Translation", "tricheur": "Cheating",
	"update": "Software updates", "vpn": "VPN", "warez": "Warez / piracy", "webmail": "Webmail",
	// categories that come only from extra sources
	"scam": "Scams and fake shops", "bypass": "Filter bypass (DoH, VPN, proxies)",
}

func categoryLabel(name string) string {
	if l, ok := categoryLabels[name]; ok {
		return l
	}
	return strings.ReplaceAll(name, "_", " ")
}

// categoryOf returns the category name for a tar entry such as
// "blacklists/adult/domains", or "" if the entry is not a domains file.
func categoryOf(name string) string {
	name = path.Clean(strings.TrimPrefix(name, "./"))
	if path.Base(name) != "domains" {
		return ""
	}
	return path.Base(path.Dir(name))
}

// LoadCategories reads a UT1-style tar.gz archive (<category>/domains files)
// and the extra source lists, and merges them per category. Nested .tar.gz
// archives are read as well. A missing archive is skipped. Only the categories
// in wanted are kept in memory; all of them are counted for the catalog.
func LoadCategories(archive string, sources []SourceSpec, listsDir string, wanted map[string]bool, tr *sourceTracker) (*Categories, *Catalog, error) {
	l := &catLoader{wanted: wanted, domains: map[string][]string{}, counts: map[string]int{}}
	catalog := &Catalog{Source: archive}
	if f, err := os.Open(archive); err == nil {
		err := l.readTarGz(bufio.NewReaderSize(f, 1<<20), archive, 0)
		if st, serr := f.Stat(); serr == nil {
			catalog.UpdatedAt = st.ModTime()
		}
		f.Close()
		if err != nil {
			return nil, nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		st := SourceStatus{ID: src.ID, Category: src.Category}
		if tr != nil {
			st.Error = tr.get(src.ID)
		}
		p := sourceFile(listsDir, src.ID)
		f, err := os.Open(p)
		if err != nil {
			if st.Error == "" {
				st.Error = "not downloaded yet"
			}
			catalog.Sources = append(catalog.Sources, st)
			continue
		}
		if fi, err := f.Stat(); err == nil {
			st.UpdatedAt = fi.ModTime()
		}
		err = readDomainList(bufio.NewReaderSize(f, 1<<20), func(d string) {
			st.Domains++
			l.counts[src.Category]++
			if wanted[src.Category] {
				l.domains[src.Category] = append(l.domains[src.Category], d)
			}
		})
		f.Close()
		if err != nil {
			st.Error = err.Error()
		}
		catalog.Sources = append(catalog.Sources, st)
	}
	cats := &Categories{sets: map[string]*domainSet{}}
	for cat, n := range l.counts {
		catalog.Categories = append(catalog.Categories, CatalogEntry{Name: cat, Label: categoryLabel(cat), Domains: n})
		if wanted[cat] {
			cats.sets[cat] = newDomainSet(l.domains[cat]) // duplicates across sources are removed here
			l.domains[cat] = nil
		}
	}
	sort.Slice(catalog.Categories, func(i, j int) bool { return catalog.Categories[i].Label < catalog.Categories[j].Label })
	return cats, catalog, nil
}

type catLoader struct {
	wanted  map[string]bool
	domains map[string][]string
	counts  map[string]int
}

func (l *catLoader) readTarGz(r io.Reader, name string, depth int) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if (strings.HasSuffix(hdr.Name, ".tar.gz") || strings.HasSuffix(hdr.Name, ".tgz")) && depth < 2 {
			if err := l.readTarGz(tr, hdr.Name, depth+1); err != nil {
				log.Printf("categories: skipping %s: %v", hdr.Name, err)
			}
			continue
		}
		cat := categoryOf(hdr.Name)
		if cat == "" {
			continue
		}
		sc := bufio.NewScanner(tr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			d := strings.ToLower(strings.TrimSpace(sc.Text()))
			if d == "" || d[0] == '#' {
				continue
			}
			d = strings.TrimPrefix(strings.TrimPrefix(d, "*."), ".")
			l.counts[cat]++
			if l.wanted[cat] {
				l.domains[cat] = append(l.domains[cat], d)
			}
		}
		if err := sc.Err(); err != nil {
			return fmt.Errorf("%s: %w", hdr.Name, err)
		}
	}
}

func writeCatalog(dir string, c *Catalog) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".catalog.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "catalog.json"))
}

// DownloadArchive fetches the UT1 archive if it is missing or older than maxAge.
func DownloadArchive(ctx context.Context, url, dest string, maxAge time.Duration) (bool, error) {
	return download(ctx, url, dest, maxAge, func(p string) error {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := gzip.NewReader(f); err != nil {
			return fmt.Errorf("download %s: not a gzip archive", url)
		}
		return nil
	})
}

// download fetches url into dest if dest is missing or older than maxAge.
// validate checks the downloaded file before it replaces dest.
// It returns true if a new file was written.
func download(ctx context.Context, url, dest string, maxAge time.Duration, validate func(string) error) (bool, error) {
	if url == "" {
		return false, nil
	}
	if st, err := os.Stat(dest); err == nil && time.Since(st.ModTime()) < maxAge {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "mdweb-filter")
	resp, err := (&http.Client{Timeout: 15 * time.Minute}).Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}
	tmp := dest + ".download"
	out, err := os.Create(tmp)
	if err != nil {
		return false, err
	}
	n, err := io.Copy(out, resp.Body)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && validate != nil {
		err = validate(tmp)
	}
	if err != nil {
		os.Remove(tmp)
		return false, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return false, err
	}
	log.Printf("downloaded %s (%.1f MB)", url, float64(n)/(1<<20))
	return true, nil
}
