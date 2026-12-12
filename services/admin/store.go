package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Policy este starea persistentă administrată din interfață.
type Policy struct {
	Blocked   []string `json:"blocked"`    // domenii blocate (DNS + proxy), fără punct inițial
	NoBump    []string `json:"nobump"`     // domenii excluse de la inspecția HTTPS
	DNSPushed []string `json:"dns_pushed"` // ce a fost trimis deja către Technitium
}

// Store păstrează politica pe disc (JSON) și generează fișierele pentru Squid.
type Store struct {
	mu        sync.Mutex
	path      string
	policyDir string // ex. /etc/mdweb/squid
	policy    Policy
	onChange  func()
}

func NewStore(dataDir, policyDir string, seedNoBump []string) (*Store, error) {
	s := &Store{path: filepath.Join(dataDir, "policy.json"), policyDir: policyDir}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		s.policy = Policy{NoBump: normalizeList(seedNoBump)}
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &s.policy); err != nil {
			return nil, fmt.Errorf("policy.json invalid: %w", err)
		}
	}
	if err := s.renderLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Snapshot() Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.policy
	p.Blocked = append([]string(nil), s.policy.Blocked...)
	p.NoBump = append([]string(nil), s.policy.NoBump...)
	p.DNSPushed = append([]string(nil), s.policy.DNSPushed...)
	return p
}

// List este "blocked" sau "nobump".
func (s *Store) list(name string) *[]string {
	if name == "nobump" {
		return &s.policy.NoBump
	}
	return &s.policy.Blocked
}

// Add adaugă domenii (validate) și întoarce cele respinse.
func (s *Store) Add(name string, raw []string) (rejected []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.list(name)
	merged := append([]string(nil), *l...)
	for _, r := range raw {
		d, ok := NormalizeDomain(r)
		if !ok {
			if strings.TrimSpace(r) != "" {
				rejected = append(rejected, strings.TrimSpace(r))
			}
			continue
		}
		merged = append(merged, d)
	}
	*l = normalizeList(merged)
	return rejected, s.commitLocked()
}

func (s *Store) Remove(name, domain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.list(name)
	out := (*l)[:0]
	for _, d := range *l {
		if d != domain {
			out = append(out, d)
		}
	}
	*l = out
	return s.commitLocked()
}

func (s *Store) SetDNSPushed(pushed []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sort.Strings(pushed)
	s.policy.DNSPushed = pushed
	return s.saveLocked()
}

func (s *Store) commitLocked() error {
	if err := s.saveLocked(); err != nil {
		return err
	}
	if err := s.renderLocked(); err != nil {
		return err
	}
	if s.onChange != nil {
		go s.onChange()
	}
	return nil
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.policy, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, b, 0o600)
}

// renderLocked scrie fișierele ACL citite de Squid. Squid le reîncarcă singur.
func (s *Store) renderLocked() error {
	if err := os.MkdirAll(s.policyDir, 0o755); err != nil {
		return err
	}
	files := map[string][]string{
		"blocked_domains.txt": s.policy.Blocked,
		"nobump_domains.txt":  s.policy.NoBump,
	}
	for name, list := range files {
		var b strings.Builder
		b.WriteString("# GENERAT AUTOMAT de mdweb-admin. Nu edita manual.\n")
		if len(list) == 0 {
			b.WriteString(".invalid\n") // ACL-ul nu rămâne gol
		}
		for _, d := range list {
			b.WriteString("." + d + "\n") // domeniul și toate subdomeniile
		}
		if err := writeFileAtomic(filepath.Join(s.policyDir, name), []byte(b.String()), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

var (
	labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tldRe   = regexp.MustCompile(`^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
)

// NormalizeDomain acceptă "https://www.Exemplu.ro/cale", "*.exemplu.ro", ".exemplu.ro"
// și întoarce "www.exemplu.ro" / "exemplu.ro". Domeniile internaționale se scriu în punycode.
func NormalizeDomain(raw string) (string, bool) {
	d := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if i := strings.LastIndex(d, "@"); i >= 0 {
		d = d[i+1:]
	}
	if i := strings.LastIndex(d, ":"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	if len(d) == 0 || len(d) > 253 || !strings.Contains(d, ".") {
		return "", false
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return "", false
		}
	}
	tld := labels[len(labels)-1]
	if !tldRe.MatchString(tld) {
		return "", false
	}
	return d, true
}

// normalizeList sortează, elimină duplicatele și subdomeniile deja acoperite
// de un domeniu părinte din listă (".exemplu.ro" acoperă "www.exemplu.ro").
func normalizeList(in []string) []string {
	set := map[string]bool{}
	for _, d := range in {
		if n, ok := NormalizeDomain(d); ok {
			set[n] = true
		}
	}
	var out []string
	for d := range set {
		covered := false
		for p := d; strings.Contains(p, "."); {
			p = p[strings.Index(p, ".")+1:]
			if set[p] {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}
