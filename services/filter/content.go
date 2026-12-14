package main

// Content analysis: the visible text of HTML pages is scored against weighted
// phrase lists (built-in categories in English and Romanian, plus custom
// phrases per filter). A page is blocked when a category reaches the threshold.

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"embed"
	"fmt"
	"html"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

//go:embed phrases/*.txt
var phraseFS embed.FS

// contentLabels are the built-in content analysis categories.
var contentLabels = map[string]string{
	"adult":    "Adult content",
	"gambling": "Gambling",
	"drugs":    "Drugs",
	"custom":   "Custom phrases",
}

const (
	defaultContentThreshold = 100
	maxPhraseHits           = 5         // one phrase counts at most this many times
	maxAnalyzedText         = 256 << 10 // bytes of normalized text analyzed per page
)

type phrase struct {
	text     string // normalized, with surrounding spaces
	weight   int
	category string
}

// normalizeText lowercases, removes diacritics and replaces everything that is
// not a letter or a digit with a single space, so phrases match whole words.
func normalizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte(' ')
	space := true
	for _, r := range s {
		r = foldRune(unicode.ToLower(r))
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
		} else if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	if !space {
		b.WriteByte(' ')
	}
	return b.String()
}

var foldMap = map[rune]rune{
	'ă': 'a', 'â': 'a', 'à': 'a', 'á': 'a', 'ä': 'a', 'å': 'a', 'ã': 'a',
	'î': 'i', 'ì': 'i', 'í': 'i', 'ï': 'i',
	'ș': 's', 'ş': 's', 'ś': 's', 'š': 's',
	'ț': 't', 'ţ': 't',
	'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
	'ó': 'o', 'ò': 'o', 'ô': 'o', 'ö': 'o', 'õ': 'o',
	'ú': 'u', 'ù': 'u', 'û': 'u', 'ü': 'u',
	'ç': 'c', 'ñ': 'n', 'ý': 'y', 'ž': 'z', 'č': 'c',
}

func foldRune(r rune) rune {
	if f, ok := foldMap[r]; ok {
		return f
	}
	return r
}

// parsePhraseLine reads "weight<TAB or space>phrase".
func parsePhraseLine(line, category string) (phrase, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return phrase{}, false
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return phrase{}, false
	}
	w, err := strconv.Atoi(f[0])
	if err != nil || w == 0 || w < -1000 || w > 1000 {
		return phrase{}, false
	}
	t := normalizeText(strings.Join(f[1:], " "))
	if strings.TrimSpace(t) == "" {
		return phrase{}, false
	}
	return phrase{text: t, weight: w, category: category}, true
}

// builtinPhrases loads the embedded list of a category.
func builtinPhrases(category string) ([]phrase, error) {
	b, err := phraseFS.ReadFile("phrases/" + category + ".txt")
	if err != nil {
		return nil, fmt.Errorf("unknown content category %q", category)
	}
	var out []phrase
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if p, ok := parsePhraseLine(sc.Text(), category); ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// contentRules is the compiled content analysis of one policy.
type contentRules struct {
	phrases   []phrase
	threshold int
}

func compileContent(categories []string, custom []string, threshold int) (*contentRules, error) {
	if len(categories) == 0 && len(custom) == 0 {
		return nil, nil
	}
	cr := &contentRules{threshold: threshold}
	if cr.threshold <= 0 {
		cr.threshold = defaultContentThreshold
	}
	for _, c := range uniq(categories) {
		ps, err := builtinPhrases(c)
		if err != nil {
			return nil, err
		}
		cr.phrases = append(cr.phrases, ps...)
	}
	for _, line := range custom {
		p, ok := parsePhraseLine(line, "custom")
		if !ok {
			if strings.TrimSpace(line) != "" && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				return nil, fmt.Errorf("invalid custom phrase %q (expected: weight phrase)", line)
			}
			continue
		}
		cr.phrases = append(cr.phrases, p)
	}
	return cr, nil
}

// ContentScore is the result of analyzing one page.
type ContentScore struct {
	Category string
	Score    int
	Top      []string // the phrases that contributed most, for the log
}

// Score analyzes normalized text and returns the category with the highest
// score, and whether it reaches the threshold.
func (cr *contentRules) Score(text string) (ContentScore, bool) {
	if len(text) > maxAnalyzedText {
		text = text[:maxAnalyzedText]
	}
	scores := map[string]int{}
	type hit struct {
		phrase string
		points int
	}
	hits := map[string][]hit{}
	for _, p := range cr.phrases {
		n := countPhrase(text, p.text)
		if n == 0 {
			continue
		}
		n = min(n, maxPhraseHits)
		scores[p.category] += n * p.weight
		hits[p.category] = append(hits[p.category], hit{strings.TrimSpace(p.text), n * p.weight})
	}
	best := ContentScore{}
	for c, s := range scores {
		if s > best.Score || (s == best.Score && c < best.Category) {
			best = ContentScore{Category: c, Score: s}
		}
	}
	if best.Category != "" {
		h := hits[best.Category]
		sort.Slice(h, func(i, j int) bool { return h[i].points > h[j].points })
		for i := 0; i < len(h) && i < 5; i++ {
			if h[i].points > 0 {
				best.Top = append(best.Top, h[i].phrase)
			}
		}
	}
	return best, best.Score >= cr.threshold
}

// extractText returns the visible text of an HTML document: the title, the
// meta description and keywords, and the body text without scripts and styles.
func extractText(doc []byte) string {
	var b strings.Builder
	b.Grow(len(doc) / 3)
	s := doc
	for len(s) > 0 {
		lt := bytes.IndexByte(s, '<')
		if lt < 0 {
			b.Write(s)
			break
		}
		b.Write(s[:lt])
		b.WriteByte(' ')
		s = s[lt:]
		switch {
		case bytes.HasPrefix(s, []byte("<!--")):
			end := bytes.Index(s, []byte("-->"))
			if end < 0 {
				return html.UnescapeString(b.String())
			}
			s = s[end+3:]
			continue
		case hasTagPrefix(s, "script"), hasTagPrefix(s, "style"), hasTagPrefix(s, "noscript"), hasTagPrefix(s, "svg"):
			name := tagName(s)
			end := indexFold(s, "</"+name)
			if end < 0 {
				return html.UnescapeString(b.String())
			}
			s = s[end:]
			if gt := bytes.IndexByte(s, '>'); gt >= 0 {
				s = s[gt+1:]
			} else {
				s = nil
			}
			continue
		}
		gt := bytes.IndexByte(s, '>')
		if gt < 0 {
			break
		}
		tag := s[:gt+1]
		if hasTagPrefix(tag, "meta") {
			lower := strings.ToLower(string(tag))
			if strings.Contains(lower, `name="description"`) || strings.Contains(lower, `name="keywords"`) ||
				strings.Contains(lower, `property="og:title"`) || strings.Contains(lower, `property="og:description"`) {
				if c := attrValue(string(tag), "content"); c != "" {
					b.WriteString(c)
					b.WriteByte(' ')
				}
			}
		} else if hasTagPrefix(tag, "img") {
			if alt := attrValue(string(tag), "alt"); alt != "" {
				b.WriteString(alt)
				b.WriteByte(' ')
			}
		}
		s = s[gt+1:]
	}
	return html.UnescapeString(b.String())
}

func hasTagPrefix(s []byte, name string) bool {
	if len(s) < len(name)+2 || s[0] != '<' {
		return false
	}
	if !strings.EqualFold(string(s[1:1+len(name)]), name) {
		return false
	}
	c := s[1+len(name)]
	return c == ' ' || c == '>' || c == '\t' || c == '\n' || c == '\r' || c == '/'
}

func tagName(s []byte) string {
	end := 1
	for end < len(s) && s[end] != ' ' && s[end] != '>' && s[end] != '\t' && s[end] != '\n' && s[end] != '/' {
		end++
	}
	return strings.ToLower(string(s[1:end]))
}

func indexFold(s []byte, sub string) int {
	return bytes.Index(bytes.ToLower(s), []byte(sub))
}

func attrValue(tag, name string) string {
	lower := strings.ToLower(tag)
	for _, q := range []string{`"`, `'`} {
		key := name + "=" + q
		if i := strings.Index(lower, key); i >= 0 {
			rest := tag[i+len(key):]
			if j := strings.Index(rest, q); j >= 0 {
				return rest[:j]
			}
		}
	}
	return ""
}

// brotliReader is set when mdweb-filter is built with the "brotli" tag.
var brotliReader func(io.Reader) io.Reader

// decodeBody undoes the Content-Encoding of a response body (up to limit bytes).
// It returns false for encodings it cannot read.
func decodeBody(body []byte, encoding string, limit int64) ([]byte, bool) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, true
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		r = gz
	case "deflate":
		// zlib wrapped (RFC 1950) or raw deflate: try zlib first
		if zr, err := newZlibReader(body); err == nil {
			r = zr
		} else {
			r = flate.NewReader(bytes.NewReader(body))
		}
	case "br":
		if brotliReader == nil {
			return nil, false
		}
		r = brotliReader(bytes.NewReader(body))
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return out, true
}

// countPhrase counts " phrase " in text; the space that ends one match may
// start the next one (strings.Count would miss "word word").
func countPhrase(text, p string) int {
	n := 0
	for i := 0; n < maxPhraseHits; {
		j := strings.Index(text[i:], p)
		if j < 0 {
			break
		}
		n++
		i += j + len(p) - 1
	}
	return n
}
