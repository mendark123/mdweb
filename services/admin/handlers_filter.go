package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
)

// --- Web filters: list, create, copy, delete ---------------------------------------------

type filterSummary struct {
	FilterPolicy
	Groups []string
}

type filtersPageData struct {
	Filters []filterSummary
}

func (a *app) filtersPage(w http.ResponseWriter, r *http.Request, s *session) {
	f := a.store.Snapshot().Filter
	var d filtersPageData
	for _, p := range f.Policies {
		d.Filters = append(d.Filters, filterSummary{FilterPolicy: p, Groups: f.GroupsUsing(p.ID)})
	}
	a.renderNav(w, r, s, "filters", "filter", "Web filters", d)
}

func (a *app) filterCreate(w http.ResponseWriter, r *http.Request, s *session) {
	name := strings.TrimSpace(r.FormValue("name"))
	desc := strings.TrimSpace(r.FormValue("description"))
	from := r.FormValue("copy_from")
	var id string
	err := a.store.UpdateFilter(func(f *FilterSettings) error {
		if err := validatePolicyName(name, f, ""); err != nil {
			return err
		}
		if len(desc) > 200 {
			return errors.New("the description is too long")
		}
		np := FilterPolicy{Categories: append([]string(nil), defaultCategories...)}
		if from != "" {
			src := f.Policy(from)
			if src == nil {
				return errors.New("unknown filter to copy")
			}
			b, _ := json.Marshal(src)
			json.Unmarshal(b, &np)
		}
		id = f.newPolicyID(name)
		np.ID, np.Name, np.Description = id, name, desc
		f.Policies = append(f.Policies, np)
		return nil
	})
	if err != nil {
		redirectMsg(w, r, "/filter", "err", "Not created: "+err.Error()+".")
		return
	}
	log.Printf("%s: %s created the filter %q (%s)", clientIP(r), s.user, name, id)
	redirectMsg(w, r, "/filter/"+id, "ok", "Filter created. Choose what it blocks, then assign it to a group under Groups.")
}

func (a *app) filterDelete(w http.ResponseWriter, r *http.Request, s *session) {
	id := r.PathValue("id")
	err := a.store.UpdateFilter(func(f *FilterSettings) error {
		if id == defaultPolicyID {
			return errors.New("the default filter cannot be deleted")
		}
		if g := f.GroupsUsing(id); len(g) > 0 {
			return fmt.Errorf("it is used by the groups %s; change them first", strings.Join(g, ", "))
		}
		for i, p := range f.Policies {
			if p.ID == id {
				f.Policies = append(f.Policies[:i], f.Policies[i+1:]...)
				return nil
			}
		}
		return errors.New("unknown filter")
	})
	if err != nil {
		redirectMsg(w, r, "/filter", "err", "Not deleted: "+err.Error()+".")
		return
	}
	log.Printf("%s: %s deleted the filter %s", clientIP(r), s.user, id)
	redirectMsg(w, r, "/filter", "ok", "Filter deleted.")
}

// --- One filter: categories, file types, sites, schedules ----------------------------------

type filterPageData struct {
	Filter           FilterPolicy
	ContentList      any
	DefaultThreshold int
	Groups           []string
	IsDefault        bool
	Catalog          *catalog
	CatalogReady     bool
	Days             []string
	CategoryLabel    map[string]string
}

func (a *app) filterPage(w http.ResponseWriter, r *http.Request, s *session) {
	f := a.store.Snapshot().Filter
	p := f.Policy(r.PathValue("id"))
	if p == nil {
		http.NotFound(w, r)
		return
	}
	cat, ready := loadCatalog(a.cfg.catalogPath)
	labels := map[string]string{}
	for _, c := range cat.Categories {
		labels[c.Name] = c.Label
	}
	// Categories configured but missing from the catalog are still shown.
	for _, c := range append(append([]string(nil), p.Categories...), scheduleCategories(p)...) {
		if _, ok := labels[c]; !ok {
			cat.Categories = append(cat.Categories, catalogEntry{Name: c, Label: c})
			labels[c] = c
		}
	}
	a.renderNav(w, r, s, "filter", "filter", p.Name, filterPageData{
		Filter: *p, Groups: f.GroupsUsing(p.ID), IsDefault: p.ID == defaultPolicyID,
		ContentList: contentCategoryList, DefaultThreshold: defaultContentThreshold,
		Catalog: cat, CatalogReady: ready, Days: dayNames, CategoryLabel: labels,
	})
}

func scheduleCategories(p *FilterPolicy) []string {
	var out []string
	for _, sc := range p.Schedules {
		out = append(out, sc.Categories...)
	}
	return out
}

func (a *app) filterSettings(w http.ResponseWriter, r *http.Request, s *session) {
	id := r.PathValue("id")
	back := "/filter/" + id
	if err := r.ParseForm(); err != nil {
		redirectMsg(w, r, back, "err", "Invalid form.")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	desc := strings.TrimSpace(r.FormValue("description"))
	cats, badCats := cleanList(strings.Join(r.Form["category"], " "), validCategory, nil)
	exts, badExts := cleanList(r.FormValue("extensions"), extensionRe.MatchString, func(v string) string {
		return strings.TrimPrefix(strings.TrimPrefix(v, "*"), ".")
	})
	mimes, badMimes := cleanList(r.FormValue("mime"), mimeRe.MatchString, nil)
	contentCats, badContent := cleanList(strings.Join(r.Form["content_category"], " "), func(c string) bool {
		for _, k := range contentCategoryList {
			if k.Name == c {
				return true
			}
		}
		return false
	}, nil)
	phrases, badPhrases := cleanPhrases(r.FormValue("content_phrases"))
	threshold := defaultContentThreshold
	if t := strings.TrimSpace(r.FormValue("content_threshold")); t != "" {
		n, err := strconv.Atoi(t)
		if err != nil || n < 10 || n > 1000 {
			badContent = append(badContent, "threshold "+t+" (10-1000)")
		} else {
			threshold = n
		}
	}
	youtube := r.FormValue("youtube_restrict")
	if youtube != "" && youtube != "moderate" && youtube != "strict" {
		badContent = append(badContent, "YouTube mode "+youtube)
	}
	safeSearch := r.FormValue("safe_search") == "on"
	allowed, badAllowed := cleanDomains(r.FormValue("allowed"))
	blocked, badBlocked := cleanDomains(r.FormValue("blocked"))
	bad := append(append(append(append(badCats, badExts...), badMimes...), badAllowed...), badBlocked...)
	bad = append(append(bad, badContent...), badPhrases...)
	if len(bad) > 0 {
		redirectMsg(w, r, back, "err", "Not saved. Invalid values: "+strings.Join(bad, ", "))
		return
	}
	err := a.store.UpdateFilter(func(f *FilterSettings) error {
		p := f.Policy(id)
		if p == nil {
			return errors.New("unknown filter")
		}
		if name != "" && name != p.Name {
			if err := validatePolicyName(name, f, id); err != nil {
				return err
			}
			p.Name = name
		}
		if len(desc) > 200 {
			return errors.New("the description is too long")
		}
		p.Description = desc
		p.Categories, p.Extensions, p.MIME, p.Allowed, p.Blocked = cats, exts, mimes, allowed, blocked
		p.ContentCategories, p.ContentPhrases, p.ContentThreshold = contentCats, phrases, threshold
		p.SafeSearch, p.YouTubeRestrict = safeSearch, youtube
		return nil
	})
	if err != nil {
		redirectMsg(w, r, back, "err", "Not saved: "+err.Error()+".")
		return
	}
	log.Printf("%s: %s updated the filter %s (%d categories, %d extensions, %d MIME types, %d allowed, %d blocked)",
		clientIP(r), s.user, id, len(cats), len(exts), len(mimes), len(allowed), len(blocked))
	redirectMsg(w, r, back, "ok", "Saved. The filter applies the change within a few seconds.")
}

// cleanDomains validates a list of domains typed by the user.
func cleanDomains(raw string) (out, rejected []string) {
	for _, v := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t' || r == ';'
	}) {
		if d, ok := NormalizeDomain(v); ok {
			out = append(out, d)
		} else {
			rejected = append(rejected, v)
		}
	}
	return normalizeList(out), rejected
}

func (a *app) scheduleAdd(w http.ResponseWriter, r *http.Request, s *session) {
	id := r.PathValue("id")
	back := "/filter/" + id
	if err := r.ParseForm(); err != nil {
		redirectMsg(w, r, back, "err", "Invalid form.")
		return
	}
	sc := FilterSchedule{Days: r.Form["day"], From: strings.TrimSpace(r.FormValue("from")), To: strings.TrimSpace(r.FormValue("to")),
		Categories: r.Form["schedule_category"]}
	if err := validateSchedule(sc); err != nil {
		redirectMsg(w, r, back, "err", "Schedule not added: "+err.Error()+".")
		return
	}
	if err := a.store.UpdateFilter(func(f *FilterSettings) error {
		p := f.Policy(id)
		if p == nil {
			return errors.New("unknown filter")
		}
		p.Schedules = append(p.Schedules, sc)
		return nil
	}); err != nil {
		redirectMsg(w, r, back, "err", "Error while saving: "+err.Error())
		return
	}
	log.Printf("%s: %s added a schedule to %s: %v %s-%s %v", clientIP(r), s.user, id, sc.Days, sc.From, sc.To, sc.Categories)
	redirectMsg(w, r, back, "ok", "Schedule added.")
}

func (a *app) scheduleRemove(w http.ResponseWriter, r *http.Request, s *session) {
	id := r.PathValue("id")
	back := "/filter/" + id
	i, err := strconv.Atoi(r.FormValue("index"))
	if err == nil {
		err = a.store.UpdateFilter(func(f *FilterSettings) error {
			p := f.Policy(id)
			if p == nil {
				return errors.New("unknown filter")
			}
			if i < 0 || i >= len(p.Schedules) {
				return errors.New("unknown schedule")
			}
			p.Schedules = append(p.Schedules[:i], p.Schedules[i+1:]...)
			return nil
		})
	}
	if err != nil {
		redirectMsg(w, r, back, "err", "Not removed: "+err.Error())
		return
	}
	log.Printf("%s: %s removed schedule %d from %s", clientIP(r), s.user, i+1, id)
	redirectMsg(w, r, back, "ok", "Schedule removed.")
}

// --- Groups ------------------------------------------------------------------------------

type groupsPageData struct {
	Groups  []FilterGroup
	Filters []FilterPolicy
}

func (a *app) groupsPage(w http.ResponseWriter, r *http.Request, s *session) {
	f := a.store.Snapshot().Filter
	a.renderNav(w, r, s, "groups", "groups", "Groups", groupsPageData{Groups: f.Groups, Filters: f.Policies})
}

func (a *app) groupAdd(w http.ResponseWriter, r *http.Request, s *session) {
	nets, badNets := cleanList(r.FormValue("networks"), func(string) bool { return true }, nil)
	var cidrs []string
	for _, n := range nets {
		c, ok := normalizeNetwork(n)
		if !ok {
			badNets = append(badNets, n)
			continue
		}
		cidrs = append(cidrs, c)
	}
	users, _ := cleanList(r.FormValue("users"), func(u string) bool { return len(u) <= 256 }, nil)
	if len(badNets) > 0 {
		redirectMsg(w, r, "/groups", "err", "Not added. Invalid networks: "+strings.Join(badNets, ", "))
		return
	}
	g := FilterGroup{Name: r.FormValue("name"), Networks: cidrs, Users: users, Policy: r.FormValue("policy")}
	err := a.store.UpdateFilter(func(f *FilterSettings) error {
		if err := validateGroup(&g, f); err != nil {
			return err
		}
		f.Groups = append(f.Groups, g)
		return nil
	})
	if err != nil {
		redirectMsg(w, r, "/groups", "err", "Not added: "+err.Error()+".")
		return
	}
	log.Printf("%s: %s added group %q (%s)", clientIP(r), s.user, g.Name, g.Policy)
	redirectMsg(w, r, "/groups", "ok", "Group added.")
}

func (a *app) groupRemove(w http.ResponseWriter, r *http.Request, s *session) {
	name := r.FormValue("name")
	err := a.store.UpdateFilter(func(f *FilterSettings) error {
		for i, g := range f.Groups {
			if g.Name == name {
				f.Groups = append(f.Groups[:i], f.Groups[i+1:]...)
				return nil
			}
		}
		return errors.New("unknown group")
	})
	if err != nil {
		redirectMsg(w, r, "/groups", "err", "Not removed: "+err.Error())
		return
	}
	log.Printf("%s: %s removed group %q", clientIP(r), s.user, name)
	redirectMsg(w, r, "/groups", "ok", "Group removed.")
}

func (a *app) groupMove(w http.ResponseWriter, r *http.Request, s *session) {
	name, dir := r.FormValue("name"), r.FormValue("dir")
	err := a.store.UpdateFilter(func(f *FilterSettings) error {
		for i, g := range f.Groups {
			if g.Name != name {
				continue
			}
			j := i - 1
			if dir == "down" {
				j = i + 1
			}
			if j < 0 || j >= len(f.Groups) {
				return nil
			}
			f.Groups[i], f.Groups[j] = f.Groups[j], f.Groups[i]
			return nil
		}
		return errors.New("unknown group")
	})
	if err != nil {
		redirectMsg(w, r, "/groups", "err", err.Error())
		return
	}
	http.Redirect(w, r, "/groups", http.StatusSeeOther)
}

// --- HTTPS inspection ----------------------------------------------------------------------

type httpsPageData struct {
	Networks   []string
	Exceptions []string
	SSLBump    bool
}

func (a *app) httpsPage(w http.ResponseWriter, r *http.Request, s *session) {
	p := a.store.Snapshot()
	a.renderNav(w, r, s, "https", "https", "HTTPS inspection", httpsPageData{
		Networks: p.BumpNets, Exceptions: p.NoBump, SSLBump: a.cfg.sslBump,
	})
}

func (a *app) bumpNetAdd(w http.ResponseWriter, r *http.Request, s *session) {
	raw, _ := cleanList(r.FormValue("networks"), func(string) bool { return true }, nil)
	nets := a.store.Snapshot().BumpNets
	var bad []string
	for _, n := range raw {
		c, ok := normalizeNetwork(n)
		if !ok {
			bad = append(bad, n)
			continue
		}
		dup := false
		for _, e := range nets {
			dup = dup || e == c
		}
		if !dup {
			nets = append(nets, c)
		}
	}
	if len(bad) > 0 {
		redirectMsg(w, r, "/https", "err", "Not added. Invalid networks: "+strings.Join(bad, ", "))
		return
	}
	if err := a.store.SetBumpNets(nets); err != nil {
		redirectMsg(w, r, "/https", "err", "Error while saving: "+err.Error())
		return
	}
	log.Printf("%s: %s set the HTTPS decryption networks to %v", clientIP(r), s.user, nets)
	redirectMsg(w, r, "/https", "ok", "Saved. The proxy applies the change within a few seconds.")
}

func (a *app) bumpNetRemove(w http.ResponseWriter, r *http.Request, s *session) {
	n := r.FormValue("network")
	var out []string
	for _, e := range a.store.Snapshot().BumpNets {
		if e != n {
			out = append(out, e)
		}
	}
	if err := a.store.SetBumpNets(out); err != nil {
		redirectMsg(w, r, "/https", "err", "Error while saving: "+err.Error())
		return
	}
	log.Printf("%s: %s removed %s from the HTTPS decryption networks", clientIP(r), s.user, n)
	redirectMsg(w, r, "/https", "ok", "Removed: "+n)
}

// --- Filter block log --------------------------------------------------------------------

type filterLogData struct {
	Query   string
	Entries []FilterBlock
	Err     string
}

func (a *app) filterLogPage(w http.ResponseWriter, r *http.Request, s *session) {
	q := r.URL.Query().Get("q")
	entries, err := tailFilterLogs([]string{a.cfg.filterLog, a.dnsBlockLog()}, 8<<20, q, 500)
	d := filterLogData{Query: q, Entries: entries}
	if err != nil {
		d.Err = "No web filter blocks recorded yet."
	}
	a.renderNav(w, r, s, "filterlog", "logs", "Web filter blocks", d)
}

func (a *app) dnsBlockLog() string {
	return filepath.Join(filepath.Dir(a.cfg.filterLog), "dns-blocked.log")
}
