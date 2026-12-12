package main

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// --- Web filter: categories, file types, schedules ------------------------------------

type filterPageData struct {
	Settings      *FilterSettings
	Catalog       *catalog
	CatalogReady  bool
	Days          []string
	CategoryLabel map[string]string
}

func (a *app) filterPage(w http.ResponseWriter, r *http.Request, s *session) {
	p := a.store.Snapshot()
	cat, ready := loadCatalog(a.cfg.catalogPath)
	labels := map[string]string{}
	for _, c := range cat.Categories {
		labels[c.Name] = c.Label
	}
	// Categories configured but missing from the catalog are still shown.
	for _, c := range p.Filter.Categories {
		if _, ok := labels[c]; !ok {
			cat.Categories = append(cat.Categories, catalogEntry{Name: c, Label: c})
			labels[c] = c
		}
	}
	a.renderNav(w, r, s, "filter", "filter", "Web filter", filterPageData{
		Settings: p.Filter, Catalog: cat, CatalogReady: ready, Days: dayNames, CategoryLabel: labels,
	})
}

func (a *app) filterSettings(w http.ResponseWriter, r *http.Request, s *session) {
	if err := r.ParseForm(); err != nil {
		redirectMsg(w, r, "/filter", "err", "Invalid form.")
		return
	}
	cats, badCats := cleanList(strings.Join(r.Form["category"], " "), validCategory, nil)
	exts, badExts := cleanList(r.FormValue("extensions"), extensionRe.MatchString, func(v string) string {
		return strings.TrimPrefix(strings.TrimPrefix(v, "*"), ".")
	})
	mimes, badMimes := cleanList(r.FormValue("mime"), mimeRe.MatchString, nil)
	if bad := append(append(badCats, badExts...), badMimes...); len(bad) > 0 {
		redirectMsg(w, r, "/filter", "err", "Not saved. Invalid values: "+strings.Join(bad, ", "))
		return
	}
	err := a.store.UpdateFilter(func(f *FilterSettings) error {
		f.Categories, f.Extensions, f.MIME = cats, exts, mimes
		return nil
	})
	if err != nil {
		redirectMsg(w, r, "/filter", "err", "Error while saving: "+err.Error())
		return
	}
	log.Printf("%s: %s updated the web filter (%d categories, %d extensions, %d MIME types)", clientIP(r), s.user, len(cats), len(exts), len(mimes))
	redirectMsg(w, r, "/filter", "ok", "Saved. The filter applies the change within a few seconds.")
}

func (a *app) scheduleAdd(w http.ResponseWriter, r *http.Request, s *session) {
	if err := r.ParseForm(); err != nil {
		redirectMsg(w, r, "/filter", "err", "Invalid form.")
		return
	}
	sc := FilterSchedule{Days: r.Form["day"], From: strings.TrimSpace(r.FormValue("from")), To: strings.TrimSpace(r.FormValue("to")),
		Categories: r.Form["schedule_category"]}
	if err := validateSchedule(sc); err != nil {
		redirectMsg(w, r, "/filter", "err", "Schedule not added: "+err.Error()+".")
		return
	}
	if err := a.store.UpdateFilter(func(f *FilterSettings) error {
		f.Schedules = append(f.Schedules, sc)
		return nil
	}); err != nil {
		redirectMsg(w, r, "/filter", "err", "Error while saving: "+err.Error())
		return
	}
	log.Printf("%s: %s added a schedule %v %s-%s %v", clientIP(r), s.user, sc.Days, sc.From, sc.To, sc.Categories)
	redirectMsg(w, r, "/filter", "ok", "Schedule added.")
}

func (a *app) scheduleRemove(w http.ResponseWriter, r *http.Request, s *session) {
	i, err := strconv.Atoi(r.FormValue("index"))
	if err == nil {
		err = a.store.UpdateFilter(func(f *FilterSettings) error {
			if i < 0 || i >= len(f.Schedules) {
				return errors.New("unknown schedule")
			}
			f.Schedules = append(f.Schedules[:i], f.Schedules[i+1:]...)
			return nil
		})
	}
	if err != nil {
		redirectMsg(w, r, "/filter", "err", "Not removed: "+err.Error())
		return
	}
	log.Printf("%s: %s removed schedule %d", clientIP(r), s.user, i+1)
	redirectMsg(w, r, "/filter", "ok", "Schedule removed.")
}

// --- Groups ------------------------------------------------------------------------------

func (a *app) groupsPage(w http.ResponseWriter, r *http.Request, s *session) {
	p := a.store.Snapshot()
	a.renderNav(w, r, s, "groups", "groups", "Groups", p.Filter.Groups)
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
		if err := validateGroup(&g, f.Groups); err != nil {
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
	entries, err := tailFilterLog(a.cfg.filterLog, 8<<20, q, 500)
	d := filterLogData{Query: q, Entries: entries}
	if err != nil {
		d.Err = "No web filter blocks recorded yet."
	}
	a.renderNav(w, r, s, "filterlog", "logs", "Web filter blocks", d)
}
