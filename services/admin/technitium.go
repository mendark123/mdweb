package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Technitium synchronizes the blocked domain list with Technitium DNS Server
// through its HTTP API (Blocked Zone).
type Technitium struct {
	BaseURL  string
	User     string
	Password string
	client   *http.Client

	mu       sync.Mutex
	lastSync time.Time
	lastErr  string
}

type DNSStatus struct {
	Enabled  bool
	LastSync time.Time
	LastErr  string
}

func NewTechnitium(baseURL, user, password string) *Technitium {
	return &Technitium{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		User:     user,
		Password: password,
		client:   &http.Client{Timeout: 20 * time.Second},
	}
}

func (t *Technitium) Status() DNSStatus {
	if t == nil {
		return DNSStatus{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return DNSStatus{Enabled: true, LastSync: t.lastSync, LastErr: t.lastErr}
}

type apiResponse struct {
	Status       string          `json:"status"`
	ErrorMessage string          `json:"errorMessage"`
	Token        string          `json:"token"`
	Response     json.RawMessage `json:"response"`
}

func (t *Technitium) call(ctx context.Context, path, token string, form url.Values) (*apiResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.BaseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var r apiResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: invalid response (HTTP %d)", path, resp.StatusCode)
	}
	if r.Status != "ok" {
		msg := r.ErrorMessage
		if msg == "" {
			msg = r.Status
		}
		return &r, fmt.Errorf("%s: %s", path, msg)
	}
	return &r, nil
}

func (t *Technitium) login(ctx context.Context) (string, error) {
	r, err := t.call(ctx, "/api/user/login", "", url.Values{"user": {t.User}, "pass": {t.Password}})
	if err != nil {
		return "", err
	}
	if r.Token == "" {
		return "", fmt.Errorf("login: missing token")
	}
	return r.Token, nil
}

// Zone lists kept in sync with Technitium.
const (
	zoneBlocked = "blocked" // Blocked Zone: always blocked
	zoneAllowed = "allowed" // Allowed Zone: never blocked, also not by the block lists
)

// Sync brings Technitium's blocked zone to the desired list (kept for callers
// that only sync blocked domains) and returns the list actually applied.
func (t *Technitium) Sync(ctx context.Context, desired, pushed []string) ([]string, error) {
	out, err := t.SyncZones(ctx, map[string][2][]string{zoneBlocked: {desired, pushed}})
	return out[zoneBlocked], err
}

// SyncZones brings each zone ("blocked", "allowed") from its pushed list to
// its desired list, with a single login, and returns what is applied per zone.
func (t *Technitium) SyncZones(ctx context.Context, zones map[string][2][]string) (map[string][]string, error) {
	type diff struct{ add, del []string }
	diffs := map[string]diff{}
	applied := map[string]map[string]bool{}
	changes := false
	for zone, lists := range zones {
		want, have := toSet(lists[0]), toSet(lists[1])
		var d diff
		for x := range want {
			if !have[x] {
				d.add = append(d.add, x)
			}
		}
		for x := range have {
			if !want[x] {
				d.del = append(d.del, x)
			}
		}
		diffs[zone] = d
		applied[zone] = toSet(lists[1])
		changes = changes || len(d.add) > 0 || len(d.del) > 0
	}
	result := func() map[string][]string {
		out := map[string][]string{}
		for zone, set := range applied {
			l := make([]string, 0, len(set))
			for x := range set {
				l = append(l, x)
			}
			out[zone] = l
		}
		return out
	}
	if !changes {
		t.record(nil)
		return result(), nil
	}

	token, err := t.login(ctx)
	if err != nil {
		t.record(err)
		return result(), err
	}
	defer t.call(context.Background(), "/api/user/logout", token, url.Values{}) //nolint:errcheck

	var firstErr error
	for zone, d := range diffs {
		if len(d.add) > 0 {
			// import adds several domains in a single call
			field := zone + "Zones" // blockedZones / allowedZones
			if _, err := t.call(ctx, "/api/"+zone+"/import", token, url.Values{field: {strings.Join(d.add, ",")}}); err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				for _, x := range d.add {
					applied[zone][x] = true
				}
			}
		}
		for _, x := range d.del {
			if _, err := t.call(ctx, "/api/"+zone+"/delete", token, url.Values{"domain": {x}}); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			delete(applied[zone], x)
		}
	}
	t.record(firstErr)
	return result(), firstErr
}

func (t *Technitium) record(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.lastErr = err.Error()
		return
	}
	t.lastErr = ""
	t.lastSync = time.Now()
}

func toSet(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, d := range l {
		m[d] = true
	}
	return m
}

// Configure applies DNS server settings (/api/settings/set).
func (t *Technitium) Configure(ctx context.Context, settings url.Values) error {
	token, err := t.login(ctx)
	if err != nil {
		return err
	}
	defer t.call(context.Background(), "/api/user/logout", token, url.Values{}) //nolint:errcheck
	_, err = t.call(ctx, "/api/settings/set", token, settings)
	return err
}

// RunSync runs the synchronization on every change (trigger) and periodically.
// settings, if not empty, are applied once (retried until they succeed).
func RunSync(ctx context.Context, t *Technitium, store *Store, trigger <-chan struct{}, settings url.Values) {
	configured := len(settings) == 0
	doSync := func() {
		if !configured {
			c, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := t.Configure(c, settings); err != nil {
				log.Printf("DNS settings: %v (retrying)", err)
			} else {
				configured = true
				log.Printf("DNS settings applied: %s", settings.Encode())
			}
			cancel()
		}
		p := store.Snapshot()
		c, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		applied, err := t.SyncZones(c, map[string][2][]string{
			zoneBlocked: {p.Blocked, p.DNSPushed},
			zoneAllowed: {p.Allowed, p.DNSAllowedPushed},
		})
		if err != nil {
			log.Printf("DNS sync: %v", err)
		}
		if err := store.SetDNSPushed(applied[zoneBlocked], applied[zoneAllowed]); err != nil {
			log.Printf("saving DNS state: %v", err)
		}
	}
	// Technitium may start more slowly than the admin service.
	select {
	case <-time.After(10 * time.Second):
	case <-ctx.Done():
		return
	}
	doSync()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			doSync()
		case <-tick.C:
			doSync()
		}
	}
}
