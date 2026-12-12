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

// Sync brings Technitium to the desired list and returns the list actually applied.
func (t *Technitium) Sync(ctx context.Context, desired, pushed []string) ([]string, error) {
	want := toSet(desired)
	have := toSet(pushed)

	var add, del []string
	for d := range want {
		if !have[d] {
			add = append(add, d)
		}
	}
	for d := range have {
		if !want[d] {
			del = append(del, d)
		}
	}
	if len(add) == 0 && len(del) == 0 {
		t.record(nil)
		return pushed, nil
	}

	token, err := t.login(ctx)
	if err != nil {
		t.record(err)
		return pushed, err
	}
	defer t.call(context.Background(), "/api/user/logout", token, url.Values{}) //nolint:errcheck

	applied := toSet(pushed)
	var firstErr error
	if len(add) > 0 {
		// import adds several domains in a single call
		if _, err := t.call(ctx, "/api/blocked/import", token, url.Values{"blockedZones": {strings.Join(add, ",")}}); err != nil {
			firstErr = err
		} else {
			for _, d := range add {
				applied[d] = true
			}
		}
	}
	for _, d := range del {
		if _, err := t.call(ctx, "/api/blocked/delete", token, url.Values{"domain": {d}}); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		delete(applied, d)
	}
	t.record(firstErr)
	out := make([]string, 0, len(applied))
	for d := range applied {
		out = append(out, d)
	}
	return out, firstErr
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

// RunSync runs the synchronization on every change (trigger) and periodically.
func RunSync(ctx context.Context, t *Technitium, store *Store, trigger <-chan struct{}) {
	doSync := func() {
		p := store.Snapshot()
		c, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		applied, err := t.Sync(c, p.Blocked, p.DNSPushed)
		if err != nil {
			log.Printf("DNS sync: %v", err)
		}
		if err := store.SetDNSPushed(applied); err != nil {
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
