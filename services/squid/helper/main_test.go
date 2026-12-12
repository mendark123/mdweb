package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestHelper(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		block := q.Get("host") == "facebook.com" && q.Get("client") == "192.168.1.10" && q.Get("user") == `COMPANY\john`
		json.NewEncoder(w).Encode(map[string]bool{"block": block})
	}))
	defer srv.Close()
	c := &checker{base: srv.URL, failOpen: true, client: &http.Client{Timeout: time.Second}}
	in := strings.Join([]string{
		"0 facebook.com 192.168.1.10 COMPANY%5cjohn",
		"1 example.com 192.168.1.10 -",
		"2 - 192.168.1.10 -",
		"3 facebook.com 192.168.1.11 -",
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := run(c, strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	sort.Strings(lines)
	want := []string{"0 OK", "1 ERR", "2 ERR", "3 ERR"}
	if strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v, want %v", lines, want)
	}
}

func TestHelperFailMode(t *testing.T) {
	dead := &checker{base: "http://127.0.0.1:1", client: &http.Client{Timeout: 200 * time.Millisecond}}
	dead.failOpen = true
	if r := dead.answer([]string{"x.com", "1.2.3.4", "-"}); r != "ERR" {
		t.Fatalf("fail open: %s", r)
	}
	dead.failOpen = false
	if r := dead.answer([]string{"x.com", "1.2.3.4", "-"}); r != "OK" {
		t.Fatalf("fail closed: %s", r)
	}
}
