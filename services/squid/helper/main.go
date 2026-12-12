// mdweb-sni-check: Squid external ACL helper.
//
// For HTTPS that is not decrypted, Squid only knows the server name (SNI).
// This helper asks mdweb-filter whether that name is blocked for the client.
//
// squid.conf:
//
//	external_acl_type mdweb_sni concurrency=100 ... %ssl::>sni %SRC %un /opt/mdweb/mdweb-sni-check http://FILTER:1345 on
//
// Arguments: the filter check API base URL, and "on" (fail open: allow when
// the filter does not answer) or "off" (fail closed: block).
// Input lines:  <channel> <sni> <client-ip> <user>   (URL-encoded tokens)
// Output lines: <channel> OK   -> the ACL matches: the connection is blocked
//
//	<channel> ERR  -> no match: allowed
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type checker struct {
	base     string
	failOpen bool
	client   *http.Client
}

// check returns true if the connection must be blocked.
func (c *checker) check(sni, ip, user string) (bool, error) {
	q := url.Values{"host": {sni}, "client": {ip}, "user": {user}}
	resp, err := c.client.Get(c.base + "/v1/check?" + q.Encode())
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var r struct {
		Block bool `json:"block"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&r); err != nil {
		return false, err
	}
	return r.Block, nil
}

func unescape(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}

// answer computes the reply for one request line (without the channel ID).
func (c *checker) answer(fields []string) string {
	get := func(i int) string {
		if i < len(fields) {
			return unescape(fields[i])
		}
		return "-"
	}
	sni, ip, user := get(0), get(1), get(2)
	if sni == "" || sni == "-" {
		return "ERR"
	}
	block, err := c.check(sni, ip, user)
	if err != nil {
		log.Printf("mdweb-sni-check: %s: %v", sni, err)
		if c.failOpen {
			return "ERR"
		}
		return "OK"
	}
	if block {
		return "OK"
	}
	return "ERR"
}

func run(c *checker, in io.Reader, out io.Writer) error {
	var mu sync.Mutex
	var wg sync.WaitGroup
	w := bufio.NewWriter(out)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		channel := fields[0]
		wg.Add(1)
		go func() {
			defer wg.Done()
			reply := c.answer(fields[1:])
			mu.Lock()
			fmt.Fprintf(w, "%s %s\n", channel, reply)
			w.Flush()
			mu.Unlock()
		}()
	}
	wg.Wait()
	return sc.Err()
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mdweb-sni-check <filter-url> [on|off]")
		os.Exit(2)
	}
	c := &checker{
		base:     strings.TrimRight(os.Args[1], "/"),
		failOpen: len(os.Args) < 3 || os.Args[2] != "off",
		client:   &http.Client{Timeout: 3 * time.Second},
	}
	if err := run(c, os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}
