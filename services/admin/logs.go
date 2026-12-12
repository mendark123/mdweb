package main

import (
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// LogEntry is one access.log line in Squid's native format:
// time elapsed client code/status bytes method url user hierarchy/peer type
type LogEntry struct {
	Time    time.Time
	Client  string
	Result  string // ex. TCP_DENIED/403
	Bytes   string
	Method  string
	URL     string
	User    string
	Blocked bool
}

func parseSquidLine(line string) (LogEntry, bool) {
	f := strings.Fields(line)
	if len(f) < 10 {
		return LogEntry{}, false
	}
	ts, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return LogEntry{}, false
	}
	e := LogEntry{
		Time:   time.Unix(int64(ts), 0),
		Client: f[2],
		Result: f[3],
		Bytes:  f[4],
		Method: f[5],
		URL:    f[6],
		User:   f[7],
	}
	if e.User == "-" {
		e.User = ""
	}
	e.Blocked = strings.Contains(e.Result, "DENIED") || strings.HasSuffix(e.Result, "/403")
	return e, true
}

// tailLines returns the complete lines in the last maxBytes of a file.
func tailLines(path string, maxBytes int64) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	start := st.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	if start > 0 && len(lines) > 0 {
		lines = lines[1:] // the first line may be cut
	}
	return lines, nil
}

// tailLog reads the last maxBytes of the file and returns the entries, newest first,
// filtered by text (client, URL, user) and optionally only the blocked ones.
func tailLog(path string, maxBytes int64, query string, onlyBlocked bool, limit int) ([]LogEntry, error) {
	lines, err := tailLines(path, maxBytes)
	if err != nil {
		return nil, err
	}
	query = strings.ToLower(strings.TrimSpace(query))
	var out []LogEntry
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		e, ok := parseSquidLine(lines[i])
		if !ok {
			continue
		}
		if onlyBlocked && !e.Blocked {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(e.Client+" "+e.URL+" "+e.User), query) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}
