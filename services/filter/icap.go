package main

// A minimal ICAP server (RFC 3507) for REQMOD and RESPMOD.
//
// mdweb-filter decides on HTTP headers only (URL, client, content type), so it
// advertises "Preview: 0": Squid sends the encapsulated headers and an empty
// preview, and the filter answers 204 (allow, no modification) or 200 with a
// block page, without ever receiving the body. Clients that do not use preview
// are still supported: the body is streamed back unchanged or discarded.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

const (
	maxHeaderSection = 256 << 10 // max size of the encapsulated HTTP headers
	idleTimeout      = 10 * time.Minute
)

// Section is one entry of the Encapsulated header, e.g. "res-hdr=137".
type Section struct {
	Name   string
	Offset int
}

type icapRequest struct {
	Method   string
	URI      string
	Service  string
	Header   textproto.MIMEHeader
	Sections []Section
	ReqHdr   []byte // raw encapsulated HTTP request headers (may be empty)
	ResHdr   []byte // raw encapsulated HTTP response headers (RESPMOD)
	BodyName string // "req-body", "res-body" or "" (null-body)

	preview     bool // the client sent a Preview header
	previewDone bool // the preview has been read
	ieof        bool // the whole body fitted in the preview
}

func (r *icapRequest) allow204() bool {
	for _, v := range strings.Split(r.Header.Get("Allow"), ",") {
		if strings.TrimSpace(v) == "204" {
			return true
		}
	}
	return false
}

// Handler decides what to do with a REQMOD/RESPMOD request.
type Handler interface {
	// Options returns the ISTag of the current policy.
	ISTag() string
	// Decide returns nil to allow, or an HTTP response (headers + body) to send instead.
	Decide(req *icapRequest) *BlockResponse
}

type BlockResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

type Server struct {
	Handler        Handler
	MaxConnections int
}

func (s *Server) Serve(ln net.Listener) error {
	sem := make(chan struct{}, max(s.MaxConnections, 1))
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			s.serveConn(c)
		}()
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 64<<10)
	bw := bufio.NewWriterSize(c, 32<<10)
	for {
		c.SetReadDeadline(time.Now().Add(idleTimeout))
		req, err := readRequest(br)
		if err != nil {
			if !errors.Is(err, io.EOF) && !isTimeout(err) {
				var pe *protocolError
				if errors.As(err, &pe) {
					writeStatus(bw, 400, "Bad Request", s.Handler.ISTag())
					bw.Flush()
				}
				log.Printf("%s: %v", c.RemoteAddr(), err)
			}
			return
		}
		if err := s.handle(req, br, bw); err != nil {
			log.Printf("%s: %s %s: %v", c.RemoteAddr(), req.Method, req.Service, err)
			return
		}
		if err := bw.Flush(); err != nil {
			return
		}
		if strings.EqualFold(req.Header.Get("Connection"), "close") {
			return
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type protocolError struct{ msg string }

func (e *protocolError) Error() string { return "protocol error: " + e.msg }

func perr(format string, a ...any) error { return &protocolError{fmt.Sprintf(format, a...)} }

// readRequest reads the ICAP request line, the ICAP headers and the encapsulated
// HTTP header sections. The body (if any) is left in br.
func readRequest(br *bufio.Reader) (*icapRequest, error) {
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return nil, err
	}
	parts := strings.Fields(line)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "ICAP/1.") {
		return nil, perr("bad request line %q", line)
	}
	h, err := tp.ReadMIMEHeader()
	if err != nil && !(errors.Is(err, io.EOF) && len(h) > 0) {
		return nil, perr("bad headers: %v", err)
	}
	req := &icapRequest{Method: strings.ToUpper(parts[0]), URI: parts[1], Header: h}
	req.Service = serviceName(parts[1])

	if req.Method == "OPTIONS" {
		// OPTIONS has no encapsulated headers to read (null-body).
		return req, nil
	}
	if req.Method != "REQMOD" && req.Method != "RESPMOD" {
		return nil, perr("unsupported method %q", req.Method)
	}

	secs, err := parseEncapsulated(h.Get("Encapsulated"))
	if err != nil {
		return nil, err
	}
	req.Sections = secs
	_, req.preview = h["Preview"]

	// Everything before the body/null-body offset is header data.
	end := secs[len(secs)-1].Offset
	if end > maxHeaderSection {
		return nil, perr("encapsulated headers too large (%d bytes)", end)
	}
	raw := make([]byte, end)
	if _, err := io.ReadFull(br, raw); err != nil {
		return nil, perr("short encapsulated headers: %v", err)
	}
	for i, sec := range secs[:len(secs)-1] {
		next := secs[i+1].Offset
		if sec.Offset > next || next > len(raw) {
			return nil, perr("bad Encapsulated offsets")
		}
		switch sec.Name {
		case "req-hdr":
			req.ReqHdr = raw[sec.Offset:next]
		case "res-hdr":
			req.ResHdr = raw[sec.Offset:next]
		}
	}
	if last := secs[len(secs)-1].Name; last != "null-body" {
		req.BodyName = last
	}
	return req, nil
}

func serviceName(uri string) string {
	s := uri
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[i+1:]
	} else {
		s = ""
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, "/")
}

func parseEncapsulated(v string) ([]Section, error) {
	if v == "" {
		return nil, perr("missing Encapsulated header")
	}
	var secs []Section
	for _, p := range strings.Split(v, ",") {
		name, off, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			return nil, perr("bad Encapsulated %q", v)
		}
		n, err := strconv.Atoi(strings.TrimSpace(off))
		if err != nil || n < 0 {
			return nil, perr("bad Encapsulated offset %q", p)
		}
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "req-hdr", "res-hdr", "req-body", "res-body", "null-body", "opt-body":
		default:
			return nil, perr("unknown Encapsulated section %q", name)
		}
		if len(secs) > 0 && n < secs[len(secs)-1].Offset {
			return nil, perr("Encapsulated offsets not increasing")
		}
		secs = append(secs, Section{name, n})
	}
	last := secs[len(secs)-1].Name
	if last != "null-body" && last != "req-body" && last != "res-body" && last != "opt-body" {
		return nil, perr("Encapsulated must end with a body section")
	}
	return secs, nil
}

// readChunk reads one chunk header; it returns the size and whether "ieof" was set.
func readChunkHeader(br *bufio.Reader) (int64, bool, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, false, err
	}
	line = strings.TrimRight(line, "\r\n")
	sizeStr, ext, _ := strings.Cut(line, ";")
	size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
	if err != nil || size < 0 {
		return 0, false, perr("bad chunk size %q", line)
	}
	return size, strings.TrimSpace(ext) == "ieof", nil
}

func expectCRLF(br *bufio.Reader) error {
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimRight(line, "\r\n") != "" {
		return perr("expected CRLF after chunk")
	}
	return nil
}

// copyBody reads chunked body data until the terminating zero chunk.
// With w == nil the data is discarded; otherwise it is re-chunked into w.
// If stopAtPreview is set, it stops at the end of the preview.
func (req *icapRequest) copyBody(br *bufio.Reader, w io.Writer) error {
	for {
		size, ieof, err := readChunkHeader(br)
		if err != nil {
			return err
		}
		if size == 0 {
			// trailers (normally none) end with an empty line
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return err
				}
				if strings.TrimRight(line, "\r\n") == "" {
					break
				}
			}
			if req.preview && !req.previewDone {
				req.previewDone = true
				req.ieof = ieof
			}
			return nil
		}
		if w != nil {
			fmt.Fprintf(w, "%x\r\n", size)
			if _, err := io.CopyN(w, br, size); err != nil {
				return err
			}
			io.WriteString(w, "\r\n")
		} else if _, err := io.CopyN(io.Discard, br, size); err != nil {
			return err
		}
		if err := expectCRLF(br); err != nil {
			return err
		}
	}
}

func (s *Server) handle(req *icapRequest, br *bufio.Reader, bw *bufio.Writer) error {
	istag := s.Handler.ISTag()

	if req.Method == "OPTIONS" {
		methods := "REQMOD"
		if req.Service == "respmod" {
			methods = "RESPMOD"
		} else if req.Service != "reqmod" {
			writeStatus(bw, 404, "ICAP Service Not Found", istag)
			return nil
		}
		fmt.Fprintf(bw, "ICAP/1.0 200 OK\r\n"+
			"Methods: %s\r\n"+
			"Service: mdweb-filter\r\n"+
			"ISTag: %s\r\n"+
			"Allow: 204\r\n"+
			"Preview: 0\r\n"+
			"Transfer-Preview: *\r\n"+
			"Options-TTL: 300\r\n"+
			"Max-Connections: %d\r\n"+
			"Date: %s\r\n"+
			"Encapsulated: null-body=0\r\n\r\n",
			methods, istag, s.MaxConnections, time.Now().UTC().Format(http.TimeFormat))
		return nil
	}

	if (req.Method == "REQMOD" && req.Service != "reqmod") || (req.Method == "RESPMOD" && req.Service != "respmod") {
		if req.BodyName != "" {
			if err := req.copyBody(br, nil); err != nil {
				return err
			}
		}
		writeStatus(bw, 404, "ICAP Service Not Found", istag)
		return nil
	}

	// With a preview, read it now (it is empty with Preview: 0).
	if req.BodyName != "" && req.preview {
		if err := req.copyBody(br, nil); err != nil {
			return err
		}
	}

	block := s.Handler.Decide(req)

	// The rest of the body, if the client did not use preview (or the preview did not contain it all).
	bodyPending := req.BodyName != "" && (!req.preview || !req.ieof)

	if block != nil {
		if bodyPending && !req.preview {
			// No preview: the client sends the whole body anyway; discard it.
			if err := req.copyBody(br, nil); err != nil {
				return err
			}
		}
		// After a preview the client waits for our answer and sends nothing more.
		writeBlock(bw, istag, block)
		return nil
	}

	if req.preview || req.allow204() {
		if bodyPending && !req.preview {
			if err := req.copyBody(br, nil); err != nil {
				return err
			}
		}
		fmt.Fprintf(bw, "ICAP/1.0 204 No Content\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n", istag)
		return nil
	}

	// No preview and no "Allow: 204": echo the message back unchanged.
	return echo(req, br, bw, istag)
}

func echo(req *icapRequest, br *bufio.Reader, bw *bufio.Writer, istag string) error {
	var enc []string
	var hdrs bytes.Buffer
	if len(req.ReqHdr) > 0 {
		enc = append(enc, fmt.Sprintf("req-hdr=%d", hdrs.Len()))
		hdrs.Write(req.ReqHdr)
	}
	if len(req.ResHdr) > 0 {
		enc = append(enc, fmt.Sprintf("res-hdr=%d", hdrs.Len()))
		hdrs.Write(req.ResHdr)
	}
	if req.BodyName != "" {
		enc = append(enc, fmt.Sprintf("%s=%d", req.BodyName, hdrs.Len()))
	} else {
		enc = append(enc, fmt.Sprintf("null-body=%d", hdrs.Len()))
	}
	fmt.Fprintf(bw, "ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: %s\r\n\r\n", istag, strings.Join(enc, ", "))
	bw.Write(hdrs.Bytes())
	if req.BodyName != "" {
		if err := req.copyBody(br, bw); err != nil {
			return err
		}
		io.WriteString(bw, "0\r\n\r\n")
	}
	return nil
}

func writeStatus(bw *bufio.Writer, code int, text, istag string) {
	fmt.Fprintf(bw, "ICAP/1.0 %d %s\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n", code, text, istag)
}

func writeBlock(bw *bufio.Writer, istag string, b *BlockResponse) {
	var hdr bytes.Buffer
	fmt.Fprintf(&hdr, "HTTP/1.1 %d %s\r\n", b.Status, http.StatusText(b.Status))
	h := b.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set("Content-Length", strconv.Itoa(len(b.Body)))
	h.Set("Connection", "close")
	h.Write(&hdr)
	hdr.WriteString("\r\n")

	fmt.Fprintf(bw, "ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: res-hdr=0, res-body=%d\r\n\r\n", istag, hdr.Len())
	bw.Write(hdr.Bytes())
	if len(b.Body) > 0 {
		fmt.Fprintf(bw, "%x\r\n", len(b.Body))
		bw.Write(b.Body)
		io.WriteString(bw, "\r\n")
	}
	io.WriteString(bw, "0\r\n\r\n")
}

// parseHTTPRequest parses the encapsulated HTTP request headers.
func parseHTTPRequest(raw []byte) (*http.Request, error) {
	if len(raw) == 0 {
		return nil, errors.New("no request headers")
	}
	return http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
}

// parseHTTPResponse parses the encapsulated HTTP response headers.
func parseHTTPResponse(raw []byte, req *http.Request) (*http.Response, error) {
	if len(raw) == 0 {
		return nil, errors.New("no response headers")
	}
	return http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req)
}
