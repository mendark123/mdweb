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
	// ISTag returns the ISTag of the current policy.
	ISTag() string
	// Decide looks at the ICAP request and its encapsulated HTTP headers.
	Decide(req *icapRequest) Verdict
	// Inspect is called with the (possibly truncated) body when Decide asked
	// for it; it returns nil to allow.
	Inspect(req *icapRequest, body []byte) *BlockResponse
}

// Verdict is the decision taken on headers.
type Verdict struct {
	Block   *BlockResponse // send this response instead
	Inspect bool           // read the body and call Inspect
	ReqHdr  []byte         // REQMOD: replacement request headers (requests without a body only)
}

// maxInspectBody is the largest body kept in memory for content analysis.
const maxInspectBody = 4 << 20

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

// readBody reads chunked body data until the terminating zero chunk and
// passes every chunk to sink (which may be nil).
func (req *icapRequest) readBody(br *bufio.Reader, sink func(size int64, r io.Reader) error) error {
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
		lr := io.LimitReader(br, size)
		if sink != nil {
			if err := sink(size, lr); err != nil {
				return err
			}
		}
		if _, err := io.Copy(io.Discard, lr); err != nil { // whatever the sink did not read
			return err
		}
		if err := expectCRLF(br); err != nil {
			return err
		}
	}
}

// copyBody reads chunked body data until the terminating zero chunk.
// With w == nil the data is discarded; otherwise it is re-chunked into w.
func (req *icapRequest) copyBody(br *bufio.Reader, w io.Writer) error {
	if w == nil {
		return req.readBody(br, nil)
	}
	return req.readBody(br, func(size int64, r io.Reader) error {
		fmt.Fprintf(w, "%x\r\n", size)
		if _, err := io.CopyN(w, r, size); err != nil {
			return err
		}
		_, err := io.WriteString(w, "\r\n")
		return err
	})
}

// bufferBody appends the body data to buf, keeping at most limit bytes
// (limit < 0: everything). It returns true if data was dropped.
func (req *icapRequest) bufferBody(br *bufio.Reader, buf *bytes.Buffer, limit int) (bool, error) {
	truncated := false
	err := req.readBody(br, func(size int64, r io.Reader) error {
		if limit >= 0 && buf.Len()+int(size) > limit {
			truncated = true
			_, err := io.CopyN(buf, r, int64(max(limit-buf.Len(), 0)))
			return err
		}
		_, err := io.CopyN(buf, r, size)
		return err
	})
	return truncated, err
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
	var body bytes.Buffer
	if req.BodyName != "" && req.preview {
		if _, err := req.bufferBody(br, &body, -1); err != nil {
			return err
		}
	}

	v := s.Handler.Decide(req)

	// The rest of the body, if the client did not use preview (or the preview did not contain it all).
	bodyPending := req.BodyName != "" && (!req.preview || !req.ieof)

	if v.Block != nil {
		if bodyPending && !req.preview {
			// No preview: the client sends the whole body anyway; discard it.
			if err := req.copyBody(br, nil); err != nil {
				return err
			}
		}
		// After a preview the client waits for our answer and sends nothing more.
		writeBlock(bw, istag, v.Block)
		return nil
	}

	if v.Inspect && req.BodyName != "" {
		return s.inspect(req, br, bw, istag, &body, bodyPending)
	}

	if v.ReqHdr != nil && req.Method == "REQMOD" {
		return modifiedRequest(req, br, bw, istag, v.ReqHdr, &body, bodyPending)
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

// inspect reads the body (asking for it with "100 Continue" after a preview),
// lets the handler analyze it and answers.
func (s *Server) inspect(req *icapRequest, br *bufio.Reader, bw *bufio.Writer, istag string, body *bytes.Buffer, pending bool) error {
	allow204 := req.allow204()
	limit := maxInspectBody
	if !allow204 {
		limit = -1 // the body must be sent back unchanged: keep all of it
	}
	if pending {
		if req.preview {
			io.WriteString(bw, "ICAP/1.0 100 Continue\r\n\r\n")
			if err := bw.Flush(); err != nil {
				return err
			}
		}
		if _, err := req.bufferBody(br, body, limit); err != nil {
			return err
		}
	}
	inspected := body.Bytes()
	if len(inspected) > maxInspectBody {
		inspected = inspected[:maxInspectBody]
	}
	if block := s.Handler.Inspect(req, inspected); block != nil {
		writeBlock(bw, istag, block)
		return nil
	}
	if allow204 {
		fmt.Fprintf(bw, "ICAP/1.0 204 No Content\r\nISTag: %s\r\nEncapsulated: null-body=0\r\n\r\n", istag)
		return nil
	}
	// Send the message back unchanged, with the body we read (for RESPMOD
	// without the request headers, see echo).
	var enc []string
	var hdrs bytes.Buffer
	if len(req.ReqHdr) > 0 && req.Method == "REQMOD" {
		enc = append(enc, fmt.Sprintf("req-hdr=%d", hdrs.Len()))
		hdrs.Write(req.ReqHdr)
	}
	if len(req.ResHdr) > 0 {
		enc = append(enc, fmt.Sprintf("res-hdr=%d", hdrs.Len()))
		hdrs.Write(req.ResHdr)
	}
	enc = append(enc, fmt.Sprintf("%s=%d", req.BodyName, hdrs.Len()))
	fmt.Fprintf(bw, "ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: %s\r\n\r\n", istag, strings.Join(enc, ", "))
	bw.Write(hdrs.Bytes())
	if body.Len() > 0 {
		fmt.Fprintf(bw, "%x\r\n", body.Len())
		bw.Write(body.Bytes())
		io.WriteString(bw, "\r\n")
	}
	io.WriteString(bw, "0\r\n\r\n")
	return nil
}

func echo(req *icapRequest, br *bufio.Reader, bw *bufio.Writer, istag string) error {
	var enc []string
	var hdrs bytes.Buffer
	// A RESPMOD response carries only the response (RFC 3507, 4.9.2): Squid
	// rejects a req-hdr section there as an ICAP protocol error.
	if len(req.ReqHdr) > 0 && req.Method == "REQMOD" {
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

// modifiedRequest sends the request back with new headers and its body unchanged.
func modifiedRequest(req *icapRequest, br *bufio.Reader, bw *bufio.Writer, istag string, hdr []byte, preview *bytes.Buffer, pending bool) error {
	if req.BodyName == "" {
		fmt.Fprintf(bw, "ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: req-hdr=0, null-body=%d\r\n\r\n", istag, len(hdr))
		bw.Write(hdr)
		return nil
	}
	if pending && req.preview {
		// We need the rest of the body to send it back.
		io.WriteString(bw, "ICAP/1.0 100 Continue\r\n\r\n")
		if err := bw.Flush(); err != nil {
			return err
		}
	}
	fmt.Fprintf(bw, "ICAP/1.0 200 OK\r\nISTag: %s\r\nEncapsulated: req-hdr=0, req-body=%d\r\n\r\n", istag, len(hdr))
	bw.Write(hdr)
	if preview.Len() > 0 {
		fmt.Fprintf(bw, "%x\r\n", preview.Len())
		bw.Write(preview.Bytes())
		io.WriteString(bw, "\r\n")
	}
	if pending {
		if err := req.copyBody(br, bw); err != nil {
			return err
		}
	}
	io.WriteString(bw, "0\r\n\r\n")
	return nil
}
