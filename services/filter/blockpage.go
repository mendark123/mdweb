package main

// Block page for domains blocked in DNS.
//
// Technitium answers blocked domains with the mdweb address
// (blockingType=CustomAddress), so the browser connects to mdweb itself. This
// server answers on port 80 and, with a certificate for the requested name
// signed by the mdweb CA, on port 443. Clients that trust the CA see the block
// page; the others see a certificate warning, and the site stays blocked.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type blockPageServer struct {
	caCertPath, caKeyPath string

	mu      sync.Mutex
	caCert  *x509.Certificate
	caKey   crypto.Signer
	leafKey *ecdsa.PrivateKey
	cache   map[string]*tls.Certificate
	logf    func(r *http.Request, host string)
}

func newBlockPageServer(caCertPath, caKeyPath string) *blockPageServer {
	return &blockPageServer{caCertPath: caCertPath, caKeyPath: caKeyPath, cache: map[string]*tls.Certificate{}}
}

// loadCA reads the CA created by the squid container (retried until it exists).
func (b *blockPageServer) loadCALocked() error {
	if b.caCert != nil {
		return nil
	}
	certPEM, err := os.ReadFile(b.caCertPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(b.caKeyPath)
	if err != nil {
		return err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return errors.New("invalid CA PEM files")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return err
	}
	var key any
	if key, err = x509.ParsePKCS8PrivateKey(kb.Bytes); err != nil {
		if key, err = x509.ParsePKCS1PrivateKey(kb.Bytes); err != nil {
			if key, err = x509.ParseECPrivateKey(kb.Bytes); err != nil {
				return fmt.Errorf("CA key: %w", err)
			}
		}
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return errors.New("CA key cannot sign")
	}
	if b.leafKey == nil {
		if b.leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return err
		}
	}
	b.caCert, b.caKey = cert, signer
	return nil
}

func (b *blockPageServer) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	if name == "" {
		name = "mdweb-blocked"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if c := b.cache[name]; c != nil && time.Now().Before(c.Leaf.NotAfter.Add(-24*time.Hour)) {
		return c, nil
	}
	if err := b.loadCALocked(); err != nil {
		return nil, fmt.Errorf("block page CA not available yet: %w", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name, Organization: []string{"mdweb block page"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 30),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(name); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, b.caCert, &b.leafKey.PublicKey, b.caKey)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	c := &tls.Certificate{Certificate: [][]byte{der, b.caCert.Raw}, PrivateKey: b.leafKey, Leaf: leaf}
	if len(b.cache) > 10000 {
		b.cache = map[string]*tls.Certificate{}
	}
	b.cache[name] = c
	return c, nil
}

var dnsBlockTmpl = template.Must(template.New("dnsblock").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access blocked</title>
<style>
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#f4f5f7;color:#1f2933}
.box{max-width:560px;margin:12vh auto;background:#fff;border-radius:12px;padding:32px 36px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{margin:0 0 8px;font-size:24px;color:#b42318}p{line-height:1.5}
.url{word-break:break-all;background:#f4f5f7;padding:8px 10px;border-radius:6px;font-family:ui-monospace,monospace;font-size:14px}
.meta{color:#616e7c;font-size:13px;margin-top:24px}
</style></head><body><div class="box">
<h1>Access blocked</h1>
<p>This site is blocked by the DNS filter: it is on a list of malicious, advertising or otherwise blocked domains.</p>
<div class="url">{{.Host}}</div>
<p>If you need this site for work, please contact your IT department.</p>
<div class="meta">{{if .Client}}IP: {{.Client}} &middot; {{end}}{{.Time}} &middot; mdweb</div>
</div></body></html>`))

func (b *blockPageServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Mdweb-Block", "dns")
		// Images, scripts and other background requests (often ads) get an empty answer.
		if !strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if b.logf != nil {
			b.logf(r, host)
		}
		client, _, _ := net.SplitHostPort(r.RemoteAddr)
		var buf bytes.Buffer
		dnsBlockTmpl.Execute(&buf, map[string]string{"Host": host, "Client": client, "Time": time.Now().Format("2006-01-02 15:04:05")})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		w.Write(buf.Bytes())
	})
}

// runBlockPage serves the DNS block page on httpAddr and httpsAddr.
func runBlockPage(httpAddr, httpsAddr, caCert, caKey string, logf func(r *http.Request, host string)) error {
	b := newBlockPageServer(caCert, caKey)
	b.logf = logf
	errc := make(chan error, 2)
	go func() {
		srv := &http.Server{Addr: httpAddr, Handler: b.handler(), ReadHeaderTimeout: 10 * time.Second}
		errc <- srv.ListenAndServe()
	}()
	go func() {
		srv := &http.Server{Addr: httpsAddr, Handler: b.handler(), ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{GetCertificate: b.getCertificate, MinVersion: tls.VersionTLS12},
			ErrorLog:  log.New(discardTLSNoise{}, "", 0)}
		errc <- srv.ListenAndServeTLS("", "")
	}()
	log.Printf("DNS block page listening on %s (HTTP) and %s (HTTPS)", httpAddr, httpsAddr)
	return <-errc
}

// discardTLSNoise hides the handshake errors of clients that do not trust the CA.
type discardTLSNoise struct{}

func (discardTLSNoise) Write(p []byte) (int, error) { return len(p), nil }
