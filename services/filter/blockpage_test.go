package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTestCA creates a CA like the squid container does (PEM cert + PKCS#8 key).
func writeTestCA(t *testing.T, dir string) *x509.CertPool {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mdweb Proxy CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	os.WriteFile(filepath.Join(dir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(filepath.Join(dir, "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
	pool := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(der)
	pool.AddCert(cert)
	return pool
}

func TestBlockPage(t *testing.T) {
	dir := t.TempDir()
	b := newBlockPageServer(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	var logged []string
	b.logf = func(r *http.Request, host string) { logged = append(logged, host) }

	// HTTPS before the CA exists: the handshake fails, later it works
	srv := httptest.NewUnstartedServer(b.handler())
	srv.TLS = &tls.Config{GetCertificate: b.getCertificate}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	dial := func(pool *x509.CertPool, name string) (*http.Response, error) {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name}}
		tr.Dial = func(_, _ string) (net.Conn, error) { return net.Dial("tcp", addr) }
		req, _ := http.NewRequest("GET", "https://"+name+"/some/page", nil)
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		return (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
	}
	if _, err := dial(x509.NewCertPool(), "ads.example"); err == nil {
		t.Fatal("handshake must fail while the CA does not exist")
	}
	pool := writeTestCA(t, dir)
	resp, err := dial(pool, "ads.example")
	if err != nil {
		t.Fatalf("with the CA: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(body), "blocked by the DNS filter") || !strings.Contains(string(body), "ads.example") {
		t.Fatalf("page: %d %s", resp.StatusCode, body)
	}
	if resp.TLS.PeerCertificates[0].DNSNames[0] != "ads.example" {
		t.Fatalf("certificate name: %v", resp.TLS.PeerCertificates[0].DNSNames)
	}
	// a second name gets its own certificate, the first comes from the cache
	if _, err := dial(pool, "tracker.example"); err != nil {
		t.Fatal(err)
	}
	if len(b.cache) != 2 {
		t.Fatalf("cache: %d", len(b.cache))
	}

	// plain HTTP, and a background request (image) gets an empty answer
	h := httptest.NewServer(b.handler())
	defer h.Close()
	req, _ := http.NewRequest("GET", h.URL+"/", nil)
	req.Host = "evil.example"
	req.Header.Set("Accept", "text/html")
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "evil.example") {
		t.Fatalf("http page: %s", body)
	}
	req.Header.Set("Accept", "image/avif,image/webp")
	resp, _ = http.DefaultClient.Do(req)
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || len(body) != 0 {
		t.Fatalf("background request: %d %q", resp.StatusCode, body)
	}
	if strings.Join(logged, ",") != "ads.example,tracker.example,evil.example" {
		t.Fatalf("logged: %v", logged)
	}
}
