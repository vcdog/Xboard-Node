package snell

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestManagedTLSProbePolicyAndDNSDenial(t *testing.T) {
	if _, kind := ProbeManagedTLS(context.Background(), "127.0.0.1"); kind != "policy" {
		t.Fatalf("private SNI kind = %q", kind)
	}
	old := managedTLSLookupIP
	managedTLSLookupIP = func(context.Context, string) ([]net.IPAddr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "example.com"}
	}
	t.Cleanup(func() { managedTLSLookupIP = old })
	if _, kind := ProbeManagedTLS(context.Background(), "example.com"); kind != "dns" {
		t.Fatalf("DNS failure kind = %q", kind)
	}
}

func TestManagedTLSProbeTLS13Certificate(t *testing.T) {
	listener, cert := managedTLSTestServer(t, "example.com")
	defer listener.Close()
	oldLookup, oldDial, oldConfig := managedTLSLookupIP, managedTLSDialContext, managedTLSConfig
	managedTLSLookupIP = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}}, nil
	}
	managedTLSDialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}
	roots := x509.NewCertPool()
	roots.AddCert(certLeaf(t, cert))
	managedTLSConfig = func(sni string) *tls.Config {
		return &tls.Config{ServerName: sni, RootCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	}
	t.Cleanup(func() { managedTLSLookupIP, managedTLSDialContext, managedTLSConfig = oldLookup, oldDial, oldConfig })
	if _, kind := ProbeManagedTLS(context.Background(), "example.com"); kind != "ok" {
		t.Fatalf("valid certificate kind = %q", kind)
	}
	if _, kind := ProbeManagedTLS(context.Background(), "other.example.com"); kind != "certificate" {
		t.Fatalf("hostname mismatch kind = %q", kind)
	}
}

func certLeaf(t *testing.T, cert *tls.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func managedTLSTestServer(t *testing.T, name string) (net.Listener, *tls.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS13})
	go func() {
		for {
			conn, err := tlsListener.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	return tlsListener, cert
}

func TestManagedTLSAddresses(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "192.168.1.1", "198.51.100.12", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1", "2001:db8::1", "::1", "fc00::1", "64:ff9b::a00:1"} {
		if managedTLSPublic(netip.MustParseAddr(addr)) {
			t.Fatalf("unsafe target %s", addr)
		}
	}
	for _, addr := range []string{"192.0.3.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !managedTLSPublic(netip.MustParseAddr(addr)) {
			t.Fatalf("public target blocked %s", addr)
		}
	}
}
