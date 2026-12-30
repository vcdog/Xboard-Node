//go:build linux && xboard_snell_preview

package snellctl

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"testing"
	"time"
)

func TestShadowProbe(t *testing.T) {
	for _, v := range []string{"", "127.0.0.1", "http://example.com", "bad sni", "example.com:443"} {
		var out, errs bytes.Buffer
		if Run([]string{"config", "shadowtls-probe", "--sni", v}, &out, &errs, "test") == 0 || out.Len() != 0 {
			t.Fatal("invalid SNI accepted")
		}
	}
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addr := srv.Listener.Addr().String()
	if _, e := probeShadow(ctx, addr, "example.com", pool); e != nil {
		t.Fatal(e)
	}
	if _, e := probeShadow(ctx, addr, "wrong.invalid", pool); e == nil {
		t.Fatal("wrong name accepted")
	}
	if _, e := probeShadow(ctx, addr, "example.com", x509.NewCertPool()); e == nil {
		t.Fatal("untrusted certificate accepted")
	}
	old := httptest.NewUnstartedServer(nil)
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	old.StartTLS()
	defer old.Close()
	if _, e := probeShadow(ctx, old.Listener.Addr().String(), "example.com", pool); e == nil {
		t.Fatal("TLS 1.2 accepted")
	}
	expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	if _, e := probeShadow(expired, addr, "example.com", pool); e == nil || e.Error() != "TLS probe timed out" {
		t.Fatalf("deadline: %v", e)
	}
}
