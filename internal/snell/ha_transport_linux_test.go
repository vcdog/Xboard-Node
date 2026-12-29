//go:build linux

package snell

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type haRoundTripFunc func(*http.Request) (*http.Response, error)

func (f haRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHAMachineLeaseRetainsTransientTemporaryDNSFailure(t *testing.T) {
	c, err := NewControlClient("https://machine-dns.example.invalid", strings.Repeat("a", 64), 7, 11)
	if err != nil {
		t.Fatal(err)
	}
	c.nodeID = 0
	c.http.Transport = haRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "dial", URL: "https://machine-dns.example.invalid", Err: &net.DNSError{
			Err: "temporary resolver failure", Name: "machine-dns.example.invalid", IsTemporary: true,
		}}
	})
	before := time.Now()
	lease := MachineInventoryLease{Nodes: []int64{11, 12}, ReceivedAt: before, ValidUntil: before.Add(20 * time.Second)}
	_, _, err = c.InventoryWithLease(context.Background(), 8, nil, nil, &lease)
	if err == nil || ControlFailure(err) != ControlFailureTransient {
		t.Fatalf("temporary DNS was not classified as transient: %v (%v)", err, ControlFailure(err))
	}
	if !lease.RetainOnFailure(time.Now(), err) || len(lease.Nodes) != 2 || !lease.Valid(time.Now()) {
		t.Fatalf("valid lease was not retained: %+v", lease)
	}
}

func TestHAMachineLeaseRejectsUntrustedTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("untrusted TLS request reached the test server")
	}))
	defer srv.Close()
	c, err := NewControlClient(srv.URL, strings.Repeat("a", 64), 7, 11)
	if err != nil {
		t.Fatal(err)
	}
	c.nodeID = 0
	before := time.Now()
	lease := MachineInventoryLease{Nodes: []int64{11}, ReceivedAt: before, ValidUntil: before.Add(20 * time.Second)}
	_, _, err = c.InventoryWithLease(context.Background(), 8, nil, nil, &lease)
	if err == nil || ControlFailure(err) == ControlFailureTransient {
		t.Fatalf("untrusted TLS was incorrectly retained as transient: %v (%v)", err, ControlFailure(err))
	}
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	if errors.As(err, &unknown) || errors.As(err, &hostname) || lease.RetainOnFailure(time.Now(), err) {
		t.Fatalf("untrusted TLS crossed the authorization boundary: %v", err)
	}
	if len(lease.Nodes) != 1 || !lease.Valid(time.Now()) {
		t.Fatalf("lease state was unexpectedly changed: %+v", lease)
	}
}
