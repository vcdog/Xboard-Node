//go:build linux

package snell

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestManagedTLSPolicy(t *testing.T) {
	const host = "tls.example.com"
	if NewManagedTLS(nil, nil) != nil || NewManagedTLS(nil, []string{"127.0.0.1"}) != nil || NewManagedTLS(&ShadowTLSNetwork{HandshakePort: 8443, SNI: host}, []string{host}) != nil {
		t.Fatal("unexpected remote access")
	}
	m := NewManagedTLS(nil, []string{host})
	now := time.Now()
	apply := func(rev int64, action, sni string, deadline int64) *ShadowTLSNetwork {
		data, _ := json.Marshal(tlsDirective{Revision: rev, Action: action, SNI: &sni, Deadline: deadline})
		return m.Apply(context.Background(), data, now)
	}
	until := now.Unix() + 180
	m.probe = func(ctx context.Context, s string) (int64, string) { return 42, "ok" }
	if apply(1, "commit", host, until) != nil || apply(1, "sync", "other.example.com", until) != nil {
		t.Fatal("unauthorized")
	}
	apply(1, "probe", host, until)
	for limit := time.Now().Add(time.Second); m.Report().Status == "probing" && time.Now().Before(limit); {
		time.Sleep(time.Millisecond)
	}
	if m.Report().Millis != 42 || apply(1, "commit", host, now.Unix()) != nil {
		t.Fatal("expired probe")
	}
	if v := apply(1, "commit", host, until); v == nil || v.SNI != host || m.Report().Status != "applied" {
		t.Fatal("commit")
	}
	apply(2, "sync", "", until)
	if apply(1, "sync", host, until) != nil {
		t.Fatal("stale revision")
	}
	if apply(3, "sync", host, 0) == nil {
		t.Fatal("restore confirmed policy")
	}
	if m.Apply(context.Background(), json.RawMessage(`{"revision":4,"action":"sync"}`), now) == nil {
		t.Fatal("missing target reset policy")
	}
	m.probe = func(ctx context.Context, s string) (int64, string) { <-ctx.Done(); return 0, "timeout" }
	apply(4, "probe", host, until)
	apply(4, "sync", "", until)
	if m.Report().Status != "synced" || m.effective != nil {
		t.Fatal("cancel superseded probe")
	}
}

func TestManagedTLSLeaseEnvelope(t *testing.T) {
	c, err := NewControlClient("https://fixture.example.com", strings.Repeat("a", 64), 7, 11)
	if err != nil {
		t.Fatal(err)
	}
	c.nodeID = 0
	m := NewManagedTLS(nil, []string{"tls.example.com"})
	c = c.WithTLSReport(m.Report())
	reply := `{"scope_id":7,"kind":"machine","native_machine_id":8,"nodes":[],"managed_tls":{"revision":1,"action":"sync","sni":"tls.example.com"}}`
	c.http.Transport = haRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		var body struct {
			Report *ManagedTLSReport `json:"managed_tls"`
		}
		if json.NewDecoder(req.Body).Decode(&body) != nil || body.Report == nil || len(body.Report.Allowed) != 1 {
			t.Fatal("missing policy capability")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply)), Header: make(http.Header)}, nil
	})
	var lease MachineInventoryLease
	fetch := func() error { _, _, err := c.InventoryWithLease(context.Background(), 8, nil, nil, &lease); return err }
	if err := fetch(); err != nil || len(lease.TLSDirective) > 0 {
		t.Fatal("unleased policy", err)
	}
	reply = strings.Replace(reply, `"nodes":[]`, `"nodes":[],"lease_seconds":30`, 1)
	if err := fetch(); err != nil || m.Apply(context.Background(), lease.TLSDirective, time.Now()) == nil {
		t.Fatal("leased policy missing", err)
	}
	reply = strings.Replace(reply, `"scope_id":7`, `"scope_id":9`, 1)
	if fetch() == nil {
		t.Fatal("wrong scope accepted")
	}
}
