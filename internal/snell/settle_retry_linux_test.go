//go:build linux

package snell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func stagedSettlementReporter(t *testing.T, c *ControlClient) *AccountingReporter {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	a, err := OpenAccountingReporter(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if err = a.Begin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = a.Capture(map[int][2]int64{1: {3, 9}}, map[int64]string{1: strings.Repeat("b", 64)}); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSettlementLostResponseRetriesImmutableHead(t *testing.T) {
	var attempts, charges atomic.Int32
	var first []byte
	var mu sync.Mutex
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var got TrafficReport
		if err = json.Unmarshal(raw, &got); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		digest, err := ReceiptDigest(got)
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		n := attempts.Add(1)
		mu.Lock()
		if n == 1 {
			first = append([]byte(nil), raw...)
			charges.Add(1)
		} else if !bytes.Equal(first, raw) {
			t.Error("settlement body changed across retry")
		}
		mu.Unlock()
		if n == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(Receipt{NodeID: got.NodeID, ReportID: got.ReportID, Digest: digest, Status: "duplicate", Charged: true})
	}))
	var events []string
	c = c.BillingPreview().WithSettlementObserver(func(event string) { events = append(events, event) })
	a := stagedSettlementReporter(t, c)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := OpenAccountingReporter(c, a.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if err = b.BeginSettlement(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 || charges.Load() != 1 || len(b.state.Pending) != 0 {
		t.Fatal("settlement was not idempotently recovered", attempts.Load(), charges.Load(), len(b.state.Pending))
	}
	if strings.Join(events, ",") != "retry_transport,recovered" {
		t.Fatal("unexpected events", events)
	}
}

func TestSettlementBackoffCancellation(t *testing.T) {
	var attempts atomic.Int32
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	c = c.BillingPreview().WithSettlementObserver(func(event string) {
		if event == "retry_http" {
			cancel()
		}
	})
	a := stagedSettlementReporter(t, c)
	started := time.Now()
	err := a.DrainSettlement(ctx)
	if !errors.Is(err, context.Canceled) || attempts.Load() != 1 || time.Since(started) > 200*time.Millisecond || len(a.state.Pending) != 1 {
		t.Fatal("cancellation did not bound retry backoff", err, attempts.Load(), time.Since(started), len(a.state.Pending))
	}
}

func TestSettlementExhaustedRetainsAndLatchesPending(t *testing.T) {
	var attempts atomic.Int32
	var events []string
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	c = c.BillingPreview().WithSettlementObserver(func(event string) { events = append(events, event) })
	a := stagedSettlementReporter(t, c)
	err := a.DrainSettlement(context.Background())
	if !errors.Is(err, ErrSettlementTransient) || attempts.Load() != 3 || len(a.state.Pending) != 1 {
		t.Fatal("transient exhaustion contract", err, attempts.Load(), len(a.state.Pending))
	}
	if strings.Join(events, ",") != "retry_http,retry_http,exhausted" {
		t.Fatal("unexpected events", events)
	}
	if second := a.DrainSettlement(context.Background()); !errors.Is(second, ErrSettlementTransient) || attempts.Load() != 3 {
		t.Fatal("terminal failure was resent", second, attempts.Load())
	}
}

func TestSettlementClientTimeoutIsTransient(t *testing.T) {
	var attempts atomic.Int32
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		time.Sleep(100 * time.Millisecond)
	}))
	c.http.Timeout = 20 * time.Millisecond
	a := stagedSettlementReporter(t, c.BillingPreview())
	err := a.DrainSettlement(context.Background())
	if !errors.Is(err, ErrSettlementTransient) || attempts.Load() != 3 || len(a.state.Pending) != 1 {
		t.Fatal("client timeout was not transient", err, attempts.Load(), len(a.state.Pending))
	}
}

func TestSettlementRejectedOrInvalidDoesNotRetry(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		target  error
	}{
		{"denied", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }, ErrControlDenied},
		{"invalid receipt", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(Receipt{NodeID: 11, ReportID: strings.Repeat("f", 32), Digest: strings.Repeat("0", 64), Status: "recorded", Charged: true})
		}, ErrSettlementInvalid},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var attempts atomic.Int32
			var events []string
			c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { attempts.Add(1); test.handler(w, r) }))
			c = c.BillingPreview().WithSettlementObserver(func(event string) { events = append(events, event) })
			a := stagedSettlementReporter(t, c)
			err := a.DrainSettlement(context.Background())
			if !errors.Is(err, test.target) || attempts.Load() != 1 || len(a.state.Pending) != 1 || strings.Join(events, ",") != "rejected" {
				t.Fatal("rejected settlement contract", err, attempts.Load(), len(a.state.Pending), events)
			}
			_ = a.DrainSettlement(context.Background())
			if attempts.Load() != 1 {
				t.Fatal("rejected settlement was resent")
			}
		})
	}
}

func TestSettlementCapacityReopensSameFIFO(t *testing.T) {
	var attempts atomic.Int32
	var original []byte
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if attempts.Add(1) == 1 {
			original = raw
			w.WriteHeader(507)
			return
		}
		if !bytes.Equal(raw, original) {
			t.Error("changed report on recovery")
		}
		var report TrafficReport
		if json.Unmarshal(raw, &report) != nil {
			t.Error("report")
			return
		}
		digest, _ := ReceiptDigest(report)
		json.NewEncoder(w).Encode(Receipt{NodeID: report.NodeID, ReportID: report.ReportID, Digest: digest, Status: "duplicate", Charged: true})
	}))
	var events []string
	c = c.BillingPreview().WithSettlementObserver(func(event string) { events = append(events, event) })
	a := stagedSettlementReporter(t, c)
	err := a.DrainSettlement(context.Background())
	if !errors.Is(err, ErrSettlementCapacity) || attempts.Load() != 1 || len(a.state.Pending) != 1 || strings.Join(events, ",") != "capacity_507" {
		t.Fatal("capacity must preserve head", err, events)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := OpenAccountingReporter(c, a.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err = b.BeginSettlement(context.Background()); err != nil || attempts.Load() != 2 || len(b.state.Pending) != 0 {
		t.Fatal("failed recover", err)
	}
}
