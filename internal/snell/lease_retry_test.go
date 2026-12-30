package snell

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLeaseRetryBounds(t *testing.T) {
	for _, code := range []int{0, 408, 500, 502, 503, 504} {
		for _, sec := range []int{1, 6, 15, 44, 60} {
			for n := 1; n <= 8; n++ {
				e := &ControlError{Class: ControlFailureTransient, Status: code, RetryAfter: time.Minute}
				got := LeaseRetryDelay(n, e, time.Duration(sec)*time.Second)
				if got < 1600*time.Millisecond || got > 10*time.Second || sec <= 6 && got > 2*time.Second || n == 1 && got > 2400*time.Millisecond {
					t.Fatalf("%d %ds attempt %d: %v", code, sec, n, got)
				}
				if ControlHTTPStatus(e) != code || ControlRetryAfter(e) != time.Minute {
					t.Fatal("hint changed")
				}
			}
		}
	}
	for _, tc := range []struct{ code, sec, hint int }{{429, 44, 60}, {503, 0, 60}, {503, -1, 60}, {503, 44, 7}, {429, 1, 300}} {
		hint := time.Duration(tc.hint) * time.Second
		err := fmt.Errorf("wrapped: %w", &ControlError{Class: ControlFailureTransient, Status: tc.code, RetryAfter: hint})
		if got := LeaseRetryDelay(1, err, time.Duration(tc.sec)*time.Second); got != hint {
			t.Fatalf("%+v: %s", tc, got)
		}
	}
	if RecoveryDelay(1, time.Minute) != time.Minute {
		t.Fatal("non-lease retry changed")
	}
}

func TestLeaseRetrySnapshotWire(t *testing.T) {
	for _, status := range []int{503, 429, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			client, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n == 2 {
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(status)
					return
				}
				var req struct {
					Nonce string `json:"nonce"`
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil {
					t.Error("bad request")
					return
				}
				_ = json.NewEncoder(w).Encode(Snapshot{ScopeID: 1, NodeID: 11, Nonce: req.Nonce, LeaseSeconds: 4, Version: 6, Mode: "default", Port: 42302, DerivationKey: strings.Repeat("ab", 32), Users: []SnapshotUser{}})
			}))
			client.continuity = true
			ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
			defer cancel()
			var expiry time.Time
			applied := 0
			hints := make(chan struct{}, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				active := false
				_ = client.RunLeaseWithHints(ctx, 100*time.Millisecond, func(s Snapshot) error {
					applied++
					active = true
					if applied == 1 {
						expiry = s.Deadline
						return nil
					}
					if status != 503 || time.Now().After(expiry) {
						t.Error("unexpected renewal")
					}
					cancel()
					return nil
				}, func() error {
					if !active {
						return nil
					}
					active = false
					if status == 429 && time.Now().Before(expiry) {
						t.Error("early expiry")
					}
					if status == 403 && time.Until(expiry) < 2*time.Second {
						t.Error("denial did not immediately revoke")
					}
					if status == 503 && applied != 2 {
						t.Error("lost active lease during short outage")
					}
					cancel()
					return nil
				}, hints)
			}()
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					want := int32(2)
					if status == 503 {
						want = 3
					}
					if calls.Load() != want || ctx.Err() == context.DeadlineExceeded {
						t.Fatalf("requests=%d status=%d", calls.Load(), status)
					}
					return
				case <-ticker.C:
					select {
					case hints <- struct{}{}:
					default:
					}
				}
			}
		})
	}
}
