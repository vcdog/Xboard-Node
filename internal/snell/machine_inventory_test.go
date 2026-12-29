package snell

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestMachineInventoryLeaseRetainsOnlyTransientUntilDeadline(t *testing.T) {
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	old := MachineInventoryLease{Nodes: []int64{11, 12}, ValidUntil: time.Now().Add(time.Second)}
	c.nodeID = 0
	_, _, e := c.InventoryWithLease(context.Background(), 8, nil, nil, &old)
	if e == nil || ControlFailure(e) != ControlFailureTransient {
		t.Fatalf("classification=%v err=%v", ControlFailure(e), e)
	}
	if !old.RetainOnFailure(time.Now(), e) || len(old.Nodes) != 2 || ControlRetryAfter(e) != 7*time.Second {
		t.Fatalf("lease was not retained with retry hint: %+v %v", old, ControlRetryAfter(e))
	}
	expired := MachineInventoryLease{Nodes: []int64{11}, ValidUntil: time.Now().Add(-time.Second)}
	if expired.RetainOnFailure(time.Now(), e) {
		t.Fatal("expired lease retained")
	}
}

func TestMachineInventoryLeaseRejectsInvalidLease(t *testing.T) {
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"scope_id": 1, "kind": "machine", "native_machine_id": 8, "nodes": []int64{11}, "lease_seconds": 0})
	}))
	c.nodeID = 0
	if _, _, e := c.InventoryWithLease(context.Background(), 8, nil, nil, &MachineInventoryLease{}); e == nil {
		t.Fatal("zero lease accepted")
	}
}

func TestParseRetryAfterBounded(t *testing.T) {
	if parseRetryAfter("9999") != 300*time.Second || parseRetryAfter("bad") != 0 || parseRetryAfter(" 4 ") != 4*time.Second {
		t.Fatal("Retry-After was not bounded")
	}
}

func TestHAMachineLeaseNegotiation(t *testing.T) {
	for _, status := range []int{200, 401, 403, 408, 429, 502, 503, 504, 507} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				if json.NewDecoder(r.Body).Decode(&body) != nil || body["inventory_lease"] != float64(1) {
					t.Error("missing opt-in")
				}
				w.WriteHeader(status)
				if status == 200 {
					json.NewEncoder(w).Encode(map[string]any{"scope_id": 1, "kind": "machine", "native_machine_id": 8, "nodes": []int{11}, "lease_seconds": 60})
				}
			}))
			c.nodeID = 0
			before := time.Now()
			lease := MachineInventoryLease{Nodes: []int64{11}, ValidUntil: before.Add(time.Second)}
			_, _, e := c.InventoryWithLease(context.Background(), 8, nil, nil, &lease)
			if status == 200 {
				if e != nil || !lease.Valid(time.Now()) || lease.ValidUntil.After(lease.ReceivedAt.Add(60*time.Second)) {
					t.Fatal("bad lease", e)
				}
				return
			}
			if e == nil || lease.RetainOnFailure(time.Now(), e) != temporarySettlementStatus(status) || !lease.ValidUntil.Equal(before.Add(time.Second)) {
				t.Fatal("unsafe failure handling")
			}
		})
	}
}
func TestHAOldPanelNoGrace(t *testing.T) {
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"scope_id": 1, "kind": "machine", "native_machine_id": 8, "nodes": []int{11}})
	}))
	c.nodeID = 0
	lease := MachineInventoryLease{Nodes: []int64{11}, ValidUntil: time.Now().Add(time.Minute)}
	ids, _, e := c.InventoryWithLease(context.Background(), 8, nil, nil, &lease)
	if e != nil || len(ids) != 1 || lease.Valid(time.Now()) {
		t.Fatal("old panel granted grace")
	}
}
