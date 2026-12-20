package machine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"

	"github.com/cedar2025/xboard-node/internal/config"
	"testing"

	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestNodeKernelStatusesReportOnlyObservedRunningKernel(t *testing.T) {
	o := &Orchestrator{nodes: map[int]*nodeHandle{
		9: {mode: "xray", revision: "b2", runningKernel: "xray", state: "failed"},
		2: {mode: "auto", revision: "a1", runningKernel: "singbox", state: "running"},
		5: {mode: "singbox", revision: "c3", state: "incompatible"},
	}}

	got := o.nodeKernelStatuses()
	want := []panel.MachineNodeKernelStatus{
		{NodeID: 2, Kernel: "singbox", State: "running", Mode: "auto", Revision: "a1"},
		{NodeID: 5, Kernel: "", State: "incompatible", Mode: "singbox", Revision: "c3"},
		{NodeID: 9, Kernel: "", State: "failed", Mode: "xray", Revision: "b2"},
	}
	if len(got) != len(want) {
		t.Fatalf("status count = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("status[%d] = %#v, want %#v", i, got[i], want[i])
		}
	}
}

func TestNormalizeKernelModeMissingMeansAuto(t *testing.T) {
	if got := normalizeKernelMode(""); got != "auto" {
		t.Fatalf("normalizeKernelMode(empty) = %q, want auto", got)
	}
	if got := normalizeKernelMode(" XRAY "); got != "xray" {
		t.Fatalf("normalizeKernelMode(XRAY) = %q, want xray", got)
	}
}

func TestDiscoveryRetryAndIsolation(t *testing.T) {
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"protocol\":\"vless\",\"decryption\":\"test\"}"))
	}))
	defer ts.Close()
	o := New(&config.Config{
		Panel:   config.PanelConfig{URL: ts.URL},
		Machine: &config.MachineConfig{MachineID: 15, Token: "synthetic"},
		Kernel:  config.KernelConfig{Type: "xray"},
	})
	other := &nodeHandle{active: true, nodeType: "vmess", mode: "auto", state: "running", runningKernel: "xray"}
	o.nodes[2] = other
	nodes := []panel.MachineNode{{ID: 1, Type: "vless", KernelMode: "singbox", KernelRevision: "v1"}, {ID: 2, Type: "vmess"}}
	ctx := context.Background()
	o.reconcileNodesLocked(ctx, nodes)
	if o.nodes[1].state != "failed" {
		t.Fatal("failed fetch must be retryable")
	}
	o.reconcileNodesLocked(ctx, nodes)
	if o.nodes[1].state != "incompatible" {
		t.Fatal("must reject encrypted VLESS on singbox")
	}
	o.reconcileNodesLocked(ctx, nodes)
	if calls.Load() != 2 {
		t.Fatal("unchanged incompatible node should wait for revision")
	}
	nodes[0].KernelRevision = "v2"
	o.reconcileNodesLocked(ctx, nodes)
	if calls.Load() != 3 || o.nodes[2] != other || o.nodes[1].revision != "v2" {
		t.Fatal("must reconcile only changed node")
	}
	o.stopAll()
	if len(o.nodeKernelStatuses()) != 0 {
		t.Fatal("stopped nodes are not running")
	}
}
