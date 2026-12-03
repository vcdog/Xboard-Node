//go:build linux && xboard_snell_preview

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
)

func TestMachineRecoveryReplaysExactPendingReceiptAndRetainsMarker(t *testing.T) {
	path, c := localSettings(t)
	c.NodeID = 0
	c.NativeMachineID = 8
	c.RefreshSeconds = 15
	c.SampleMilliseconds = 5000

	var mu sync.Mutex
	requests := 0
	charged := map[string]string{}
	var chargedUpload, chargedDownload int64
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v2/server/snell/native/settle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var request struct {
			snell.TrafficReport
			Isolate bool `json:"isolate"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || !request.Isolate || request.NodeID != 11 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		digest, err := snell.ReceiptDigest(request.TrafficReport)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		requests++
		status := "recorded"
		if previous, ok := charged[request.ReportID]; ok {
			if previous != digest {
				w.WriteHeader(http.StatusConflict)
				return
			}
			status = "duplicate"
		} else {
			charged[request.ReportID] = digest
			for _, row := range request.Rows {
				chargedUpload += row.Upload
				chargedDownload += row.Download
			}
		}
		// Simulate a lost ACK: the panel commits the receipt but the first
		// response is unavailable. Recovery must replay the identical ID.
		if requests == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(snell.Receipt{
			NodeID: request.NodeID, ReportID: request.ReportID, Digest: digest,
			Status: status, Charged: true,
		})
	}))
	defer panel.Close()

	c.PanelURL = panel.URL
	c.CAFile = filepath.Join(filepath.Dir(path), "recovery-ca.pem")
	privateFile(t, c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: panel.Certificate().Raw}))
	writeSettings(t, path, c)

	childPath, err := childConfig(c, 11)
	if err != nil {
		t.Fatal(err)
	}
	child, client, err := loadMode(childPath, false)
	if err != nil || child.NodeID != 11 || !client.IsIsolationPreview() {
		t.Fatal("child config did not load in isolated billing mode", err)
	}

	reporter, err := snell.OpenAccountingReporter(client, child.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err = reporter.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	grant := strings.Repeat("b", 64)
	if err = reporter.Capture(map[int][2]int64{14: {7, 13}}, map[int64]string{14: grant}); err != nil {
		t.Fatal(err)
	}
	if err = reporter.Drain(ctx); err == nil {
		t.Fatal("lost receipt ACK was treated as success")
	}
	if err = reporter.Close(); err != nil {
		t.Fatal(err)
	}

	machineLock, err := claimMachine(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = machineLock.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(c.StateDir, machineMarker)); err != nil {
		t.Fatal("unclean Machine marker missing", err)
	}

	var output strings.Builder
	if err = recoverMachinePending(c, &output); err != nil {
		t.Fatal("durable receipt replay failed", err)
	}
	if !strings.Contains(output.String(), "pending reports 1 -> 0") ||
		!strings.Contains(output.String(), "marker retained") {
		t.Fatal("recovery output did not report replay and retained marker", output.String())
	}

	raw, err := readPrivate(filepath.Join(child.StateDir, "traffic-state.json"), 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := snell.SummarizeAccounting(raw, c.PanelURL, c.ScopeID, 11)
	if err != nil || summary.PendingReports != 0 || summary.CheckpointUpload != 7 || summary.CheckpointDownload != 13 {
		t.Fatal("replayed checkpoint mismatch", summary, err)
	}
	if _, err = os.Stat(filepath.Join(c.StateDir, machineMarker)); err != nil {
		t.Fatal("replay cleared the Machine recovery marker", err)
	}
	if lock, err := claimMachine(c.StateDir); err == nil {
		_ = lock.Close()
		t.Fatal("Machine restarted without clearing/reviewing its recovery marker")
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 2 || len(charged) != 1 || chargedUpload != 7 || chargedDownload != 13 {
		t.Fatal("receipt replay changed identity or charged twice", requests, len(charged), chargedUpload, chargedDownload)
	}
}

func TestMachineRecoveryRequiresMarkerAndExclusiveLock(t *testing.T) {
	_, c := localSettings(t)
	c.NodeID = 0
	c.NativeMachineID = 8
	if err := recoverMachinePending(c, &strings.Builder{}); err == nil {
		t.Fatal("recovery ran without an unclean-exit marker")
	}
	machineLock, err := claimMachine(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = machineLock.Close(); err != nil {
		t.Fatal(err)
	}
	recoveryLock, err := lockMachineRecovery(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer recoveryLock.Close()
	if err = recoverMachinePending(c, &strings.Builder{}); err == nil {
		t.Fatal("recovery raced an existing recovery owner")
	}
}

func TestMachineRecoveryRejectsMismatchedChildBinding(t *testing.T) {
	_, c := localSettings(t)
	c.NodeID = 0
	c.NativeMachineID = 8
	c.RefreshSeconds = 15
	c.SampleMilliseconds = 5000
	childPath, err := childConfig(c, 11)
	if err != nil {
		t.Fatal(err)
	}
	child, err := readPrivate(childPath, 16384)
	if err != nil {
		t.Fatal(err)
	}
	var cfg settings
	if err = json.Unmarshal(child, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ScopeID = 99
	writeSettings(t, childPath, cfg)
	machineLock, err := claimMachine(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = machineLock.Close(); err != nil {
		t.Fatal(err)
	}
	if err = recoverMachinePending(c, &strings.Builder{}); err == nil {
		t.Fatal("recovery accepted child bound to another scope")
	}
}


func machineRecoveryTestParent(t *testing.T, panel *httptest.Server) (string, settings) {
	t.Helper()
	path, c := localSettings(t)
	c.NodeID = 0
	c.NativeMachineID = 8
	c.RefreshSeconds = 15
	c.SampleMilliseconds = 5000
	c.PanelURL = panel.URL
	c.CAFile = filepath.Join(filepath.Dir(path), "recovery-parent-ca.pem")
	privateFile(t, c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: panel.Certificate().Raw}))
	writeSettings(t, path, c)
	return path, c
}

func machineRecoveryTestChild(t *testing.T, c settings, id int64, makePending bool) (string, *snell.ControlClient) {
	t.Helper()
	path, err := childConfig(c, id)
	if err != nil {
		t.Fatal(err)
	}
	child, client, err := loadMode(path, false)
	if err != nil || child.NodeID != id || !client.IsIsolationPreview() {
		t.Fatal("Machine child config did not load", id, err)
	}
	if makePending {
		reporter, err := snell.OpenAccountingReporter(client, child.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err = reporter.Begin(ctx); err != nil {
			t.Fatal(err)
		}
		if err = reporter.Capture(
			map[int][2]int64{14: {7, 13}},
			map[int64]string{14: strings.Repeat("b", 64)},
		); err != nil {
			t.Fatal(err)
		}
		if err = reporter.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return path, client
}

func machineRecoveryTestMarkUnclean(t *testing.T, c settings) {
	t.Helper()
	lock, err := claimMachine(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = lock.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMachineRecoveryPreflightsEveryChildBeforeAnyNetworkReplay(t *testing.T) {
	var requests atomic.Int64
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer panel.Close()
	_, c := machineRecoveryTestParent(t, panel)
	child11, _ := machineRecoveryTestChild(t, c, 11, true)
	child12, _ := machineRecoveryTestChild(t, c, 12, false)

	raw, err := readPrivate(child12, 16384)
	if err != nil {
		t.Fatal(err)
	}
	var bad settings
	if err = json.Unmarshal(raw, &bad); err != nil {
		t.Fatal(err)
	}
	bad.ScopeID = 99
	writeSettings(t, child12, bad)
	machineRecoveryTestMarkUnclean(t, c)

	var output strings.Builder
	if err = recoverMachinePending(c, &output); err == nil {
		t.Fatal("recovery accepted a later child with a mismatched scope")
	}
	if requests.Load() != 0 {
		t.Fatal("recovery contacted the panel before all child bindings passed preflight", requests.Load())
	}
	summary, err := machineRecoverySummary(filepath.Dir(child11), c.PanelURL, c.ScopeID, 11)
	if err != nil || summary.PendingReports != 1 {
		t.Fatal("preflight failure changed the earlier child's pending ledger", summary, err)
	}
	if _, err = os.Stat(filepath.Join(c.StateDir, machineMarker)); err != nil {
		t.Fatal("preflight failure cleared the Machine recovery marker", err)
	}
}

func TestMachineRecoveryHoldsAllChildLocksDuringReplay(t *testing.T) {
	var secondClient *snell.ControlClient
	var secondDir string
	var secondMu sync.Mutex
	lockProbe := make(chan error, 1)
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/snell/native/settle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		secondMu.Lock()
		probeClient, probeDir := secondClient, secondDir
		secondMu.Unlock()
		probe, err := snell.OpenAccountingReporter(probeClient, probeDir)
		if probe != nil {
			_ = probe.Close()
		}
		lockProbe <- err
		var request struct {
			snell.TrafficReport
			Isolate bool `json:"isolate"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || !request.Isolate || request.NodeID != 11 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		digest, err := snell.ReceiptDigest(request.TrafficReport)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(snell.Receipt{
			NodeID: request.NodeID, ReportID: request.ReportID, Digest: digest,
			Status: "recorded", Charged: true,
		})
	}))
	defer panel.Close()
	_, c := machineRecoveryTestParent(t, panel)
	_, _ = machineRecoveryTestChild(t, c, 11, true)
	secondMu.Lock()
	_, secondClient = machineRecoveryTestChild(t, c, 12, false)
	secondDir = filepath.Join(c.StateDir, "node-12")
	secondMu.Unlock()
	machineRecoveryTestMarkUnclean(t, c)

	if err := recoverMachinePending(c, &strings.Builder{}); err != nil {
		t.Fatal("two-child recovery failed", err)
	}
	select {
	case err := <-lockProbe:
		if err == nil || !strings.Contains(err.Error(), "accounting directory already owned") {
			t.Fatal("later child writer lock was not held during earlier child's network replay", err)
		}
	default:
		t.Fatal("panel did not observe the second child's recovery lock")
	}
	if _, err := os.Stat(filepath.Join(c.StateDir, machineMarker)); err != nil {
		t.Fatal("successful replay cleared the Machine marker", err)
	}
}

func TestMachineRecoveryPartialReplayCanRetryWithoutDuplicateDebit(t *testing.T) {
	var mu sync.Mutex
	requests := map[int64]int{}
	charged := map[string]string{}
	totals := map[int64][2]int64{}
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/snell/native/settle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var request struct {
			snell.TrafficReport
			Isolate bool `json:"isolate"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || !request.Isolate || (request.NodeID != 11 && request.NodeID != 12) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		digest, err := snell.ReceiptDigest(request.TrafficReport)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		requests[request.NodeID]++
		status := "recorded"
		if old, ok := charged[request.ReportID]; ok {
			if old != digest {
				w.WriteHeader(http.StatusConflict)
				return
			}
			status = "duplicate"
		} else {
			charged[request.ReportID] = digest
			for _, row := range request.Rows {
				v := totals[request.NodeID]
				v[0] += row.Upload
				v[1] += row.Download
				totals[request.NodeID] = v
			}
		}
		// Node 12's first committed receipt loses its HTTP response.
		if request.NodeID == 12 && requests[12] == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(snell.Receipt{
			NodeID: request.NodeID, ReportID: request.ReportID, Digest: digest,
			Status: status, Charged: true,
		})
	}))
	defer panel.Close()
	_, c := machineRecoveryTestParent(t, panel)
	child11, _ := machineRecoveryTestChild(t, c, 11, true)
	child12, _ := machineRecoveryTestChild(t, c, 12, true)
	machineRecoveryTestMarkUnclean(t, c)

	if err := recoverMachinePending(c, &strings.Builder{}); err == nil {
		t.Fatal("first recovery should stop at node 12's lost ACK")
	}
	summary11, err := machineRecoverySummary(filepath.Dir(child11), c.PanelURL, c.ScopeID, 11)
	if err != nil || summary11.PendingReports != 0 {
		t.Fatal("node 11's verified receipt was not durably cleared", summary11, err)
	}
	summary12, err := machineRecoverySummary(filepath.Dir(child12), c.PanelURL, c.ScopeID, 12)
	if err != nil || summary12.PendingReports != 1 {
		t.Fatal("node 12's lost-ACK report was not retained", summary12, err)
	}
	if _, err = os.Stat(filepath.Join(c.StateDir, machineMarker)); err != nil {
		t.Fatal("partial replay cleared the Machine recovery marker", err)
	}

	if err = recoverMachinePending(c, &strings.Builder{}); err != nil {
		t.Fatal("second recovery did not resume unresolved node receipts", err)
	}
	summary12, err = machineRecoverySummary(filepath.Dir(child12), c.PanelURL, c.ScopeID, 12)
	if err != nil || summary12.PendingReports != 0 {
		t.Fatal("node 12 pending report remained after retry", summary12, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(charged) != 2 || requests[11] != 1 || requests[12] != 2 ||
		totals[11] != [2]int64{7, 13} || totals[12] != [2]int64{7, 13} {
		t.Fatal("partial recovery retry duplicated or lost native debits", len(charged), requests, totals)
	}
}
