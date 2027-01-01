//go:build linux && xboard_snell_preview

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
	"github.com/cedar2025/xboard-node/internal/snellconfig"
	"github.com/sagernet/sing-snell/snellv6"
	M "github.com/sagernet/sing/common/metadata"
)

func TestReviewedGrantRecoveryWire(t *testing.T) {
	binary := os.Getenv("XSE_M6_TEST_BINARY")
	if binary == "" {
		t.Skip("requires Linux candidate executable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	path, c := localSettings(t)
	c.ScopeID = 2
	c.NodeID = 0
	c.NativeMachineID = 13
	c.SampleMilliseconds = 5000
	c.RefreshSeconds = 15
	old, next, key := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	const uuid = "123e4567-e89b-42d3-a456-000000000052"
	const node = 52
	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listen.Addr().(*net.TCPAddr).Port
	listen.Close()
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	var mu sync.Mutex
	members := []int64{node}
	current := old
	credited := map[string][2]int64{}
	digests := map[string]string{}
	dropped, duplicates := 0, 0
	settlementRequests := 0
	snapshotRequests := 0
	inventoryRequests := 0
	settlementByGrant := map[string][2]int64{}
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/inventory"):
			inventoryRequests++
			_ = json.NewEncoder(w).Encode(map[string]any{"scope_id": 2, "native_machine_id": 13, "kind": "machine", "nodes": members, "lease_seconds": 60})
		case strings.HasSuffix(r.URL.Path, "/snapshot"):
			snapshotRequests++
			var req struct{ Nonce string }
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				w.WriteHeader(422)
				return
			}
			_ = json.NewEncoder(w).Encode(snell.Snapshot{ScopeID: 2, NodeID: node, Nonce: req.Nonce, LeaseSeconds: 45,
				Version: 6, Mode: "default", Port: port, DerivationKey: key, Users: []snell.SnapshotUser{{ID: 7, UUID: uuid, GrantID: current}}})
		case strings.HasSuffix(r.URL.Path, "/settle"):
			settlementRequests++
			var report snell.TrafficReport
			if json.NewDecoder(r.Body).Decode(&report) != nil || report.NodeID != node || len(report.Rows) != 1 || report.Rows[0].UserID != 7 {
				w.WriteHeader(422)
				return
			}
			g := report.Grants[7]
			if g != current {
				t.Error("noncurrent grant reached settlement")
				w.WriteHeader(409)
				return
			}
			digest, e := snell.ReceiptDigest(report)
			if e != nil {
				t.Error(e)
				w.WriteHeader(422)
				return
			}
			status := "recorded"
			if previous, ok := digests[report.ReportID]; ok {
				if previous != digest {
					t.Error("report identity reused for different traffic")
					w.WriteHeader(409)
					return
				}
				duplicates++
				status = "duplicate"
			} else {
				row := report.Rows[0]
				digests[report.ReportID] = digest
				credited[report.ReportID] = [2]int64{row.Upload, row.Download}
				acc := settlementByGrant[g]
				settlementByGrant[g] = [2]int64{acc[0] + row.Upload, acc[1] + row.Download}
				if g == next && dropped == 0 {
					dropped++
					w.WriteHeader(503)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(snell.Receipt{NodeID: node, ReportID: report.ReportID, Digest: digest, Status: status, Charged: true})
		default:
			w.WriteHeader(404)
		}
	}))
	defer panel.Close()
	c.PanelURL = panel.URL
	c.CAFile = filepath.Join(filepath.Dir(path), "ca.pem")
	privateFile(t, c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: panel.Certificate().Raw}))
	writeSettings(t, path, c)
	childPath, err := childConfig(c, node)
	if err != nil {
		t.Fatal(err)
	}
	child, nodeClient, err := loadMode(childPath, false)
	if err != nil {
		t.Fatal(err)
	}
	reporter, err := snell.OpenAccountingReporter(nodeClient, child.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err = reporter.BeginSettlement(ctx); err != nil {
		t.Fatal(err)
	}
	if err = reporter.CaptureEpochs(map[int][2]int64{1: {3, 3}}, map[int]snell.AccountingBinding{1: {UserID: 7, GrantID: old}}, false); err != nil {
		t.Fatal(err)
	}
	if err = reporter.DrainSettlement(ctx); err != nil {
		t.Fatal(err)
	}
	if err = reporter.BlockGrant(7, old); err != nil {
		t.Fatal(err)
	}
	if err = reporter.CaptureEpochs(map[int][2]int64{1: {3, 3}}, map[int]snell.AccountingBinding{1: {UserID: 7, GrantID: old}}, true); err != nil {
		t.Fatal(err)
	}
	if err = reporter.SealFinal(); err != nil {
		t.Fatal(err)
	}
	if err = reporter.Close(); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(child.StateDir, "traffic-state.json")
	original, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	m := recoveryLoop{c: c, faults: machineFaults{node: {reason: "process_exit"}}, tasks: map[int64]string{node: taskID()}}
	if err = m.persist(); err != nil {
		t.Fatal(err)
	}
	originalJournal, err := os.ReadFile(m.journalPath())
	if err != nil {
		t.Fatal(err)
	}
	row := m.row(node)
	review := snell.GrantRetirementReview{Decision: "reconciled_stale_grant", Origin: c.PanelURL, Scope: 2, Node: node, Machine: 13, User: 7,
		CheckpointSHA256: fmt.Sprintf("%x", sha256.Sum256(original)), FaultTask: row.Task, FaultDigest: row.Digest,
		ReviewSHA256: strings.Repeat("4", 64), OldGrant: old, SuccessorGrant: next, Expires: time.Now().Add(time.Minute).Unix()}
	_, machineClient, err := loadMode(path, true)
	if err != nil {
		t.Fatal(err)
	}
	var wrongJournal recoveryJournal
	if err = json.Unmarshal(originalJournal, &wrongJournal); err != nil {
		t.Fatal(err)
	}
	wrongJournal.Rows[0].Digest = strings.Repeat("8", 64)
	wrongBytes, err := json.Marshal(wrongJournal)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(m.journalPath(), wrongBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if recoverReviewedGrant(ctx, c, machineClient, review) == nil {
		t.Fatal("mismatched fault journal accepted")
	}
	mu.Lock()
	if inventoryRequests != 0 {
		t.Error("mismatched fault contacted panel")
	}
	mu.Unlock()
	if err = os.WriteFile(m.journalPath(), originalJournal, 0600); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	members = []int64{}
	current = next
	mu.Unlock()
	if recoverReviewedGrant(ctx, c, machineClient, review) == nil {
		t.Fatal("withdrawn inventory accepted")
	}
	bad, err := os.ReadFile(ledger)
	if err != nil || !bytes.Equal(bad, original) {
		t.Fatal("denial changed ledger")
	}
	mu.Lock()
	members = []int64{node}
	mu.Unlock()
	lock, err := lockMachineState(c.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if recoverReviewedGrant(ctx, c, machineClient, review) == nil {
		t.Fatal("concurrent machine lock accepted")
	}
	lock.Close()
	if err = recoverReviewedGrant(ctx, c, machineClient, review); err != nil {
		t.Fatal(err)
	}
	if err = recoverReviewedGrant(ctx, c, machineClient, review); err != nil {
		t.Fatal("idempotent recovery", err)
	}
	// Simulate operator death after commit and before Machine starts. The
	// original isolated journal stays byte-identical and is read on restart.
	journal, err := os.ReadFile(m.journalPath())
	if err != nil || !bytes.Equal(originalJournal, journal) {
		t.Fatal("retirement rewrote the Machine journal")
	}
	archive, err := os.ReadFile(filepath.Join(child.StateDir, "sealed-"+row.Generation+"-"+review.CheckpointSHA256+".json"))
	if err != nil || !bytes.Equal(archive, original) {
		t.Fatal("original ledger archive differs")
	}
	mu.Lock()
	if settlementRequests != 1 || settlementByGrant[old] != [2]int64{3, 3} {
		t.Error("recovery billed or replayed old counters")
	}
	mu.Unlock()

	run := func(transfer bool) {
		t.Helper()
		mu.Lock()
		initialSnapshots := snapshotRequests
		mu.Unlock()
		command := exec.CommandContext(ctx, binary, "machine-run", "--config", path)
		var log bytes.Buffer
		command.Stdout = &log
		command.Stderr = &log
		if e := command.Start(); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- command.Wait() }()
		defer func() {
			if command.ProcessState == nil {
				_ = command.Process.Kill()
				<-done
			}
		}()
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		deadline := time.Now().Add(16 * time.Second)
		for {
			seen, e := snellconfig.ReadObservation(child.StateDir, 2, node, time.Now())
			if transfer && e == nil && seen.Listener && seen.Users == 1 {
				break
			}
			if !transfer {
				mu.Lock()
				rejected := snapshotRequests > initialSnapshots
				mu.Unlock()
				if rejected {
					time.Sleep(300 * time.Millisecond)
					if c, e := net.DialTimeout("tcp4", addr, 150*time.Millisecond); e == nil {
						c.Close()
						t.Fatal("retired grant opened a listener")
					}
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("listener or grant not ready")
			}
			time.Sleep(50 * time.Millisecond)
		}
		wire := func() {
			conn, e := net.DialTimeout("tcp4", addr, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			psk, e := snell.IndependentPSK(node, 7, uuid, key)
			if e != nil {
				t.Fatal(e)
			}
			client, e := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(psk), Mode: snellv6.ModeDefault})
			if e != nil {
				t.Fatal(e)
			}
			stream, e := client.DialConn(conn, M.ParseSocksaddr(target.Addr().String()))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = stream.Write([]byte("ping")); e != nil {
				t.Fatal(e)
			}
			data := make([]byte, 4)
			if _, e = io.ReadFull(stream, data); e != nil || string(data) != "ping" {
				t.Fatal("proxy echo failed", e)
			}
			stream.Close()
		}
		if transfer {
			wire()
			deadline = time.Now().Add(18 * time.Second)
			for time.Now().Before(deadline) {
				mu.Lock()
				finished := dropped == 1 && duplicates == 1 && settlementByGrant[next] == [2]int64{4, 4}
				mu.Unlock()
				if finished {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		if transfer {
			// Rejecting the retired grant on refresh must not poison its successor.
			mu.Lock()
			current = old
			mu.Unlock()
			until := time.Now().Add(23 * time.Second)
			for {
				c, e := net.DialTimeout("tcp4", addr, 150*time.Millisecond)
				if e != nil {
					break
				}
				c.Close()
				if time.Now().After(until) {
					t.Fatal("retired grant remained visible on refresh")
				}
				time.Sleep(50 * time.Millisecond)
			}
			mu.Lock()
			current = next
			mu.Unlock()
			until = time.Now().Add(23 * time.Second)
			for {
				seen, e := snellconfig.ReadObservation(child.StateDir, 2, node, time.Now())
				if e == nil && seen.Listener && seen.Users == 1 {
					break
				}
				if time.Now().After(until) {
					t.Fatal("retired snapshot poisoned the successor")
				}
				time.Sleep(50 * time.Millisecond)
			}
			wire()
		}

		if e := command.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		if e := <-done; e != nil {
			t.Fatalf("machine did not shut down cleanly: %v %s", e, log.String())
		}
		sum, e := machineRecoverySummary(child.StateDir, c.PanelURL, 2, node)
		if e != nil || sum.Phase != "clean" || sum.BlockedGrants != 0 || sum.PendingReports != 0 || sum.RetiredGrants != 1 {
			t.Fatalf("clean restarted checkpoint not found: %+v %v", sum, e)
		}
	}
	run(true)
	mu.Lock()
	current = old
	mu.Unlock()
	run(false)
	if previous := os.Getenv("XSE_M6_PREVIOUS_BINARY"); previous != "" {
		before, e := os.ReadFile(ledger)
		if e != nil {
			t.Fatal(e)
		}
		mu.Lock()
		requests := snapshotRequests
		mu.Unlock()
		check, cancel := context.WithTimeout(ctx, 3*time.Second)
		output, e := exec.CommandContext(check, previous, "run", "--config", childPath).CombinedOutput()
		cancel()
		if e == nil || check.Err() == context.DeadlineExceeded || !bytes.Contains(output, []byte("retain accounting state")) {
			t.Fatalf("prior executable did not reject the new checkpoint")
		}
		after, e := os.ReadFile(ledger)
		if e != nil || !bytes.Equal(before, after) {
			t.Fatal("prior executable changed checkpoint")
		}
		mu.Lock()
		if snapshotRequests != requests {
			t.Error("prior executable contacted the panel")
		}
		mu.Unlock()
	}

	mu.Lock()
	defer mu.Unlock()
	if dropped != 1 || duplicates != 1 || len(credited) != 3 || settlementByGrant[old] != [2]int64{3, 3} || settlementByGrant[next] != [2]int64{8, 8} {
		t.Fatal("old receipt, successor debit or deduplication drift")
	}
}
