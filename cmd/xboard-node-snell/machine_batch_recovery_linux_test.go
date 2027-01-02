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

func TestReviewedUKBatchWire(t *testing.T) {
	binary := os.Getenv("XSE_M6_TEST_BINARY")
	if binary == "" {
		t.Skip("requires built executable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	ids := []int64{57, 59, 60}
	ports := map[int64]int{}
	var reservations []net.Listener
	for _, id := range ids {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		ports[id] = l.Addr().(*net.TCPAddr).Port
		reservations = append(reservations, l)
	}
	target, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	key := strings.Repeat("3", 64)
	grant := func(id int64) string { return fmt.Sprintf("%064x", 1000+id) }
	uid := func(id int64) int64 { return id + 100 }
	uuid := func(id int64) string { return fmt.Sprintf("123e4567-e89b-42d3-a456-%012d", id) }
	var mu sync.Mutex
	type item struct {
		node     int64
		digest   string
		up, down int64
	}
	stored := map[string]item{}
	committed := map[int64]int{}
	replayed := map[int64]int{}
	originalIDs := map[int64]map[string]string{}
	dropped := map[int64]bool{}
	held := make(chan int64, 2)
	release := make(chan struct{}, 2)
	inject := map[int64]bool{57: true, 59: true}
	// An already isolated panel event is intentionally independent of both
	// original outboxes. No recovery endpoint is allowed to consume it.
	const separateID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	stored[separateID] = item{node: 57, digest: strings.Repeat("b", 64)}
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 64) {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/inventory"):
			_ = json.NewEncoder(w).Encode(map[string]any{"scope_id": 4, "native_machine_id": 15, "kind": "machine", "nodes": ids, "lease_seconds": 60})
		case strings.HasSuffix(r.URL.Path, "/snapshot"):
			var q struct {
				NodeID int64 `json:"node_id"`
				Nonce  string
			}
			if json.NewDecoder(r.Body).Decode(&q) != nil || ports[q.NodeID] == 0 {
				w.WriteHeader(422)
				return
			}
			id := q.NodeID
			_ = json.NewEncoder(w).Encode(snell.Snapshot{ScopeID: 4, NodeID: id, Nonce: q.Nonce, LeaseSeconds: 50, Version: 6, Mode: "default",
				Port: ports[id], DerivationKey: key, Users: []snell.SnapshotUser{{ID: uid(id), GrantID: grant(id), UUID: uuid(id)}}})
		case strings.HasSuffix(r.URL.Path, "/settle"):
			var q snell.TrafficReport
			if json.NewDecoder(r.Body).Decode(&q) != nil || len(q.Rows) != 1 || ports[q.NodeID] == 0 ||
				q.Rows[0].UserID != uid(q.NodeID) || q.Grants[uid(q.NodeID)] != grant(q.NodeID) || q.ReportID == separateID {
				t.Error("settlement addressed a wrong user, grant or existing review")
				w.WriteHeader(422)
				return
			}
			digest, e := snell.ReceiptDigest(q)
			if e != nil {
				w.WriteHeader(422)
				return
			}
			id := q.NodeID
			actual := item{id, digest, q.Rows[0].Upload, q.Rows[0].Download}
			status := "recorded"
			known := originalIDs[id][q.ReportID]
			if known != "" && known != digest {
				t.Error("frozen report lost its digest")
				w.WriteHeader(409)
				return
			}
			if prior, ok := stored[q.ReportID]; ok {
				if prior != actual {
					t.Error("retry changed report body")
					w.WriteHeader(409)
					return
				}
				status = "duplicate"
				replayed[id]++
			} else {
				stored[q.ReportID] = actual
				committed[id]++
				if known != "" && inject[id] && committed[id] == 3 {
					dropped[id] = true
					inject[id] = false
					mu.Unlock()
					held <- id
					select {
					case <-release:
					case <-r.Context().Done():
					case <-time.After(5 * time.Second):
					}
					mu.Lock()
					w.WriteHeader(503)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(snell.Receipt{NodeID: id, ReportID: q.ReportID, Digest: digest, Status: status, Charged: true})
		default:
			w.WriteHeader(404)
		}
	}))
	defer panel.Close()
	path, c := localSettings(t)
	c.PanelURL = panel.URL
	c.ScopeID = 4
	c.NativeMachineID = 15
	c.NodeID = 0
	c.RefreshSeconds = 15
	c.SampleMilliseconds = 5000
	c.CAFile = filepath.Join(filepath.Dir(path), "batch-ca.pem")
	privateFile(t, c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: panel.Certificate().Raw}))
	writeSettings(t, path, c)
	m := recoveryLoop{c: c, faults: machineFaults{}, tasks: map[int64]string{}}
	files := map[int64]string{}
	frozen := map[int64][]byte{}
	reviews := map[int64]snell.BatchRecoveryReview{}
	for _, id := range []int64{57, 59} {
		childPath, e := childConfig(c, id)
		if e != nil {
			t.Fatal(e)
		}
		child, client, e := loadMode(childPath, false)
		if e != nil {
			t.Fatal(e)
		}
		a, e := snell.OpenAccountingReporter(client, child.StateDir)
		if e != nil {
			t.Fatal(e)
		}
		if e = a.BeginSettlement(ctx); e != nil {
			t.Fatal(e)
		}
		var changes []snell.ReviewedGrantChange
		count := 10
		if id == 57 {
			count = 28
		}
		for n := 0; n < count; n++ {
			old := fmt.Sprintf("%064x", id*100+int64(n))
			changes = append(changes, snell.ReviewedGrantChange{Old: old, Successor: grant(id), User: uid(id)})
			if e = a.BlockGrant(uid(id), old); e != nil {
				t.Fatal(e)
			}
		}
		for n := 1; n <= 7; n++ {
			if e = a.CaptureEpochs(map[int][2]int64{1: {int64(n * 2), int64(n * 3)}}, map[int]snell.AccountingBinding{1: {UserID: uid(id), GrantID: grant(id)}}, n == 7); e != nil {
				t.Fatal(e)
			}
		}
		if e = a.SealFinal(); e != nil {
			t.Fatal(e)
		}
		a.Close()
		m.faults[id] = nodeFault{reason: "process_exit"}
		m.tasks[id] = taskID()
		files[id] = filepath.Join(child.StateDir, "traffic-state.json")
		frozen[id], e = os.ReadFile(files[id])
		if e != nil {
			t.Fatal(e)
		}
		summary, e := machineRecoverySummary(child.StateDir, c.PanelURL, 4, id)
		if e != nil {
			t.Fatal(e)
		}
		row := m.row(id)
		r := snell.BatchRecoveryReview{Decision: "reconciled_batch", Origin: c.PanelURL, Scope: 4, Machine: 15, Node: id,
			CheckpointSHA256: fmt.Sprintf("%x", sha256.Sum256(frozen[id])), FaultTask: row.Task, FaultDigest: row.Digest,
			ReviewSHA256: strings.Repeat("e", 64), Expires: time.Now().Add(3 * time.Minute).Unix(), Grants: changes}
		known := map[string]string{}
		for _, p := range summary.PendingDetails {
			r.Reports = append(r.Reports, snell.ReviewedReport{ID: p.ReportID, Digest: p.Digest})
			known[p.ReportID] = p.Digest
		}
		mu.Lock()
		originalIDs[id] = known
		mu.Unlock()
		reviews[id] = r
	}
	if e = m.persist(); e != nil {
		t.Fatal(e)
	}
	for _, l := range reservations {
		l.Close()
	}
	process := exec.CommandContext(ctx, binary, "machine-run", "--config", path)
	var output bytes.Buffer
	process.Stdout = &output
	process.Stderr = &output
	if e = process.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait() }()
	stopped := false
	defer func() {
		if !stopped {
			_ = process.Process.Kill()
			<-done
		}
	}()
	await := func(label string, f func() bool) {
		t.Helper()
		deadline := time.Now().Add(24 * time.Second)
		for !f() {
			if time.Now().After(deadline) {
				t.Fatal(label)
			}
			time.Sleep(60 * time.Millisecond)
		}
	}
	status := func(id int64) (int, bool) {
		r, e := snellconfig.ReadObservation(filepath.Join(c.StateDir, fmt.Sprintf("node-%d", id)), 4, id, time.Now())
		return r.PID, e == nil && r.Listener && r.Users == 1 && r.Port == ports[id]
	}
	wire := func(id int64) error {
		conn, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", ports[id]), time.Second)
		if e != nil {
			return e
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		psk, e := snell.IndependentPSK(id, uid(id), uuid(id), key)
		if e != nil {
			return e
		}
		client, e := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(psk), Mode: snellv6.ModeDefault})
		if e != nil {
			return e
		}
		stream, e := client.DialConn(conn, M.ParseSocksaddr(target.Addr().String()))
		if e != nil {
			return e
		}
		defer stream.Close()
		if _, e = stream.Write([]byte("ping")); e != nil {
			return e
		}
		buf := make([]byte, 4)
		_, e = io.ReadFull(stream, buf)
		if e != nil {
			return e
		}
		if string(buf) != "ping" {
			return fmt.Errorf("bad Snell echo")
		}
		return nil
	}
	await("UK04 did not start", func() bool { _, ok := status(60); return ok })
	sibling, _ := status(60)
	if e = wire(60); e != nil {
		t.Fatal(e)
	}
	call := func(req recoveryRequest) []recoveryRow {
		conn, e := net.DialTimeout("unix", filepath.Join(c.StateDir, ".recovery.sock"), time.Second)
		if e != nil {
			return nil
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		req.Scope = 4
		req.Machine = 15
		if json.NewEncoder(conn).Encode(req) != nil {
			return nil
		}
		var rows []recoveryRow
		if json.NewDecoder(conn).Decode(&rows) != nil {
			return nil
		}
		return rows
	}
	if rows := call(recoveryRequest{Action: "reviewed-batch", Node: 60, Approval: filepath.Join(filepath.Dir(path), "missing.json")}); len(rows) != 0 {
		t.Fatal("review targeted a live sibling")
	}

	for _, id := range []int64{57, 59} {
		r := reviews[id]
		approval := filepath.Join(filepath.Dir(path), fmt.Sprintf("approved-%d.json", id))
		privateFile(t, approval, mustJSON(r))
		request := recoveryRequest{Action: "reviewed-batch", Node: id, Approval: approval}
		wrong := r
		wrong.Reports = append([]snell.ReviewedReport(nil), r.Reports...)
		wrong.Reports[0].Digest = strings.Repeat("f", 64)
		mismatched := approval + ".wrong"
		privateFile(t, mismatched, mustJSON(wrong))
		await("failed to queue negative approval", func() bool {
			return len(call(recoveryRequest{Action: "reviewed-batch", Node: id, Approval: mismatched})) == 1
		})
		await("invalid frozen report identity did not fail", func() bool {
			rows := call(recoveryRequest{Action: "inspect", Node: id})
			return len(rows) == 1 && rows[0].Status == "batch_failed"
		})
		mu.Lock()
		invalidAccepted := committed[id] != 0
		mu.Unlock()
		if invalidAccepted {
			t.Fatal("invalid approval reached settlement")
		}

		await("failed to queue first reviewed action", func() bool { return len(call(request)) == 1 })
		select {
		case target := <-held:
			if target != id {
				t.Fatal("fault targeted another node")
			}
		case <-time.After(6 * time.Second):
			t.Fatal("missing in-flight fault")
		}
		if e = wire(60); e != nil {
			t.Fatal("UK04 failed while reviewed settlement was in-flight", e)
		}
		release <- struct{}{}

		await("lost ACK did not stop the selected batch", func() bool {
			rows := call(recoveryRequest{Action: "inspect", Node: id})
			return len(rows) == 1 && rows[0].Status == "batch_failed"
		})
		b, e := os.ReadFile(files[id])
		if e != nil || !bytes.Equal(b, frozen[id]) {
			t.Fatal("partial replay modified the original queue")
		}
		if observed, ok := status(60); !ok || observed != sibling {
			t.Fatal("healthy sibling changed during failed recovery")
		}
		if e = wire(60); e != nil {
			t.Fatal("healthy sibling connection interrupted", e)
		}
		await("failed to queue reviewed retry", func() bool { return len(call(request)) == 1 })
		await("reviewed listener did not become ready", func() bool {
			observed, ok := status(60)
			if !ok || observed != sibling {
				t.Fatal("healthy sibling changed during reviewed retry")
			}
			_, ready := status(id)
			return ready
		})
		if e = wire(id); e != nil {
			t.Fatal(e)
		}
		if e = wire(60); e != nil {
			t.Fatal("healthy sibling failed after recovery", e)
		}
		archive := filepath.Join(filepath.Dir(files[id]), "sealed-"+func() string {
			var original struct{ Generation string }
			_ = json.Unmarshal(frozen[id], &original)
			return strings.TrimPrefix(original.Generation, "ha1:")
		}()+"-"+r.CheckpointSHA256+".json")
		b, e = os.ReadFile(archive)
		if e != nil || !bytes.Equal(b, frozen[id]) {
			t.Fatal("archive did not preserve pending reports and original grant evidence")
		}
	}
	if e = process.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	e = <-done
	stopped = true
	if e != nil {
		t.Fatalf("Machine stop failed: %v %s", e, output.String())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, id := range []int64{57, 59} {
		if !dropped[id] || replayed[id] != 3 || committed[id] != 8 {
			t.Fatalf("wrong replay/commit totals on node %d", id)
		}
		for report, digest := range originalIDs[id] {
			if got, ok := stored[report]; !ok || got.digest != digest || got.up != 2 || got.down != 3 {
				t.Fatal("lost or changed a frozen report")
			}
		}
		r, e := machineRecoverySummary(filepath.Dir(files[id]), c.PanelURL, 4, id)
		if e != nil || r.Phase != "clean" || r.PendingReports != 0 || r.BlockedGrants != 0 || r.RetiredGrants != len(reviews[id].Grants) {
			t.Fatalf("node %d did not retain retired evidence", id)
		}
	}
	if s := stored[separateID]; s.node != 57 || s.digest != strings.Repeat("b", 64) || s.up != 0 || s.down != 0 {
		t.Fatal("independent isolated receipt changed")
	}
	t.Log("UK01/03 each drained 7 original IDs after a lost ACK; all frozen report digests and bytes matched; UK04 kept the same PID and served traffic; isolated receipt unchanged")
}

func TestReviewedBatchCancelsOnlyWithdrawnNode(t *testing.T) {
	a, stopA := context.WithCancel(context.Background())
	b, stopB := context.WithCancel(context.Background())
	defer stopB()
	m := recoveryLoop{batch: map[int64]context.CancelFunc{57: stopA, 59: stopB}}
	m.cancelUnadmittedBatches(map[int64]bool{59: true, 60: true})
	if a.Err() != context.Canceled || b.Err() != nil {
		t.Fatal("incorrect reviewed task cancellation")
	}
}

func TestReviewedBatchApprovalRequiresExplicitAbsentUser(t *testing.T) {
	var approved snell.ReviewedGrantChange
	for _, bad := range []string{`{"Old":"old","User":7}`, `{"Old":"old","User":7,"Successor":null}`} {
		if json.Unmarshal([]byte(bad), &approved) == nil {
			t.Fatal("implicit retirement accepted")
		}
	}
	if json.Unmarshal([]byte(`{"Old":"old","User":7,"Successor":""}`), &approved) != nil {
		t.Fatal("explicit absence rejected")
	}
}
