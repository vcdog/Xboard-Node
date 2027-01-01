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
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

type reviewedGrantDBReceipt struct {
	ID       string
	Digest   string
	Charged  bool
	GrantSHA string `json:"grant_sha"`
	Bytes    [2]int64
}

func TestReviewedGrantRecoveryRealLaravel(t *testing.T) {
	if os.Getenv("XSE_REVIEWED_RECOVERY_CI") != "1" {
		t.Skip("requires isolated Laravel recovery fixture")
	}
	fixture := os.Getenv("XSE_HTTP_FIXTURE")
	binary := os.Getenv("XSE_M6_TEST_BINARY")
	helper := os.Getenv("XSE_REVIEWED_RECOVERY_DB_HELPER")
	if os.Getenv("APP_ENV") != "testing" || os.Getenv("DB_HOST") != "127.0.0.1" ||
		os.Getenv("DB_DATABASE") != "xse_http_ci" || os.Getenv("DB_USERNAME") != "xse_ci" ||
		os.Getenv("APP_URL") != "http://127.0.0.1:18088" || !filepath.IsAbs(fixture) ||
		filepath.Dir(fixture) != os.Getenv("RUNNER_TEMP") || !filepath.IsAbs(binary) || !filepath.IsAbs(helper) {
		t.Fatal("not a disposable Laravel/MariaDB fixture")
	}
	raw, err := readPrivate(fixture, 4096)
	if err != nil {
		t.Fatal("fixture file unavailable")
	}
	var creds struct {
		AdminToken string `json:"admin_token"`
	}
	if json.Unmarshal(raw, &creds) != nil || creds.AdminToken == "" {
		t.Fatal("fixture authentication missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 115*time.Second)
	defer cancel()

	upstream, _ := url.Parse("http://127.0.0.1:18088")
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	proxy.Transport = transport
	defer transport.CloseIdleConnections()
	var mu sync.Mutex
	var receipts []snell.Receipt
	dropOnce, denySnapshot := false, false
	drops := 0
	snapshotDenials := 0
	proxy.ModifyResponse = func(w *http.Response) error {
		if w.StatusCode != http.StatusOK || !strings.HasSuffix(w.Request.URL.Path, "/settle") {
			return nil
		}
		data, e := io.ReadAll(io.LimitReader(w.Body, 524289))
		w.Body.Close()
		var ack snell.Receipt
		if e != nil || len(data) > 524288 || json.Unmarshal(data, &ack) != nil {
			return io.ErrUnexpectedEOF
		}
		mu.Lock()
		defer mu.Unlock()
		receipts = append(receipts, ack)
		w.Body = io.NopCloser(bytes.NewReader(data))
		w.ContentLength = int64(len(data))
		if dropOnce {
			// A successful receipt from Laravel proves the MariaDB transaction has
			// committed. Only the response seen by the Node is replaced.
			dropOnce = false
			drops++
			w.StatusCode = http.StatusServiceUnavailable
			w.Status = "503 Service Unavailable"
		}
		return nil
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		deny := denySnapshot && strings.HasSuffix(r.URL.Path, "/snapshot")
		if deny {
			snapshotDenials++
		}
		mu.Unlock()
		if deny {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	defer server.Close()

	call := func(route string, body any) map[string]any {
		t.Helper()
		data, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/v2/xse-ci-admin"+route, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer "+creds.AdminToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		res, e := server.Client().Do(req)
		if e != nil {
			t.Fatal(route, e)
		}
		defer res.Body.Close()
		var v map[string]any
		if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1048576)).Decode(&v) != nil {
			t.Fatalf("Laravel %s returned HTTP %d", route, res.StatusCode)
		}
		return v
	}
	machine := int64(call("/server/machine/save", map[string]any{"name": "reviewed grant recovery CI"})["data"].(map[string]any)["id"].(float64))
	scope := call("/snell/product/scope/create", map[string]any{"name": "reviewed grant recovery CI", "kind": "machine", "native_machine_id": machine})
	sid := int64(scope["scope_id"].(float64))
	token := scope["token"].(string)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	draft := call("/snell/product/create", map[string]any{
		"scope_id": sid, "name": "reviewed grant recovery CI", "host": "127.0.0.1", "port": port,
		"version": 6, "mode": "default", "group_ids": []int{16}, "rate": "1.00",
	})
	node := int64(draft["node_id"].(float64))
	call("/snell/product/state", map[string]any{"scope_id": sid, "node_id": node, "revision": 1, "action": "enable"})

	type auditResult struct {
		Bytes     [2]int64
		Receipts  []reviewedGrantDBReceipt
		NodeBytes [2]int64 `json:"node_bytes"`
		UserDaily [2]int64 `json:"user_daily"`
		NodeDaily [2]int64 `json:"node_daily"`
	}
	db := func(action string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "php", helper, action, strconv.FormatInt(sid, 10), strconv.FormatInt(node, 10))
		cmd.Dir = "/upstream-panel"
		out, e := cmd.Output()
		if e != nil {
			t.Fatalf("local MariaDB fixture %s failed: %v", action, e)
		}
		return out
	}
	audit := func() auditResult {
		t.Helper()
		var result auditResult
		if json.Unmarshal(db("audit"), &result) != nil {
			t.Fatal("invalid MariaDB audit response")
		}
		return result
	}
	if v := audit(); v.Bytes != [2]int64{} || len(v.Receipts) != 0 {
		t.Fatal("fixture not empty")
	}

	path, c := localSettings(t)
	c.PanelURL = server.URL
	c.ScopeID = sid
	c.NodeID = 0
	c.NativeMachineID = machine
	c.RefreshSeconds = 15
	c.SampleMilliseconds = 5000
	c.CAFile = filepath.Join(filepath.Dir(path), "reviewed-ca.pem")
	privateFile(t, c.TokenFile, []byte(token))
	privateFile(t, c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	writeSettings(t, path, c)
	childPath, err := childConfig(c, node)
	if err != nil {
		t.Fatal(err)
	}
	child, childClient, err := loadMode(childPath, false)
	if err != nil {
		t.Fatal(err)
	}
	getGrant := func() snell.Snapshot {
		t.Helper()
		s, e := childClient.Fetch(ctx)
		if e != nil || len(s.Users) != 1 || s.Users[0].ID != 14 || s.Users[0].GrantID == "" {
			t.Fatal("unexpected Laravel snapshot", e)
		}
		return s
	}
	old := getGrant().Users[0].GrantID
	reporter, err := snell.OpenAccountingReporter(childClient, child.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer reporter.Close()
	bindings := map[int]snell.AccountingBinding{1: {UserID: 14, GrantID: old}}
	initial := map[int][2]int64{1: {3, 3}}
	if err = reporter.BeginSettlement(ctx); err != nil {
		t.Fatal(err)
	}
	if err = reporter.CaptureEpochs(initial, bindings, false); err != nil {
		t.Fatal(err)
	}
	if err = reporter.DrainSettlement(ctx); err != nil {
		t.Fatal(err)
	}
	before := audit()
	if before.Bytes != [2]int64{3, 3} || len(before.Receipts) != 1 || !before.Receipts[0].Charged || before.Receipts[0].GrantSHA != fmt.Sprintf("%x", sha256.Sum256([]byte(old))) {
		t.Fatal("historical debit mismatch")
	}
	var rotate struct{ Rotated bool }
	if json.Unmarshal(db("rotate"), &rotate) != nil || !rotate.Rotated {
		t.Fatal("fixture period did not change")
	}
	next := getGrant()
	if next.Users[0].GrantID == old {
		t.Fatal("new billing period did not issue a successor")
	}
	if err = reporter.BlockGrant(14, old); err != nil {
		t.Fatal(err)
	}
	if err = reporter.CaptureEpochs(initial, bindings, true); err != nil {
		t.Fatal(err)
	}
	if err = reporter.SealFinal(); err != nil {
		t.Fatal(err)
	}
	if err = reporter.Close(); err != nil {
		t.Fatal(err)
	}

	book := filepath.Join(child.StateDir, "traffic-state.json")
	original, err := os.ReadFile(book)
	if err != nil {
		t.Fatal(err)
	}
	m := recoveryLoop{c: c, faults: machineFaults{node: {reason: "process_exit"}}, tasks: map[int64]string{node: taskID()}}
	if err = m.persist(); err != nil {
		t.Fatal(err)
	}
	f := m.row(node)
	grantReview := snell.GrantRetirementReview{
		Decision: "reconciled_stale_grant", Origin: c.PanelURL, Scope: sid, Machine: machine, Node: node, User: 14,
		CheckpointSHA256: fmt.Sprintf("%x", sha256.Sum256(original)), FaultTask: f.Task, FaultDigest: f.Digest,
		ReviewSHA256: fmt.Sprintf("%x", sha256.Sum256(mustJSON(before))), OldGrant: old, SuccessorGrant: next.Users[0].GrantID,
		Expires: time.Now().Add(time.Minute).Unix(),
	}
	_, machineClient, err := loadMode(path, true)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	denySnapshot = true
	mu.Unlock()
	if recoverReviewedGrant(ctx, c, machineClient, grantReview) == nil {
		t.Fatal("snapshot 403 allowed recovery")
	}
	denied, err := os.ReadFile(book)
	if err != nil || !bytes.Equal(original, denied) {
		t.Fatal("denied recovery modified old book")
	}
	mu.Lock()
	denySnapshot = false
	if snapshotDenials != 1 {
		t.Error("snapshot denial was not exercised once")
	}
	mu.Unlock()
	if err = recoverReviewedGrant(ctx, c, machineClient, grantReview); err != nil {
		t.Fatal(err)
	}
	if err = recoverReviewedGrant(ctx, c, machineClient, grantReview); err != nil {
		t.Fatal("repeat recovery failed", err)
	}
	archive, err := os.ReadFile(filepath.Join(child.StateDir, "sealed-"+f.Generation+"-"+grantReview.CheckpointSHA256+".json"))
	if err != nil || !bytes.Equal(original, archive) {
		t.Fatal("historical checkpoint was not preserved")
	}
	if v := audit(); v.Bytes != before.Bytes || len(v.Receipts) != 1 || v.Receipts[0] != before.Receipts[0] {
		t.Fatal("recovery operation altered MariaDB charges")
	}
	t.Log("review preserved original checkpoint and historical MariaDB debit; authorization denial was fail-closed")

	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		conn, e := target.Accept()
		if e == nil {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}
	}()
	process := exec.CommandContext(ctx, binary, "machine-run", "--config", path)
	var log bytes.Buffer
	process.Stdout = &log
	process.Stderr = &log
	if err = process.Start(); err != nil {
		t.Fatal(err)
	}
	wait := make(chan error, 1)
	go func() { wait <- process.Wait() }()
	stopped := false
	defer func() {
		if !stopped {
			process.Process.Kill()
			<-wait
		}
	}()
	deadline := time.Now().Add(18 * time.Second)
	for {
		v, e := snellconfig.ReadObservation(child.StateDir, sid, node, time.Now())
		if e == nil && v.Listener && v.Port == port && v.Users == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("reviewed successor listener did not become ready")
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	dropOnce = true
	mu.Unlock()
	psk, err := snell.IndependentPSK(node, 14, next.Users[0].UUID, next.DerivationKey)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	wire.SetDeadline(time.Now().Add(5 * time.Second))
	client, err := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(psk), Mode: snellv6.ModeDefault})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.DialConn(wire, M.ParseSocksaddr(target.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("recovery-uat")
	if _, err = stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload))
	if _, err = io.ReadFull(stream, response); err != nil || !bytes.Equal(payload, response) {
		t.Fatal("real Snell V6 traffic failed", err)
	}
	stream.Close()
	deadline = time.Now().Add(24 * time.Second)
	var newAck snell.Receipt
	for {
		mu.Lock()
		got := append([]snell.Receipt(nil), receipts...)
		injected := drops
		mu.Unlock()
		if len(got) == 3 && injected == 1 {
			if got[1].Status != "recorded" || got[2].Status != "duplicate" || got[1].ReportID != got[2].ReportID || got[1].Digest != got[2].Digest {
				t.Fatal("Laravel retry did not preserve report identity")
			}
			newAck = got[1]
			break
		}
		if len(got) > 3 || time.Now().After(deadline) {
			t.Fatal("Laravel lost-ACK replay did not converge")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err = process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err = <-wait
	stopped = true
	if err != nil {
		t.Fatalf("Machine failed to stop cleanly: %v %s", err, log.String())
	}
	sum, err := machineRecoverySummary(child.StateDir, c.PanelURL, sid, node)
	if err != nil || sum.Phase != "clean" || sum.RetiredGrants != 1 || sum.PendingReports != 0 || sum.BlockedGrants != 0 {
		t.Fatal("post-recovery checkpoint is unsafe", err)
	}
	complete := audit()
	added := [2]int64{int64(len(payload)), int64(len(payload))}
	expected := [2]int64{3 + added[0], 3 + added[1]}
	if complete.Bytes != expected || complete.NodeBytes != expected || complete.UserDaily != expected || complete.NodeDaily != expected || len(complete.Receipts) != 2 || complete.Receipts[0] != before.Receipts[0] ||
		!complete.Receipts[1].Charged || complete.Receipts[1].Bytes != added ||
		complete.Receipts[1].ID != newAck.ReportID || complete.Receipts[1].Digest != newAck.Digest ||
		complete.Receipts[1].GrantSHA != fmt.Sprintf("%x", sha256.Sum256([]byte(next.Users[0].GrantID))) {
		t.Fatal("MariaDB native counters or receipts diverged")
	}
	final, err := childClient.BillingReconcile(ctx, []int64{node}, "", nil)
	if err != nil || final.Status != "balanced" || len(final.Nodes) != 1 || final.Nodes[0].ReceiptCounts.Total != 2 ||
		final.Nodes[0].ExpectedUpload != expected[0] || final.Nodes[0].ExpectedDownload != expected[1] {
		t.Fatal("Laravel accounting reconciliation diverged", err)
	}
	t.Logf("real Snell V6 %d/%d bytes, MariaDB %d/%d inclusive of historical traffic, 2 unique receipts, 1 lost ACK and exact deduplicated retry", added[0], added[1], expected[0], expected[1])
}
