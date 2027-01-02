//go:build linux && xboard_snell_preview

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	"github.com/sagernet/sing-shadowtls"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

func TestReviewedUKBatchRealLaravel(t *testing.T) {
	testReviewedBatchRealLaravel(t, false)
}

func TestReviewedPendingOnlyRealLaravel(t *testing.T) {
	testReviewedBatchRealLaravel(t, true)
}

func testReviewedBatchRealLaravel(t *testing.T, pendingOnly bool) {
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
	received := map[int64][]snell.Receipt{}
	held := make(chan int64, 2)
	release := make(chan struct{}, 2)
	drop := map[int64]bool{}
	proxy.ModifyResponse = func(w *http.Response) error {
		if w.StatusCode != 200 || !strings.HasSuffix(w.Request.URL.Path, "/settle") {
			return nil
		}
		b, e := io.ReadAll(io.LimitReader(w.Body, 524289))
		w.Body.Close()
		var ack snell.Receipt
		if e != nil || len(b) > 524288 || json.Unmarshal(b, &ack) != nil {
			return io.ErrUnexpectedEOF
		}
		w.Body = io.NopCloser(bytes.NewReader(b))
		w.ContentLength = int64(len(b))
		mu.Lock()
		received[ack.NodeID] = append(received[ack.NodeID], ack)
		inject := drop[ack.NodeID] && len(received[ack.NodeID]) == 3
		if inject {
			delete(drop, ack.NodeID)
		}
		mu.Unlock()
		if inject {
			if ack.Status != "recorded" || !ack.Charged {
				t.Error("injected response was not a committed charge")
			}
			held <- ack.NodeID
			select {
			case <-release:
			case <-w.Request.Context().Done():
			case <-time.After(6 * time.Second):
			}
			w.StatusCode = 503
			w.Status = "503 Service Unavailable"
		}
		return nil
	}
	server := httptest.NewTLSServer(proxy)
	defer server.Close()
	call := func(route string, body any) map[string]any {
		t.Helper()
		method := http.MethodPost
		if body == nil {
			method = http.MethodGet
		}
		data, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		req, e := http.NewRequestWithContext(ctx, method, server.URL+"/api/v2/xse-ci-admin"+route, bytes.NewReader(data))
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

	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var lab *snell.ShadowTLSLab
	var roots *x509.CertPool
	var sni string
	if pendingOnly {
		handshake := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		handshake.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
		handshake.StartTLS()
		defer handshake.Close()
		cert := handshake.Certificate()
		sni = cert.DNSNames[0]
		roots = x509.NewCertPool()
		roots.AddCert(cert)
		lab = &snell.ShadowTLSLab{HandshakePort: handshake.Listener.Addr().(*net.TCPAddr).Port, TargetPort: target.Addr().(*net.TCPAddr).Port}
	}

	var reservations []net.Listener
	ports := map[int64]int{}
	var ids []int64
	for index := range 3 {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		port := l.Addr().(*net.TCPAddr).Port
		draft := call("/snell/product/create", map[string]any{"scope_id": sid, "name": "reviewed grant recovery CI", "host": "127.0.0.1", "port": port,
			"version": 6, "mode": "default", "group_ids": []int{16}, "rate": "1.00"})
		id := int64(draft["node_id"].(float64))
		revision := 1
		if pendingOnly && index == 0 {
			call("/snell/product/transport/draft", map[string]any{
				"scope_id": sid, "node_id": id, "revision": revision, "shadowtls_enabled": true,
				"sni": sni, "handshake_port": lab.HandshakePort, "target_port": lab.TargetPort,
			})
			revision++
		}
		call("/snell/product/state", map[string]any{"scope_id": sid, "node_id": id, "revision": revision, "action": "enable"})
		ids = append(ids, id)
		ports[id] = port
		defer l.Close()
		reservations = append(reservations, l)
	}
	first, third, sibling := ids[0], ids[1], ids[2]
	transportView := func() []byte {
		t.Helper()
		rows := call("/snell/product/index?limit=100", nil)["nodes"].([]any)
		for _, row := range rows {
			n := row.(map[string]any)
			if n["node_id"] == float64(first) {
				view := n["shadowtls"].(map[string]any)
				if view["sni"] != sni || view["handshake_port"] != float64(lab.HandshakePort) ||
					view["target_port"] != float64(lab.TargetPort) || n["port"] != float64(ports[first]) {
					t.Fatal("panel changed SNI or the listener/handshake ports")
				}
				return mustJSON(view)
			}
		}
		t.Fatal("test node missing from panel")
		return nil
	}
	var transportBefore []byte
	faulted := []int64{first, third}
	healthy := []int64{sibling}
	if pendingOnly {
		faulted = []int64{first}
		healthy = append(healthy, third)
		transportBefore = transportView()
	}
	type auditResult struct {
		Bytes     [2]int64
		UserDaily [2]int64 `json:"user_daily"`
		NodeBytes [2]int64 `json:"node_bytes"`
		NodeDaily [2]int64 `json:"node_daily"`
		Receipts  []reviewedGrantDBReceipt
		ReviewSHA string `json:"review_sha"`
	}
	db := func(action string, id int64) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "php", helper, action, strconv.FormatInt(sid, 10), strconv.FormatInt(id, 10))
		cmd.Dir = "/upstream-panel"
		out, e := cmd.Output()
		if e != nil {
			t.Fatalf("isolated MariaDB %s: %v", action, e)
		}
		return out
	}
	audit := func(id int64) auditResult {
		t.Helper()
		var a auditResult
		if json.Unmarshal(db("audit", id), &a) != nil {
			t.Fatal("invalid audit output")
		}
		return a
	}
	path, c := localSettings(t)
	c.PanelURL = server.URL
	c.ScopeID = sid
	c.NodeID = 0
	c.NativeMachineID = machine
	c.ShadowLab = lab
	c.RefreshSeconds = 15
	c.SampleMilliseconds = 5000
	c.CAFile = filepath.Join(filepath.Dir(path), "reviewed-ca.pem")
	privateFile(t, c.TokenFile, []byte(token))
	privateFile(t, c.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	writeSettings(t, path, c)

	m := recoveryLoop{c: c, faults: machineFaults{}, tasks: map[int64]string{}}
	users := map[int64]snell.Snapshot{}
	files := map[int64]string{}
	frozen := map[int64][]byte{}
	reviews := map[int64]snell.BatchRecoveryReview{}
	clients := map[int64]*snell.ControlClient{}
	for _, id := range ids {
		path, e := childConfig(c, id)
		if e != nil {
			t.Fatal(e)
		}
		_, cl, e := loadMode(path, false)
		if e != nil {
			t.Fatal(e)
		}
		clients[id] = cl
		snap, e := cl.Fetch(ctx)
		if e != nil || len(snap.Users) != 1 || snap.Users[0].ID != 14 {
			t.Fatal("Laravel snapshot unavailable", e)
		}
		users[id] = snap
	}
	old := users[first].Users[0].GrantID
	var separate snell.TrafficReport
	var baseline auditResult
	var e error
	if !pendingOnly {
		db("rotate", first)
		separate, e = snell.NewTrafficReport(first, []snell.TrafficRow{{UserID: 14, Upload: 9, Download: 10}})
		if e != nil {
			t.Fatal(e)
		}
		separate.Grants = map[int64]string{14: old}
		isolated, e := clients[first].Report(ctx, separate)
		if e != nil || isolated.Status != "isolated" || isolated.Charged {
			t.Fatal("independent isolation missing", e)
		}
		baseline = audit(first)
		if baseline.Bytes != [2]int64{} || baseline.UserDaily != [2]int64{} || baseline.ReviewSHA == "" || len(baseline.Receipts) != 1 || baseline.Receipts[0].ID != separate.ReportID || baseline.NodeBytes != [2]int64{} {
			t.Fatal("separate review baseline mismatch")
		}
		mu.Lock()
		delete(received, first)
		mu.Unlock()
	}
	for _, id := range ids {
		snap, e := clients[id].Fetch(ctx)
		if e != nil || len(snap.Users) != 1 {
			t.Fatal("missing successor snapshot", e)
		}
		users[id] = snap
	}
	if !pendingOnly && users[first].Users[0].GrantID == old {
		t.Fatal("period change did not produce a successor")
	}
	if pendingOnly && (users[first].ShadowTLS == nil || users[first].Port != ports[first]) {
		t.Fatal("fixture did not retain the configured wrapped listener")
	}
	for _, id := range faulted {
		dir := filepath.Join(c.StateDir, fmt.Sprintf("node-%d", id))
		a, e := snell.OpenAccountingReporter(clients[id], dir)
		if e != nil {
			t.Fatal(e)
		}
		if e = a.BeginSettlement(ctx); e != nil {
			t.Fatal(e)
		}
		active := users[id].Users[0].GrantID
		changes := []snell.ReviewedGrantChange{}
		count := 10
		if id == first {
			count = 28
		}
		if pendingOnly {
			count = 0
		}
		for n := 0; n < count; n++ {
			stale := fmt.Sprintf("%064x", id*100+int64(n))
			if id == first && n == 0 {
				stale = old
			}
			changes = append(changes, snell.ReviewedGrantChange{Old: stale, Successor: active, User: 14})
			if e = a.BlockGrant(14, stale); e != nil {
				t.Fatal(e)
			}
		}
		for n := 1; n <= 7; n++ {
			if e = a.CaptureEpochs(map[int][2]int64{1: {int64(n * 2), int64(n * 3)}},
				map[int]snell.AccountingBinding{1: {UserID: 14, GrantID: active}}, n == 7); e != nil {
				t.Fatal(e)
			}
		}
		if e = a.SealFinal(); e != nil {
			t.Fatal(e)
		}
		if e = a.Close(); e != nil {
			t.Fatal(e)
		}
		m.faults[id] = nodeFault{reason: "process_exit"}
		m.tasks[id] = taskID()
		files[id] = filepath.Join(dir, "traffic-state.json")
		frozen[id], e = os.ReadFile(files[id])
		if e != nil {
			t.Fatal(e)
		}
		sum, e := machineRecoverySummary(dir, c.PanelURL, sid, id)
		if e != nil {
			t.Fatal(e)
		}
		row := m.row(id)
		review := snell.BatchRecoveryReview{Decision: "reconciled_batch", Origin: c.PanelURL, Scope: sid, Machine: machine, Node: id,
			CheckpointSHA256: fmt.Sprintf("%x", sha256.Sum256(frozen[id])), FaultTask: row.Task, FaultDigest: row.Digest,
			ReviewSHA256: fmt.Sprintf("%x", sha256.Sum256(mustJSON(audit(id)))), Expires: time.Now().Add(4 * time.Minute).Unix(), Grants: changes}
		for _, p := range sum.PendingDetails {
			review.Reports = append(review.Reports, snell.ReviewedReport{ID: p.ReportID, Digest: p.Digest})
		}
		if len(review.Reports) != 7 {
			t.Fatal("fixture does not contain seven original reports")
		}
		reviews[id] = review
	}
	if e = m.persist(); e != nil {
		t.Fatal(e)
	}
	for _, l := range reservations {
		l.Close()
	}
	go func() {
		for {
			conn, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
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
		r, e := snellconfig.ReadObservation(filepath.Join(c.StateDir, fmt.Sprintf("node-%d", id)), sid, id, time.Now())
		return r.PID, e == nil && r.Listener && r.Users == 1 && r.Port == ports[id]
	}
	wire := func(id int64) error {
		conn, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", ports[id]), time.Second)
		if e != nil {
			return e
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		var transport net.Conn = conn
		if pendingOnly && id == first {
			password := users[id].ShadowTLS.Password
			// The test client enforces TLS 1.3 through the TLS configuration.
			// The wrapper's separate version classifier rejects this fixture's ServerHello.
			wrapper, e := shadowtls.NewClient(shadowtls.ClientConfig{
				Version: 3, Password: password, Logger: logger.NOP(),
				TLSHandshake: shadowtls.DefaultTLSHandshakeFunc(password, &tls.Config{
					RootCAs: roots, ServerName: sni, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				}),
			})
			if e != nil {
				return e
			}
			transport, e = wrapper.DialContextConn(ctx, conn)
			if e != nil {
				return e
			}
		}
		psk, e := snell.IndependentPSK(id, 14, users[id].Users[0].UUID, users[id].DerivationKey)
		if e != nil {
			return e
		}
		client, e := snellv6.NewClient(snellv6.ClientOptions{PSK: []byte(psk), Mode: snellv6.ModeDefault})
		if e != nil {
			return e
		}
		stream, e := client.DialConn(transport, M.ParseSocksaddr(target.Addr().String()))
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

	previous := os.Getenv("XSE_M6_UK_PREVIOUS")
	cutover := !pendingOnly || previous != ""
	if cutover {
		if !filepath.IsAbs(previous) {
			t.Fatal("requires previous Linux supervisor")
		}
		oldRevision := "326e30bce7748e703a259fe036acab1a4b1c2801"
		oldDigest := "393d1fa797d1679dac62a9314c0085a34a105c8e4cabeaca4760a92e23ff70de"
		if pendingOnly {
			oldRevision = "db79e60c4d4024898183e5875f2827d55e39181d"
			oldDigest = "a299abb39a620455e48c958d8cbedb9e6035ddc9fffc648ba9c5ed1369aa55bf"
		}
		revision, e := exec.CommandContext(ctx, previous, "version").Output()
		if e != nil || strings.TrimSpace(string(revision)) != "xboard-node-snell m6-preview "+oldRevision {
			t.Fatal("cutover must use the exact old production revision")
		}
		oldBinary, e := os.ReadFile(previous)
		if e != nil || fmt.Sprintf("%x", sha256.Sum256(oldBinary)) != oldDigest {
			t.Fatal("previous binary differs from production baseline")
		}
		newBinary, e := os.ReadFile(binary)
		if e != nil || sha256.Sum256(oldBinary) == sha256.Sum256(newBinary) {
			t.Fatal("candidate binary is missing or identical to old build")
		}
		t.Logf("cutover old SHA-256 %x, candidate SHA-256 %x", sha256.Sum256(oldBinary), sha256.Sum256(newBinary))
	}

	var log bytes.Buffer
	launch := func(bin string) (*exec.Cmd, chan error) {
		t.Helper()
		p := exec.CommandContext(ctx, bin, "machine-run", "--config", path)
		p.Stdout = &log
		p.Stderr = &log
		if e := p.Start(); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- p.Wait() }()
		return p, done
	}
	stop := func(p *exec.Cmd, done chan error) {
		t.Helper()
		if e := p.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		if e := <-done; e != nil {
			t.Fatalf("supervisor stop failed: %v %s", e, log.String())
		}
	}
	lastSuccess := map[int64]time.Time{}
	oldPIDs := map[int64]int{}
	if cutover {
		op, od := launch(previous)
		defer func() {
			if op.ProcessState == nil {
				op.Process.Kill()
				<-od
			}
		}()
		for _, id := range healthy {
			await("old healthy listener missing", func() bool { _, ok := status(id); return ok })
			oldPIDs[id], _ = status(id)
			if e = wire(id); e != nil {
				t.Fatal(e)
			}
			lastSuccess[id] = time.Now()
		}
		stop(op, od)
		for _, id := range healthy {
			if e = wire(id); !errors.Is(e, syscall.ECONNREFUSED) {
				t.Fatalf("expected TCP connection refusal during cutover: %v", e)
			}
		}
		if pendingOnly {
			raw, err := os.ReadFile(files[first])
			if err != nil || !bytes.Equal(raw, frozen[first]) || len(audit(first).Receipts) != 0 {
				t.Fatal("old supervisor cutover altered or settled the isolated outbox")
			}
		}
	}
	p, done := launch(binary)
	stopped := false
	defer func() {
		if !stopped {
			p.Process.Kill()
			<-done
		}
	}()
	childPIDs := map[int64]int{}
	await("healthy listeners not ready", func() bool {
		for index, id := range healthy {
			if childPIDs[id] != 0 {
				continue
			}
			pid, ready := status(id)
			if !ready || pid == oldPIDs[id] || wire(id) != nil {
				continue
			}
			childPIDs[id] = pid
			if cutover {
				t.Logf("healthy sibling %d (node %d) old-to-new successful Snell probe gap %s; connection refusal verified",
					index+1, id, time.Since(lastSuccess[id]).Round(time.Millisecond))
			}
		}
		return len(childPIDs) == len(healthy)
	})
	if cutover && pendingOnly {
		raw, err := os.ReadFile(files[first])
		if err != nil || !bytes.Equal(raw, frozen[first]) || len(audit(first).Receipts) != 0 {
			t.Fatal("new supervisor replayed or modified the isolated outbox without review")
		}
	}
	checkHealthy := func(probe bool) {
		t.Helper()
		for _, id := range healthy {
			pid, ok := status(id)
			if !ok || pid != childPIDs[id] {
				t.Fatal("healthy listener or PID changed during recovery")
			}
			if probe {
				if e := wire(id); e != nil {
					t.Fatal("healthy node failed during online recovery", e)
				}
			}
		}
	}
	recoverRequest := func(req recoveryRequest) []recoveryRow {
		conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(c.StateDir, ".recovery.sock"), Net: "unix"})
		if e != nil {
			return nil
		}
		defer conn.Close()
		handle, e := conn.SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		var peer *unix.Ucred
		var peerErr error
		if e = handle.Control(func(fd uintptr) {
			peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		}); e != nil || peerErr != nil || peer == nil || int(peer.Pid) != p.Process.Pid {
			t.Fatal("recovery socket is not served by the original supervisor")
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		req.Scope = sid
		req.Machine = machine
		if json.NewEncoder(conn).Encode(req) != nil {
			return nil
		}
		var rows []recoveryRow
		if json.NewDecoder(conn).Decode(&rows) != nil {
			return nil
		}
		return rows
	}

	for _, id := range faulted {
		review := reviews[id]
		approval := filepath.Join(filepath.Dir(path), fmt.Sprintf("approved-%d.json", id))
		privateFile(t, approval, mustJSON(review))
		req := recoveryRequest{Action: "reviewed-batch", Node: id, Approval: approval}
		if pendingOnly {
			for name, mutate := range map[string]func(*snell.BatchRecoveryReview){
				"null grants": func(r *snell.BatchRecoveryReview) { r.Grants = nil },
				"no work":     func(r *snell.BatchRecoveryReview) { r.Reports = nil },
				"wrong order": func(r *snell.BatchRecoveryReview) { r.Reports[0], r.Reports[1] = r.Reports[1], r.Reports[0] },
			} {
				invalid := review
				invalid.Reports = append([]snell.ReviewedReport(nil), review.Reports...)
				mutate(&invalid)
				privateFile(t, approval, mustJSON(invalid))
				await("invalid approval did not queue", func() bool { return len(recoverRequest(req)) == 1 })
				await("invalid approval did not fail", func() bool {
					r := recoverRequest(recoveryRequest{Action: "inspect", Node: id})
					return len(r) == 1 && r[0].Status == "batch_failed"
				})
				raw, err := os.ReadFile(files[id])
				if err != nil || !bytes.Equal(raw, frozen[id]) || len(audit(id).Receipts) != 0 {
					t.Fatalf("invalid approval %s changed the ledger or billed", name)
				}
			}
			privateFile(t, approval, mustJSON(review))
		}
		mu.Lock()
		drop[id] = true
		mu.Unlock()
		await("review did not queue", func() bool { return len(recoverRequest(req)) == 1 })
		select {
		case got := <-held:
			if got != id {
				t.Fatal("fault reached wrong node")
			}
		case <-time.After(8 * time.Second):
			t.Fatalf("third committed ACK not intercepted on node %d", id)
		}
		checkHealthy(true)
		release <- struct{}{}
		await("node did not preserve queue after failed ACK", func() bool {
			r := recoverRequest(recoveryRequest{Action: "inspect", Node: id})
			return len(r) == 1 && r[0].Status == "batch_failed"
		})
		book, e := os.ReadFile(files[id])
		if e != nil || !bytes.Equal(book, frozen[id]) {
			t.Fatal("partial commit changed original ledger")
		}
		a := audit(id)
		if a.NodeBytes != [2]int64{6, 9} {
			t.Fatal("expected three real persisted reports")
		}
		await("retry did not queue", func() bool { return len(recoverRequest(req)) == 1 })
		await("successor listener never started", func() bool {
			checkHealthy(false)
			_, ready := status(id)
			return ready
		})
		a = audit(id)
		if a.NodeBytes != [2]int64{14, 21} || a.NodeDaily != a.NodeBytes {
			t.Fatal("original queue not charged exactly once")
		}
		seen := map[string]reviewedGrantDBReceipt{}
		for _, r := range a.Receipts {
			seen[r.ID] = r
		}
		expected := 7
		if !pendingOnly && id == first {
			expected++
			if a.ReviewSHA != baseline.ReviewSHA || seen[separate.ReportID] != baseline.Receipts[0] {
				t.Fatal("UK01 separate review changed")
			}
		}
		if len(a.Receipts) != expected || len(seen) != expected {
			t.Fatal("unexpected receipt count")
		}
		for _, r := range review.Reports {
			v := seen[r.ID]
			if !v.Charged || v.Digest != r.Digest || v.Bytes != [2]int64{2, 3} {
				t.Fatal("original receipt identity or bytes mismatch")
			}
		}
		mu.Lock()
		acks := append([]snell.Receipt(nil), received[id]...)
		mu.Unlock()
		if len(acks) != 10 {
			t.Fatalf("unexpected ACK count %d", len(acks))
		}
		for j := 0; j < 3; j++ {
			if acks[j+3].Status != "duplicate" || acks[j+3].ReportID != acks[j].ReportID || acks[j+3].Digest != acks[j].Digest {
				t.Fatal("Laravel dedup ACK mismatch")
			}
		}
		archived := filepath.Join(filepath.Dir(files[id]), "sealed-"+strings.TrimPrefix(func() string {
			var x struct{ Generation string }
			_ = json.Unmarshal(frozen[id], &x)
			return x.Generation
		}(), "ha1:")+"-"+review.CheckpointSHA256+".json")
		body, e := os.ReadFile(archived)
		if e != nil || !bytes.Equal(body, frozen[id]) {
			t.Fatal("sealed original changed")
		}
		if e = wire(id); e != nil {
			t.Fatal("recovered node actual Snell connection failed", e)
		}
		checkHealthy(true)
		if pendingOnly {
			after, e := clients[id].Fetch(ctx)
			if e != nil || after.Port != ports[id] || after.ShadowTLS == nil ||
				*after.ShadowTLS != *users[id].ShadowTLS || !bytes.Equal(transportBefore, transportView()) {
				t.Fatal("recovery changed transport configuration, SNI or port", e)
			}
		}
	}
	stop(p, done)
	stopped = true
	for _, id := range faulted {
		a := audit(id)
		if a.NodeBytes != [2]int64{18, 25} || a.NodeDaily != a.NodeBytes {
			t.Fatal("post-recovery Snell bytes not fully settled")
		}
		if !pendingOnly && id == first && a.ReviewSHA != baseline.ReviewSHA {
			t.Fatal("independent review changed")
		}
		sum, e := machineRecoverySummary(filepath.Dir(files[id]), c.PanelURL, sid, id)
		if e != nil || sum.Phase != "clean" || sum.BlockedGrants != 0 || sum.PendingReports != 0 || sum.RetiredGrants != len(reviews[id].Grants) {
			t.Fatal("post-stop state mismatch", e)
		}
	}
	var expected [2]int64
	for _, id := range ids {
		a := audit(id)
		if a.NodeDaily != a.NodeBytes {
			t.Fatal("node daily counters inconsistent")
		}
		expected[0] += a.NodeBytes[0]
		expected[1] += a.NodeBytes[1]
	}
	all := audit(first)
	if all.Bytes != expected || all.UserDaily != expected {
		t.Fatal("MariaDB user totals and daily statistics diverged")
	}
	t.Logf("all three nodes match exact shared account and daily statistics: %d/%d", expected[0], expected[1])

	if pendingOnly {
		t.Log("7 original reports charged once; post-commit ACK loss replayed the same IDs, TLS v3/SNI/port unchanged and both siblings served under the original supervisor")
	} else {
		t.Log("14 original reports charged once in MariaDB, exact duplicate ACKs; UK01 independent isolation unchanged; UK04 survived both online batches")
	}
}
