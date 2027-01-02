//go:build linux && xboard_snell_preview

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
	"golang.org/x/sys/unix"
)

type recoveryRow struct {
	Node                                    int64
	Task, Reason, Phase, Generation, Digest string
	Online, Eligible                        bool
	Status                                  string
	Pending, Attempts                       int
	Next                                    int64
}
type recoveryJournal struct {
	Version        int
	Origin         string
	Scope, Machine int64
	Rows           []recoveryRow
}
type recoveryRequest struct {
	Scope, Machine, Node int64
	Action, Approval     string
	Reply                chan []recoveryRow `json:"-"`
}
type replayResult struct {
	node int64
	task string
	err  error
}
type recoveryLoop struct {
	c               settings
	faults          machineFaults
	children        map[int64]*machineChild
	tasks           map[int64]string
	running         map[int64]bool
	requests        chan recoveryRequest
	results         chan replayResult
	ctx             context.Context
	batch           map[int64]context.CancelFunc
	batchFailed     map[int64]bool
	batchConfig     settings
	batchAdmitted   map[int64]bool
	batchLeaseUntil time.Time
}

func taskID() string {
	var x [16]byte
	rand.Read(x[:])
	return hex.EncodeToString(x[:])
}
func (m *recoveryLoop) state(id int64) (snell.AccountingSummary, error) {
	dir := filepath.Join(m.c.StateDir, fmt.Sprintf("node-%d", id))
	if validateDir(dir) != nil {
		return snell.AccountingSummary{}, snell.ErrRecoveryReview
	}
	return machineRecoverySummary(dir, m.c.PanelURL, m.c.ScopeID, id)
}
func (m *recoveryLoop) row(id int64) recoveryRow {
	f := m.faults[id]
	v := recoveryRow{Online: true, Status: "review_required", Node: id, Reason: f.reason, Attempts: f.attempts, Task: m.tasks[id]}
	if !f.retryAt.IsZero() {
		v.Next = f.retryAt.Unix()
	}
	if m.running[id] {
		v.Reason = "replaying"
	}
	if m.children[id] != nil {
		v.Reason = "child_present"
	}
	s, e := m.state(id)
	if e != nil || s.RecoveryMachine != m.c.NativeMachineID {
		v.Phase = "review_required"
		if s.Phase == "legacy" {
			v.Phase = "legacy"
		}
		return v
	}
	v.Generation = s.Generation
	v.Phase = s.Phase
	v.Digest = s.CheckpointDigest
	if f.reason == "process_exit" && v.Task != "" && v.Task == s.ReviewedFaultTask {
		v.Digest = s.ReviewedFaultDigest
	}
	v.Pending = s.PendingReports
	v.Eligible = !f.retryAt.IsZero() && m.children[id] == nil && recoverablePhase(s, f, v.Task) && s.BlockedGrants == 0 && !s.QuotaInstancePresent && !s.CaptureClockRegressed
	switch {
	case m.running[id]:
		v.Status = "running"
	case m.batchFailed[id]:
		v.Status = "batch_failed"
	case m.children[id] != nil:
		v.Status = "child_present"
	case v.Eligible && time.Now().Before(f.retryAt):
		v.Status = "retry_wait"
	case v.Eligible && s.PendingReports == 0:
		v.Status = "reauth"
	case v.Eligible:
		v.Status = "queued"
	}
	return v
}
func (m *recoveryLoop) journalPath() string {
	return filepath.Join(m.c.StateDir, ".node-recovery-v1.json")
}
func (m *recoveryLoop) persist() error {
	j := recoveryJournal{Version: 1, Origin: m.c.PanelURL, Scope: m.c.ScopeID, Machine: m.c.NativeMachineID}
	if len(m.faults) > maxMachineRecoveryChildren {
		return snell.ErrRecoveryReview
	}
	for id := range m.faults {
		if m.tasks[id] == "" {
			m.tasks[id] = taskID()
		}
		r := m.row(id)
		r.Reason = m.faults[id].reason
		j.Rows = append(j.Rows, r)
	}
	sort.Slice(j.Rows, func(i, k int) bool { return j.Rows[i].Node < j.Rows[k].Node })
	data, e := json.Marshal(j)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(m.c.StateDir, ".ha-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), m.journalPath()); e != nil {
		return e
	}
	return syncDir(m.c.StateDir)
}
func recoverablePhase(s snell.AccountingSummary, f nodeFault, task string) bool {
	return s.Phase == "final_captured" || s.Phase == "clean" ||
		(s.Phase == "prepared" && f.reason == "process_exit" && task != "" && s.ReviewedFaultTask == task && s.PendingReports == 0)
}

func (m *recoveryLoop) readJournal() (recoveryJournal, error) {
	if _, e := os.Lstat(m.journalPath()); os.IsNotExist(e) {
		return recoveryJournal{}, nil
	}
	data, e := readPrivate(m.journalPath(), 256<<10)
	var j recoveryJournal
	if e != nil || json.Unmarshal(data, &j) != nil || j.Version != 1 || j.Origin != m.c.PanelURL || j.Scope != m.c.ScopeID || j.Machine != m.c.NativeMachineID || len(j.Rows) > maxMachineRecoveryChildren {
		return j, snell.ErrRecoveryReview
	}
	seen := map[int64]bool{}
	for _, r := range j.Rows {
		if r.Node <= 0 || len(r.Task) != 32 || r.Attempts < 0 || r.Attempts > 100 || r.Reason == "" || seen[r.Node] {
			return j, snell.ErrRecoveryReview
		}
		seen[r.Node] = true
	}
	return j, nil
}

func (m *recoveryLoop) restore() error {
	j, err := m.readJournal()
	if err != nil {
		return err
	}
	for _, r := range j.Rows {
		m.tasks[r.Node] = r.Task
		f := nodeFault{reason: r.Reason, attempts: r.Attempts}
		if st, err := m.state(r.Node); err == nil && st.ReviewedFaultTask == r.Task {
			if reviewedFault(st, r) {
				f.retryAt = time.Now()
			} else {
				f.reason = "unsafe_checkpoint"
			}
		}
		if f.reason != "unsafe_checkpoint" && r.Next > 0 && (r.Reason == "retry" || r.Reason == "capacity_507" || r.Reason == "reauth") {
			if now := m.row(r.Node); now.Digest == r.Digest && now.Generation == r.Generation && now.Digest != "" {
				f.retryAt = time.Unix(r.Next, 0)
			} else {
				f.reason = "unsafe_checkpoint"
			}
		}
		m.faults[r.Node] = f
	}
	return nil
}

func reviewedFault(st snell.AccountingSummary, r recoveryRow) bool {
	return r.Reason == "process_exit" && r.Node > 0 && r.Task != "" && r.Task == st.ReviewedFaultTask &&
		r.Digest != "" && r.Digest == st.ReviewedFaultDigest && r.Generation == st.Generation &&
		st.PendingReports == 0 && st.BlockedGrants == 0 && !st.QuotaInstancePresent && !st.CaptureClockRegressed
}

// An authenticated inventory can withdraw an inlet while its final report
// is still pending. Only retry known transient failures. Never use a
// successful settlement as admission or start an unlisted child.
func (m *recoveryLoop) replayWithdrawn(wanted map[int64]bool) {
	for id, f := range m.faults {
		if wanted[id] || (f.reason != "retry" && f.reason != "capacity_507") {
			continue
		}
		if m.schedule(id) {
			// All reports were already acknowledged. Keep a tombstone until
			// re-admission and a fresh snapshot, without polling this ledger.
			f.reason = "reauth"
			m.faults[id] = f
		}
	}
}

func (m *recoveryLoop) schedule(id int64) bool {
	f, ok := m.faults[id]
	if !ok || m.children[id] != nil || m.running[id] || len(m.running) >= 2 || f.retryAt.IsZero() || time.Now().Before(f.retryAt) {
		return false
	}
	s, e := m.state(id)
	if e != nil || s.RecoveryMachine != m.c.NativeMachineID || s.BlockedGrants != 0 || s.QuotaInstancePresent || s.CaptureClockRegressed || !recoverablePhase(s, f, m.tasks[id]) {
		m.faults[id] = nodeFault{reason: "unsafe_checkpoint"}
		return false
	}
	if s.PendingReports == 0 {
		return true
	}
	if m.tasks[id] == "" {
		m.tasks[id] = taskID()
	}
	task := m.tasks[id]
	m.running[id] = true
	go func() {
		ctx, cancel := context.WithTimeout(m.ctx, 20*time.Second)
		defer cancel()
		e := replayOne(ctx, m.c, id, s.CheckpointDigest)
		m.results <- replayResult{id, task, e}
	}()
	return false
}
func replayOne(ctx context.Context, c settings, id int64, digest string) error {
	dir := filepath.Join(c.StateDir, fmt.Sprintf("node-%d", id))
	if validateDir(dir) != nil {
		return snell.ErrRecoveryReview
	}
	child, client, e := loadMode(filepath.Join(dir, machineChildConfigName), false)
	expected := c
	expected.OwnerMachineID = c.NativeMachineID
	expected.NativeMachineID = 0
	expected.NodeID = id
	expected.StateDir = dir
	if e != nil || !reflect.DeepEqual(child, expected) || !client.IsIsolationPreview() {
		return snell.ErrRecoveryReview
	}
	w, e := snell.OpenAccountingReporter(client, dir)
	if e != nil {
		return e
	}
	s, e := machineRecoverySummary(dir, c.PanelURL, c.ScopeID, id)
	if e != nil || s.CheckpointDigest != digest || s.Phase != "final_captured" || s.BlockedGrants != 0 || s.RecoveryMachine != c.NativeMachineID {
		return errors.Join(snell.ErrRecoveryReview, w.Close())
	}
	e = w.DrainSettlement(ctx)
	if closeErr := w.Close(); closeErr != nil {
		return snell.ErrRecoveryReview
	}
	return e
}

func (m *recoveryLoop) finish(v replayResult) {
	if !m.running[v.node] || m.tasks[v.node] != v.task {
		return
	}
	delete(m.running, v.node)
	f := m.faults[v.node]
	if cancel := m.batch[v.node]; cancel != nil {
		cancel()
		delete(m.batch, v.node)
		if m.batchFailed == nil {
			m.batchFailed = map[int64]bool{}
		}
		if v.err == nil {
			delete(m.batchFailed, v.node)
			f.retryAt = time.Now()
			m.faults[v.node] = f
		} else {
			m.batchFailed[v.node] = true
		}
		return
	}
	f.attempts = min(f.attempts+1, 50)
	switch {
	case v.err == nil:
		f.reason = "reauth"
		f.retryAt = time.Now()
	case errors.Is(v.err, snell.ErrSettlementCapacity):
		f.reason = "capacity_507"
		f.retryAt = time.Now().Add(capacityDelay(v.node, f.attempts))
	case errors.Is(v.err, snell.ErrSettlementTransient) || errors.Is(v.err, context.DeadlineExceeded):
		f.reason = "retry"
		f.retryAt = time.Now().Add(inventoryDelay(f.attempts, 0))
	default:
		f.reason = "settlement_rejected"
		f.retryAt = time.Time{}
	}
	m.faults[v.node] = f
}
func (m *recoveryLoop) answer(req recoveryRequest) []recoveryRow {
	if (req.Approval != "" && req.Action != "reviewed-batch") || req.Scope != m.c.ScopeID || req.Machine != m.c.NativeMachineID || req.Node < 0 {
		return nil
	}
	var ids []int64
	switch req.Action {
	case "reviewed-batch":
		if req.Node == 0 || !m.startBatch(req.Node, req.Approval) {
			return nil
		}
		return []recoveryRow{m.row(req.Node)}
	case "list", "retry-all":
		if req.Node != 0 {
			return nil
		}
		for id := range m.faults {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	case "inspect", "check", "retry", "replay":
		if req.Node == 0 {
			return nil
		}
		ids = []int64{req.Node}
	default:
		return nil
	}
	rows := make([]recoveryRow, 0, len(ids))
	for _, id := range ids {
		if req.Action == "retry" || req.Action == "retry-all" || req.Action == "replay" {
			m.schedule(id)
		}
		rows = append(rows, m.row(id))
	}
	return rows
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, e := conn.SyscallConn()
	if e != nil {
		return 0, e
	}
	var cred *unix.Ucred
	var err error
	e = raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || e != nil || cred == nil {
		return 0, snell.ErrRecoveryReview
	}
	return cred.Uid, nil
}
func (m *recoveryLoop) serve() (*net.UnixListener, error) {
	path := filepath.Join(m.c.StateDir, ".recovery.sock")
	// Called only after claimMachine has acquired the lock and rejected stale markers.
	if st, e := os.Lstat(path); e == nil {
		if st.Mode()&os.ModeSocket == 0 || os.Remove(path) != nil {
			return nil, snell.ErrRecoveryReview
		}
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return nil, e
	}
	if e = os.Chmod(path, 0600); e != nil {
		l.Close()
		return nil, e
	}
	go func() {
		for {
			conn, e := l.AcceptUnix()
			if e != nil {
				return
			}
			m.handle(conn)
			conn.Close()
		}
	}()
	return l, nil
}
func (m *recoveryLoop) handle(conn *net.UnixConn) {
	if uid, e := peerUID(conn); e != nil || uid != 0 {
		return
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	var req recoveryRequest
	decoder := json.NewDecoder(io.LimitReader(conn, 1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&req) != nil {
		return
	}
	req.Reply = make(chan []recoveryRow, 1)
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case m.requests <- req:
	case <-m.ctx.Done():
		return
	case <-timer.C:
		return
	}
	select {
	case rows := <-req.Reply:
		_ = json.NewEncoder(conn).Encode(rows)
	case <-m.ctx.Done():
	case <-timer.C:
	}
}
