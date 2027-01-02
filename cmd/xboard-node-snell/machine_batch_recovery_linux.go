//go:build linux && xboard_snell_preview

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
	"golang.org/x/sys/unix"
)

func readBatchReview(path string) (snell.BatchRecoveryReview, error) {
	var review snell.BatchRecoveryReview
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 200 {
		return review, snell.ErrRecoveryReview
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return review, snell.ErrRecoveryReview
	}
	f := os.NewFile(uintptr(fd), "batch review")
	defer f.Close()
	var st unix.Stat_t
	const limit = 32768
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 ||
		(st.Mode&0777 != 0600 && st.Mode&0777 != 0640) || st.Size > limit {
		return review, snell.ErrRecoveryReview
	}
	d := json.NewDecoder(io.LimitReader(f, limit+1))
	d.DisallowUnknownFields()
	if d.Decode(&review) != nil || d.Decode(new(any)) != io.EOF {
		return review, snell.ErrRecoveryReview
	}
	return review, nil
}

func (m *recoveryLoop) startBatch(id int64, path string) bool {
	fault, ok := m.faults[id]
	at := time.Now()
	if !ok || fault.reason != "process_exit" || !fault.retryAt.IsZero() ||
		m.children[id] != nil || m.running[id] || len(m.running) >= 2 || !m.batchAdmitted[id] ||
		m.batchLeaseUntil.Sub(at) < 2*time.Second || !filepath.IsAbs(path) || len(path) > 200 {
		return false
	}
	if m.batch == nil {
		m.batch = map[int64]context.CancelFunc{}
	}
	task := m.tasks[id]
	if task == "" {
		return false
	}
	m.running[id] = true
	c := m.batchConfig
	deadline := m.batchLeaseUntil
	if d := at.Add(30 * time.Second); d.Before(deadline) {
		deadline = d
	}
	ctx, cancel := context.WithDeadline(m.ctx, deadline)
	m.batch[id] = cancel
	go func() {
		e := recoverOnlineBatch(ctx, c, id, task, path, deadline)
		m.results <- replayResult{id, task, e}
	}()
	return true
}

func (m *recoveryLoop) cancelUnadmittedBatches(admitted map[int64]bool) {
	for id, cancel := range m.batch {
		if !admitted[id] {
			cancel()
		}
	}
}

func recoverOnlineBatch(ctx context.Context, c settings, id int64, task, path string, until time.Time) error {
	review, e := readBatchReview(path)
	if e != nil || review.Node != id || review.FaultTask != task || review.Scope != c.ScopeID ||
		review.Machine != c.NativeMachineID || review.Origin != c.PanelURL {
		return snell.ErrRecoveryReview
	}
	m := recoveryLoop{c: c}
	j, e := m.readJournal()
	if e != nil {
		return e
	}
	var row recoveryRow
	for _, r := range j.Rows {
		if r.Node == id {
			row = r
			break
		}
	}
	state, e := m.state(id)
	if e != nil || row.Task != task || row.Reason != "process_exit" || row.Digest != review.FaultDigest ||
		row.Generation != state.Generation || (state.CheckpointDigest != row.Digest && !reviewedFault(state, row)) {
		return snell.ErrRecoveryReview
	}
	dir := filepath.Join(c.StateDir, fmt.Sprintf("node-%d", id))
	if e = validateDir(dir); e != nil {
		return snell.ErrRecoveryReview
	}
	child, client, e := loadMode(filepath.Join(dir, machineChildConfigName), false)
	expect := c
	expect.ManagedTLSSNI = nil
	expect.OwnerMachineID = c.NativeMachineID
	expect.NativeMachineID = 0
	expect.NodeID = id
	expect.StateDir = dir
	if e != nil || !reflect.DeepEqual(child, expect) {
		return snell.ErrRecoveryReview
	}
	a, e := snell.OpenAccountingReporter(client, dir)
	if e != nil {
		return e
	}
	defer a.Close()
	return a.RecoverReviewedBatch(ctx, review, until)
}
