//go:build linux && xboard_snell_preview

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
)

func TestHARecoveryFencingAndScope(t *testing.T) {
	_, c := localSettings(t)
	c.NodeID = 0
	c.NativeMachineID = 8
	create := func() *recoveryLoop {
		return &recoveryLoop{c: c, ctx: context.Background(), tasks: map[int64]string{}, running: map[int64]bool{}, children: map[int64]*machineChild{}, faults: machineFaults{}}
	}
	m := create()
	m.faults[11] = nodeFault{reason: "settlement_rejected"}
	m.children[12] = &machineChild{id: 12}
	if m.persist() != nil {
		t.Fatal("persist")
	}
	saved := m.tasks[11]
	m = create()
	if m.restore() != nil || m.tasks[11] != saved || !m.faults[11].retryAt.IsZero() {
		t.Fatal("restore lost isolation")
	}
	req := recoveryRequest{Scope: c.ScopeID, Machine: 8, Node: 11, Action: "retry"}
	for i := 0; i < 2; i++ {
		rows := m.answer(req)
		if len(rows) != 1 || rows[0].Task != saved || rows[0].Reason != "settlement_rejected" || len(m.running) != 0 {
			t.Fatal("permanent failure retried")
		}
	}
	req.Scope++
	if m.answer(req) != nil {
		t.Fatal("cross scope")
	}
	req.Scope--
	req.Machine++
	if m.answer(req) != nil {
		t.Fatal("cross machine")
	}
	req.Machine--
	req.Action = "exec"
	if m.answer(req) != nil {
		t.Fatal("action")
	}
	m.running[11] = true
	m.finish(replayResult{11, "stale", nil})
	if !m.running[11] {
		t.Fatal("stale completion")
	}
	m.faults[11] = nodeFault{attempts: 49}
	m.finish(replayResult{11, saved, snell.ErrSettlementCapacity})
	if m.running[11] || time.Until(m.faults[11].retryAt) < 59*time.Second || time.Until(m.faults[11].retryAt) > 75*time.Second || m.schedule(11) {
		t.Fatal("capacity backoff")
	}
	if e := os.WriteFile(m.journalPath(), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(create().restore(), snell.ErrRecoveryReview) {
		t.Fatal("invalid journal")
	}
}
func TestHAControlSocketGuard(t *testing.T) {
	_, c := localSettings(t)
	m := &recoveryLoop{c: c, ctx: context.Background()}
	p := filepath.Join(c.StateDir, ".recovery.sock")
	if e := os.WriteFile(p, []byte("evidence"), 0600); e != nil {
		t.Fatal(e)
	}
	if l, e := m.serve(); e == nil {
		l.Close()
		t.Fatal("replaced unrelated file")
	}
	if raw, e := os.ReadFile(p); e != nil || string(raw) != "evidence" {
		t.Fatal("lost evidence")
	}
	for i := 1; i <= 8; i++ {
		if v := inventoryDelay(i, 0); v < 1600*time.Millisecond || v > 30*time.Second {
			t.Fatal(v)
		}
		if inventoryDelay(i, time.Minute) < time.Minute {
			t.Fatal("Retry-After ignored")
		}
	}
}

func TestHAOnlineReplaySerializesAndChecksPeer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root in disposable Linux container")
	}
	_, c := localSettings(t)
	c.NodeID = 0
	c.NativeMachineID = 8
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := &recoveryLoop{c: c, ctx: ctx, tasks: map[int64]string{11: taskID()}, running: map[int64]bool{}, children: map[int64]*machineChild{}, faults: machineFaults{11: nodeFault{reason: "retry", retryAt: time.Now().Add(time.Minute)}}, requests: make(chan recoveryRequest)}
	l, e := m.serve()
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	path := filepath.Join(c.StateDir, ".recovery.sock")
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("socket permissions", e)
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case req := <-m.requests:
				req.Reply <- m.answer(req)
			}
		}
	}()
	const callers = 8
	results := make(chan string, callers)
	for i := 0; i < callers; i++ {
		go func() {
			conn, e := net.DialTimeout("unix", path, time.Second)
			if e != nil {
				results <- ""
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if e = json.NewEncoder(conn).Encode(recoveryRequest{Scope: c.ScopeID, Machine: 8, Node: 11, Action: "retry"}); e != nil {
				results <- ""
				return
			}
			var rows []recoveryRow
			if e = json.NewDecoder(conn).Decode(&rows); e != nil || len(rows) != 1 || !rows[0].Online || rows[0].Eligible {
				results <- ""
				return
			}
			results <- rows[0].Task
		}()
	}
	for i := 0; i < callers; i++ {
		if <-results != m.tasks[11] {
			t.Fatal("duplicate task or bypassed preflight")
		}
	}
	if len(m.running) != 0 {
		t.Fatal("unexpected replay")
	}
}
