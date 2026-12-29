//go:build linux

package snell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func haFixture(t *testing.T) (*ControlClient, string, *AccountingReporter) {
	t.Helper()
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected settlement") }))
	c = c.IsolatedBillingPreview().WithRecoveryMachine(14)
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	a, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close() })
	if e = a.Begin(context.Background()); e != nil {
		t.Fatal(e)
	}
	return c, dir, a
}
func haClose(t *testing.T, a *AccountingReporter) {
	t.Helper()
	if e := a.CaptureEpochs(map[int][2]int64{}, map[int]AccountingBinding{}, true); e != nil {
		t.Fatal(e)
	}
	if e := a.SealFinal(); e != nil {
		t.Fatal(e)
	}
}

func TestHARebootTransitionResume(t *testing.T) {
	c, dir, a := haFixture(t)
	haClose(t, a)
	old := a.state
	old.BootID = "00000000-0000-0000-0000-000000000001"
	if e := a.save(old); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(a.path())
	a.Close()
	a, err := OpenAccountingReporter(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	var legacy struct{ Generation string }
	if json.Unmarshal(before, &legacy) != nil || reportIDPattern.MatchString(legacy.Generation) {
		t.Fatal("unsafe downgrade")
	}
	id := strings.Repeat("e", 32)
	if _, e := a.prepare(id); e != nil {
		t.Fatal(e)
	}
	a.Close()
	next, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	if e = next.Begin(context.Background()); e != nil || next.state.Generation != id || next.state.Life.Phase != "dirty" {
		t.Fatal("transition", e)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "sealed-*"))
	found := false
	for _, p := range files {
		raw, _ := os.ReadFile(p)
		found = found || bytes.Equal(raw, before)
	}
	if !found {
		t.Fatal("old checkpoint missing")
	}
}
func TestHAUnsafeStates(t *testing.T) {
	c, dir, a := haFixture(t)
	if a.SealFinal() == nil {
		t.Fatal("missing final sample")
	}
	if _, e := OpenAccountingReporter(c, dir); e == nil {
		t.Fatal("duplicate writer")
	}
	a.Close()
	r, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	if !errors.Is(r.Begin(context.Background()), ErrRecoveryReview) {
		t.Fatal("dirty restart")
	}
	r.Close()
	if _, e = OpenAccountingReporter(c.WithRecoveryMachine(15), dir); e == nil {
		t.Fatal("wrong machine")
	}
	raw, _ := os.ReadFile(a.path())
	raw = bytes.Replace(raw, []byte("dirty"), []byte("clean"), 1)
	if e = os.WriteFile(a.path(), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenAccountingReporter(c, dir); e == nil {
		t.Fatal("bad digest")
	}
}

func TestHAFinalPendingAndCapacity(t *testing.T) {
	var calls int
	c, _ := testControl(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v TrafficReport
		if json.NewDecoder(r.Body).Decode(&v) != nil {
			t.Error("report")
			return
		}
		calls++
		if calls == 1 {
			w.WriteHeader(507)
			return
		}
		digest, e := ReceiptDigest(v)
		if e != nil {
			t.Error(e)
			return
		}
		json.NewEncoder(w).Encode(Receipt{NodeID: v.NodeID, ReportID: v.ReportID, Digest: digest, Status: "duplicate", Charged: true})
	}))
	c = c.IsolatedBillingPreview().WithRecoveryMachine(14)
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	a, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.Begin(context.Background()); e != nil {
		t.Fatal(e)
	}
	binding := map[int]AccountingBinding{1: {UserID: 11, GrantID: strings.Repeat("d", 64)}}
	for i := int64(1); i <= 6; i++ {
		if e = a.CaptureEpochs(map[int][2]int64{1: {i, 9}}, binding, false); e != nil {
			t.Fatal(e)
		}
	}
	if a.CaptureEpochs(map[int][2]int64{1: {7, 9}}, binding, false) == nil {
		t.Fatal("live limit")
	}
	if e = a.CaptureEpochs(map[int][2]int64{1: {8, 12}}, binding, true); e != nil {
		t.Fatal(e)
	}
	if e = a.SealFinal(); e != nil || a.state.Life.Phase != "final_captured" {
		t.Fatal("final proof", e)
	}
	raw, _ := os.ReadFile(a.path())
	if e = a.DrainSettlement(context.Background()); !errors.Is(e, ErrSettlementCapacity) {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(a.path())
	if !bytes.Equal(raw, after) || calls != 1 {
		t.Fatal("capacity modified FIFO")
	}
	a.Close()
	next, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	if e = next.BeginSettlement(context.Background()); e != nil || calls != 8 || len(next.state.Pending) != 0 {
		t.Fatal("drain", calls, e)
	}
}
func TestHAArchiveFailurePreservesOld(t *testing.T) {
	c, dir, a := haFixture(t)
	haClose(t, a)
	a.Close()
	r, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	raw, _ := os.ReadFile(r.path())
	path := filepath.Join(dir, fmt.Sprintf("sealed-%s-%x.json", r.state.Generation, sha256.Sum256(raw)))
	if e = os.WriteFile(path, []byte("collision"), 0600); e != nil {
		t.Fatal(e)
	}
	if r.Begin(context.Background()) == nil {
		t.Fatal("archive overwritten")
	}
	after, _ := os.ReadFile(r.path())
	if !bytes.Equal(raw, after) {
		t.Fatal("source changed")
	}
}

func TestHALegacyReviewedTransition(t *testing.T) {
	c, dir, a := haFixture(t)
	st := a.state
	st.Life = nil
	if e := a.save(st); e != nil {
		t.Fatal(e)
	}
	a.Close()
	old, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	raw, _ := os.ReadFile(old.path())
	v := legacyReview{Origin: c.origin, Scope: c.scopeID, Node: c.nodeID, Machine: 14, FileSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Decision: "reconciled_unknown_window", Expires: time.Now().Unix() + 300}
	if e = old.archive(); e != nil {
		t.Fatal(e)
	}
	wrong := v
	wrong.Machine++
	if old.acceptReview(wrong) == nil {
		t.Fatal("wrong machine")
	}
	wrong = v
	wrong.Expires -= 301
	if old.acceptReview(wrong) == nil {
		t.Fatal("expired approval")
	}
	if e = old.acceptReview(v); e != nil || old.state.Life.Final {
		t.Fatal("wrong review", e)
	}
	old.Close()
	resumed, e := OpenAccountingReporter(c, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer resumed.Close()
	if e = resumed.Begin(context.Background()); e != nil {
		t.Fatal(e)
	}
}

func TestHAMissingCheckpointCannotBecomeFresh(t *testing.T) {
	c, dir, a := haFixture(t)
	a.Close()
	if e := os.Rename(a.path(), filepath.Join(dir, "preserved-for-review")); e != nil {
		t.Fatal(e)
	}
	if r, e := OpenAccountingReporter(c, dir); e == nil {
		r.Close()
		t.Fatal("reinitialized missing checkpoint")
	}
}
func TestHAClockRollbackAndLegacyFence(t *testing.T) {
	c, dir, a := haFixture(t)
	haClose(t, a)
	saved, _ := os.ReadFile(a.path())
	x := *a.state.Life
	x.Updated = time.Now().Add(time.Hour).UnixNano()
	st := a.state
	st.Life = &x
	if a.save(st) == nil || !a.poisoned {
		t.Fatal("clock moved backwards")
	}
	a.Close()
	after, _ := os.ReadFile(a.path())
	if !bytes.Equal(saved, after) {
		t.Fatal("proof was replaced")
	}
	if r, e := OpenAccountingReporter(c.WithRecoveryMachine(0), dir); e == nil {
		r.Close()
		t.Fatal("owner downgraded")
	}
}

func TestHAStorageFaults(t *testing.T) {
	const root = "/ha-disposable"
	if os.Getenv("XSE_HA_TMPFS") != "1" {
		t.Skip("requires isolated 24 MiB tmpfs")
	}
	var fs unix.Statfs_t
	entries, e := os.ReadDir(root)
	if e != nil || len(entries) > 0 || unix.Statfs(root, &fs) != nil || fs.Type != unix.TMPFS_MAGIC || fs.Blocks*uint64(fs.Bsize) != 24<<20 {
		t.Fatal("unsafe fault fixture")
	}
	dir, e := os.MkdirTemp(root, "ha-")
	if e != nil {
		t.Fatal(e)
	}
	c, _ := testControl(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("network during disk failure") }))
	a, e := OpenAccountingReporter(c.IsolatedBillingPreview().WithRecoveryMachine(14), dir)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.Begin(context.Background()); e != nil {
		t.Fatal(e)
	}
	binding := map[int]AccountingBinding{1: {UserID: 11, GrantID: strings.Repeat("d", 64)}}
	sample := func(n int64, final bool) error { return a.CaptureEpochs(map[int][2]int64{1: {n, n}}, binding, final) }
	if e = sample(1, false); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(a.path())
	f, e := os.CreateTemp(dir, "fill-")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = unix.Fallocate(int(f.Fd()), 0, 0, 10<<20); e != nil {
		t.Fatal(e)
	}
	if e = sample(2, false); !errors.Is(e, ErrLocalBudget) {
		t.Fatal("no disk backpressure", e)
	}
	block := make([]byte, 4096)
	if _, e = f.Seek(0, 2); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 4096; i++ {
		if _, e = f.Write(block); e != nil {
			break
		}
	}
	if !errors.Is(e, unix.ENOSPC) {
		t.Fatal("expected ENOSPC")
	}
	if e = sample(3, true); !errors.Is(e, unix.ENOSPC) || !a.poisoned {
		t.Fatal("failed final capture", e)
	}
	after, e := os.ReadFile(a.path())
	if e != nil || !bytes.Equal(before, after) || a.SealFinal() == nil {
		t.Fatal("altered previous durable report or forged clean")
	}
}

// A live checkpoint hash includes a durable heartbeat. Compare the billing
// fields separately when diagnosing snapshots taken at different instants.
func TestHAIdleCheckpointPreservesPendingAcrossSamples(t *testing.T) {
	_, _, a := haFixture(t)
	bindings := map[int]AccountingBinding{1: {UserID: 11, GrantID: strings.Repeat("d", 64)}}
	capture := func() accountingState {
		t.Helper()
		if err := a.CaptureEpochs(map[int][2]int64{1: {8, 8}}, bindings, false); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(a.path())
		if err != nil {
			t.Fatal(err)
		}
		var st accountingState
		if err = decodeCheckpoint(raw, &st); err != nil {
			t.Fatal(err)
		}
		if st.Life == nil || st.Life.Phase != "dirty" || len(st.Pending) != 1 {
			t.Fatal("lost pending evidence")
		}
		return st
	}
	first := capture()
	second := capture()
	if second.CaptureSequence != first.CaptureSequence+1 || second.Life.Digest == first.Life.Digest || second.LastCaptureBootNanos < first.LastCaptureBootNanos || second.LastCaptureAt < first.LastCaptureAt || second.Life.Updated < first.Life.Updated {
		t.Fatal("invalid heartbeat")
	}
	second.LastCaptureAt = first.LastCaptureAt
	second.LastCaptureBootNanos = first.LastCaptureBootNanos
	second.CaptureSequence = first.CaptureSequence
	second.Life.Updated = first.Life.Updated
	second.Life.Digest = first.Life.Digest
	x, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(second)
	if err != nil || !bytes.Equal(x, y) {
		t.Fatal("idle interval changed billing or identity")
	}
}

// Even with a clean checkpoint, each independent piece of quota or reset
// evidence must prevent the generic Machine path from rotating the ledger.
func TestHAStrictEvidenceFencesGeneration(t *testing.T) {
	for _, kind := range []string{"blocked", "drain", "instance", "admission", "handoff"} {
		t.Run(kind, func(t *testing.T) {
			c, dir, a := haFixture(t)
			haClose(t, a)
			a.Close()
			r, err := OpenAccountingReporter(c, dir)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if err = r.preflight(); err != nil {
				t.Fatal("clean control rejected", err)
			}
			before, err := os.ReadFile(r.path())
			if err != nil {
				t.Fatal(err)
			}
			grant := strings.Repeat("a", 64)
			switch kind {
			case "blocked":
				r.state.Blocked = map[string]int64{grant: 1}
			case "drain":
				r.state.DrainProofs = map[string]int64{grant: 1}
			case "instance":
				r.state.QuotaInstance = grant
			case "admission":
				r.state.QuotaAdmissions = map[string]quotaAdmission{grant: {}}
			case "handoff":
				r.state.QuotaHandoff = &quotaHandoffIntent{}
			}
			if _, err = r.prepare(strings.Repeat("b", 32)); !errors.Is(err, ErrRecoveryReview) {
				t.Fatal("generation rotation permitted", err)
			}
			after, err := os.ReadFile(r.path())
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("changed checkpoint on rejection", err)
			}
		})
	}
}
