//go:build linux

package snell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// The active checkpoint is the transaction journal. A prepared checkpoint
// names exactly one successor. Archive durability precedes active replacement.
type lifecycle struct {
	LegacyReview string `json:"legacy_review,omitempty"`
	Schema       int
	Machine      int64
	Phase        string
	Final        bool
	Pending      int
	Updated      int64
	Successor    string
	Digest       string
}

var ErrRecoveryReview = errors.New("snell: accounting review required; unknown capture window or unsafe transition")
var ErrLocalBudget = errors.New("snell: local accounting budget exhausted")

func (c *ControlClient) WithRecoveryMachine(id int64) *ControlClient {
	next := *c
	next.recoveryMachine = id
	return &next
}
func (a *AccountingReporter) ManagedRecovery() bool { return a.client.recoveryMachine > 0 }

func stamp(s *accountingState) error {
	if s.Life == nil {
		return nil
	}
	x := *s.Life
	x.Pending = len(s.Pending)
	x.Digest = ""
	now := time.Now().UnixNano()
	if now < x.Updated || now < s.LastCaptureAt || s.CaptureClockRegressed {
		return ErrRecoveryReview
	}
	x.Updated = now
	s.Life = &x
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	x.Digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	return nil
}

// Prefix on disk forces legacy readers to reject v2 before draining or
// writing. Report IDs and internal generation IDs remain unchanged.
func encodeCheckpoint(s accountingState) ([]byte, error) {
	if s.Life != nil {
		s.Generation = "ha1:" + s.Generation
	}
	return json.Marshal(s)
}
func decodeCheckpoint(raw []byte, s *accountingState) error {
	var st accountingState
	if json.Unmarshal(raw, &st) != nil {
		return ErrRecoveryReview
	}
	if st.Life != nil {
		x := *st.Life
		canonical, e := json.Marshal(st)
		if e != nil || !bytes.Equal(raw, canonical) || len(st.Generation) != 36 || st.Generation[:4] != "ha1:" || x.Schema != 1 || x.Machine <= 0 || x.Pending != len(st.Pending) || x.Updated < st.LastCaptureAt || st.CaptureSequence == 0 || st.CaptureClockRegressed {
			return ErrRecoveryReview
		}
		st.Generation = st.Generation[4:]
		if !validRetiredGrants(st) {
			return ErrRecoveryReview
		}
		switch x.Phase {
		case "dirty":
			if x.Final {
				return ErrRecoveryReview
			}
		case "final_captured":
			if !x.Final {
				return ErrRecoveryReview
			}
		case "clean", "prepared":
			if (!x.Final && (x.Phase != "prepared" || !controlTokenPattern.MatchString(x.LegacyReview))) || x.Pending != 0 || len(st.Blocked) > 0 {
				return ErrRecoveryReview
			}
		default:
			return ErrRecoveryReview
		}
		if x.Phase == "prepared" {
			if !reportIDPattern.MatchString(x.Successor) || x.Successor == st.Generation {
				return ErrRecoveryReview
			}
		} else if x.Successor != "" {
			return ErrRecoveryReview
		}
		digest := x.Digest
		x.Digest = ""
		st.Life = &x
		unsigned, e := json.Marshal(st)
		if e != nil || digest != fmt.Sprintf("%x", sha256.Sum256(unsigned)) {
			return ErrRecoveryReview
		}
		x.Digest = digest
	}
	if st.Life == nil && (len(st.Retired) != 0 || st.Retirement != nil) {
		return ErrRecoveryReview
	}
	*s = st
	return nil
}

// A hard link pins the exact old inode, never an in-place mutable copy.
// save only uses fsynced atomic replacement, so a link cannot change later.
func (a *AccountingReporter) archive() error {
	data, e := os.ReadFile(a.path())
	if e != nil {
		return e
	}
	var st accountingState
	if decodeCheckpoint(data, &st) != nil || st.Generation != a.state.Generation || st.ScopeID != a.state.ScopeID || st.NodeID != a.state.NodeID || st.Origin != a.state.Origin {
		return ErrRecoveryReview
	}
	if a.state.Life != nil && (st.Life == nil || st.Life.Digest != a.state.Life.Digest) {
		return ErrRecoveryReview
	}
	dest := filepath.Join(a.dir, fmt.Sprintf("sealed-%s-%x.json", st.Generation, sha256.Sum256(data)))
	if e = os.Link(a.path(), dest); e != nil {
		if !os.IsExist(e) {
			return e
		}
		src, e1 := os.Lstat(a.path())
		old, e2 := os.Lstat(dest)
		if e1 != nil || e2 != nil || !os.SameFile(src, old) {
			return ErrRecoveryReview
		}
	}
	f, e := os.Open(a.dir)
	if e != nil {
		return e
	}
	return errors.Join(f.Sync(), f.Close())
}

func (a *AccountingReporter) preflight() error {
	if !a.ManagedRecovery() || a.fresh {
		return nil
	}
	s := a.state
	if s.Life == nil || s.Life.Machine != a.client.recoveryMachine || s.Life.Updated > time.Now().UnixNano() || len(s.Blocked) > 0 || s.QuotaInstance != "" || s.QuotaHandoff != nil || len(s.QuotaAdmissions) > 0 || len(s.DrainProofs) > 0 {
		return ErrRecoveryReview
	}
	if s.Life.Phase == "dirty" {
		return ErrRecoveryReview
	}
	return nil
}

func (a *AccountingReporter) prepare(id string) (string, error) {
	if e := a.preflight(); e != nil {
		return "", e
	}
	if a.fresh {
		return id, nil
	}
	if len(a.state.Pending) > 0 {
		return "", ErrRecoveryReview
	}
	if a.state.Life.Phase != "prepared" {
		if e := a.archive(); e != nil {
			return "", e
		}
		next := a.state
		x := *next.Life
		x.Phase = "prepared"
		x.Successor = id
		next.Life = &x
		if e := a.save(next); e != nil {
			return "", e
		}
	}
	return a.state.Life.Successor, a.archive()
}

// Called after the transport fence, sender join and successful final sample.
// Failed ACKs keep final_captured; they cannot make the checkpoint clean.
func (a *AccountingReporter) SealFinal() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ManagedRecovery() {
		return nil
	}
	next := a.state
	if !a.begun || next.Life == nil || next.Life.Phase != "dirty" || !a.finalSample || a.poisoned {
		return ErrRecoveryReview
	}
	x := *next.Life
	x.Final = true
	x.Phase = "final_captured"
	next.Life = &x
	if len(next.Pending) == 0 && len(next.Blocked) == 0 {
		x.Phase = "clean"
	}
	return a.save(next)
}

func (a *AccountingReporter) budget(size int) error {
	var stat unix.Statfs_t
	if e := unix.Statfs(a.dir, &stat); e != nil {
		return e
	}
	if size > maxAccountingState-(2<<20) || stat.Bavail*uint64(stat.Bsize) < uint64(2*maxAccountingState) {
		return ErrLocalBudget
	}
	return nil
}

// Offline review is deliberately separate from the online retry socket.
// A root operator authorizes one exact legacy file after reconciling it.
// No grant, blocked state, pending, unknown mode or quota handoff is waived.
type legacyReview struct {
	Scope, Node, Machine         int64
	Origin, FileSHA256, Decision string
	Expires                      int64
}

func (a *AccountingReporter) adoptLegacy() error {
	s := a.state
	if s.Life != nil || !a.ManagedRecovery() || !a.client.isolate || !s.Billing || a.client.quotaReservation || a.client.resetDrain || s.CaptureClockRegressed || s.CaptureSequence == 0 || s.LastCaptureAt > time.Now().UnixNano() || len(s.Pending)+len(s.Blocked)+len(s.QuotaAdmissions)+len(s.DrainProofs) != 0 || s.QuotaInstance != "" || s.QuotaClean || s.QuotaHandoff != nil {
		return ErrRecoveryReview
	}
	if e := a.archive(); e != nil {
		return e
	}
	path := fmt.Sprintf("/etc/xboard-node-snell/review-%d-%d.json", s.ScopeID, s.NodeID)
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return ErrRecoveryReview
	}
	f := os.NewFile(uintptr(fd), "review")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0022 != 0 || st.Size > 2048 {
		return ErrRecoveryReview
	}
	var decision legacyReview
	decoder := json.NewDecoder(io.LimitReader(f, 2049))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&decision) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrRecoveryReview
	}
	return a.acceptReview(decision)
}
func (a *AccountingReporter) acceptReview(v legacyReview) error {
	raw, e := os.ReadFile(a.path())
	s := a.state
	now := time.Now().Unix()
	if e != nil || v.Origin != s.Origin || v.Scope != s.ScopeID || v.Machine != a.client.recoveryMachine || v.Node != s.NodeID || v.Decision != "reconciled_unknown_window" || v.Expires <= now || v.Expires > now+3600 || v.FileSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		return ErrRecoveryReview
	}
	id, e := randomID()
	if e != nil {
		return e
	}
	s.Life = &lifecycle{Machine: v.Machine, Schema: 1, Phase: "prepared", Successor: id, LegacyReview: v.FileSHA256}
	return a.save(s)
}

// Only relax the live sender retry budget, never the authorization timer.
func (c *ControlClient) WithContinuity() *ControlClient {
	next := *c
	next.continuity = true
	return &next
}
func (a *AccountingReporter) liveRetry(ctx context.Context, r TrafficReport) (Receipt, error) {
	start := time.Now()
	for attempt := 0; ; attempt++ {
		receipt, e := a.client.reportSettlementRetry(ctx, r)
		a.mu.Lock()
		live := a.begun && !a.finalSample
		a.mu.Unlock()
		if !a.ManagedRecovery() || !a.client.continuity || !live || !errors.Is(e, ErrSettlementTransient) || attempt >= 4 || time.Since(start) >= 35*time.Second {
			return receipt, e
		}
		delay := time.Duration(2<<attempt) * time.Second
		timer := time.NewTimer(delay*4/5 + rand.N(delay*2/5))
		select {
		case <-ctx.Done():
			timer.Stop()
			return Receipt{}, ctx.Err()
		case <-timer.C:
		}
	}
}

// A missing active checkpoint can never turn an initialized directory into
// a new writer. A crash before the first publication requires inspection.
func (a *AccountingReporter) fenceInitialized() error {
	path := filepath.Join(a.dir, ".ha-initialized")
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(e) {
		info, err := os.Lstat(path)
		if err != nil || a.fresh || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return ErrRecoveryReview
		}
		return nil
	}
	if e != nil {
		return e
	}
	if e = errors.Join(f.Sync(), f.Close()); e != nil {
		return e
	}
	dir, e := os.Open(a.dir)
	if e != nil {
		return e
	}
	return errors.Join(dir.Sync(), dir.Close())
}
