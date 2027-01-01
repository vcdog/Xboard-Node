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

// Approval is read by the service user but can only be issued by root.
// No arbitrary file from the service's writable state is trusted as approval.
func readRetirementReview(path string) (snell.GrantRetirementReview, error) {
	var review snell.GrantRetirementReview
	if !filepath.IsAbs(path) {
		return review, snell.ErrRecoveryReview
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return review, snell.ErrRecoveryReview
	}
	f := os.NewFile(uintptr(fd), "grant retirement review")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 ||
		(st.Mode&0777 != 0600 && st.Mode&0777 != 0640) || st.Size > 4096 {
		return review, snell.ErrRecoveryReview
	}
	d := json.NewDecoder(io.LimitReader(f, 4097))
	d.DisallowUnknownFields()
	if d.Decode(&review) != nil || d.Decode(new(any)) != io.EOF {
		return review, snell.ErrRecoveryReview
	}
	return review, nil
}

func recoverReviewedGrant(ctx context.Context, c settings, client *snell.ControlClient, r snell.GrantRetirementReview) error {
	if c.NativeMachineID <= 0 || c.NodeID != 0 || c.ScopeID != r.Scope || c.NativeMachineID != r.Machine || c.PanelURL != r.Origin || r.Node <= 0 {
		return snell.ErrRecoveryReview
	}
	lock, err := lockMachineState(c.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	// A clean Machine stop released the marker. This operation cannot
	// override an unknown Machine-wide crash or clear its marker.
	if _, err = os.Lstat(filepath.Join(c.StateDir, machineMarker)); !os.IsNotExist(err) {
		return snell.ErrRecoveryReview
	}
	m := recoveryLoop{c: c}
	journal, err := m.readJournal()
	if err != nil {
		return err
	}
	var row recoveryRow
	for _, stored := range journal.Rows {
		if stored.Node == r.Node {
			row = stored
			break
		}
	}
	previous, err := m.state(r.Node)
	if err != nil || row.Task == "" || row.Task != r.FaultTask || row.Reason != "process_exit" ||
		row.Digest != r.FaultDigest || row.Generation != previous.Generation ||
		(previous.CheckpointDigest != r.FaultDigest && !reviewedFault(previous, row)) {
		return snell.ErrRecoveryReview
	}
	dir := filepath.Join(c.StateDir, fmt.Sprintf("node-%d", r.Node))
	if err = validateDir(dir); err != nil {
		return snell.ErrRecoveryReview
	}
	child, nodeClient, err := loadMode(filepath.Join(dir, machineChildConfigName), false)
	expected := c
	expected.ManagedTLSSNI = nil
	expected.OwnerMachineID = c.NativeMachineID
	expected.NativeMachineID = 0
	expected.NodeID = r.Node
	expected.StateDir = dir
	if err != nil || !reflect.DeepEqual(child, expected) {
		return snell.ErrRecoveryReview
	}
	reporter, err := snell.OpenAccountingReporter(nodeClient, dir)
	if err != nil {
		return err
	}
	defer reporter.Close()
	m.tasks = map[int64]string{}
	m.faults = machineFaults{}
	if err = m.restore(); err != nil {
		return err
	}
	return reporter.RetireReviewedGrant(ctx, r, func(ctx context.Context) (time.Time, error) {
		var lease snell.MachineInventoryLease
		ids, _, e := client.InventoryWithLease(ctx, c.NativeMachineID, nil, m.faults.diagnostics(), &lease)
		if e != nil || !lease.Valid(time.Now()) {
			return time.Time{}, snell.ErrRecoveryReview
		}
		for _, id := range ids {
			if id == r.Node {
				return lease.ValidUntil, nil
			}
		}
		return time.Time{}, snell.ErrRecoveryReview
	})
}
