//go:build linux && xboard_snell_preview

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"

	"github.com/cedar2025/xboard-node/internal/snell"
	"golang.org/x/sys/unix"
)

// Detach shares the listener challenge transport but requires an explicit
// accounting proof. Older binaries never emit Drained and cannot detach.
func confirmedMachineListeners(c settings, probes []snell.RetiredListener, wanted map[int64]bool, children map[int64]*machineChild, faults machineFaults) []snell.RetiredListener {
	eligible := confirmedStoppedListeners(probes, wanted, children, faults)
	var out []snell.RetiredListener
	for _, v := range eligible {
		v.Drained = false
		if v.RequireDrained {
			if !detachedCheckpointSafe(c, v.NodeID, v.ExpectedUnused) {
				continue
			}
			v.Drained = true
		}
		// Recheck socket and supervisor evidence after inspecting the ledger.
		if len(confirmedStoppedListeners([]snell.RetiredListener{v}, wanted, children, faults)) == 1 {
			out = append(out, v)
		}
	}
	return out
}

func detachedCheckpointSafe(c settings, id int64, expectedUnused bool) bool {
	if id <= 0 || c.NodeID != 0 || c.NativeMachineID <= 0 || validateDir(c.StateDir) != nil {
		return false
	}
	dir := filepath.Join(c.StateDir, "node-"+strconv.FormatInt(id, 10))
	_, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return expectedUnused
	}
	if err != nil || validateDir(dir) != nil {
		return false
	}
	child, client, err := loadMode(filepath.Join(dir, machineChildConfigName), false)
	expected := c
	if child.OwnerMachineID!=0{expected.OwnerMachineID=c.NativeMachineID}
 expected.NodeID = id
	expected.NativeMachineID = 0
	expected.StateDir = dir
	if err != nil || !reflect.DeepEqual(child, expected) || !client.IsBillingPreview() || !client.IsIsolationPreview() {
		return false
	}
	// Do not create a lock, checkpoint, outbox or a synthetic empty ledger.
	fd, err := unix.Open(filepath.Join(dir, ".accounting.lock"), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	lock := os.NewFile(uintptr(fd), "detach accounting proof")
	defer lock.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return false
	}
	if _, err = os.Lstat(filepath.Join(dir, "pending.json")); !os.IsNotExist(err) {
		return false
	}
	summary, err := machineRecoverySummary(dir, c.PanelURL, c.ScopeID, id)
	if err != nil || summary.PendingReports != 0 || !summary.CheckpointWatermarkKnown || summary.CaptureSequence == 0 ||
		summary.CaptureClockRegressed || (summary.QuotaInstancePresent && !summary.QuotaClean) {
		return false
	}
	_, sameBoot, err := snell.AccountingCheckpointAge(summary)
	return err == nil && sameBoot
}
