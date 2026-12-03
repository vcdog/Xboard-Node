//go:build linux && xboard_snell_preview

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
	"golang.org/x/sys/unix"
)

const machineRecoveryMarkerText = "Unclean if retained; review all node accounting state before manual recovery.\n"
const machineChildConfigName = "machine-child.json"

// lockMachineRecovery takes the same exclusive lock as machine-run without
// creating or consuming the recovery marker. A concurrent supervisor start
// and a recovery replay therefore cannot both own the Machine state.
func lockMachineRecovery(dir string) (*os.File, error) {
	if err := validateDir(dir); err != nil {
		return nil, errors.New("Machine recovery state directory is invalid")
	}
	marker := filepath.Join(dir, machineMarker)
	raw, err := readPrivate(marker, 256)
	if err != nil || string(raw) != machineRecoveryMarkerText {
		return nil, errors.New("Machine recovery marker is missing or invalid")
	}
	fd, err := unix.Open(filepath.Join(dir, ".machine.lock"),
		unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errors.New("Machine recovery lock unavailable")
	}
	lock := os.NewFile(uintptr(fd), "machine recovery lock")
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0600 {
		_ = lock.Close()
		return nil, errors.New("Machine recovery lock ownership or mode invalid")
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, errors.New("Machine supervisor or another recovery process still owns the state")
	}
	return lock, nil
}

func machineRecoverySummary(dir, origin string, scope, node int64) (snell.AccountingSummary, error) {
	var empty snell.AccountingSummary
	path := filepath.Join(dir, "traffic-state.json")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return empty, nil
	} else if err != nil {
		return empty, errors.New("accounting checkpoint metadata unavailable")
	}
	raw, err := readPrivate(path, 8<<20)
	if err != nil {
		return empty, errors.New("accounting checkpoint is not a private regular file")
	}
	summary, err := snell.SummarizeAccounting(raw, origin, scope, node)
	if err != nil {
		return empty, errors.New("accounting checkpoint is invalid or bound to another node")
	}
	return summary, nil
}

// recoverMachinePending replays only reports already committed to each
// child's fsynced traffic-state.json. It never starts a listener, creates a
// new report, resets a tracker baseline, changes a quota owner, or removes
// the Machine recovery marker. Uncheckpointed bytes remain unknown.
func recoverMachinePending(c settings, out io.Writer) error {
	if c.NodeID != 0 || c.NativeMachineID <= 0 || c.Ingress != nil {
		return errors.New("Machine recovery requires the installed Machine configuration")
	}
	lock, err := lockMachineRecovery(c.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	entries, err := os.ReadDir(c.StateDir)
	if err != nil || len(entries) > 4096 {
		return errors.New("Machine child state listing unavailable or exceeds limit")
	}
	type childEntry struct {
		id  int64
		dir string
	}
	children := make([]childEntry, 0, len(entries))
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "node-") {
			continue
		}
		idText := strings.TrimPrefix(entry.Name(), "node-")
		id, parseErr := strconv.ParseInt(idText, 10, 64)
		if parseErr != nil || id <= 0 || entry.Name() != "node-"+strconv.FormatInt(id, 10) || !entry.IsDir() {
			return errors.New("Machine contains an invalid child state entry")
		}
		dir := filepath.Join(c.StateDir, entry.Name())
		if err = validateDir(dir); err != nil {
			return errors.New("Machine child state directory is invalid")
		}
		children = append(children, childEntry{id: id, dir: dir})
	}
	sort.Slice(children, func(i, j int) bool { return children[i].id < children[j].id })

	if len(children) == 0 {
		fmt.Fprintln(out, "No child ledgers found; Machine recovery marker retained.")
		return nil
	}

	for _, item := range children {
		configPath := filepath.Join(item.dir, machineChildConfigName)
		child, client, loadErr := loadMode(configPath, false)
		if loadErr != nil {
			return fmt.Errorf("node %d child configuration is unavailable or invalid", item.id)
		}
		if child.NodeID != item.id || child.NativeMachineID != 0 ||
			child.ScopeID != c.ScopeID || child.PanelURL != c.PanelURL ||
			child.StateDir != item.dir || child.TokenFile != c.TokenFile ||
			child.CAFile != c.CAFile || child.RefreshSeconds != c.RefreshSeconds ||
			child.SampleMilliseconds != c.SampleMilliseconds || child.Watch != c.Watch ||
			child.Devices != c.Devices || child.EnableUDP != c.EnableUDP ||
			!client.IsBillingPreview() || !client.IsIsolationPreview() {
			return fmt.Errorf("node %d child configuration does not match its parent Machine", item.id)
		}

		before, summaryErr := machineRecoverySummary(item.dir, c.PanelURL, c.ScopeID, item.id)
		if summaryErr != nil {
			return fmt.Errorf("node %d: %w", item.id, summaryErr)
		}
		reporter, openErr := snell.OpenAccountingReporter(client, item.dir)
		if openErr != nil {
			return fmt.Errorf("node %d accounting writer unavailable; legacy or active state requires separate review", item.id)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		drainErr := reporter.Drain(ctx)
		cancel()
		closeErr := reporter.Close()
		if drainErr != nil || closeErr != nil {
			return fmt.Errorf("node %d pending receipt replay failed; original checkpoint retained", item.id)
		}
		after, summaryErr := machineRecoverySummary(item.dir, c.PanelURL, c.ScopeID, item.id)
		if summaryErr != nil || after.PendingReports != 0 {
			return fmt.Errorf("node %d still has unresolved pending receipts", item.id)
		}
		fmt.Fprintf(out, "node %d: pending reports %d -> 0; checkpoint retained\n", item.id, before.PendingReports)
	}
	fmt.Fprintln(out, "Durable pending receipts replayed. Machine recovery marker retained; service remains blocked.")
	fmt.Fprintln(out, "This operation does not recover traffic bytes that were not checkpointed before the crash.")
	return nil
}
