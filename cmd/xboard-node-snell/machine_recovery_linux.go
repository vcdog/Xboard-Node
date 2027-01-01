//go:build linux && xboard_snell_preview

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
	"golang.org/x/sys/unix"
)

const machineRecoveryMarkerText = "Unclean if retained; review all node accounting state before manual recovery.\n"
const machineChildConfigName = "machine-child.json"
const maxMachineRecoveryChildren = 256

type machineRecoveryChild struct {
	id       int64
	dir      string
	client   *snell.ControlClient
	reporter *snell.AccountingReporter
	before   snell.AccountingSummary
}

// lockMachineRecovery takes the same exclusive lock as machine-run without
// creating or consuming the recovery marker. A concurrent supervisor start
// and a recovery replay therefore cannot both own the Machine state.
func lockMachineState(dir string) (*os.File, error) {
	if err := validateDir(dir); err != nil {
		return nil, errors.New("Machine recovery state directory is invalid")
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

func lockMachineRecovery(dir string) (*os.File, error) {
	lock, err := lockMachineState(dir)
	if err != nil {
		return nil, err
	}
	raw, err := readPrivate(filepath.Join(dir, machineMarker), 256)
	if err != nil || string(raw) != machineRecoveryMarkerText {
		lock.Close()
		return nil, errors.New("Machine recovery marker is missing or invalid")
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

// closeMachineRecoveryReporters releases every child writer lock, including
// locks acquired before a later child's preflight failed.
func closeMachineRecoveryReporters(children []machineRecoveryChild) error {
	var result error
	for i := len(children) - 1; i >= 0; i-- {
		if children[i].reporter == nil {
			continue
		}
		result = errors.Join(result, children[i].reporter.Close())
		children[i].reporter = nil
	}
	return result
}

// recoverMachinePending is a two-phase recovery barrier. Phase one validates
// every child config and acquires every child accounting lock before any
// network request is sent. Phase two replays the existing fsynced reports.
// A later network failure may leave an earlier child drained; retry is safe
// because each report retains its immutable ID and the panel receipt is
// idempotent. The Machine marker is never cleared here.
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
	if len(children) > maxMachineRecoveryChildren {
		return fmt.Errorf("Machine recovery found %d child ledgers; limit is %d; no replay attempted", len(children), maxMachineRecoveryChildren)
	}

	// Phase one-A: validate all immutable child-to-Machine bindings before
	// opening writers or contacting the panel.
	plans := make([]machineRecoveryChild, 0, len(children))
	for _, item := range children {
		configPath := filepath.Join(item.dir, machineChildConfigName)
		child, client, loadErr := loadMode(configPath, false)
		if loadErr != nil {
			return fmt.Errorf("node %d child configuration is unavailable or invalid", item.id)
		}
		if (child.OwnerMachineID != 0 && child.OwnerMachineID != c.NativeMachineID) || child.NodeID != item.id || child.NativeMachineID != 0 ||
			child.ScopeID != c.ScopeID || child.PanelURL != c.PanelURL ||
			child.StateDir != item.dir || child.TokenFile != c.TokenFile ||
			child.CAFile != c.CAFile || child.RefreshSeconds != c.RefreshSeconds ||
			child.SampleMilliseconds != c.SampleMilliseconds || !reflect.DeepEqual(child.Watch, c.Watch) ||
			child.Devices != c.Devices || child.EnableUDP != c.EnableUDP || child.Ingress != nil || child.NetworkListenIP != c.NetworkListenIP || !reflect.DeepEqual(child.NetworkShadowTLS, c.NetworkShadowTLS) ||
			!client.IsBillingPreview() || !client.IsIsolationPreview() {
			return fmt.Errorf("node %d child configuration does not match its parent Machine", item.id)
		}
		plans = append(plans, machineRecoveryChild{id: item.id, dir: item.dir, client: client})
	}

	// Phase one-B: acquire every accounting writer lock and validate every
	// checkpoint. No child is drained until the entire set passes preflight.
	defer func() { _ = closeMachineRecoveryReporters(plans) }()
	for i := range plans {
		reporter, openErr := snell.OpenAccountingReporter(plans[i].client, plans[i].dir)
		if openErr != nil {
			_ = closeMachineRecoveryReporters(plans)
			return fmt.Errorf("node %d accounting writer unavailable; no receipt replay attempted", plans[i].id)
		}
		plans[i].reporter = reporter
		before, summaryErr := machineRecoverySummary(plans[i].dir, c.PanelURL, c.ScopeID, plans[i].id)
		if summaryErr != nil {
			_ = closeMachineRecoveryReporters(plans)
			return fmt.Errorf("node %d: %w; no receipt replay attempted", plans[i].id, summaryErr)
		}
		plans[i].before = before
	}

	// Phase two: locks for all children remain held for the complete replay.
	// A network failure can produce a partial drain, but never an unsafe
	// restart; a later run reuses the same Report IDs for unresolved receipts.
	for i := range plans {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		drainErr := plans[i].reporter.Drain(ctx)
		cancel()
		if drainErr != nil {
			closeErr := closeMachineRecoveryReporters(plans)
			return errors.Join(
				fmt.Errorf("node %d pending receipt replay failed; original checkpoint retained", plans[i].id),
				closeErr,
			)
		}
		after, summaryErr := machineRecoverySummary(plans[i].dir, c.PanelURL, c.ScopeID, plans[i].id)
		if summaryErr != nil || after.PendingReports != 0 {
			closeErr := closeMachineRecoveryReporters(plans)
			return errors.Join(
				fmt.Errorf("node %d still has unresolved or unreadable pending receipts", plans[i].id),
				closeErr,
			)
		}
		fmt.Fprintf(out, "node %d: pending reports %d -> 0; checkpoint retained\n", plans[i].id, plans[i].before.PendingReports)
	}
	if err = closeMachineRecoveryReporters(plans); err != nil {
		return errors.New("one or more child accounting locks did not close cleanly; Machine marker retained")
	}
	fmt.Fprintln(out, "All child ledgers passed preflight and durable pending receipts were replayed.")
	fmt.Fprintln(out, "Machine recovery marker retained; service remains blocked.")
	fmt.Fprintln(out, "This operation does not recover traffic bytes that were not checkpointed before the crash.")
	return nil
}
