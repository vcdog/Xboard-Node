//go:build linux && xboard_snell_preview

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
)

// This code is emitted only by a live child with an exclusively transient
// settlement failure. Signals, panics and mixed errors never qualify.
const transientExit = 75

func transientOnly(err error) bool {
	return settlementOnly(err, snell.ErrSettlementTransient)
}

const capacityExit = 77

func settlementOnly(err, target error) bool {
	if !errors.Is(err, target) {
		return false
	}
	var safe func(error) bool
	safe = func(e error) bool {
		if many, ok := e.(interface{ Unwrap() []error }); ok {
			for _, part := range many.Unwrap() {
				if !safe(part) {
					return false
				}
			}
			return true
		}
		if next := errors.Unwrap(e); next != nil {
			return safe(next)
		}
		return e == target || e == context.Canceled
	}
	return safe(err)
}

func settlementEvent(event string) bool {
	switch event {
	case "capacity_507", "retry_transport", "retry_http", "recovered", "exhausted", "rejected":
		return true
	}
	return false
}

// Child stderr may contain arbitrary third-party text. Forward only complete
// allowlisted messages, never truncated lines, credentials, or raw errors.
type childDiagnostic struct {
	id       int64
	out      io.Writer
	line     []byte
	overflow bool
}

func (d *childDiagnostic) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		line, rest, end := bytes.Cut(p, []byte{'\n'})
		if len(line)+len(d.line) > 64 {
			d.overflow = true
		}
		if !d.overflow {
			d.line = append(d.line, line...)
		}
		if end {
			if event, ok := strings.CutPrefix(string(d.line), "settlement "); ok && !d.overflow && settlementEvent(event) {
				fmt.Fprintf(d.out, "machine node %d settlement %s\n", d.id, event)
			}
			d.line = d.line[:0]
			d.overflow = false
		}
		p = rest
	}
	return n, nil
}

type nodeFault struct {
	reason   string
	attempts int
	retryAt  time.Time // zero means review required
}
type machineFaults map[int64]nodeFault

func (f machineFaults) isolate(id int64, reason string, out io.Writer) {
	f[id] = nodeFault{reason: reason}
	fmt.Fprintf(out, "machine node %d isolated reason=%s review_required\n", id, reason)
}

// Never let a successful Start or a new inventory clear an uncertain crash.
// A replacement must take the writer lock and drain the original FIFO in
// Begin before it can create a fresh generation or ask for a snapshot.
func (f machineFaults) exited(child *machineChild, out io.Writer) {
	id := child.id
	var exit *exec.ExitError
	if errors.As(child.err, &exit) && exit.ExitCode() == capacityExit {
		// Every retry still needs current admission, a trusted checkpoint and
		// the exclusive writer lock. Never mint a replacement report ID.
		attempt := min(child.attempts+1, 5)
		if !child.started.IsZero() && time.Since(child.started) >= 10*time.Minute {
			attempt = 1
		}
		delay := capacityDelay(id, attempt)
		f[id] = nodeFault{attempts: attempt, retryAt: time.Now().Add(delay), reason: "capacity_507"}
		fmt.Fprintf(out, "machine node %d settlement capacity_507 backoff=%s\n", id, delay)
		return
	}
	if !errors.As(child.err, &exit) || exit.ExitCode() != transientExit {
		reason := "process_exit"
		if exit != nil && exit.ExitCode() == invalidSettlementExit {
			reason = "settlement_rejected"
		}
		f.isolate(id, reason, out)
		return
	}
	attempts := child.attempts + 1
	// Independent incidents after sustained service get a fresh budget.
	if !child.started.IsZero() && time.Since(child.started) >= 10*time.Minute {
		attempts = 1
	}
	if attempts>3&&child.leaseTimer!=nil{
  f[id]=nodeFault{reason:"retry",attempts:min(attempts,50),retryAt:time.Now().Add(inventoryDelay(attempts,0))}
  return
 }
 if attempts > 3 {
		f.isolate(id, "retry_limit", out)
		return
	}
	delay := time.Duration(1<<(attempts-1)) * 5 * time.Second
	f[id] = nodeFault{reason: "retry", attempts: attempts, retryAt: time.Now().Add(delay)}
	fmt.Fprintf(out, "machine node %d settlement deferred attempt=%d backoff=%s\n", id, attempts, delay)
}

const invalidSettlementExit = 76

func recoveryCheckpointSafe(c settings, id int64, pending bool) bool {
	dir := filepath.Join(c.StateDir, "node-"+strconv.FormatInt(id, 10))
	if validateDir(dir) != nil {
		return false
	}
	state, err := machineRecoverySummary(dir, c.PanelURL, c.ScopeID, id)
	if err != nil || (state.PendingReports > 0) != pending || state.BlockedGrants != 0 || state.QuotaInstancePresent || state.CaptureClockRegressed ||
		!state.CheckpointWatermarkKnown || state.CaptureSequence == 0 {
		return false
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return err == nil && strings.TrimSpace(string(boot)) == state.BootID
}

func (f machineFaults) diagnostics() []snell.MachineFault {
	var rows []snell.MachineFault
	for id, fault := range f {
		if len(rows) >= snell.MaxMachineNodes {
			break
		}
		code := "isolated"
		switch fault.reason {
		case "settlement_rejected", "capacity_507", "retry", "retry_limit", "unsafe_checkpoint":
			code = fault.reason
		}
		rows = append(rows, snell.MachineFault{NodeID: id, Reason: code})
	}
	return rows
}

// Keep probing capacity without synchronizing all children on minute boundaries.
func capacityDelay(id int64, attempt int) time.Duration {
	return time.Minute + time.Duration((id%16+int64(attempt%16))%16)*time.Second
}
