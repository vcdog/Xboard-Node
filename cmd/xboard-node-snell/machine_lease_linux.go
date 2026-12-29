//go:build linux && xboard_snell_preview

package main

import (
	"github.com/cedar2025/xboard-node/internal/snell"
	"syscall"
	"time"
)

// An in-flight poll, telemetry or a sibling's shutdown must not postpone
// revocation. Each timer holds the original process handle, never a bare PID.
func (child *machineChild) armLease(deadline time.Time) {
	if child.leaseTimer != nil {
		child.leaseTimer.Stop()
		child.leaseTimer = nil
	}
	if deadline.IsZero() {
		return
	}
	process := child.cmd.Process
	child.leaseTimer = time.AfterFunc(time.Until(deadline), func() { _ = process.Signal(syscall.SIGTERM) })
}

func inventoryDelay(failures int, after time.Duration) time.Duration {
	return snell.RecoveryDelay(failures, after)
}
