//go:build linux && xboard_snell_preview

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
)

func TestMachineDiagnosticAllowlist(t *testing.T) {
	var out strings.Builder
	d := childDiagnostic{id: 12, out: &out}
	for _, part := range []string{"panic: token=not-hex\nsettlement retry_", "http\nsettlement rejected opaque-password\n", "settlement recovered" + strings.Repeat("x", 4096), "settlement rejected\nsettlement recovered\n"} {
		_, _ = io.WriteString(&d, part)
	}
	if out.String() != "machine node 12 settlement retry_http\nmachine node 12 settlement recovered\n" {
		t.Fatal("raw diagnostic leak or missing event")
	}
}

func TestMachineRecoveryClassification(t *testing.T) {
	transient := fmt.Errorf("wrapped: %w", snell.ErrSettlementTransient)
	if !transientOnly(errors.Join(context.Canceled, transient, transient)) {
		t.Fatal("controlled cancellation")
	}
	for _, err := range []error{nil, context.Canceled, context.DeadlineExceeded, snell.ErrSettlementInvalid, errors.New("checkpoint"), snell.ErrControlDenied} {
		if transientOnly(err) {
			t.Fatal("unsafe retry")
		}
		if err != nil && err != context.Canceled && transientOnly(errors.Join(transient, errors.Join(context.Canceled, err))) {
			t.Fatal("mixed error accepted")
		}
	}
	faults := machineFaults{}
	child := &machineChild{id: 11, err: exec.Command("/bin/sh", "-c", "exit 75").Run()}
	for i := 0; i < 4; i++ {
		before := time.Now()
		child.attempts = i
		faults.exited(child, io.Discard)
		f := faults[11]
		if i == 3 {
			if !f.retryAt.IsZero() {
				t.Fatal("unbounded retries")
			}
		} else if f.attempts != i+1 || f.retryAt.Before(before.Add(time.Second*(5<<i))) {
			t.Fatal("retry backoff")
		}
	}
	child.err = exec.Command("/bin/sh", "-c", "kill -KILL $$").Run()
	faults.exited(child, io.Discard)
	if !faults[11].retryAt.IsZero() {
		t.Fatal("signal allowed restart")
	}
	_, c := localSettings(t)
	if recoveryCheckpointSafe(c, 11, true) {
		t.Fatal("missing checkpoint allowed restart")
	}
}

func TestCapacityBackoffAndDiagnostics(t *testing.T) {
	f := machineFaults{}
	c := &machineChild{id: 11, err: exec.Command("/bin/sh", "-c", "exit 77").Run()}
	for i := 1; i <= 7; i++ {
		start := time.Now()
		f.exited(c, io.Discard)
		fault := f[11]
		delay := time.Minute + time.Duration((11+min(i, 5))%16)*time.Second
		if fault.retryAt.Before(start.Add(delay)) || fault.retryAt.After(time.Now().Add(delay)) || f.diagnostics()[0].Reason != "capacity_507" {
			t.Fatal("backoff or diagnostics")
		}
		c.attempts = fault.attempts
	}
	if settlementOnly(errors.Join(snell.ErrSettlementCapacity, snell.ErrSettlementInvalid), snell.ErrSettlementCapacity) {
		t.Fatal("mixed failure")
	}
}
