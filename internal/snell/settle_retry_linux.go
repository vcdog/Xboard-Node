//go:build linux

package snell

import (
	"context"
	"errors"
)

// DrainSettlement is the bounded live billing sender. Drain remains the
// one-shot primitive used by recovery and focused accounting tests.
func (a *AccountingReporter) DrainSettlement(ctx context.Context) error {
	if a == nil || a.client == nil || !a.client.billing {
		return errors.New("snell: billing settlement required")
	}
	return a.drain(ctx, true)
}

// BeginSettlement retries only a recovered billing FIFO head before starting
// a new live tracker generation. Begin retains its existing one-shot contract.
func (a *AccountingReporter) BeginSettlement(ctx context.Context) error {
	if a == nil || a.client == nil || !a.client.billing {
		return errors.New("snell: billing settlement required")
	}
	return a.begin(ctx, true)
}
