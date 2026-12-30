package snell

import (
	"errors"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// MachineInventoryLease is an authenticated admission snapshot. Its deadline
// never moves when a refresh fails; callers may retain Nodes only until this
// deadline and must fail closed afterwards.
type MachineInventoryLease struct {
	TLSDirective []byte
	Nodes        []int64
	ValidUntil   time.Time
	ReceivedAt   time.Time
	RetryAfter   time.Duration
}

func (l MachineInventoryLease) Valid(now time.Time) bool {
	return len(l.Nodes) <= MaxMachineNodes && l.Nodes != nil && now.Before(l.ValidUntil)
}

func (l MachineInventoryLease) RetainOnFailure(now time.Time, err error) bool {
	return ControlFailure(err) == ControlFailureTransient && l.Valid(now)
}

// ControlFailureClass is deliberately conservative: only transport failures
// and explicitly transient HTTP responses may retain an already verified
// admission lease. Authentication, identity, TLS and protocol failures never
// qualify for that path.
type ControlFailureClass uint8

const (
	ControlFailureUnknown ControlFailureClass = iota
	ControlFailureTransient
	ControlFailureDenied
	ControlFailureInvalid
)

type ControlError struct {
	Class      ControlFailureClass
	Status     int
	RetryAfter time.Duration
	Err        error
}

func (e *ControlError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return "snell: control failure"
}
func (e *ControlError) Unwrap() error { return e.Err }
func ControlFailure(err error) ControlFailureClass {
	var ce *ControlError
	if errors.As(err, &ce) {
		return ce.Class
	}
	return ControlFailureUnknown
}
func ControlRetryAfter(err error) time.Duration {
	var ce *ControlError
	if errors.As(err, &ce) {
		return ce.RetryAfter
	}
	return 0
}

func parseRetryAfter(value string) time.Duration {
	if value == "" {
		return 0
	}
	seconds, e := strconv.Atoi(strings.TrimSpace(value))
	if date, err := http.ParseTime(value); e != nil && err == nil {
		return min(300*time.Second, max(0, time.Until(date)))
	}
	if e != nil || seconds < 0 {
		return 0
	}
	if seconds > 300 {
		seconds = 300
	}
	return time.Duration(seconds) * time.Second
}

func RecoveryDelay(failures int, retryAfter time.Duration) time.Duration {
	base := min(30*time.Second, (2*time.Second)<<min(4, max(0, failures-1)))
	return max(retryAfter, min(30*time.Second, base*4/5+rand.N(base*2/5)))
}

// LeaseRetryDelay only schedules HTTPS refreshes. It never grants time or
// changes the authenticated deadline. Rate limits remain hard floors, as do
// all hints at cold start or after expiry. Do not use for settlement/replay.
func LeaseRetryDelay(failures int, err error, remaining time.Duration) time.Duration {
	var ce *ControlError
	if remaining <= 0 || !errors.As(err, &ce) || ce.Class != ControlFailureTransient ||
		ce.Status == http.StatusTooManyRequests {
		return RecoveryDelay(failures, ControlRetryAfter(err))
	}
	// Leave room for a five-second request and another attempt. Bound the
	// cadence for a full 16-child scope and avoid synchronized retry bursts.
	budget := min(10*time.Second, max(2*time.Second, (remaining-5*time.Second)/2))
	delay := RecoveryDelay(failures, 0)
	if delay > budget {
		delay = budget*4/5 + rand.N(budget/5)
	}
	// A maintenance hint exceeding the available renewal budget would
	// otherwise prevent even one fresh poll before revocation.
	if ce.RetryAfter <= budget {
		return max(delay, ce.RetryAfter)
	}
	return delay
}

// ControlHTTPStatus exposes only the numeric response code for diagnostics.
func ControlHTTPStatus(err error) int {
	var ce *ControlError
	if errors.As(err, &ce) {
		return ce.Status
	}
	return 0
}
