package snell

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"
)

var ErrSettlementCapacity = errors.New("snell: settlement capacity exhausted")
var ErrSettlementTransient = errors.New("snell: settlement transient failure")
var ErrSettlementInvalid = errors.New("snell: invalid settlement response")

var settlementRetryDelays = [2]time.Duration{250 * time.Millisecond, 750 * time.Millisecond}

type settlementRetryableError struct {
	event string
	after time.Duration
}

func (settlementRetryableError) Error() string { return "snell: temporary settlement failure" }

func (c *ControlClient) observeSettlement(event string) {
	switch event {
	case "capacity_507", "retry_transport", "retry_http", "recovered", "exhausted", "rejected":
	default:
		return
	}
	if c.settlementObserver != nil {
		func() {
			defer func() { _ = recover() }()
			c.settlementObserver(event)
		}()
	}
}

func transientSettlementTransport(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var roots x509.SystemRootsError
	var record tls.RecordHeaderError
	if errors.As(err, &verify) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &roots) || errors.As(err, &record) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return dns.Timeout() || dns.Temporary()
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return true
	}
	var network net.Error
	if errors.As(err, &network) && (network.Timeout() || network.Temporary()) {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ETIMEDOUT)
}

func temporarySettlementStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (c *ControlClient) reportSettlementRetry(ctx context.Context, r TrafficReport) (Receipt, error) {
	if !c.billing || r.NodeID != c.nodeID || r.Grants == nil {
		c.observeSettlement("rejected")
		return Receipt{}, fmt.Errorf("%w: report outside billing scope", ErrSettlementInvalid)
	}
	if _, err := reportDigest(r); err != nil {
		c.observeSettlement("rejected")
		return Receipt{}, fmt.Errorf("%w: invalid report", ErrSettlementInvalid)
	}
	var body any = r
	if c.isolate {
		body = struct {
			TrafficReport
			Isolate bool `json:"isolate"`
		}{r, true}
	}
	data, err := json.Marshal(body)
	if err != nil || len(data) > 524288 {
		c.observeSettlement("rejected")
		return Receipt{}, fmt.Errorf("%w: invalid request body", ErrSettlementInvalid)
	}
	for attempt := 0; attempt < 3; attempt++ {
		var receipt Receipt
		_, attemptErr := c.postResponseData(ctx, "settle", data, &receipt)
		if attemptErr == nil {
			if err = verifyReceiptMode(r, receipt, c.isolate); err != nil {
				c.observeSettlement("rejected")
				return Receipt{}, fmt.Errorf("%w: receipt verification", ErrSettlementInvalid)
			}
			if attempt > 0 {
				c.observeSettlement("recovered")
			}
			return receipt, nil
		}
		if ctx.Err() != nil {
			return Receipt{}, ctx.Err()
		}
		// Capacity needs an archive, not immediate retries. Keep the durable
		// head intact and let the Machine supervisor schedule a slow retry.
		if errors.Is(attemptErr, ErrSettlementCapacity) {
			c.observeSettlement("capacity_507")
			return Receipt{}, ErrSettlementCapacity
		}
		var retryable settlementRetryableError
		if !errors.As(attemptErr, &retryable) {
			c.observeSettlement("rejected")
			return Receipt{}, attemptErr
		}
		if attempt == 2 {
			c.observeSettlement("exhausted")
			return Receipt{}, fmt.Errorf("%w: retries exhausted", ErrSettlementTransient)
		}
		c.observeSettlement(retryable.event)
		timer := time.NewTimer(max(settlementRetryDelays[attempt], retryable.after))
		select {
		case <-ctx.Done():
			timer.Stop()
			return Receipt{}, ctx.Err()
		case <-timer.C:
		}
	}
	panic("unreachable")
}
