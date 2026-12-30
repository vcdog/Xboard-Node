package snell

import (
	"context"
	"encoding/json"
	"time"
)

// ManagedTLS is owned by the Machine inventory loop. A probe can finish
// asynchronously but cannot publish a result for a superseding revision.
type ManagedTLSReport struct {
	Base     string   `json:"base"`
	Allowed  []string `json:"allowed"`
	Revision int64    `json:"revision"`
	Status   string   `json:"status"`
	SNI      string   `json:"sni"`
	Millis   int64    `json:"ms"`
}
type tlsDirective struct {
	Revision int64   `json:"revision"`
	Action   string  `json:"action"`
	SNI      *string `json:"sni"`
	Deadline int64   `json:"deadline"`
}
type ManagedTLS struct {
	report              ManagedTLSReport
	original, effective *ShadowTLSNetwork
	pending             chan ManagedTLSReport
	cancel              context.CancelFunc
	probe               func(context.Context, string) (int64, string)
}

func NewManagedTLS(base *ShadowTLSNetwork, allowed []string) *ManagedTLS {
	if base != nil && base.HandshakePort != 443 {
		return nil
	}
	m := &ManagedTLS{original: base, effective: base, probe: ProbeManagedTLS}
	if base != nil {
		allowed = append(append([]string{}, allowed...), base.SNI)
	}
	for _, name := range allowed {
		if (ShadowTLSNetwork{HandshakePort: 443, SNI: name}).Validate() != nil {
			return nil
		}
		if !m.allowed(name) {
			m.report.Allowed = append(m.report.Allowed, name)
		}
	}
	if len(m.report.Allowed) == 0 || len(m.report.Allowed) > 16 {
		return nil
	}
	return m
}
func (m *ManagedTLS) allowed(s string) bool {
	for _, v := range m.report.Allowed {
		if s == v {
			return true
		}
	}
	return false
}
func (m *ManagedTLS) Report() *ManagedTLSReport {
	if m == nil {
		return nil
	}
	select {
	case r := <-m.pending:
		m.report = r
		m.stop()
	default:
	}
	r := m.report
	if m.original != nil {
		r.Base = m.original.SNI
	}
	return &r
}
func (m *ManagedTLS) stop() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.pending = nil
}
func (m *ManagedTLS) Apply(ctx context.Context, raw json.RawMessage, now time.Time) *ShadowTLSNetwork {
	var d tlsDirective
	// A missing or null field must never be interpreted as an explicit restore.
	if json.Unmarshal(raw, &d) != nil || d.SNI == nil || d.Revision < 1 || d.Revision < m.report.Revision {
		return m.effective
	}
	name := *d.SNI
	if name != "" && !m.allowed(name) {
		return m.effective
	}
	switch d.Action {
	case "probe":
		if d.Revision <= m.report.Revision || name == "" || d.Deadline <= now.Unix() {
			return m.effective
		}
		m.stop()
		m.report = ManagedTLSReport{Allowed: m.report.Allowed, Revision: d.Revision, Status: "probing", SNI: name}
		ch := make(chan ManagedTLSReport, 1)
		probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		m.cancel = cancel
		m.pending = ch
		go func(r ManagedTLSReport) {
			defer cancel()
			r.Millis, r.Status = m.probe(probeCtx, r.SNI)
			ch <- r
		}(m.report)
	case "commit":
		if d.Deadline <= now.Unix() || name == "" || d.Revision != m.report.Revision || m.report.Status != "ok" || m.report.SNI != name {
			return m.effective
		}
		m.effective = &ShadowTLSNetwork{HandshakePort: 443, SNI: name}
		m.report.Status = "applied"
	case "sync":
		if d.Revision == m.report.Revision && m.report.Status == "synced" && m.report.SNI == name {
			return m.effective
		}
		// Only a previously confirmed panel policy may be resumed after restart.
		// A blank override restores the original operator configuration.
		m.stop()
		m.effective = m.original
		if name != "" {
			m.effective = &ShadowTLSNetwork{HandshakePort: 443, SNI: name}
		}
		m.report = ManagedTLSReport{Allowed: m.report.Allowed, Revision: d.Revision, Status: "synced", SNI: name}
	}
	return m.effective
}
func (c *ControlClient) WithTLSReport(report *ManagedTLSReport) *ControlClient {
	next := *c
	next.tlsReport = report
	return &next
}
