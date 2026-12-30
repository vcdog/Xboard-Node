package snell

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"

	"strings"
	"time"
)

const managedTLSProbeLimit = 8 * time.Second

var (
	managedTLSLookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	managedTLSDialContext = (&net.Dialer{}).DialContext
	managedTLSConfig      = func(sni string) *tls.Config {
		return &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	}
)

// ProbeManagedTLS performs the small, policy-gated TLS probe used by the
// managed network readiness check. It sends no application data.
func ProbeManagedTLS(ctx context.Context, sni string) (int64, string) {
	started := time.Now()
	result := "tls"

	ms := func() int64 { return time.Since(started).Milliseconds() }
	finish := func(kind string) (int64, string) { return ms(), kind }

	if err := (ShadowTLSNetwork{HandshakePort: 443, SNI: sni}).Validate(); err != nil {
		return finish("policy")
	}
	probeCtx, cancel := context.WithTimeout(ctx, managedTLSProbeLimit)
	defer cancel()
	addresses, err := managedTLSLookupIP(probeCtx, sni)
	if err != nil {
		if probeCtx.Err() != nil {
			return finish("timeout")
		}
		return finish("dns")
	}
	var usable []net.IP
	for _, address := range addresses {
		if ip, err := netip.ParseAddr(address.IP.String()); err == nil && managedTLSPublic(ip) {
			usable = append(usable, address.IP)
		}
	}
	if len(usable) == 0 {
		return finish("policy")
	}

	for _, ip := range usable {
		if probeCtx.Err() != nil {
			return finish("timeout")
		}
		conn, err := managedTLSDialContext(probeCtx, "tcp", net.JoinHostPort(ip.String(), "443"))
		if err != nil {
			if probeCtx.Err() != nil || isTimeout(err) {
				result = "timeout"
			} else {
				result = "tls"
			}
			continue
		}
		tlsConn := tls.Client(conn, managedTLSConfig(sni))
		err = tlsConn.HandshakeContext(probeCtx)
		_ = tlsConn.Close()
		if err == nil {
			return finish("ok")
		}
		if probeCtx.Err() != nil || isTimeout(err) {
			result = "timeout"
		} else if isCertificateError(err) {
			result = "certificate"
		} else {
			result = "tls"
		}
	}
	return finish(result)
}

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()
}

func isCertificateError(err error) bool {
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) ||
		strings.Contains(strings.ToLower(err.Error()), "certificate")
}

func managedTLSPublic(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip.Is4() {
		v := ip.As4()
		return !(v[0] == 0 || v[0] >= 224 || v[0] == 100 && v[1] >= 64 && v[1] <= 127 ||
			v[0] == 192 && v[1] == 0 && (v[2] == 0 || v[2] == 2) || v[0] == 192 && v[1] == 88 && v[2] == 99 ||
			v[0] == 198 && (v[1] == 18 || v[1] == 19 || v[1] == 51 && v[2] == 100) ||
			v[0] == 203 && v[1] == 0 && v[2] == 113)
	}
	// Reject IPv4-mapped addresses and IPv6 transition/documentation ranges.
	if ip.Is6() {
		if ip.Is4In6() {
			return false
		}
		b := ip.As16()
		if b[0]&0xe0 != 0x20 {
			return false
		}
		return !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8 ||
			b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 ||
			b[0] == 0x20 && b[1] == 0x02)
	}
	return false
}
