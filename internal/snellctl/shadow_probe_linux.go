//go:build linux && xboard_snell_preview

package snellctl

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
)

// Only explicit local CLI input can initiate a probe. No panel request, API
// credential, user PSK or application payload is sent to the TLS backend.
func probeShadow(ctx context.Context, addr, sni string, roots *x509.CertPool) (time.Duration, error) {
	start := time.Now()
	d := tls.Dialer{Config: &tls.Config{ServerName: sni, RootCAs: roots, MinVersion: tls.VersionTLS13}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		var cert *tls.CertificateVerificationError
		var dns *net.DNSError
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return 0, errors.New("TLS probe timed out")
		case errors.As(err, &cert):
			return 0, errors.New("TLS certificate or hostname verification failed")
		case errors.As(err, &dns):
			return 0, errors.New("TLS backend DNS lookup failed")
		default:
			return 0, errors.New("TLS connection or TLS 1.3 handshake failed")
		}
	}
	defer c.Close()
	return time.Since(start), nil
}

func shadowProbeCommand(args []string, out io.Writer) error {
	f := flags("config shadowtls-probe")
	host := f.String("sni", "", "explicit remote TLS hostname")
	if badArgs(f, args) || (snell.ShadowTLSNetwork{HandshakePort: 443, SNI: *host}).Validate() != nil {
		return fmt.Errorf("%w: valid DNS --sni required", errUsage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	elapsed, err := probeShadow(ctx, net.JoinHostPort(*host, "443"), *host, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "TLS 1.3 verified %s:443 (%d ms); no configuration changed\n", *host, elapsed.Milliseconds())
	return nil
}
