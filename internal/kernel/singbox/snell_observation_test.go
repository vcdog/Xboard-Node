//go:build xboard_snell_preview

package singbox

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/snell"
)

func TestSnellAppliedObfsObservation(t *testing.T) {
	for _, tc := range []struct {
		version    int
		obfs, want string
	}{
		{4, "http", "http"}, {5, "http", "http"}, {4, "", "none"}, {6, "", "none"},
	} {
		t.Run(fmt.Sprintf("v%d-%s", tc.version, tc.want), func(t *testing.T) {
			probe, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := probe.Addr().(*net.TCPAddr).Port
			probe.Close()
			const uuid = "aaaaaaaa-1111-2222-3333-444444444444"
			key, token := strings.Repeat("ab", 32), strings.Repeat("a", 64)
			panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Nonce string `json:"nonce"`
				}
				if json.NewDecoder(r.Body).Decode(&req) != nil || req.Nonce == "" || r.Header.Get("Authorization") != "Bearer "+token {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(snell.Snapshot{
					ScopeID: 7, NodeID: 62, Nonce: req.Nonce, LeaseSeconds: 10,
					Version: tc.version, Mode: "default", Obfs: tc.obfs, Port: port, DerivationKey: key,
					Users: []snell.SnapshotUser{{ID: 1, UUID: uuid}},
				})
			}))
			defer panel.Close()
			roots := x509.NewCertPool()
			roots.AddCert(panel.Certificate())
			client, err := snell.NewControlClientWithRoots(panel.URL, token, 7, 62, roots)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var got snell.RuntimeObservation
			client = client.WithRuntimeObserver(func(v snell.RuntimeObservation) {
				if v.NodeID != 0 {
					got = v
					cancel()
				}
			})
			s := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error"})
			if err := s.RunM5Local(ctx, client, time.Second); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if got.NodeID != 62 || !got.Listener || got.Port != port || got.Version != tc.version || got.Obfs != tc.want || got.Users != 1 {
				t.Fatal("applied listener observation does not match snapshot")
			}
			psk, err := snell.IndependentPSK(62, 1, uuid, key)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{psk, key, uuid, token} {
				if strings.Contains(string(raw), private) {
					t.Fatal("runtime observation exposed private material")
				}
			}
		})
	}
}
