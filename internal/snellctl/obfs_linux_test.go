//go:build linux && xboard_snell_preview

package snellctl

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/snell"
	"github.com/cedar2025/xboard-node/internal/snellconfig"
	"golang.org/x/sys/unix"
)

func validObfsObservation() snell.RuntimeObservation {
	return snell.RuntimeObservation{
		ScopeID: 1, NodeID: 62, Version: 4, Mode: "default",
		ListenIP: "0.0.0.0", Port: 40681, Users: 3, Listener: true,
		Obfs: "http",
	}
}

func writeObservationFixture(t *testing.T, value snell.RuntimeObservation) (string, time.Time) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	value.AppliedAt, value.ExpiresAt = now.Unix(), now.Add(time.Minute).Unix()
	snellconfig.WriteObservation(dir, value)
	if info, err := os.Stat(filepath.Join(dir, snellconfig.ObservationFile)); err != nil {
		t.Fatal("runtime observation was not written:", err)
	} else if info.Mode().Perm() != 0600 {
		t.Fatal("runtime observation must be owner-only")
	}
	return dir, now
}

func TestRuntimeObservationPersistsHTTPObfsWithoutCredentials(t *testing.T) {
	dir, now := writeObservationFixture(t, validObfsObservation())
	got, err := snellconfig.ReadObservation(dir, 1, 62, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Obfs != "http" || got.ListenIP != "0.0.0.0" || got.Port != 40681 {
		t.Fatalf("unexpected runtime observation: %+v", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, snellconfig.ObservationFile))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "psk") || strings.Contains(text, "derivation") || strings.Contains(text, "token") {
		t.Fatal("runtime observation contains credential material")
	}
}

func TestRuntimeObservationModes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		obfs    string
	}{
		{"plain-v4", 4, "none"},
		{"plain-v5", 5, "none"},
		{"plain-v6", 6, "none"},
		{"http-v5", 5, "http"},
		{"shadowtls-v6", 6, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := validObfsObservation()
			value.Version, value.Obfs = tc.version, tc.obfs
			if tc.name == "shadowtls-v6" {
				value.Transport = "shadowtls-v3"
			}
			dir, written := writeObservationFixture(t, value)
			got, err := snellconfig.ReadObservation(dir, 1, 62, written)
			if err != nil || got.Obfs != tc.obfs || got.Transport != value.Transport {
				t.Fatalf("status mismatch, got=%q err=%v", got.Obfs, err)
			}
		})
	}
}

func TestRuntimeObservationRejectsUnsafeObfsValues(t *testing.T) {
	for _, tc := range []struct {
		name      string
		value     string
		version   int
		transport string
	}{
		{"credential-shaped", strings.Repeat("a", 64), 4, ""},
		{"http-v6", "http", 6, ""},
		{"http-shadowtls", "http", 4, "shadowtls-v3"},
		{"unknown-mode", "tls", 4, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := validObfsObservation()
			dir, written := writeObservationFixture(t, value)
			valid, err := snellconfig.ReadObservation(dir, 1, 62, written)
			if err != nil {
				t.Fatal(err)
			}
			value.Version, value.Obfs, value.Transport = tc.version, tc.value, tc.transport
			value.AppliedAt, value.ExpiresAt = valid.AppliedAt, valid.ExpiresAt
			snellconfig.WriteObservation(dir, value)
			path := filepath.Join(dir, snellconfig.ObservationFile)
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("writer retained unsafe or stale observation")
			}
			valid.RuntimeObservation = value
			raw, err := json.Marshal(valid)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := snellconfig.ReadObservation(dir, 1, 62, written); err == nil {
				t.Fatal("unsafe obfs observation was accepted")
			}
		})
	}
}

func TestRuntimeObservationLegacyJSONOmitsObfsAsEmpty(t *testing.T) {
	dir, written := writeObservationFixture(t, validObfsObservation())
	path := filepath.Join(dir, snellconfig.ObservationFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	delete(object, "obfs")
	raw, err = json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := snellconfig.ReadObservation(dir, 1, 62, written)
	if err != nil || got.Obfs != "" {
		t.Fatalf("legacy observation should decode with empty obfs, got=%q err=%v", got.Obfs, err)
	}
}

func TestObfsNodeViewNetworkListener(t *testing.T) {
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	v := validObfsObservation()
	v.Port = ln.Addr().(*net.TCPAddr).Port
	dir, _ := writeObservationFixture(t, v)
	lock, err := os.OpenFile(filepath.Join(dir, ".accounting.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	cfg := snellconfig.Settings{ScopeID: 1, NetworkListenIP: "0.0.0.0"}
	for _, tc := range []struct{ obfs, want string }{{"http", "http"}, {"none", "none"}, {"", "unknown"}} {
		v.Obfs = tc.obfs
		v.AppliedAt = time.Now().Unix()
		v.ExpiresAt = v.AppliedAt + 60
		snellconfig.WriteObservation(dir, v)
		view := nodeView(cfg, 62, dir, false)
		if view.Runtime == nil || view.Runtime.Obfs != tc.obfs || view.ListenerProbe != "not_checked" {
			t.Fatal("network status missing or unexpectedly probed")
		}
		var out strings.Builder
		nodeText(&out, view)
		if !strings.Contains(out.String(), "obfs="+tc.want+" ") {
			t.Error("CLI mode missing", tc.want)
		}
		raw, err := json.Marshal(view)
		if err != nil || tc.obfs != "" && !strings.Contains(string(raw), `"obfs":"`+tc.obfs+`"`) {
			t.Fatal("invalid CLI JSON", err)
		}
	}
	if got := nodeView(cfg, 62, dir, true); got.ListenerProbe != "tcp_reachable" {
		t.Fatal("wildcard listener not probed locally")
	}
	cfg.NetworkListenIP = "192.0.2.10"
	if got := nodeView(cfg, 62, dir, true); got.Runtime != nil || got.ListenerProbe != "not_checked" {
		t.Fatal("unexpected listener address accepted")
	}
	if networkProbeIP("0.0.0.0") != "127.0.0.1" || networkProbeIP("invalid") != "" {
		t.Fatal("unsafe network probe target")
	}
}
