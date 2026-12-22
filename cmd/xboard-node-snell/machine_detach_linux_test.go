//go:build linux && xboard_snell_preview

package main

import (
	"encoding/json"
	"github.com/cedar2025/xboard-node/internal/snell"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func detachCheckpoint(t *testing.T) (settings, string, map[string]any) {
	t.Helper()
	path, c := localSettings(t)
	c.NodeID = 0
	c.NativeMachineID = 8
	writeSettings(t, path, c)
	var err error
	c, _, err = loadMode(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = childConfig(c, 11); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(c.StateDir, "node-11")
	if err = os.WriteFile(filepath.Join(dir, ".accounting.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]any{"origin": c.PanelURL, "scope_id": c.ScopeID, "node_id": 11, "billing": true,
		"generation": strings.Repeat("c", 32), "totals": map[string]any{}, "pending": []any{},
		"boot_id": strings.TrimSpace(string(boot)), "last_capture_boot_nanos": 1,
		"last_capture_at_unix_nano": time.Now().UnixNano(), "capture_sequence": 1}
	writeDetachCheckpoint(t, dir, state)
	return c, dir, state
}
func writeDetachCheckpoint(t *testing.T, dir string, state map[string]any) {
	t.Helper()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "traffic-state.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func TestDetachRequiresCleanPrivateCheckpoint(t *testing.T) {
	c, dir, state := detachCheckpoint(t)
	if !detachedCheckpointSafe(c, 11, false) {
		t.Fatal("clean checkpoint rejected")
	}
	fd, err := unix.Open(filepath.Join(dir, ".accounting.lock"), unix.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		t.Fatal("lock")
	}
	if detachedCheckpointSafe(c, 11, false) {
		t.Fatal("active writer accepted")
	}
	unix.Close(fd)
	state["pending"] = []snell.TrafficReport{{NodeID: 11, ReportID: strings.Repeat("d", 32),
		Rows: []snell.TrafficRow{{UserID: 1, Upload: 7, Download: 13}}, Grants: map[int64]string{1: strings.Repeat("e", 64)}}}
	writeDetachCheckpoint(t, dir, state)
	if detachedCheckpointSafe(c, 11, false) {
		t.Fatal("pending report accepted")
	}
	state["pending"] = []any{}
	state["boot_id"] = "00000000-0000-0000-0000-000000000000"
	writeDetachCheckpoint(t, dir, state)
	if detachedCheckpointSafe(c, 11, false) {
		t.Fatal("previous boot accepted")
	}
	state["boot_id"] = strings.TrimSpace(string(mustReadDetach(t, "/proc/sys/kernel/random/boot_id")))
	state["blocked_grants"] = map[string]int{strings.Repeat("f", 64): 1}
	writeDetachCheckpoint(t, dir, state)
	if !detachedCheckpointSafe(c, 11, false) {
		t.Fatal("historical denylist prevented clean detach")
	}
	os.Remove(filepath.Join(dir, ".accounting.lock"))
	if detachedCheckpointSafe(c, 11, false) {
		t.Fatal("missing lock accepted")
	}
}
func mustReadDetach(t *testing.T, p string) []byte {
	t.Helper()
	v, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestDetachUnusedDraftAndListenerProof(t *testing.T) {
	c, dir, _ := detachCheckpoint(t)
	if detachedCheckpointSafe(c, 12, false) || !detachedCheckpointSafe(c, 12, true) {
		t.Fatal("unused proof mode")
	}
	os.Mkdir(filepath.Join(c.StateDir, "node-12"), 0700)
	if detachedCheckpointSafe(c, 12, true) {
		t.Fatal("unknown draft directory accepted")
	}
	old := machineListenerTables
	machineListenerTables = listenerTableFiles(t, [4]string{"", "", "", ""})
	defer func() { machineListenerTables = old }()
	p := snell.RetiredListener{NodeID: 11, Port: 42301, Revision: 1, Challenge: strings.Repeat("d", 64), RequireDrained: true}
	got := confirmedMachineListeners(c, []snell.RetiredListener{p}, nil, nil, nil)
	if len(got) != 1 || !got[0].Drained {
		t.Fatal("explicit drain proof missing")
	}
	if len(confirmedMachineListeners(c, []snell.RetiredListener{p}, map[int64]bool{11: true}, nil, nil)) != 0 {
		t.Fatal("wanted node accepted")
	}
	if len(confirmedMachineListeners(c, []snell.RetiredListener{p}, nil, nil, machineFaults{11: {}})) != 0 {
		t.Fatal("faulted node accepted")
	}
	os.WriteFile(filepath.Join(dir, "pending.json"), []byte("{}"), 0600)
	if len(confirmedMachineListeners(c, []snell.RetiredListener{p}, nil, nil, nil)) != 0 {
		t.Fatal("legacy outbox accepted")
	}
}
