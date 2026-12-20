//go:build linux && xboard_snell_preview

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	snell "github.com/cedar2025/xboard-node/internal/snell"
)

const listenerHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func listenerTableFiles(t *testing.T, rows [4]string) []listenerProcTable {
	t.Helper()
	dir := t.TempDir()
	tables := []listenerProcTable{{filepath.Join(dir, "tcp"), true, 8}, {filepath.Join(dir, "tcp6"), true, 32}, {filepath.Join(dir, "udp"), false, 8}, {filepath.Join(dir, "udp6"), false, 32}}
	for i := range tables {
		if e := os.WriteFile(tables[i].path, []byte(listenerHeader+rows[i]), 0600); e != nil {
			t.Fatal(e)
		}
	}
	return tables
}

func listenerRow(slot, port int, state string, ipv6 bool) string {
	address := "0100007F"
	if ipv6 {
		address = strings.Repeat("0", 31) + "1"
	}
	return fmt.Sprintf(" %d: %s:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000 0 0 1\n", slot, address, port, state)
}

func TestListenerSocketTablesTCPAndUDP(t *testing.T) {
	const free, tcpListen, tcpConnected, udpBound = 42301, 42302, 42303, 42304
	rows := [4]string{
		listenerRow(0, tcpListen, "0A", false) + listenerRow(1, tcpConnected, "01", false),
		"",
		listenerRow(0, udpBound, "07", false),
		"",
	}
	ports := map[int]bool{free: false, tcpListen: false, tcpConnected: false, udpBound: false}
	got, e := inspectListenerTables(listenerTableFiles(t, rows), ports)
	if e != nil {
		t.Fatal(e)
	}
	if got[free] || !got[tcpListen] || got[tcpConnected] || !got[udpBound] {
		t.Fatal("socket classification", got)
	}
}

func TestListenerSocketTablesFailClosed(t *testing.T) {
	tables := listenerTableFiles(t, [4]string{listenerRow(0, 42302, "ZZ", false), "", "", ""})
	if _, e := inspectListenerTables(tables, map[int]bool{42302: false}); e == nil {
		t.Fatal("malformed table accepted")
	}
	if e := os.Remove(tables[3].path); e != nil {
		t.Fatal(e)
	}
	if _, e := inspectListenerTables(tables, map[int]bool{42302: false}); e == nil {
		t.Fatal("unavailable table accepted")
	}
}

func TestListenerEvidenceEligibility(t *testing.T) {
	old := machineListenerTables
	machineListenerTables = listenerTableFiles(t, [4]string{"", "", "", ""})
	defer func() { machineListenerTables = old }()
	challenge := strings.Repeat("d", 64)
	candidates := []snell.RetiredListener{
		{NodeID: 11, Port: 42301, Revision: 1, Challenge: challenge},
		{NodeID: 12, Port: 42302, Revision: 1, Challenge: challenge},
		{NodeID: 13, Port: 42303, Revision: 1, Challenge: challenge},
		{NodeID: 14, Port: 42304, Revision: 1, Challenge: challenge},
	}
	wanted := map[int64]bool{11: true}
	children := map[int64]*machineChild{12: {id: 12}}
	faults := machineFaults{13: {}}
	got := confirmedStoppedListeners(candidates, wanted, children, faults)
	if len(got) != 1 || got[0] != candidates[3] {
		t.Fatal("unsafe listener evidence admitted", got)
	}
}
