//go:build linux && xboard_snell_preview

package main

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"

	snell "github.com/cedar2025/xboard-node/internal/snell"
)

type listenerProcTable struct {
	path       string
	tcp        bool
	addressHex int
}

var machineListenerTables = []listenerProcTable{
	{"/proc/net/tcp", true, 8},
	{"/proc/net/tcp6", true, 32},
	{"/proc/net/udp", false, 8},
	{"/proc/net/udp6", false, 32},
}

// confirmedStoppedListeners is deliberately read-only. It never connects to
// or binds the retired port; unavailable or malformed kernel evidence yields
// no confirmation at all.
func confirmedStoppedListeners(candidates []snell.RetiredListener, wanted map[int64]bool, children map[int64]*machineChild, faults machineFaults) []snell.RetiredListener {
	eligible := make([]snell.RetiredListener, 0, len(candidates))
	ports := map[int]bool{}
	for _, v := range candidates {
		if wanted[v.NodeID] || children[v.NodeID] != nil {
			continue
		}
		if _, blocked := faults[v.NodeID]; blocked {
			continue
		}
		eligible = append(eligible, v)
		ports[v.Port] = false
	}
	if len(eligible) == 0 {
		return nil
	}
	occupied, e := inspectListenerTables(machineListenerTables, ports)
	if e != nil {
		return nil
	}
	stopped := make([]snell.RetiredListener, 0, len(eligible))
	for _, v := range eligible {
		if !occupied[v.Port] {
			stopped = append(stopped, v)
		}
	}
	return stopped
}

func inspectListenerTables(tables []listenerProcTable, ports map[int]bool) (map[int]bool, error) {
	occupied := make(map[int]bool, len(ports))
	for port := range ports {
		if port < 1 || port > 65535 {
			return nil, errors.New("invalid listener port")
		}
		occupied[port] = false
	}
	for _, table := range tables {
		f, e := os.Open(table.path)
		if e != nil {
			return nil, e
		}
		e = inspectListenerTable(f, table, occupied)
		closeErr := f.Close()
		if e != nil {
			return nil, e
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}
	return occupied, nil
}

func inspectListenerTable(f *os.File, table listenerProcTable, occupied map[int]bool) error {
	scan := bufio.NewScanner(f)
	if !scan.Scan() || !strings.Contains(scan.Text(), "local_address") || !strings.Contains(scan.Text(), "st") {
		return errors.New("invalid socket table header")
	}
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) < 4 {
			return errors.New("invalid socket table row")
		}
		if !strings.HasSuffix(fields[0], ":") {
			return errors.New("invalid socket table slot")
		}
		if _, e := strconv.ParseUint(strings.TrimSuffix(fields[0], ":"), 10, 32); e != nil {
			return errors.New("invalid socket table slot")
		}
		local := fields[1]
		split := strings.LastIndexByte(local, ':')
		if split != table.addressHex || len(local) != table.addressHex+5 || !validSocketHex(local[:split], table.addressHex) {
			return errors.New("invalid socket local address")
		}
		rawPort := local[split+1:]
		port64, e := strconv.ParseUint(rawPort, 16, 16)
		if e != nil {
			return errors.New("invalid socket local port")
		}
		if len(fields[3]) != 2 || !validSocketHex(fields[3], 2) {
			return errors.New("invalid socket state")
		}
		port := int(port64)
		if _, tracked := occupied[port]; tracked && (!table.tcp || strings.EqualFold(fields[3], "0A")) {
			occupied[port] = true
		}
	}
	if e := scan.Err(); e != nil {
		return e
	}
	return nil
}

func validSocketHex(value string, size int) bool {
	if len(value) != size {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
