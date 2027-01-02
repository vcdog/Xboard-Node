//go:build linux && xboard_snell_preview

package snellctl

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"
)

func onlineRecovery(args []string, out io.Writer) error {
	if e := root(); e != nil {
		return e
	}
	action := args[1]
	var id int64
	var approval string
	switch {
	case action == "batch" && len(args) == 6 && args[2] == "--node-id" && args[4] == "--approval":
		v, e := strconv.ParseInt(args[3], 10, 64)
		approval = args[5]
		if e != nil || v < 1 || !filepath.IsAbs(approval) || filepath.Clean(approval) != approval || len(approval) > 200 {
			return errUsage
		}
		id = v
		action = "reviewed-batch"
	case action == "list" && len(args) == 2:
	case action == "retry" && len(args) == 3 && args[2] == "--all-isolated":
		action = "retry-all"
	case (action == "inspect" || action == "check" || action == "retry" || action == "replay") && len(args) == 4 && args[2] == "--node-id":
		v, e := strconv.ParseInt(args[3], 10, 64)
		if e != nil || v < 1 {
			return errUsage
		}
		id = v
	default:
		return errUsage
	}
	view, e := installedInspect(false, false)
	if e != nil || view.Config.Mode != "machine" || view.Config.StateDir != stateDir {
		return errors.New("installed machine identity unavailable")
	}
	path := filepath.Join(stateDir, ".recovery.sock")
	st, e := os.Lstat(path)
	if e != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 {
		return errors.New("supervisor unavailable; use recovery check and reviewed offline recovery replay")
	}
	conn, e := net.DialTimeout("unix", path, time.Second)
	if e != nil {
		return errors.New("supervisor offline; review recovery check before offline replay")
	}
	defer conn.Close()
	u, e := user.Lookup(account)
	if e != nil {
		return errors.New("unknown service owner")
	}
	raw, e := conn.(*net.UnixConn).SyscallConn()
	if e != nil {
		return e
	}
	ok := false
	if raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		ok = err == nil && strconv.FormatUint(uint64(cred.Uid), 10) == u.Uid
	}) != nil || !ok {
		return errors.New("wrong supervisor identity")
	}
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if e = json.NewEncoder(conn).Encode(struct {
		Scope, Machine, Node int64
		Action               string
		Approval             string `json:",omitempty"`
	}{view.Config.ScopeID, view.Config.MachineID, id, action, approval}); e != nil {
		return e
	}
	var rows []struct {
		Node                                    int64
		Task, Reason, Phase, Generation, Digest string
		Online, Eligible                        bool
		Status                                  string
		Pending, Attempts                       int
		Next                                    int64
	}
	if json.NewDecoder(io.LimitReader(conn, 256<<10)).Decode(&rows) != nil || rows == nil {
		return errors.New("online recovery request rejected or timed out")
	}
	return json.NewEncoder(out).Encode(rows)
}
