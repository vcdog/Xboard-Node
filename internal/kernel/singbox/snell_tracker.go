package singbox

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"
)

// Rejected connections never expose data even if the underlying logical
// connection has deferred closure semantics.
type snellDeniedConn struct { net.Conn }
func (c *snellDeniedConn) Read([]byte) (int,error) { return 0,net.ErrClosed }
func (c *snellDeniedConn) Write([]byte) (int,error) { return 0,net.ErrClosed }

type snellDeniedPacket struct { N.PacketConn }
func (c *snellDeniedPacket) ReadPacket(*buf.Buffer) (singM.Socksaddr,error) { return singM.Socksaddr{},net.ErrClosed }
func (c *snellDeniedPacket) WritePacket(b *buf.Buffer, _ singM.Socksaddr) error { b.Release(); return net.ErrClosed }

func denySnellConn(c net.Conn) net.Conn {
	_ = c.Close()
	return &snellDeniedConn{Conn:c}
}

// Reuse the existing per-user atomic counters and limit lookup. For this
// preview do not expose zero-copy unwrap interfaces: accounting and rate
// limiting must run before each payload transfer, not after a fast-path copy.
type snellCountedConn struct {
	net.Conn
	inner *trackedConn
}

func (c *snellCountedConn) Read(b []byte) (int,error) {
	if err := c.inner.ctx.Err(); err != nil { return 0,err }
	if !c.inner.us.snellIO.enter(){return 0,net.ErrClosed}
	defer c.inner.us.snellIO.leave()
	if q:=c.inner.us.snellQuota.Load();q!=nil{return c.readWithQuota(b,q)}
	n,err := c.inner.Read(b)
	if canceled := c.inner.ctx.Err(); canceled != nil { return 0,canceled }
	return n,err
}
func (c *snellCountedConn) Write(b []byte) (int,error) {
	total := 0
	for len(b) > 0 {
		if err := c.inner.ctx.Err(); err != nil { return total,err }
		if !c.inner.us.snellIO.enter(){return total,net.ErrClosed}
		n,err := c.writeWithQuota(b)
		c.inner.us.snellIO.leave()
		total += n
		if err != nil { return total,err }
		if n <= 0 { return total,io.ErrShortWrite }
		b = b[n:]
	}
	return total,nil
}
func (c *snellCountedConn) CloseWrite() error { return N.CloseWrite(c.inner.Conn) }
func (c *snellCountedConn) CloseRead() error { return N.CloseRead(c.inner.Conn) }

func (t *ConnTracker) routedSnellTCP(ctx context.Context, conn net.Conn, m adapter.InboundContext) net.Conn {
	if m.User == "" || !m.Source.Addr.IsValid() { return denySnellConn(conn) }
	ip := m.Source.Addr.Unmap().String()
	var limit int
	if f := t.deviceLimitFunc.Load(); f != nil {
		if l,has := (*f)(m.User); has { limit = l }
	}
	var limiter *rate.Limiter
	if f := t.speedLimitFunc.Load(); f != nil { limiter = (*f)(m.User) }
	if limiter != nil && limiter.Burst() <= 0 { return denySnellConn(conn) }
	t.usersMu.Lock()
	uid,ok := t.uuidMap[m.User]
	us := t.users[uid]
	if !ok || uid <= 0 || us == nil || !t.admitSnellIP(us,uid,ip,limit) {
		t.usersMu.Unlock()
		return denySnellConn(conn)
	}
	id := t.nextID()
	t.connMap[id] = conn
	t.usersMu.Unlock()
	inner := &trackedConn{Conn:conn,tracker:t,us:us,userID:uid,connID:id,sourceIP:ip,limiter:limiter,ctx:ctx}
	return &snellCountedConn{Conn:inner,inner:inner}
}

// Reserve the IP slot atomically with the local user connection count.
// Fresh remote IP state is included, but it is not an atomic distributed
// device reservation. Multiple devices behind one NAT count as one IP.
func (t *ConnTracker) admitSnellIP(us *userStats, uid int, ip string, limit int) bool {
	if us.snellIO.isSealed(){return false}
	if q:=us.snellQuota.Load();q!=nil{if q.Remaining()==0{return false}}else if t.snellQuotaRequired.Load(){return false}
	t.globalMu.RLock()
	defer t.globalMu.RUnlock()
	us.mu.Lock()
	defer us.mu.Unlock()
	if limit > 0 {
		all := make(map[string]bool,len(us.ips))
		for old := range us.ips { all[old] = true }
		if time.Since(t.globalLastUpdate) <= 60*time.Second {
			for remote := range t.globalDevices[uid] { all[remote] = true }
		}
		if !all[ip] && len(all) >= limit { return false }
	}
	us.connCount++
	us.ips[ip]++
	return true
}
