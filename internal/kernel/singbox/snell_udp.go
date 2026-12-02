package singbox

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"
)

// Do not implement packet counter unwrapping, upstream replacement, cached
// packet reader, or batch-write shortcuts. All payloads, including the first
// cached datagram, must pass through this wrapper. TCP transport revocation
// cancels the route context and closes the packet connection.
type snellCountedPacket struct {
	N.PacketConn
	us *userStats
	ip string
	limiter *rate.Limiter
	ctx context.Context
	cancel context.CancelFunc
	closed atomic.Bool
}

func (c *snellCountedPacket) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.PacketConn) }
func (c *snellCountedPacket) RearHeadroom() int { return N.CalculateRearHeadroom(c.PacketConn) }
func (c *snellCountedPacket) WriterMTU() int { return N.CalculateMTU(nil,c.PacketConn) }

// Wait in burst-sized reservations without fragmenting a UDP datagram.
// Cancellation must prevent forwarding while waiting for the limiter.
func waitSnellPacket(ctx context.Context, limiter *rate.Limiter, n int) error {
	if err:=ctx.Err();err!=nil{return err}
	for limiter!=nil&&n>0{
		burst:=limiter.Burst()
		if burst<=0{return errors.New("snell: invalid packet limiter burst")}
		step:=min(n,burst)
		if err:=limiter.WaitN(ctx,step);err!=nil{return err}
		n-=step
	}
	return ctx.Err()
}

func (c *snellCountedPacket) ReadPacket(b *buf.Buffer) (singM.Socksaddr,error) {
	if err:=c.ctx.Err();err!=nil{return singM.Socksaddr{},err}
	if !c.us.snellIO.enter(){return singM.Socksaddr{},context.Canceled}
	defer c.us.snellIO.leave()
	start:=b.Len()
	dest,err:=c.PacketConn.ReadPacket(b)
	if err!=nil{return dest,err}
	n:=b.Len()-start
	if n<0{return singM.Socksaddr{},errors.New("snell: invalid packet length")}
	// Count payload once it has passed the rate gate and can enter routing.
	if err=waitSnellPacket(c.ctx,c.limiter,n);err!=nil{return dest,err}
	if q:=c.us.snellQuota.Load();q!=nil&&n>0{
		p,e:=q.Reserve(int64(n),true)
		if e!=nil{return dest,e} // caller must discard packet on error
		if e=p.Finish(int64(n));e!=nil{return dest,e}
	}
	c.us.upload.Add(int64(n))
	return dest,nil
}

func (c *snellCountedPacket) WritePacket(b *buf.Buffer,dest singM.Socksaddr) error {
	if !c.us.snellIO.enter(){b.Release();return context.Canceled}
	defer c.us.snellIO.leave()
	n:=b.Len()
	if err:=waitSnellPacket(c.ctx,c.limiter,n);err!=nil{b.Release();return err}
	// Preserve required front/rear headroom without exposing the upstream.
	b=N.NewReadWaitOptions(nil,c.PacketConn).Copy(b)
	if b.Len()!=n{b.Release();return errors.New("snell: packet copy truncated")}
	if err:=c.ctx.Err();err!=nil{b.Release();return err}
	if q:=c.us.snellQuota.Load();q!=nil&&n>0{
		p,e:=q.Reserve(int64(n),true)
		if e!=nil{b.Release();return e}
		if err:=c.ctx.Err();err!=nil{b.Release();_ = p.Finish(0);return err}
		if e=c.PacketConn.WritePacket(b,dest);e!=nil{
			b.Release()
			// PacketConn has no partial-byte result. Keep the allowance
			// unavailable and block automatic drain proof on ambiguity.
			p.MarkUncertain()
			return e
		}
		if e=p.Finish(int64(n));e!=nil{return e}
	}else if err:=c.PacketConn.WritePacket(b,dest);err!=nil{b.Release();return err}
	c.us.download.Add(int64(n))
	return nil
}

func (c *snellCountedPacket) Close() error {
	if !c.closed.CompareAndSwap(false,true){return nil}
	c.cancel()
	c.us.removeConn(c.ip)
	return c.PacketConn.Close()
}

func denySnellPacket(c N.PacketConn) N.PacketConn {
	_ = c.Close()
	return &snellDeniedPacket{PacketConn:c}
}

func (t *ConnTracker) routedSnellUDP(ctx context.Context,conn N.PacketConn,m adapter.InboundContext) N.PacketConn {
	if ctx.Err()!=nil || m.User=="" || !m.Source.Addr.IsValid(){return denySnellPacket(conn)}
	ip:=m.Source.Addr.Unmap().String()
	var limit int
	if f:=t.deviceLimitFunc.Load();f!=nil{if l,has:=(*f)(m.User);has{limit=l}}
	var limiter *rate.Limiter
	if f:=t.speedLimitFunc.Load();f!=nil{limiter=(*f)(m.User)}
	if limiter!=nil&&limiter.Burst()<=0{return denySnellPacket(conn)}
	t.usersMu.Lock()
	uid,ok:=t.uuidMap[m.User]
	us:=t.users[uid]
	if !ok||uid<=0||us==nil||!t.admitSnellIP(us,uid,ip,limit){
		t.usersMu.Unlock()
		return denySnellPacket(conn)
	}
	t.usersMu.Unlock()
	ctx,cancel:=context.WithCancel(ctx)
	c:=&snellCountedPacket{PacketConn:conn,us:us,ip:ip,limiter:limiter,ctx:ctx,cancel:cancel}
	context.AfterFunc(ctx,func(){_ = c.Close()})
	return c
}

var _ N.PacketConn = (*snellCountedPacket)(nil)
