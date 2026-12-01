package singbox

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"
)

type m4PacketFixture struct {
	N.PacketConn
	reads []byte
	writes int
	last []byte
	closed atomic.Int32
}
func(c *m4PacketFixture)ReadPacket(b *buf.Buffer)(singM.Socksaddr,error){
	if c.closed.Load()!=0{return singM.Socksaddr{},net.ErrClosed}
	_,err:=b.Write(c.reads)
	return singM.ParseSocksaddr("127.0.0.1:9"),err
}
func(c *m4PacketFixture)WritePacket(b *buf.Buffer,_ singM.Socksaddr)error{
	defer b.Release()
	if c.closed.Load()!=0{return net.ErrClosed}
	c.writes++
	c.last=append([]byte(nil),b.Bytes()...)
	return nil
}
func(c *m4PacketFixture)Close()error{c.closed.Add(1);return nil}

func m4PacketBuffer(s string)*buf.Buffer{
	b:=buf.NewSize(64);_,_=b.Write([]byte(s));return b
}

func TestSnellPreviewUDPTrackerLimits(t *testing.T){
	tr:=NewConnTracker(0)
	tr.snellUDPEnabled.Store(true)
	tr.SetUserMap(map[string]int{"uuid-1":1})
	tr.SetDeviceLimitFunc(func(string)(int,bool){return 1,true})
	tr.SetSpeedLimitFunc(func(string)*rate.Limiter{return rate.NewLimiter(rate.Inf,2)})
	m:=testInboundContext("uuid-1","192.0.2.1");m.InboundType="snell"
	raw:=&m4PacketFixture{reads:[]byte("abc")}
	c:=tr.RoutedPacketConnection(context.Background(),raw,m,nil,nil)
	defer c.Close()
	// Do not expose bypass interfaces, regardless of source implementation.
	if _,ok:=c.(N.CachedPacketReader);ok{t.Fatal("cached bypass exposed")}
	b:=buf.NewSize(64)
	d,e:=c.ReadPacket(b)
	if e!=nil||string(b.Bytes())!="abc"{t.Fatal("UDP upload mismatch",e)}
	b.Release()
	if err:=c.WritePacket(m4PacketBuffer("12345"),d);err!=nil{t.Fatal(err)}
	if raw.writes!=1||string(raw.last)!="12345"{t.Fatal("datagram split or corrupted")}
	other:=&m4PacketFixture{}
	m2:=testInboundContext("uuid-1","192.0.2.2");m2.InboundType="snell"
	_ = tr.RoutedPacketConnection(context.Background(),other,m2,nil,nil)
	if other.closed.Load()!=1{t.Fatal("second IP not rejected")}
	bad:=&m4PacketFixture{}
	unknown:=testInboundContext("unknown","192.0.2.1");unknown.InboundType="snell"
	_ = tr.RoutedPacketConnection(context.Background(),bad,unknown,nil,nil)
	if bad.closed.Load()!=1{t.Fatal("unknown UDP identity accepted")}
	traffic,ips,_:=tr.GetUserTraffic()
	if traffic[1]!=[2]int64{3,5}||len(ips[1])!=1{t.Fatalf("bad packet accounting %v %v",traffic,ips)}
	if err:=c.Close();err!=nil{t.Fatal(err)}
	if err:=c.Close();err!=nil||raw.closed.Load()!=1||tr.ActiveCount()!=0{t.Fatal("UDP close not idempotent")}
}

func TestSnellPreviewUDPCancelRateGate(t *testing.T){
	tr:=NewConnTracker(0)
	tr.snellUDPEnabled.Store(true)
	tr.SetUserMap(map[string]int{"uuid-1":1})
	lim:=rate.NewLimiter(1,1)
	if !lim.Allow(){t.Fatal("cannot consume initial token")}
	tr.SetSpeedLimitFunc(func(string)*rate.Limiter{return lim})
	m:=testInboundContext("uuid-1","192.0.2.1");m.InboundType="snell"
	raw:=&m4PacketFixture{}
	ctx,cancel:=context.WithCancel(context.Background())
	c:=tr.RoutedPacketConnection(ctx,raw,m,nil,nil)
	defer c.Close()
	cancel()
	b:=m4PacketBuffer("blocked")
	err:=c.WritePacket(b,singM.ParseSocksaddr("127.0.0.1:9"))
	if !errors.Is(err,context.Canceled)||raw.writes!=0||b.Len()!=0{t.Fatal("canceled packet was written or leaked")}
	deadline:=time.Now().Add(time.Second)
	for tr.ActiveCount()!=0&&time.Now().Before(deadline){time.Sleep(time.Millisecond)}
	if tr.ActiveCount()!=0{t.Fatal("canceled UDP IP reference leaked")}
	traffic,_,_:=tr.GetUserTraffic()
	if traffic[1]!=[2]int64{}{t.Fatal("canceled payload charged")}
}
