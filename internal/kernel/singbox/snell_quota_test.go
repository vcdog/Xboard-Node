package singbox

import (
 "context"
 "errors"
 "net"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/model"
 singM "github.com/sagernet/sing/common/metadata"
 "github.com/sagernet/sing/common/buf"
 N "github.com/sagernet/sing/common/network"
)

func quotaFixture(t *testing.T,limit int64)(*ConnTracker,model.UserSpec){
 t.Helper()
 tr:=NewConnTracker(0);tr.snellUDPEnabled.Store(true);tr.snellQuotaRequired.Store(true)
 u:=model.UserSpec{ID:1,UUID:"uuid-1",SnellAuthName:"billing-slot-1",SnellAccountingSlot:1,SnellQuotaRawLimit:limit}
 if e:=tr.installSnellQuotaUsers([]model.UserSpec{u});e!=nil{t.Fatal(e)}
 tr.SetUserMap(map[string]int{u.SnellAuthName:1})
 return tr,u
}
func TestSnellPreviewQuotaTCPUDPShareAndTopup(t *testing.T){
 tr,u:=quotaFixture(t,10)
 m:=testInboundContext(u.SnellAuthName,"192.0.2.1");m.InboundType="snell"
 raw:=&testConn{reads:[][]byte{[]byte("abc")}}
 tcp:=tr.RoutedConnection(context.Background(),raw,m,nil,nil);defer tcp.Close()
 if n,e:=tcp.Read(make([]byte,20));n!=3||e!=nil{t.Fatal("quota read",n,e)}
 udpRaw:=&m4PacketFixture{reads:[]byte("de")}
 udp:=tr.RoutedPacketConnection(context.Background(),udpRaw,m,nil,nil);defer udp.Close()
 b:=m4PacketBuffer("");d,e:=udp.ReadPacket(b);b.Release();if e!=nil{t.Fatal(e)}
 if e=udp.WritePacket(m4PacketBuffer("123456"),d);e==nil||udpRaw.writes!=0{t.Fatal("oversized datagram forwarded")}
 if e=udp.WritePacket(m4PacketBuffer("123"),d);e!=nil||udpRaw.writes!=1{t.Fatal("valid datagram refused",e)}
 if n,e:=tcp.Write([]byte("12345"));n!=2||e==nil{t.Fatal("TCP exceeded shared quota",n,e)}
 traffic,_,_:=tr.GetUserTraffic()
 if traffic[1]!=[2]int64{5,5}{t.Fatal("wrong accepted counters",traffic)}
 if e=tr.installSnellQuotaUsers([]model.UserSpec{u});e!=nil{t.Fatal(e)}
 if n,e:=tcp.Write([]byte("x"));n!=0||e==nil{t.Fatal("refresh reset budget")}
 u.SnellQuotaRawLimit=14
 if e=tr.installSnellQuotaUsers([]model.UserSpec{u});e!=nil{t.Fatal(e)}
 if n,e:=tcp.Write([]byte("1234"));n!=4||e!=nil{t.Fatal("topup not applied",n,e)}
 u.SnellQuotaRawLimit=13
 if e=tr.installSnellQuotaUsers([]model.UserSpec{u});e==nil{t.Fatal("quota regression accepted")}
 tr.SetUserMap(nil)
 tr.SetUserMap(map[string]int{u.SnellAuthName:1})
 if n,e:=tcp.Write([]byte("x"));n!=0||e==nil{t.Fatal("ACL change reset budget")}
 tr.sealSnellSlot(1);tr.SetUserMap(nil)
 if !tr.snellSlotQuiescent(1){t.Fatal("known exact usage did not prove drain")}
}
func TestSnellPreviewQuotaIdleReadDoesNotHoldDownload(t *testing.T){
 tr,u:=quotaFixture(t,4)
 a,b:=net.Pipe();defer a.Close();defer b.Close()
 m:=testInboundContext(u.SnellAuthName,"192.0.2.1");m.InboundType="snell"
 c:=tr.RoutedConnection(context.Background(),a,m,nil,nil);defer c.Close()
 done:=make(chan error,1)
 go func(){_,e:=c.Read(make([]byte,4));done<-e}()
 deadline:=time.Now().Add(time.Second)
 for tr.users[1].snellIO.state.Load()!=1{if time.Now().After(deadline){t.Fatal("read not entered")};time.Sleep(time.Millisecond)}
 sent:=make(chan error,1)
 go func(){_,e:=c.Write([]byte("pong"));sent<-e}()
 _=b.SetReadDeadline(time.Now().Add(time.Second))
 var out [4]byte
 if n,e:=b.Read(out[:]);e!=nil||n!=4||string(out[:])!="pong"{t.Fatal("idle read starved download",n,e)}
 if e:=<-sent;e!=nil{t.Fatal(e)}
 _=b.SetWriteDeadline(time.Now().Add(time.Second))
 if _,e:=b.Write([]byte("late"));e!=nil{t.Fatal(e)}
 select{case e:=<-done:if e==nil{t.Fatal("concurrent read bypassed exhausted quota")};case <-time.After(time.Second):t.Fatal("read stuck")}
 traffic,_,_:=tr.GetUserTraffic();if traffic[1]!=[2]int64{0,4}{t.Fatal("denied upload counted",traffic)}
}
type quotaFailedPacket struct{m4PacketFixture}
func(c *quotaFailedPacket)WritePacket(b *buf.Buffer,_ singM.Socksaddr)error{b.Release();return errors.New("ambiguous write")}
var _ N.PacketConn=(*quotaFailedPacket)(nil)
func TestSnellPreviewQuotaAmbiguousPacketBlocksDrain(t *testing.T){
 tr,u:=quotaFixture(t,10)
 m:=testInboundContext(u.SnellAuthName,"192.0.2.1");m.InboundType="snell"
 raw:=&quotaFailedPacket{}
 p:=tr.RoutedPacketConnection(context.Background(),raw,m,nil,nil);defer p.Close()
 if e:=p.WritePacket(m4PacketBuffer("abc"),singM.ParseSocksaddr("127.0.0.1:9"));e==nil{t.Fatal("failed packet accepted")}
 if e:=p.WritePacket(m4PacketBuffer("x"),singM.ParseSocksaddr("127.0.0.1:9"));e==nil{t.Fatal("poisoned budget resumed")}
 tr.sealSnellSlot(1);tr.SetUserMap(nil)
 if tr.snellSlotQuiescent(1){t.Fatal("ambiguous usage falsely proved")}
}
