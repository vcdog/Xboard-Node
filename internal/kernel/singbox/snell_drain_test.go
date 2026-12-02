package singbox

import (
 "context"
 "errors"
 "net"
 "testing"
 "time"
 singM "github.com/sagernet/sing/common/metadata"
)

func TestSnellPreviewSealedSlotWaitsForInFlightIO(t *testing.T){
 tr:=NewConnTracker(0);tr.SetUserMap(map[string]int{"old":1,"healthy":2})
 a,b:=net.Pipe();defer a.Close();defer b.Close()
 m:=testInboundContext("old","192.0.2.1");m.InboundType="snell"
 c:=tr.RoutedConnection(context.Background(),a,m,nil,nil);defer c.Close()
 result:=make(chan error,1)
 go func(){var p [4]byte;n,e:=c.Read(p[:]);if e==nil&&(n!=4||string(p[:])!="ping"){e=errors.New("incorrect in-flight payload")};result<-e}()
 deadline:=time.Now().Add(time.Second)
 for tr.users[1].snellIO.state.Load()!=1{if time.Now().After(deadline){t.Fatal("read not entered")};time.Sleep(time.Millisecond)}
 if !tr.sealSnellSlot(1)||tr.snellSlotQuiescent(1){t.Fatal("sealed slot declared drained while read active")}
 tr.SetUserMap(map[string]int{"healthy":2})
 if tr.snellSlotQuiescent(1){t.Fatal("ACL removal alone declared drain")}
 if _,e:=c.Write([]byte("blocked"));!errors.Is(e,net.ErrClosed){t.Fatal("new write entered sealed gate",e)}
 _=b.SetWriteDeadline(time.Now().Add(time.Second))
 if _,e:=b.Write([]byte("ping"));e!=nil{t.Fatal(e)}
 select{case e:=<-result:if e!=nil{t.Fatal(e)};case <-time.After(time.Second):t.Fatal("read not completed")}
 if !tr.snellSlotQuiescent(1){t.Fatal("completed operations not quiescent")}
 totals,_,_:=tr.GetUserTraffic();if totals[1]!=[2]int64{4,0}{t.Fatal("late counted bytes lost",totals)}
 raw:=&testConn{reads:[][]byte{[]byte("ok")}}
 healthy:=testInboundContext("healthy","192.0.2.2");healthy.InboundType="snell"
 good:=tr.RoutedConnection(context.Background(),raw,healthy,nil,nil);defer good.Close()
 if n,e:=good.Read(make([]byte,2));e!=nil||n!=2{t.Fatal("healthy user affected",n,e)}
 tr.SetUserMap(map[string]int{"old":1,"healthy":2})
 bad:=&testConn{}
 _=tr.RoutedConnection(context.Background(),bad,m,nil,nil)
 if !bad.closed||tr.snellSlotQuiescent(1){t.Fatal("sealed counter readmitted or still advertised")}
}

func TestSnellPreviewSealedUDPRejectsNewPayload(t *testing.T){
 tr:=NewConnTracker(0);tr.snellUDPEnabled.Store(true);tr.SetUserMap(map[string]int{"old":1})
 m:=testInboundContext("old","192.0.2.1");m.InboundType="snell"
 raw:=&m4PacketFixture{reads:[]byte("abc")}
 c:=tr.RoutedPacketConnection(context.Background(),raw,m,nil,nil);defer c.Close()
 if !tr.sealSnellSlot(1){t.Fatal("slot missing")}
 tr.SetUserMap(nil)
 b:=m4PacketBuffer("x")
 if e:=c.WritePacket(b,singM.ParseSocksaddr("127.0.0.1:9"));!errors.Is(e,context.Canceled)||raw.writes!=0{t.Fatal("sealed UDP wrote payload",e)}
 read:=m4PacketBuffer("");defer read.Release()
 if _,e:=c.ReadPacket(read);!errors.Is(e,context.Canceled){t.Fatal("sealed UDP read payload",e)}
 if !tr.snellSlotQuiescent(1){t.Fatal("sealed packet slot not quiescent")}
 totals,_,_:=tr.GetUserTraffic();if totals[1]!=[2]int64{}{t.Fatal("sealed UDP counted bytes")}
}
