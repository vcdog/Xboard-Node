//go:build xboard_snell_preview

package singbox

import (
 "context"
 "io"
 "net"
 "strings"
 "testing"
 "time"

 "github.com/cedar2025/xboard-node/internal/config"
 "github.com/cedar2025/xboard-node/internal/kernel"
 "github.com/cedar2025/xboard-node/internal/model"
 snellcfg "github.com/cedar2025/xboard-node/internal/snell"
 snellproto "github.com/sagernet/sing-snell"
 "github.com/sagernet/sing-snell/snellv4"
 "github.com/sagernet/sing-snell/snellv6"
 singM "github.com/sagernet/sing/common/metadata"
)

func TestSnellPreviewRealWireSharedQuota(t *testing.T){
 for _,tc:=range []struct{version int;mode,name string}{{5,"default","v5"},{6,"default","v6-default"},{6,"unshaped","v6-unshaped"}}{
  t.Run(tc.name,func(t *testing.T){
   tcpTarget,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer tcpTarget.Close()
   go func(){for{c,e:=tcpTarget.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}}()
   udpTarget,e:=net.ListenPacket("udp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer udpTarget.Close()
   go func(){b:=make([]byte,4096);for{n,a,e:=udpTarget.ReadFrom(b);if e!=nil{return};_,_=udpTarget.WriteTo(append([]byte("reply:"),b[:n]...),a)}}()
   probe,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
   port:=probe.Addr().(*net.TCPAddr).Port;_=probe.Close()
   secret:=strings.Repeat("ab",32)
   a:=model.UserSpec{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444",SnellAuthName:"billing-slot-1",SnellAccountingSlot:1,SnellQuotaRawLimit:20}
   b:=model.UserSpec{ID:2,UUID:"bbbbbbbb-1111-2222-3333-444444444444",SnellAuthName:"billing-slot-2",SnellAccountingSlot:2,SnellQuotaRawLimit:64}
   nc:=&model.NodeSpec{Protocol:"snell",ListenIP:"127.0.0.1",ServerPort:port,Version:tc.version,
    SnellPreview:&model.SnellPreviewSpec{NodeID:60,DerivationKey:secret,Mode:tc.mode,EnableUDP:true,QuotaReservation:true}}
   s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
   if e=s.Start(nc,[]model.UserSpec{a,b},kernel.TLSCert{});e!=nil{t.Fatal(e)}
   defer s.Stop()
   method:=func(u model.UserSpec)snellproto.Method{
    key,e:=snellcfg.IndependentPSK(60,int64(u.ID),u.UUID,secret);if e!=nil{t.Fatal(e)}
    if tc.version==5{c,e:=snellv4.NewClient(snellv4.ClientOptions{PSK:[]byte(key)});if e!=nil{t.Fatal(e)};return c}
    mode,e:=snellv6.ParseMode(tc.mode);if e!=nil{t.Fatal(e)}
    c,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:mode});if e!=nil{t.Fatal(e)};return c
   }
   dialRaw:=func()net.Conn{
    c,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),2*time.Second);if e!=nil{t.Fatal(e)}
    _=c.SetDeadline(time.Now().Add(2*time.Second));t.Cleanup(func(){_ = c.Close()});return c
   }
   echo:=func(u model.UserSpec)error{
    c,e:=method(u).DialConn(dialRaw(),singM.ParseSocksaddr(tcpTarget.Addr().String()));if e!=nil{return e};defer c.Close()
    if _,e=c.Write([]byte("ping"));e!=nil{return e}
    var out [4]byte;_,e=io.ReadFull(c,out[:]);if e!=nil{return e};if string(out[:])!="ping"{t.Fatal("TCP payload corrupted")};return nil
   }
   expect:=func(wantA,wantB [2]int64){
    t.Helper();deadline:=time.Now().Add(2*time.Second)
    for{
     traffic,_,_,e:=s.GetUserTraffic(context.Background())
     if e!=nil{t.Fatal(e)}
     if traffic[1]==wantA&&traffic[2]==wantB{return}
     if time.Now().After(deadline){t.Fatalf("incorrect shared wire quota counters: %v want %v %v",traffic,wantA,wantB)}
     time.Sleep(10*time.Millisecond)
    }
   }
   if e=echo(a);e!=nil{t.Fatal("initial TCP",e)}
   expect([2]int64{4,4},[2]int64{})
   p,e:=method(a).DialPacketConn(dialRaw());if e!=nil{t.Fatal(e)}
   if n,e:=p.WriteTo([]byte("abc"),udpTarget.LocalAddr());n!=3||e!=nil{t.Fatal("initial UDP write",n,e)}
   var out [64]byte;n,_,e:=p.ReadFrom(out[:]);if e!=nil||string(out[:n])!="reply:abc"{t.Fatal("initial UDP echo",n,e)}
   expect([2]int64{7,13},[2]int64{})
   _=p.Close()
   // Exhaustion must survive both a snapshot refresh and a new connection.
   if _,_,e=s.UpdateUsers([]model.UserSpec{a,b});e!=nil{t.Fatal(e)}
   if e=echo(a);e==nil{t.Fatal("exhausted grant accepted TCP")}
   if e=echo(b);e!=nil{t.Fatal("unrelated user interrupted",e)}
   expect([2]int64{7,13},[2]int64{4,4})
   a.SnellQuotaRawLimit=28
   if _,_,e=s.UpdateUsers([]model.UserSpec{a,b});e!=nil{t.Fatal(e)}
   if e=echo(a);e!=nil{t.Fatal("monotonic topup",e)}
   expect([2]int64{11,17},[2]int64{4,4})
   if e=echo(a);e==nil{t.Fatal("topup permitted more than eight additional bytes")}
   a.SnellQuotaRawLimit=27
   if _,_,e=s.UpdateUsers([]model.UserSpec{a,b});e==nil{t.Fatal("regressed limit accepted")}
  })
 }
}
