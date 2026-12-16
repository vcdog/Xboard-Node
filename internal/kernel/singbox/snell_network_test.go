//go:build xboard_snell_preview

package singbox

import (
 "net"
 "strconv"
 "strings"
 "testing"
 "time"
 "github.com/cedar2025/xboard-node/internal/config"
 "github.com/cedar2025/xboard-node/internal/kernel"
 "github.com/cedar2025/xboard-node/internal/model"
)

func TestSnellPreviewManagedNetworkListener(t *testing.T){
 p,e:=net.Listen("tcp4","0.0.0.0:0");if e!=nil{t.Fatal(e)}
 port:=p.Addr().(*net.TCPAddr).Port;p.Close()
 n:=&model.NodeSpec{Protocol:"snell",ListenIP:"0.0.0.0",ServerPort:port,Version:6,SnellPreview:&model.SnellPreviewSpec{NodeID:71,DerivationKey:strings.Repeat("ab",32),Mode:"default"}}
 users:=[]model.UserSpec{{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444"}}
 if _,e:=snellPreviewConfig(n,users);e==nil{t.Fatal("implicit network listener accepted")}
 n.SnellPreview.NetworkMode=true
 in,e:=snellPreviewConfig(n,users);if e!=nil||in.Listen!="0.0.0.0"{t.Fatal("network bind not applied",e)}
 s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
 if e=s.Start(n,users,kernel.TLSCert{});e!=nil{t.Fatal(e)}
 defer s.Stop()
 addrs,e:=net.InterfaceAddrs();if e!=nil{t.Fatal(e)}
 for _,addr:=range addrs{
  ip,_,e:=net.ParseCIDR(addr.String());if e!=nil||ip.To4()==nil||ip.IsLoopback()||!ip.IsGlobalUnicast(){continue}
  c,e:=net.DialTimeout("tcp4",net.JoinHostPort(ip.String(),strconv.Itoa(port)),3*time.Second);if e!=nil{t.Fatal("real non-loopback listener failed",e)}
  c.Close();return
 }
 t.Fatal("no non-loopback IPv4 on runner")
}

func TestSnellRemoteShadowTLSWire(t *testing.T){
 p:=&model.SnellShadowTLSPreviewSpec{Password:strings.Repeat("cd",32),HandshakePort:443,Network:true,SNI:"tls.example.com"}
 n:=&model.NodeSpec{Protocol:"snell",ListenIP:"0.0.0.0",ServerPort:41681,Version:6,SnellPreview:&model.SnellPreviewSpec{
  NodeID:72,DerivationKey:strings.Repeat("ab",32),Mode:"default",NetworkMode:true,ShadowTLS:p}}
 users:=[]model.UserSpec{{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444"}}
 for _,version:=range []int{5,6}{
  n.Version=version
  in,err:=snellPreviewConfig(n,users)
  if err!=nil||in.ShadowTLS==nil||in.ShadowTLS.HandshakeServer!=p.SNI||in.ShadowTLS.HandshakePort!=443{t.Fatal("remote target missing",err)}
 }
 p.HandshakePort=8443
 in,err:=snellPreviewConfig(n,users)
 if err!=nil||in.ShadowTLS.HandshakeServer!=""{t.Fatal("local backend redirected",err)}
 n.Version=4
 if _,err=snellPreviewConfig(n,users);err==nil{t.Fatal("V4 accepted")}
}

func TestSnellPreviewManagedNetworkShadowTLSListener(t *testing.T){
 probe,e:=net.Listen("tcp4","0.0.0.0:0");if e!=nil{t.Fatal(e)}
 port:=probe.Addr().(*net.TCPAddr).Port;probe.Close()
 backend,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer backend.Close()
 n:=&model.NodeSpec{Protocol:"snell",ListenIP:"0.0.0.0",ServerPort:port,Version:6,SnellPreview:&model.SnellPreviewSpec{
  NodeID:72,DerivationKey:strings.Repeat("ab",32),Mode:"default",NetworkMode:true,
  ShadowTLS:&model.SnellShadowTLSPreviewSpec{Password:strings.Repeat("cd",32),HandshakePort:backend.Addr().(*net.TCPAddr).Port,Network:true,SNI:"tls.example.invalid"}}}
 users:=[]model.UserSpec{{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444"}}
 in,e:=snellPreviewConfig(n,users);if e!=nil||in.ShadowTLS==nil||!in.ShadowTLS.NetworkMode||in.Listen!="0.0.0.0"{t.Fatal("normal wrapped listener not applied",e)}
 s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
 if e=s.Start(n,users,kernel.TLSCert{});e!=nil{t.Fatal(e)}
 defer s.Stop()
 addrs,e:=net.InterfaceAddrs();if e!=nil{t.Fatal(e)}
 for _,addr:=range addrs{
  ip,_,e:=net.ParseCIDR(addr.String());if e!=nil||ip.To4()==nil||ip.IsLoopback()||!ip.IsGlobalUnicast(){continue}
  c,e:=net.DialTimeout("tcp4",net.JoinHostPort(ip.String(),strconv.Itoa(port)),3*time.Second);if e!=nil{t.Fatal("real non-loopback ShadowTLS listener failed",e)}
  c.Close();return
 }
 t.Fatal("no non-loopback IPv4 on runner")
}
