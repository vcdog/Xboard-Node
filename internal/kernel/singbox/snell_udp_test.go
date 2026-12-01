//go:build xboard_snell_preview

package singbox

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
	"io"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	snellcfg "github.com/cedar2025/xboard-node/internal/snell"
	snellproto "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	N "github.com/sagernet/sing/common/network"
)

func TestSnellPreviewUDPNodeTraffic(t *testing.T){
	for _,tc:=range []struct{version int;mode,name string}{{5,"","v5"},{6,"default","v6-default"},{6,"unshaped","v6-unshaped"}}{
		t.Run(tc.name,func(t *testing.T){
			target,err:=net.ListenPacket("udp4","127.0.0.1:0")
			if err!=nil{t.Fatal(err)}
			defer target.Close()
			go func(){
				b:=make([]byte,4096)
				for{n,addr,e:=target.ReadFrom(b);if e!=nil{return};_,_=target.WriteTo(append([]byte("reply:"),b[:n]...),addr)}
			}()
			probe,err:=net.Listen("tcp4","127.0.0.1:0")
			if err!=nil{t.Fatal(err)}
			port:=probe.Addr().(*net.TCPAddr).Port
			_ = probe.Close()
			a:=model.UserSpec{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444"}
			b:=model.UserSpec{ID:2,UUID:"bbbbbbbb-5555-6666-7777-888888888888"}
			secret:=strings.Repeat("ab",32)
			mode,err:=snellv6.ParseMode(tc.mode)
			if err!=nil{t.Fatal(err)}
			nc:=&model.NodeSpec{Protocol:"snell",ListenIP:"127.0.0.1",ServerPort:port,Version:tc.version,
				SnellPreview:&model.SnellPreviewSpec{NodeID:60,DerivationKey:secret,Mode:tc.mode,EnableUDP:true}}
			s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
			if err=s.Start(nc,[]model.UserSpec{a,b},kernel.TLSCert{});err!=nil{t.Fatal(err)}
			defer s.Stop()
			connect:=func(u model.UserSpec)N.NetPacketConn{
				t.Helper()
				key,e:=snellcfg.IndependentPSK(60,int64(u.ID),u.UUID,secret)
				if e!=nil{t.Fatal(e)}
				var client snellproto.Method
				if tc.version==5{client,e=snellv4.NewClient(snellv4.ClientOptions{PSK:[]byte(key)})}else{client,e=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:mode})}
				if e!=nil{t.Fatal(e)}
				raw,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),3*time.Second)
				if e!=nil{t.Fatal(e)}
				t.Cleanup(func(){_ = raw.Close()})
				_ = raw.SetDeadline(time.Now().Add(5*time.Second))
				c,e:=client.DialPacketConn(raw)
				if e!=nil{t.Fatal(e)}
				return c
			}
			echo:=func(c N.NetPacketConn,payload string){
				t.Helper()
				_ = c.SetDeadline(time.Now().Add(5*time.Second))
				n,e:=c.WriteTo([]byte(payload),target.LocalAddr())
				if e!=nil||n!=len(payload){t.Fatalf("UDP write: %d %v",n,e)}
				out:=make([]byte,128)
				n,_,e=c.ReadFrom(out)
				if e!=nil||!bytes.Equal(out[:n],[]byte("reply:"+payload)){t.Fatalf("UDP reply: %q %v",out[:n],e)}
			}
			expect:=func(upA,downA,upB,downB int64){
				t.Helper()
				deadline:=time.Now().Add(2*time.Second)
				for{
					traffic,_,_,e:=s.GetUserTraffic(context.Background())
					if e!=nil{t.Fatal(e)}
					if traffic[1]==[2]int64{upA,downA}&&traffic[2]==[2]int64{upB,downB}{return}
					if time.Now().After(deadline){t.Fatalf("incorrect UDP payload counters: %v",traffic)}
					time.Sleep(10*time.Millisecond)
				}
			}
			ac,bc:=connect(a),connect(b)
			echo(ac,"abc");echo(bc,"12345")
			expect(3,9,5,11)
			if _,err=s.RemoveUsers([]model.UserSpec{a});err!=nil{t.Fatal(err)}
			_ = ac.SetDeadline(time.Now().Add(3*time.Second))
			_,e:=ac.WriteTo([]byte("blocked"),target.LocalAddr())
			if e==nil{var data [128]byte;n,_,readErr:=ac.ReadFrom(data[:]);if n!=0{t.Fatal("revoked UDP forwarded data")};e=readErr}
			if !errors.Is(e,io.EOF)&&!errors.Is(e,net.ErrClosed)&&!errors.Is(e,io.ErrUnexpectedEOF)&&!errors.Is(e,syscall.ECONNRESET)&&!errors.Is(e,syscall.EPIPE){t.Fatalf("UDP revocation not explicit: %v",e)}
			echo(bc,"go");expect(3,9,7,19)
		})
	}
}
