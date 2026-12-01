//go:build xboard_snell_preview

package singbox

import (
	"context"
	"io"
	"net"
	"strconv"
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

func TestSnellPreviewNodeTraffic(t *testing.T) {
	for _,tc:=range []struct{version int;mode,name string}{{5,"","v5"},{6,"default","v6-default"},{6,"unshaped","v6-unshaped"}} {
		t.Run(tc.name,func(t *testing.T){runPSKNodeTraffic(t,tc.version,tc.mode)})
	}
}
func runPSKNodeTraffic(t *testing.T,version int,mode string) {
	target,err := net.Listen("tcp4","127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer target.Close()
	go func(){
		for {
			c,e := target.Accept()
			if e != nil { return }
			go func(c net.Conn){ defer c.Close(); _,_ = io.Copy(c,c) }(c)
		}
	}()
	probe,err := net.Listen("tcp4","127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	a := model.UserSpec{ID:1,UUID:"aaaaaaaa-1111-2222-3333-444444444444"}
	b := model.UserSpec{ID:2,UUID:"bbbbbbbb-5555-6666-7777-888888888888"}
	secret := strings.Repeat("ab",32)
	v6mode,err:=snellv6.ParseMode(mode)
	if err!=nil{t.Fatal(err)}
	nc := &model.NodeSpec{Protocol:"snell",ListenIP:"127.0.0.1",ServerPort:port,Version:version,
		SnellPreview:&model.SnellPreviewSpec{NodeID:60,DerivationKey:secret,Mode:mode}}
	s := New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
	if err = s.Start(nc,[]model.UserSpec{a,b},kernel.TLSCert{}); err != nil { t.Fatal(err) }
	defer s.Stop()
	connect := func(u model.UserSpec) net.Conn {
		t.Helper()
		key,e := snellcfg.IndependentPSK(60,int64(u.ID),u.UUID,secret)
		if e != nil { t.Fatal(e) }
		var client snellproto.Method
		if version==5 {
			client,e=snellv4.NewClient(snellv4.ClientOptions{PSK:[]byte(key)})
		}else{
			client,e=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:v6mode})
		}
		if e != nil { t.Fatal(e) }
		raw,e := net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),3*time.Second)
		if e != nil { t.Fatal(e) }
		t.Cleanup(func(){ _ = raw.Close() })
		_ = raw.SetDeadline(time.Now().Add(5*time.Second))
		conn,e := client.DialConn(raw,singM.ParseSocksaddr(target.Addr().String()))
		if e != nil { t.Fatal(e) }
		return conn
	}
	echo := func(c net.Conn) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(5*time.Second))
		if _,e := c.Write([]byte("ping")); e != nil { t.Fatal(e) }
		out := make([]byte,4)
		if _,e := io.ReadFull(c,out); e != nil || string(out)!="ping" { t.Fatal("proxy echo",e) }
	}
	expect := func(wantA,wantB int64) {
		t.Helper()
		deadline := time.Now().Add(2*time.Second)
		for {
			traffic,_,_,e := s.GetUserTraffic(context.Background())
			if e != nil { t.Fatal(e) }
			if traffic[1] == [2]int64{wantA,wantA} && traffic[2] == [2]int64{wantB,wantB} { return }
			if time.Now().After(deadline) { t.Fatalf("unexpected payload counters: %v",traffic) }
			time.Sleep(10*time.Millisecond)
		}
	}
	ac,bc := connect(a),connect(b)
	echo(ac);echo(bc);expect(4,4)
	if _,e := s.RemoveUsers([]model.UserSpec{a}); e != nil { t.Fatal(e) }
	_ = ac.SetDeadline(time.Now().Add(3*time.Second))
	_,_ = ac.Write([]byte("ping"))
	if n,e := ac.Read(make([]byte,4)); e == nil || n != 0 { t.Fatal("revoked user received payload") }
	echo(bc);expect(4,8)
	if err := s.CloseUserConnections(context.Background(),b.UUID); err != nil { t.Fatal(err) }
	_ = bc.SetDeadline(time.Now().Add(3*time.Second))
	_,_ = bc.Write([]byte("ping"))
	if n,e := bc.Read(make([]byte,4)); e == nil || n != 0 { t.Fatal("disconnected user received payload") }
	echo(connect(b));expect(4,12)
	if _,_,e := s.UpdateUsers(nil); e != nil { t.Fatal(e) }
	if _,_,e := s.UpdateUsers([]model.UserSpec{a}); e != nil { t.Fatal(e) }
	echo(connect(a));expect(8,12)
}

func fmtPort(port int) string { return strconv.Itoa(port) }
