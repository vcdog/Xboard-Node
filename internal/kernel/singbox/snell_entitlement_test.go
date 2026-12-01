//go:build xboard_snell_preview

package singbox

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	reporttracker "github.com/cedar2025/xboard-node/internal/tracker"
	snellcfg "github.com/cedar2025/xboard-node/internal/snell"
	"github.com/sagernet/sing-snell/snellv6"
	singM "github.com/sagernet/sing/common/metadata"
)

func TestSnellPreviewEntitlementRevocation(t *testing.T){
	target,err:=net.Listen("tcp4","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	defer target.Close()
	go func(){
		for{c,e:=target.Accept();if e!=nil{return};go func(){defer c.Close();_,_=io.Copy(c,c)}()}
	}()
	probe,err:=net.Listen("tcp4","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	port:=probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	secret:=strings.Repeat("ab",32)
	now:=time.Unix(1800000000,0)
	uuids:=[]string{"aaaaaaaa-1111-2222-3333-444444444444","bbbbbbbb-5555-6666-7777-888888888888","cccccccc-1111-2222-3333-444444444444","dddddddd-1111-2222-3333-444444444444"}
	rows:=make([]snellcfg.Entitlement,0,4)
	users:=make([]model.UserSpec,0,4)
	for i,uuid:=range uuids{
		rows=append(rows,snellcfg.Entitlement{User:snellcfg.User{ID:int64(i+1),UUID:uuid},ExpiresAt:now.Add(time.Hour),QuotaBytes:1000,SpeedLimit:300,DeviceLimit:3})
		users=append(users,model.UserSpec{ID:i+1,UUID:uuid,SpeedLimit:300,DeviceLimit:3})
	}
	nc:=&model.NodeSpec{Protocol:"snell",ListenIP:"127.0.0.1",ServerPort:port,Version:6,SnellPreview:&model.SnellPreviewSpec{NodeID:60,DerivationKey:secret,Mode:"default"}}
	s:=New(config.KernelConfig{Type:"singbox",ConfigDir:t.TempDir(),LogLevel:"error"})
	if err=s.Start(nc,users,kernel.TLSCert{});err!=nil{t.Fatal(err)}
	defer s.Stop()
	dial:=func(i int)(net.Conn,error){
		t.Helper()
		key,e:=snellcfg.IndependentPSK(60,int64(i+1),uuids[i],secret)
		if e!=nil{t.Fatal(e)}
		client,e:=snellv6.NewClient(snellv6.ClientOptions{PSK:[]byte(key),Mode:snellv6.ModeDefault})
		if e!=nil{t.Fatal(e)}
		raw,e:=net.DialTimeout("tcp4",net.JoinHostPort("127.0.0.1",fmtPort(port)),3*time.Second)
		if e!=nil{t.Fatal(e)}
		t.Cleanup(func(){_ = raw.Close()})
		_ = raw.SetDeadline(time.Now().Add(3*time.Second))
		return client.DialConn(raw,singM.ParseSocksaddr(target.Addr().String()))
	}
	open:=func(i int)net.Conn{
		t.Helper()
		c,e:=dial(i);if e!=nil{t.Fatal(e)};return c
	}
	echo:=func(c net.Conn){
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(3*time.Second))
		if _,e:=c.Write([]byte("ping"));e!=nil{t.Fatal(e)}
		var b [4]byte
		if _,e:=io.ReadFull(c,b[:]);e!=nil||string(b[:])!="ping"{t.Fatal("echo failed",e)}
	}
	reject:=func(c net.Conn,e error){
		t.Helper()
		if e==nil{
			_ = c.SetDeadline(time.Now().Add(3*time.Second))
			_,e=c.Write([]byte("ping"))
			if e==nil{var b [1]byte;n,readErr:=c.Read(b[:]);if n!=0{t.Fatal("revoked entitlement forwarded data")};e=readErr}
		}
		if !errors.Is(e,io.EOF)&&!errors.Is(e,io.ErrUnexpectedEOF)&&!errors.Is(e,net.ErrClosed)&&!errors.Is(e,syscall.ECONNRESET)&&!errors.Is(e,syscall.EPIPE){t.Fatalf("not explicitly revoked: %v",e)}
	}
	conns:=make([]net.Conn,4)
	for i:=range conns{conns[i]=open(i);echo(conns[i])}
	reporter:=reporttracker.New()
	initial,alive,active,e:=s.GetUserTraffic(context.Background())
	if e!=nil{t.Fatal(e)}
	reporter.Process(initial,alive,active)
	first:=reporter.FlushTraffic()
	for i:=1;i<=4;i++{if first[i]!=[2]int64{4,4}{t.Fatal("initial report mismatch")}}
	// Simulate a definite pre-commit report failure (not ambiguous HTTP ACK).
	reporter.RestoreTraffic(first)
	rows[0].ExpiresAt=now.Add(-time.Second)
	rows[1].UploadBytes=600;rows[1].DownloadBytes=400
	rows[2].Banned=true
	// Simulate one real policy refresh. The still-valid user stays connected.
	if err=s.ApplySnellPreviewEntitlements(now,rows);err!=nil{t.Fatal(err)}
	for i:=0;i<3;i++{reject(conns[i],nil);reject(dial(i))}
	echo(conns[3])
	// Renewal of one user must not authorize the exhausted or banned users.
	rows[0].ExpiresAt=now.Add(time.Hour)
	if err=s.ApplySnellPreviewEntitlements(now,rows);err!=nil{t.Fatal(err)}
	echo(open(0));reject(dial(1));reject(dial(2))
	echo(conns[3])
	traffic,alive,active,err:=s.GetUserTraffic(context.Background())
	if err!=nil{t.Fatal(err)}
	if traffic[1]!=[2]int64{8,8}||traffic[2]!=[2]int64{4,4}||traffic[3]!=[2]int64{4,4}||traffic[4]!=[2]int64{12,12}{t.Fatalf("incorrect post-revoke totals: %v",traffic)}
	reporter.Process(traffic,alive,active)
	pending:=reporter.FlushTraffic()
	for i:=1;i<=4;i++{if pending[i]!=traffic[i]{t.Fatalf("retry plus new delta mismatch: %v",pending)}}
	reporter.Process(traffic,alive,active)
	if len(reporter.FlushTraffic())!=0{t.Fatal("same cumulative sample billed twice")}

}
