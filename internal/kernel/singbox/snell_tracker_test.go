package singbox

import (
	"context"
	"errors"
	"net"
	"testing"

	"golang.org/x/time/rate"
)

func TestSnellPreviewTrackerFailsClosed(t *testing.T) {
	tr := NewConnTracker(0)
	tr.SetUserMap(map[string]int{"uuid-1":1})
	for _, name := range []string{"","unknown"} {
		raw := &testConn{reads:[][]byte{[]byte("secret")}}
		m := testInboundContext(name,"192.0.2.1")
		m.InboundType = "snell"
		w := tr.RoutedConnection(context.Background(),raw,m,nil,nil)
		if !raw.closed { t.Fatal("unknown user not closed") }
		if n,err := w.Read(make([]byte,16)); n != 0 || !errors.Is(err,net.ErrClosed) { t.Fatal("unknown user could read") }
	}
}

func TestSnellPreviewTrackerCountsAndLimits(t *testing.T) {
	tr := NewConnTracker(0)
	tr.SetUserMap(map[string]int{"uuid-1":1,"uuid-2":2})
	tr.SetDeviceLimitFunc(func(string)(int,bool){return 1,true})
	tr.SetSpeedLimitFunc(func(string)*rate.Limiter{return rate.NewLimiter(rate.Limit(1000000),2)})
	m := testInboundContext("uuid-1","192.0.2.2")
	m.InboundType = "snell"
	raw := &testConn{reads:[][]byte{[]byte("ab")}}
	w := tr.RoutedConnection(context.Background(),raw,m,nil,nil)
	defer w.Close()
	if n,err := w.Read(make([]byte,2)); err != nil || n != 2 { t.Fatal("upload mismatch") }
	if n,err := w.Write([]byte("12345")); err != nil || n != 5 { t.Fatal("burst split lost payload",n,err) }
	other := &testConn{}
	m2 := testInboundContext("uuid-1","192.0.2.1")
	m2.InboundType = "snell"
	_ = tr.RoutedConnection(context.Background(),other,m2,nil,nil)
	if !other.closed { t.Fatal("second source IP exceeded limit") }
	traffic,alive,_ := tr.GetUserTraffic()
	if traffic[1] != [2]int64{2,5} || len(alive[1]) != 1 || traffic[2] != [2]int64{} {
		t.Fatal("incorrect accounting",traffic,alive)
	}
	ctx,cancel := context.WithCancel(context.Background())
	cancel()
	blocked := tr.RoutedConnection(ctx,&testConn{},m,nil,nil)
	defer blocked.Close()
	if _,err := blocked.Write([]byte("x")); !errors.Is(err,context.Canceled) { t.Fatal("canceled write not rejected") }
}
