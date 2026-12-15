package snell

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWatchAfterHTTP2Warmup(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.WriteHeader(204)
			return
		}
		if r.ProtoMajor != 1 {
			t.Error("upgrade needs HTTP/1.1")
			return
		}
		up := websocket.Upgrader{}
		conn, e := up.Upgrade(w, r, nil)
		if e != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteJSON(map[string]any{"event": "ready", "scope_id": 1, "node_id": 11})
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c, e := NewControlClientWithRoots(srv.URL, strings.Repeat("a", 64), 1, 11, pool)
	if e != nil {
		t.Fatal(e)
	}
	defer c.http.CloseIdleConnections()
	res, e := c.http.Get(srv.URL)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Fatal("expected HTTP/2 warmup")
	}
	c = c.IsolatedBillingPreview().WatchPreview().WithRuntimeWatch()
	for _, runtime := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ready := c.watchOnceMode(ctx, make(chan struct{}, 1), runtime)
		cancel()
		if !ready {
			t.Errorf("watch failed after HTTP/2 warmup (runtime=%v)", runtime)
		}
	}
	c.http.CloseIdleConnections()
	res, e = c.http.Get(srv.URL)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Fatal("watch changed HTTPS transport")
	}
}
