//go:build xboard_snell_preview

package singbox

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	snellcfg "github.com/cedar2025/xboard-node/internal/snell"
	snellproto "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
)

func TestSnellV4HTTPObfsSTUNBindingProbe(t *testing.T) {
	t.Run("managed_network_binding", func(t *testing.T) {
		if os.Getenv("XSE_STUN_FIXTURE_ADDR") == "" {
			t.Skip("requires isolated RFC 5737 fixture address")
		}
		probeSnellSTUN(t, true)
	})
	t.Run("managed_network_rejects_loopback", func(t *testing.T) { probeSnellSTUN(t, true) })
}
func probeSnellSTUN(t *testing.T, managed bool) {
	const cookie = 0x2112a442
	target := net.IPv4(127, 0, 0, 1)
	isPublicCase := t.Name() == "TestSnellV4HTTPObfsSTUNBindingProbe/managed_network_binding"
	if isPublicCase {
		addr, err := netip.ParseAddr(os.Getenv("XSE_STUN_FIXTURE_ADDR"))
		if err != nil || !netip.MustParsePrefix("198.51.100.0/24").Contains(addr) {
			t.Fatal("fixture must be in RFC 5737 TEST-NET-2")
		}
		target = net.IP(addr.AsSlice())
	}
	stun, err := net.ListenUDP("udp4", &net.UDPAddr{IP: target})
	if err != nil {
		t.Fatal(err)
	}
	defer stun.Close()
	go func() {
		var query [64]byte
		n, peer, err := stun.ReadFromUDP(query[:])
		if err != nil || n != 20 || binary.BigEndian.Uint16(query[:]) != 1 || binary.BigEndian.Uint32(query[4:]) != cookie {
			return
		}
		var reply [32]byte
		copy(reply[:20], query[:20])
		binary.BigEndian.PutUint16(reply[:2], 0x0101)
		binary.BigEndian.PutUint16(reply[2:4], 12)
		binary.BigEndian.PutUint16(reply[20:22], 0x0020)
		binary.BigEndian.PutUint16(reply[22:24], 8)
		reply[25] = 1
		binary.BigEndian.PutUint16(reply[26:28], uint16(peer.Port)^uint16(cookie>>16))
		binary.BigEndian.PutUint32(reply[28:], binary.BigEndian.Uint32(peer.IP.To4())^cookie)
		_, _ = stun.WriteToUDP(reply[:], peer)
	}()
	sock, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := sock.Addr().(*net.TCPAddr).Port
	sock.Close()
	user := model.UserSpec{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}
	key := strings.Repeat("ab", 32)
	listenIP := "127.0.0.1"
	if managed {
		listenIP = "0.0.0.0"
	}
	spec := &model.NodeSpec{Protocol: "snell", ListenIP: listenIP, ServerPort: port, Version: 4,
		SnellPreview: &model.SnellPreviewSpec{NodeID: 62, DerivationKey: key, Obfs: "http", EnableUDP: true, NetworkMode: managed}}
	box := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error"})
	if err := box.Start(spec, []model.UserSpec{user}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer box.Stop()
	psk, err := snellcfg.IndependentPSK(62, int64(user.ID), user.UUID, key)
	if err != nil {
		t.Fatal(err)
	}
	client, err := snellv4.NewClient(snellv4.ClientOptions{PSK: []byte(psk), ObfsMode: snellproto.ObfsModeHTTP})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", fmtPort(port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err = raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	relay, err := client.DialPacketConn(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var query [20]byte
	binary.BigEndian.PutUint16(query[:2], 1)
	binary.BigEndian.PutUint32(query[4:8], cookie)
	copy(query[8:], []byte("local-probe1"))
	if n, err := relay.WriteTo(query[:], stun.LocalAddr()); err != nil || n != len(query) {
		t.Fatalf("STUN request: %d %v", n, err)
	}
	var reply [128]byte
	n, peer, err := relay.ReadFrom(reply[:])
	if managed && !isPublicCase {
		if n != 0 || err == nil {
			t.Fatal("managed route forwarded a local destination")
		}
		return
	}
	if err != nil || n != 32 {
		t.Fatalf("STUN response: %d %v", n, err)
	}
	if peer.String() != stun.LocalAddr().String() || binary.BigEndian.Uint16(reply[:2]) != 0x0101 ||
		!bytes.Equal(reply[4:20], query[4:20]) || binary.BigEndian.Uint16(reply[20:22]) != 0x0020 ||
		binary.BigEndian.Uint16(reply[26:28])^uint16(cookie>>16) == 0 {
		t.Fatal("STUN binding response did not match request")
	}
}
