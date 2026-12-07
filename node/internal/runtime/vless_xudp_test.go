package runtime

import (
	"context"
	"net/netip"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
)

type headroomPacketConn struct {
	N.PacketConn
	front int
	rear  int
}

func (c *headroomPacketConn) FrontHeadroom() int { return c.front }
func (c *headroomPacketConn) RearHeadroom() int  { return c.rear }

func TestOutboundPacketConnPreservesHeadroom(t *testing.T) {
	tracker := newConnectionTracker()
	tracker.setAuthorized(map[string]int64{"m1.g1": 1})
	filter := withOutboundPacketRules(tracker, []outboundRule{
		{Action: "reject", Port: []uint16{25}},
	})
	inner := &headroomPacketConn{PacketConn: &testPacketConn{}, front: 64, rear: 16}
	routed := filter.RoutedPacketConnection(context.Background(), inner, adapter.InboundContext{User: "m1.g1"}, nil, nil)
	defer routed.Close()

	if got := N.CalculateFrontHeadroom(routed); got != 64 {
		t.Fatalf("CalculateFrontHeadroom(routed) = %d, want 64", got)
	}
	if got := N.CalculateRearHeadroom(routed); got != 16 {
		t.Fatalf("CalculateRearHeadroom(routed) = %d, want 16", got)
	}
}

func TestVLESSXUDPResponseHeadroomWithTrackerAndOutboundRules(t *testing.T) {
	port := freeTCPPort(t)
	udpTarget := startUDPEchoServer(t)

	rules, err := parseOutboundRules(`[{"action":"reject","port":[25]}]`, false)
	if err != nil {
		t.Fatal(err)
	}
	tracker := newConnectionTracker()
	tracker.setAuthorized(map[string]int64{"m1.g1": 1})
	outboundTracker := withOutboundPacketRules(tracker, rules)

	listen := netip.MustParseAddr("127.0.0.1")
	serverOpts := option.Options{
		Log: &option.LogOptions{Level: "error"},
		Inbounds: []option.Inbound{{
			Type: "vless",
			Tag:  "vless",
			Options: &option.VLESSInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(listen)),
					ListenPort: uint16(port),
				},
				Users: []option.VLESSUser{{
					Name: "m1.g1",
					UUID: testUUIDA,
				}},
			},
		}},
		Outbounds: []option.Outbound{{
			Type:    "direct",
			Tag:     "direct",
			Options: &option.DirectOutboundOptions{},
		}},
		Route: outboundRoute(rules, false),
	}

	serverBox, err := startBox(context.Background(), serverOpts, outboundTracker)
	if err != nil {
		t.Fatal(err)
	}
	defer serverBox.Close()

	clientCtx := include.Context(context.Background())
	clientBox, err := box.New(box.Options{
		Context: clientCtx,
		Options: option.Options{
			Log: &option.LogOptions{Level: "error"},
			Outbounds: []option.Outbound{{
				Type: "vless",
				Tag:  "proxy",
				Options: &option.VLESSOutboundOptions{
					ServerOptions: option.ServerOptions{
						Server:     "127.0.0.1",
						ServerPort: uint16(port),
					},
					UUID:           testUUIDA,
					PacketEncoding: common.Ptr("xudp"),
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clientBox.Start(); err != nil {
		t.Fatal(err)
	}
	defer clientBox.Close()

	outbound, loaded := clientBox.Outbound().Outbound("proxy")
	if !loaded {
		t.Fatal("proxy outbound not found")
	}

	packetConn, err := outbound.ListenPacket(context.Background(), udpTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	_ = packetConn.SetDeadline(time.Now().Add(5 * time.Second))

	payloads := [][]byte{
		[]byte("xudp-small"),
		[]byte("xudp-response-headroom-verification-payload-0123456789"),
	}
	var wantBytes int64
	for _, payload := range payloads {
		wantBytes += int64(len(payload))
		if _, err := packetConn.WriteTo(payload, udpTarget.UDPAddr()); err != nil {
			t.Fatalf("WriteTo failed: %v", err)
		}
		reply := make([]byte, 2048)
		n, addr, err := packetConn.ReadFrom(reply)
		if err != nil {
			t.Fatalf("ReadFrom failed: %v", err)
		}
		if string(reply[:n]) != string(payload) {
			t.Fatalf("echo mismatch: got %q want %q (from %v)", reply[:n], payload, addr)
		}
	}
	_ = packetConn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for {
		usage, err := tracker.usageSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if usage[1] == [2]int64{wantBytes, wantBytes} {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected usage: got %v want [%d %d]", usage[1], wantBytes, wantBytes)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
