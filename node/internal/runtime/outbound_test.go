package runtime

import (
	stdbufio "bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

func TestParseOutboundRulesRejectsInvalidRules(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `[null]`, `[{"action":"reject"}]`, `[{"action":"reject","port":[0]}]`,
		`[{"action":"reject","port":[65536]}]`, `[{"action":"route","port":[25]}]`,
		`[{"action":"reject","port":[25],"invert":true}]`, `[{"action":"reject","domain_suffix":[".com"]}]`,
		`[{"action":"reject","ip_cidr":["192.0.2.0/33"]}]`, `[{"action":"reject","ip_cidr":["::1/128"],"port":[25]}]`,
	} {
		if _, err := parseOutboundRules(raw); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: got %v, want invalid argument", raw, err)
		}
	}
}

func TestOutboundPacketRulesCheckEveryDestinationBeforeAccounting(t *testing.T) {
	for _, destination := range []string{"192.0.2.10:25", "www.google.com.:443", "127.0.0.1:80"} {
		t.Run(destination, func(t *testing.T) {
			tracker := newConnectionTracker()
			tracker.setAuthorized(map[string]int64{"member": 1})
			filter := withOutboundPacketRules(tracker, []outboundRule{
				{Port: []uint16{25}},
				{DomainSuffix: []string{"google.com"}},
				{IPCIDR: []string{"127.0.0.0/8"}},
			})
			allowed := M.ParseSocksaddr("www.example.com:443")
			next := bufio.NewCachedPacketConn(&testPacketConn{}, buf.As([]byte("deny")), M.ParseSocksaddr(destination))
			packets := bufio.NewCachedPacketConn(next, buf.As([]byte("ok")), allowed)
			conn := filter.RoutedPacketConnection(context.Background(), packets, adapter.InboundContext{User: "member"}, nil, nil)
			defer conn.Close()
			buffer := buf.NewPacket()
			defer buffer.Release()
			if got, err := conn.ReadPacket(buffer); got != allowed || err != nil {
				t.Fatalf("allowed packet: %s %v", got, err)
			}
			buffer.Reset()
			if _, err := conn.ReadPacket(buffer); !errors.Is(err, errOutboundPacketRejected) {
				t.Fatalf("blocked packet: %v", err)
			}
			usage, err := tracker.usageSnapshot()
			if err != nil || usage[1] != [2]int64{2, 0} {
				t.Fatalf("only allowed payload should be counted: %v %v", usage, err)
			}
		})
	}
}

func TestGoogleWarpSOCKSRoutingAndRejectPrecedence(t *testing.T) {
	service, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	destinations := make(chan M.Socksaddr, 1)
	go func() {
		conn, err := service.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		reader := stdbufio.NewReader(conn)
		if _, err = socks5.ReadAuthRequest(reader); err != nil {
			return
		}
		if err = socks5.WriteAuthResponse(conn, socks5.AuthResponse{}); err != nil {
			return
		}
		request, err := socks5.ReadRequest(reader)
		if err != nil || socks5.WriteResponse(conn, socks5.Response{}) != nil {
			return
		}
		destinations <- request.Destination
		if data, err := reader.ReadByte(); err == nil {
			_, _ = conn.Write([]byte{data})
		}
	}()
	files := newTestTLSFiles(t)
	port := freeTCPPort(t)
	config := AnytlsRuntimeConfig(anytlsTestConfig(t, files, port))
	config.WarpPort = uint16(service.Addr().(*net.TCPAddr).Port)
	config.OutboundRules = `[{"action":"reject","port":[25]}]`
	runtime, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	const password = "11111111-1111-4111-8111-111111111111"
	users := []User{{MemberID: 1, UUID: password}}
	if _, err = runtime.ApplyPanel(context.Background(), config, users); err != nil {
		t.Fatal(err)
	}
	client, _ := newAnytlsClient(t, port, files, password)
	google := M.ParseSocksaddr("www.google.co.jp:443")
	if got, err := anytlsProxyRoundTrip(t, client, google, []byte("x")); err != nil || string(got) != "x" {
		t.Fatalf("Google SOCKS round trip: %q %v", got, err)
	}
	if got := <-destinations; got != google {
		t.Fatalf("SOCKS received %v, want %v", got, google)
	}
	direct, _ := startEchoServer(t)
	if got, err := anytlsProxyRoundTrip(t, client, direct, []byte("x")); err != nil || string(got) != "x" {
		t.Fatalf("unmatched direct round trip: %q %v", got, err)
	}
	if _, err := anytlsProxyRoundTrip(t, client, M.ParseSocksaddr("www.google.co.jp:25"), []byte("x")); err == nil {
		t.Fatal("reject rule must precede WARP")
	}
	config.OutboundRules = `[{"action":"reject","ip_cidr":["127.0.0.0/8","::1/128"]}]`
	if _, err = runtime.ApplyPanel(context.Background(), config, users); err != nil {
		t.Fatal(err)
	}
	client, _ = newAnytlsClient(t, port, files, password)
	for _, target := range []M.Socksaddr{direct, M.ParseSocksaddr(fmt.Sprintf("localhost:%d", direct.Port))} {
		if _, err := anytlsProxyRoundTrip(t, client, target, []byte("x")); err == nil {
			t.Fatalf("private address reached through %v", target)
		}
	}
}

func TestOutboundRulesReloadAndRejectRealProxyTraffic(t *testing.T) {
	files := newTestTLSFiles(t)
	port := freeTCPPort(t)
	config := AnytlsRuntimeConfig(anytlsTestConfig(t, files, port))
	runtime, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	const password = "11111111-1111-4111-8111-111111111111"
	users := []User{{MemberID: 1, UUID: password}}
	apply := func(rules string) Status {
		t.Helper()
		config.OutboundRules = rules
		status, err := runtime.ApplyPanel(context.Background(), config, users)
		if err != nil || !status.Configured {
			t.Fatalf("apply egress: %+v %v", status, err)
		}
		return status
	}
	tcpTarget, received := startEchoServer(t)
	udpTarget := startUDPEchoServer(t)
	domainTarget, domainReceived := startEchoServer(t)
	payload := []byte("GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n")

	initial := apply("")
	client, _ := newAnytlsClient(t, port, files, password)
	active, err := client.CreateProxy(context.Background(), tcpTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	_ = active.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := active.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(active, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if got, err := anytlsUDPRoundTrip(t, client, udpTarget, []byte("udp")); err != nil || got != "udp" {
		t.Fatalf("UDP before rules: %q %v", got, err)
	}
	if got, err := anytlsProxyRoundTrip(t, client, domainTarget, payload); err != nil || string(got) != string(payload) {
		t.Fatalf("HTTP before rules: %q %v", got, err)
	}
	bytesBefore := received.Load()
	domainBytesBefore := domainReceived.Load()
	rules := fmt.Sprintf(`[{"action":"reject","port":[%d,%d]},{"action":"reject","domain_suffix":["google.com"]}]`, tcpTarget.Port, udpTarget.Port)
	filtered := apply(rules)
	if filtered.StateRevision == initial.StateRevision || apply(rules).StateRevision != filtered.StateRevision {
		t.Fatal("the rule change must reload once")
	}
	_ = active.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := active.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the old stream stayed open after applying a reject rule: %v", err)
	}
	config.OutboundRules = `[{"action":"reject"}]`
	if _, err := runtime.ApplyPanel(context.Background(), config, users); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("invalid update: %v", err)
	}

	client, _ = newAnytlsClient(t, port, files, password)
	if _, err := anytlsProxyRoundTrip(t, client, tcpTarget, []byte("blocked")); err == nil || received.Load() != bytesBefore {
		t.Fatal("blocked TCP port reached the destination")
	}
	if _, err := anytlsUDPRoundTrip(t, client, udpTarget, []byte("blocked")); err == nil {
		t.Fatal("blocked UDP port reached the destination")
	}
	for _, host := range []string{"www.google.com", "www.google.com."} {
		request := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
		if _, err := anytlsProxyRoundTrip(t, client, domainTarget, request); err == nil || domainReceived.Load() != domainBytesBefore {
			t.Fatalf("blocked HTTP hostname %q reached the destination", host)
		}
	}
	allowed := []byte("GET / HTTP/1.1\r\nHost: notgoogle.com\r\n\r\n")
	if got, err := anytlsProxyRoundTrip(t, client, domainTarget, allowed); err != nil || string(got) != string(allowed) {
		t.Fatalf("unmatched destination no longer works: %q %v", got, err)
	}
	apply("")
	client, _ = newAnytlsClient(t, port, files, password)
	if got, err := anytlsProxyRoundTrip(t, client, domainTarget, payload); err != nil || string(got) != string(payload) {
		t.Fatalf("clearing rules did not restore forwarding: %q %v", got, err)
	}
}
