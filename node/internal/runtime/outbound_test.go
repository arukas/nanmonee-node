package runtime

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

func TestParseOutboundRulesRejectsInvalidRules(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `[null]`, `[{"action":"reject"}]`, `[{"action":"reject","port":[0]}]`,
		`[{"action":"reject","port":[65536]}]`, `[{"action":"route","port":[25]}]`,
		`[{"action":"route","outbound":"proxy","port":[25]}]`,
		`[{"action":"reject","outbound":"warp","port":[25]}]`,
		`[{"action":"reject","port":[25],"invert":true}]`, `[{"action":"reject","domain_suffix":[".com"]}]`,
		`[{"action":"reject","ip_cidr":["192.0.2.0/33"]}]`,
		`[{"action":"reject","ip_cidr":["::1/128"],"domain_suffix":["google.com"]}]`,
		`[{"action":"reject","network":["icmp"]}]`,
		`[{"action":"reject","protocol":["ssh"]}]`,
		`[{"action":"reject","protocol":["http"]}]`,
		`[{"action":"reject","protocol":["bittorrent","tls"]}]`,
		`[{"action":"reject","domain_regex":["[invalid"]}]`,
	} {
		if _, err := parseOutboundRules(raw, true); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: got %v, want invalid argument", raw, err)
		}
	}
	if _, err := parseOutboundRules(`[{"action":"route","outbound":"warp","domain_suffix":["openai.com"]}]`, false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("warp route without warp config must fail: got %v", err)
	}
	rules, err := parseOutboundRules(`[{"outbound":"warp","domain_suffix":["OpenAI.com"],"network":["TCP","udp"]},{"action":"route","outbound":"direct","domain_keyword":["example"]},{"action":"reject","ip_cidr":["127.0.0.0/8"],"port":[80]},{"action":"reject","protocol":["BitTorrent"]}]`, true)
	if err != nil || len(rules) != 4 || rules[0].Action != "route" || rules[0].Outbound != "warp" || rules[0].DomainSuffix[0] != "openai.com" || len(rules[3].Protocol) != 1 || rules[3].Protocol[0] != "bittorrent" {
		t.Fatalf("valid extended rules failed: %+v %v", rules, err)
	}
}

func TestParseWarpConfigValidationAndIPv6Toggle(t *testing.T) {
	priv := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("1", 32)))
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("2", 32)))

	raw := fmt.Sprintf(`{"private_key":%q,"address":["172.16.0.2/32","2606:4700:110::2/128"],"peer_public_key":%q,"endpoint_address":"162.159.192.1","endpoint_port":2408,"allowed_ips":["0.0.0.0/0","::/0"],"mtu":1280,"workers":1,"persistent_keepalive":25,"reserved":[1,2,3],"ipv6_enabled":false}`, priv, pub)
	parsed, err := parseWarpConfig(raw)
	if err != nil {
		t.Fatalf("valid ipv4-only warp config failed: %v", err)
	}
	if len(parsed.addresses) != 1 || !parsed.hasIPv4 || parsed.hasIPv6 || len(parsed.allowedIPs) != 1 || len(parsed.reserved) != 3 {
		t.Fatalf("unexpected ipv4-only parsed config: %+v", parsed)
	}
	rawV6 := strings.Replace(raw, `"ipv6_enabled":false`, `"ipv6_enabled":true`, 1)
	parsedV6, err := parseWarpConfig(rawV6)
	if err != nil {
		t.Fatalf("valid dual-stack warp config failed: %v", err)
	}
	if len(parsedV6.addresses) != 2 || !parsedV6.hasIPv4 || !parsedV6.hasIPv6 || len(parsedV6.allowedIPs) != 2 {
		t.Fatalf("unexpected dual-stack parsed config: %+v", parsedV6)
	}

	for _, bad := range []string{
		`not json`,
		`{"private_key":"bad","address":["172.16.0.2/32"],"peer_public_key":"` + pub + `","endpoint_address":"162.159.192.1","endpoint_port":2408}`,
		`{"private_key":"` + priv + `","address":["2606:4700:110::2/128"],"peer_public_key":"` + pub + `","endpoint_address":"162.159.192.1","endpoint_port":2408,"ipv6_enabled":false}`,
		`{"private_key":"` + priv + `","address":["172.16.0.2/32"],"peer_public_key":"` + pub + `","endpoint_address":"162.159.192.1","endpoint_port":2408,"mtu":400}`,
		`{"private_key":"` + priv + `","address":["172.16.0.2/32"],"peer_public_key":"` + pub + `","endpoint_address":"162.159.192.1","endpoint_port":2408,"reserved":[1,2]}`,
		`{"private_key":"` + priv + `","address":["172.16.0.2/32"],"peer_public_key":"` + pub + `","endpoint_address":"162.159.192.1","endpoint_port":2408,"workers":99}`,
	} {
		if _, err := parseWarpConfig(bad); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("bad warp config %s: got %v, want invalid argument", bad, err)
		} else if strings.Contains(err.Error(), priv) {
			t.Fatalf("warp error leaked private key: %v", err)
		}
	}
}

func TestOutboundPacketRulesCheckEveryDestinationBeforeAccounting(t *testing.T) {
	for _, destination := range []string{"192.0.2.10:25", "www.google.com.:443", "127.0.0.1:80", "api.openai.com:443"} {
		t.Run(destination, func(t *testing.T) {
			tracker := newConnectionTracker()
			tracker.setAuthorized(map[string]int64{"member": 1})
			filter := withOutboundPacketRules(tracker, []outboundRule{
				{Action: "reject", Port: []uint16{25}},
				{Action: "reject", DomainSuffix: []string{"google.com"}},
				{Action: "reject", DomainKeyword: []string{"openai"}},
				{Action: "reject", IPCIDR: []string{"127.0.0.0/8"}},
				{Action: "route", Outbound: "warp", DomainSuffix: []string{"example.com"}},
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

func TestNativeWarpWireGuardRoutingNoFallbackAndRejectPrecedence(t *testing.T) {
	// Start a local UDP listener acting as a WireGuard peer endpoint so we can
	// observe real WireGuard handshake initiation packets emitted by sing-box's
	// userspace (system: false) wireguard endpoint without root or TUN devices.
	peerConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peerConn.Close()
	peerPort := peerConn.LocalAddr().(*net.UDPAddr).Port

	handshakes := make(chan []byte, 4)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := peerConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			select {
			case handshakes <- pkt:
			default:
			}
		}
	}()

	priv := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	warpJSON := fmt.Sprintf(
		`{"private_key":%q,"address":["172.16.0.2/32"],"peer_public_key":%q,"endpoint_address":"127.0.0.1","endpoint_port":%d,"allowed_ips":["0.0.0.0/0"],"mtu":1280,"workers":1,"persistent_keepalive":0,"reserved":[7,8,9],"ipv6_enabled":false}`,
		priv, pub, peerPort,
	)

	files := newTestTLSFiles(t)
	port := freeTCPPort(t)
	config := AnytlsRuntimeConfig(anytlsTestConfig(t, files, port))
	config.Warp = warpJSON
	config.OutboundRules = `[
		{"action":"reject","port":[25]},
		{"action":"route","outbound":"warp","ip_cidr":["198.51.100.0/24"]},
		{"action":"route","outbound":"warp","domain_suffix":["warp-only.test"]}
	]`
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

	// 1. Unmatched TCP and UDP traffic still goes direct cleanly.
	directTCP, _ := startEchoServer(t)
	if got, err := anytlsProxyRoundTrip(t, client, directTCP, []byte("ok")); err != nil || string(got) != "ok" {
		t.Fatalf("unmatched direct TCP round trip: %q %v", got, err)
	}
	directUDP := startUDPEchoServer(t)
	if got, err := anytlsUDPRoundTrip(t, client, directUDP, []byte("udp-ok")); err != nil || got != "udp-ok" {
		t.Fatalf("unmatched direct UDP round trip: %q %v", got, err)
	}

	// 2. Reject rule takes precedence over WARP rule.
	if _, err := anytlsProxyRoundTrip(t, client, M.ParseSocksaddr("api.warp-only.test:25"), []byte("x")); err == nil {
		t.Fatal("reject rule must precede WARP")
	}

	// 3. UDP traffic matching the WARP rule enters the WireGuard endpoint and
	// emits a WireGuard Type-1 Handshake Initiation carrying our reserved bytes [7,8,9].
	udpCtx, cancelUDP := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelUDP()
	warpTarget := M.ParseSocksaddr("198.51.100.10:443")
	pktConn, err := client.CreateProxy(udpCtx, warpTarget)
	if err == nil {
		_ = pktConn.SetDeadline(time.Now().Add(400 * time.Millisecond))
		_, _ = pktConn.Write([]byte("hello-warp"))
		buf := make([]byte, 16)
		// Because the peer is a blackhole, WARP must fail/timeout and never silently succeed via direct.
		if n, readErr := pktConn.Read(buf); readErr == nil && n > 0 {
			t.Fatalf("blackhole WARP connection unexpectedly succeeded with %d bytes", n)
		}
		_ = pktConn.Close()
	}

	select {
	case pkt := <-handshakes:
		// WireGuard Handshake Initiation is 148 bytes, type byte 1 followed by 3 reserved bytes.
		if len(pkt) != 148 || pkt[0] != 1 || pkt[1] != 7 || pkt[2] != 8 || pkt[3] != 9 {
			t.Fatalf("unexpected WireGuard packet: len=%d header=%v", len(pkt), pkt[:min(4, len(pkt))])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expected sing-box wireguard endpoint to send a WireGuard handshake initiation to the configured peer")
	}

	// 4. Direct bypass rule still enforces preceding IP CIDR reject rules.
	config.OutboundRules = `[
		{"action":"reject","ip_cidr":["127.0.0.0/8","::1/128"]},
		{"action":"route","outbound":"direct","domain":["localhost"]},
		{"action":"route","outbound":"warp","network":["tcp","udp"]}
	]`
	if _, err = runtime.ApplyPanel(context.Background(), config, users); err != nil {
		t.Fatal(err)
	}
	client, _ = newAnytlsClient(t, port, files, password)
	for _, target := range []M.Socksaddr{directTCP, M.ParseSocksaddr(fmt.Sprintf("localhost:%d", directTCP.Port))} {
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

func TestOutboundPacketRulesRejectBitTorrentUDPTrackerWithoutBlockingNormalUDP(t *testing.T) {
	tracker := newConnectionTracker()
	tracker.setAuthorized(map[string]int64{"member": 1})
	filter := withOutboundPacketRules(tracker, []outboundRule{
		{Action: "reject", Protocol: []string{"bittorrent"}},
	})
	dest := M.ParseSocksaddr("198.51.100.10:45123")
	udpTrackerConnect := []byte{
		0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80,
		0x00, 0x00, 0x00, 0x00,
		0x12, 0x34, 0x56, 0x78,
	}
	next := bufio.NewCachedPacketConn(&testPacketConn{}, buf.As(udpTrackerConnect), dest)
	packets := bufio.NewCachedPacketConn(next, buf.As([]byte("ok")), dest)
	conn := filter.RoutedPacketConnection(context.Background(), packets, adapter.InboundContext{User: "member"}, nil, nil)
	defer conn.Close()
	buffer := buf.NewPacket()
	defer buffer.Release()
	if got, err := conn.ReadPacket(buffer); got != dest || err != nil {
		t.Fatalf("normal UDP packet should pass: %s %v", got, err)
	}
	buffer.Reset()
	if _, err := conn.ReadPacket(buffer); !errors.Is(err, errOutboundPacketRejected) {
		t.Fatalf("BitTorrent UDP tracker packet should be rejected: %v", err)
	}
	usage, err := tracker.usageSnapshot()
	if err != nil || usage[1] != [2]int64{2, 0} {
		t.Fatalf("only allowed payload should be counted: %v %v", usage, err)
	}
}

func TestOutboundRulesRejectRealBitTorrentTraffic(t *testing.T) {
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
	tcpTarget, tcpReceived := startEchoServer(t)
	udpTarget := startUDPEchoServer(t)

	btTCPHandshake := make([]byte, 68)
	btTCPHandshake[0] = 19
	copy(btTCPHandshake[1:20], "BitTorrent protocol")

	btUDPTracker := []byte{
		0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80,
		0x00, 0x00, 0x00, 0x00,
		0xab, 0xcd, 0xef, 0x01,
	}
	btUTPSyn := []byte{
		0x41, 0x00, 0x12, 0x34,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x10, 0x00, 0x01,
	}

	for _, testCase := range []struct {
		name  string
		rules string
	}{
		{
			name:  "protocol_only",
			rules: `[{"action":"reject","protocol":["bittorrent"]}]`,
		},
		{
			name:  "combined_with_domain_and_port",
			rules: `[{"action":"reject","port":[25]},{"action":"reject","domain_suffix":["blocked.example"]},{"action":"reject","protocol":["bittorrent"]}]`,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			config.OutboundRules = testCase.rules
			if _, err := runtime.ApplyPanel(context.Background(), config, users); err != nil {
				t.Fatalf("apply rules: %v", err)
			}
			client, _ := newAnytlsClient(t, port, files, password)

			// 1. BitTorrent TCP handshake on a random high port must be rejected without reaching the server.
			beforeTCP := tcpReceived.Load()
			if _, err := anytlsProxyRoundTrip(t, client, tcpTarget, btTCPHandshake); err == nil {
				t.Fatal("BitTorrent TCP handshake unexpectedly succeeded")
			}
			if tcpReceived.Load() != beforeTCP {
				t.Fatalf("BitTorrent TCP handshake reached destination: bytes %d -> %d", beforeTCP, tcpReceived.Load())
			}

			// 2. Normal TCP traffic to the exact same port still succeeds.
			normalTCP := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
			if got, err := anytlsProxyRoundTrip(t, client, tcpTarget, normalTCP); err != nil || string(got) != string(normalTCP) {
				t.Fatalf("normal TCP traffic failed: %q %v", got, err)
			}

			// 3. BitTorrent UDP Tracker and uTP packets on a random high port must be rejected.
			if _, err := anytlsUDPRoundTrip(t, client, udpTarget, btUDPTracker); err == nil {
				t.Fatal("BitTorrent UDP tracker packet unexpectedly succeeded")
			}
			if _, err := anytlsUDPRoundTrip(t, client, udpTarget, btUTPSyn); err == nil {
				t.Fatal("BitTorrent uTP packet unexpectedly succeeded")
			}

			// 4. Normal UDP traffic to the exact same port still succeeds.
			if got, err := anytlsUDPRoundTrip(t, client, udpTarget, []byte("udp-ok")); err != nil || got != "udp-ok" {
				t.Fatalf("normal UDP traffic failed: %q %v", got, err)
			}
		})
	}
}
