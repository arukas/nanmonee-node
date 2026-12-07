package runtime

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestRemoteBinaryRuleSet(t *testing.T) {
	rules, err := parseOutboundRules(`[{"action":"reject","rule_set":["telegram"],"port":[443]}]`, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseRemoteRuleSets("", rules); err == nil {
		t.Fatal("accepted a missing definition")
	}
	if _, err := parseRemoteRuleSets(`[{"type":"remote","tag":"other","format":"binary","url":"https://example.com/rules.srs"}]`, rules); err == nil {
		t.Fatal("accepted an unrelated definition")
	}

	var binary bytes.Buffer
	plain := option.PlainRuleSet{Rules: []option.HeadlessRule{
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: []string{"telegram.org"}}},
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{IPCIDR: []string{"192.0.2.0/24"}}},
	}}
	if err := srs.Write(&binary, plain, C.RuleSetVersionCurrent); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(binary.Bytes())
	}))
	defer server.Close()

	raw := fmt.Sprintf(`[{"type":"remote","tag":"telegram","format":"binary","url":%q}]`, server.URL+"/telegram.srs")
	sets, err := parseRemoteRuleSets(raw, rules)
	if err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	sets[0].RemoteOptions.HTTPClient = &option.HTTPClientOptions{
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Certificate: []string{string(certificate)}},
		},
	}
	route := outboundRoute(rules, false)
	route.RuleSet = sets
	tracker := withOutboundPacketRules(nil, rules).(*outboundPacketTracker)
	instance, err := startBox(t.Context(), option.Options{
		Route:     route,
		Outbounds: []option.Outbound{{Type: "direct", Tag: "direct", Options: &option.DirectOutboundOptions{}}},
	}, tracker)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()

	if len(tracker.ruleSetRejects) == 0 {
		t.Fatal("the downloaded set was omitted from the UDP packet checks")
	}
	for _, destination := range []string{"api.telegram.org:443", "192.0.2.42:443", "example.org:443", "api.telegram.org:80"} {
		want := destination == "api.telegram.org:443" || destination == "192.0.2.42:443"
		address := M.ParseSocksaddr(destination)
		metadata := adapter.InboundContext{Network: "tcp", Destination: address}
		if got := tracker.ruleSetRejects[0].Match(&metadata); got != want {
			t.Errorf("TCP %s: match=%t want %t", destination, got, want)
		}
		connection := &outboundPacketConn{PacketConn: &ruleSetTestPacketConn{destination: address}, ruleSetRejects: tracker.ruleSetRejects}
		packet := buf.New()
		_, err := connection.ReadPacket(packet)
		packet.Release()
		if got := err == errOutboundPacketRejected; got != want {
			t.Errorf("UDP %s: got %v, want rejected=%t", destination, err, want)
		}
	}
}

type ruleSetTestPacketConn struct {
	N.PacketConn
	destination M.Socksaddr
}

func (c *ruleSetTestPacketConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return c.destination, nil
}

func TestRemoteBinaryRuleSetRejects304WithoutCacheAndOversizedResponse(t *testing.T) {
	rules, err := parseOutboundRules(`[{"action":"reject","rule_set":["guard"],"port":[443]}]`, false)
	if err != nil {
		t.Fatal(err)
	}

	startWithHandler := func(t *testing.T, handler http.HandlerFunc) error {
		t.Helper()
		server := httptest.NewTLSServer(handler)
		defer server.Close()
		raw := fmt.Sprintf(`[{"type":"remote","tag":"guard","format":"binary","url":%q}]`, server.URL+"/guard.srs")
		sets, err := parseRemoteRuleSets(raw, rules)
		if err != nil {
			t.Fatal(err)
		}
		certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
		sets[0].RemoteOptions.HTTPClient = &option.HTTPClientOptions{
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{Enabled: true, Certificate: []string{string(certificate)}},
			},
		}
		route := outboundRoute(rules, false)
		route.RuleSet = sets
		tracker := withOutboundPacketRules(nil, rules)
		instance, err := startBox(t.Context(), option.Options{
			Route:     route,
			Outbounds: []option.Outbound{{Type: "direct", Tag: "direct", Options: &option.DirectOutboundOptions{}}},
		}, tracker)
		if instance != nil {
			_ = instance.Close()
		}
		return err
	}

	t.Run("rejects 304 without cached response", func(t *testing.T) {
		err := startWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotModified)
		})
		if err == nil || !strings.Contains(err.Error(), "304 without a cached response") {
			t.Fatalf("expected 304 guard error, got: %v", err)
		}
	})

	t.Run("rejects oversized rule-set", func(t *testing.T) {
		oversized := bytes.Repeat([]byte{'a'}, (16<<20)+1)
		err := startWithHandler(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(oversized)
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum download size") {
			t.Fatalf("expected max download size guard error, got: %v", err)
		}
	})
}
