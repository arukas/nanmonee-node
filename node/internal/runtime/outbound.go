package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/domain"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type outboundRule struct {
	Action       string   `json:"action"`
	Port         []uint16 `json:"port"`
	Domain       []string `json:"domain"`
	DomainSuffix []string `json:"domain_suffix"`
}

var outboundHostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func parseOutboundRules(raw string) ([]outboundRule, error) {
	if raw == "" {
		return nil, nil
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var rules []outboundRule
	if err := decoder.Decode(&rules); err != nil || rules == nil || len(rules) > 128 || decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("%w: outbound rules must be an array of at most 128 rules", ErrInvalidArgument)
	}
	for i, rule := range rules {
		if rule.Action != C.RuleActionTypeReject || len(rule.Port)+len(rule.Domain)+len(rule.DomainSuffix) == 0 ||
			len(rule.Port) > 64 || len(rule.Domain) > 64 || len(rule.DomainSuffix) > 64 {
			return nil, fmt.Errorf("%w: outbound rule %d needs reject and destination matches", ErrInvalidArgument, i+1)
		}
		for _, port := range rule.Port {
			if port == 0 {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid port", ErrInvalidArgument, i+1)
			}
		}
		for _, domains := range [][]string{rule.Domain, rule.DomainSuffix} {
			for _, domain := range domains {
				if len(domain) > 253 || strings.Trim(domain, "0123456789.") == "" || !outboundHostname.MatchString(domain) {
					return nil, fmt.Errorf("%w: outbound rule %d has an invalid domain", ErrInvalidArgument, i+1)
				}
			}
		}
	}
	return rules, nil
}

func outboundRoute(rules []outboundRule) *option.RouteOptions {
	route := &option.RouteOptions{Final: "direct"}
	var domainRules []option.Rule
	for _, rule := range rules {
		reject := option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{
				Port: rule.Port, Domain: withRootDot(rule.Domain), DomainSuffix: withRootDot(rule.DomainSuffix),
			},
			RuleAction: option.RuleAction{
				Action:        C.RuleActionTypeReject,
				RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDefault, NoDrop: true},
			},
		}}
		route.Rules = append(route.Rules, reject)
		if len(rule.Domain)+len(rule.DomainSuffix) > 0 {
			domainRules = append(domainRules, reject)
		}
	}
	if len(domainRules) > 0 {
		// Check the requested destination before sniffing can supply a different domain.
		route.Rules = append(route.Rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{
				Action:       C.RuleActionTypeSniff,
				SniffOptions: option.RouteActionSniff{Sniffer: []string{"tls", "http", "quic"}},
			},
		}})
		route.Rules = append(route.Rules, domainRules...)
	}
	return route
}

func withRootDot(domains []string) []string {
	var matches []string
	for _, domain := range domains {
		matches = append(matches, domain, domain+".")
	}
	return matches
}

type packetOutboundRule struct {
	ports   []uint16
	domains *domain.Matcher
}

type outboundPacketTracker struct {
	adapter.ConnectionTracker
	rules []packetOutboundRule
}

func withOutboundPacketRules(tracker adapter.ConnectionTracker, rules []outboundRule) adapter.ConnectionTracker {
	if len(rules) == 0 {
		return tracker
	}
	filter := &outboundPacketTracker{ConnectionTracker: tracker}
	for _, rule := range rules {
		match := packetOutboundRule{ports: rule.Port}
		if len(rule.Domain)+len(rule.DomainSuffix) > 0 {
			match.domains = domain.NewMatcher(rule.Domain, rule.DomainSuffix, false)
		}
		filter.rules = append(filter.rules, match)
	}
	return filter
}

func (t *outboundPacketTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, rule adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	// The router selects a UDP association once. Check each packet before accounting and forwarding.
	return t.ConnectionTracker.RoutedPacketConnection(ctx, &outboundPacketConn{PacketConn: conn, rules: t.rules}, metadata, rule, outbound)
}

type outboundPacketConn struct {
	N.PacketConn
	rules []packetOutboundRule
}

var errOutboundPacketRejected = errors.New("UDP destination rejected by outbound rules")

func (c *outboundPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	host := strings.ToLower(strings.TrimSuffix(destination.Fqdn, "."))
	for _, rule := range c.rules {
		if len(rule.ports) > 0 && !slices.Contains(rule.ports, destination.Port) {
			continue
		}
		if rule.domains == nil || rule.domains.Match(host) {
			return M.Socksaddr{}, errOutboundPacketRejected
		}
	}
	return destination, nil
}
