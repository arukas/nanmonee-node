package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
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
	IPCIDR       []string `json:"ip_cidr"`
	domainRegex  []string
}

var outboundHostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var googleWarpUDP = outboundRule{
	Action: C.RuleActionTypeReject,
	Port:   []uint16{443},
	DomainSuffix: []string{
		"google.com", "google", "goog", "googleapis.com", "googleapis.cn", "gstatic.com", "gstatic.cn",
		"googleusercontent.com", "googleusercontent.cn", "gmail.com", "googlemail.com", "googlevideo.com",
		"youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "ggpht.com", "gvt1.com", "gvt2.com",
		"gvt3.com", "1e100.net", "goo.gl", "g.co", "g.page", "recaptcha.net", "googleadservices.com",
		"googlesyndication.com", "googletagmanager.com", "googletagservices.com", "google-analytics.com",
		"doubleclick.net", "googlezip.net", "withgoogle.com", "googleblog.com", "android.com",
	},
	domainRegex: []string{`(?i)(^|\.)google\.([a-z]{2,}|(com|co)\.[a-z]{2})\.?$`},
}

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
		selectors := len(rule.Port) + len(rule.Domain) + len(rule.DomainSuffix)
		if rule.Action != C.RuleActionTypeReject || selectors+len(rule.IPCIDR) == 0 ||
			len(rule.Port) > 64 || len(rule.Domain) > 64 || len(rule.DomainSuffix) > 64 || len(rule.IPCIDR) > 64 {
			return nil, fmt.Errorf("%w: outbound rule %d needs reject and destination matches", ErrInvalidArgument, i+1)
		}
		if len(rule.IPCIDR) > 0 && selectors > 0 {
			return nil, fmt.Errorf("%w: outbound rule %d has incompatible destination matches", ErrInvalidArgument, i+1)
		}
		for _, prefix := range rule.IPCIDR {
			if _, err := netip.ParsePrefix(prefix); err != nil {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid destination CIDR", ErrInvalidArgument, i+1)
			}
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

func outboundRoute(rules []outboundRule, warpPort uint16) *option.RouteOptions {
	route := &option.RouteOptions{Final: "direct"}
	var domainRules, ipRules []option.Rule
	for _, rule := range rules {
		fields := option.RawDefaultRule{
			Port: rule.Port, Domain: withRootDot(rule.Domain), DomainSuffix: withRootDot(rule.DomainSuffix),
			IPCIDR: rule.IPCIDR,
		}
		reject := rejectRule(fields)
		route.Rules = append(route.Rules, reject)
		if len(rule.Domain)+len(rule.DomainSuffix) > 0 {
			domainRules = append(domainRules, reject)
		}
		if len(rule.IPCIDR) > 0 {
			ipRules = append(ipRules, reject)
		}
	}
	if len(domainRules) > 0 || warpPort != 0 {
		// Check the requested destination before sniffing can supply a different domain.
		route.Rules = append(route.Rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{
				Action:       C.RuleActionTypeSniff,
				SniffOptions: option.RouteActionSniff{Sniffer: []string{"tls", "http", "quic"}},
			},
		}})
		route.Rules = append(route.Rules, domainRules...)
	}
	if warpPort != 0 {
		domains := option.RawDefaultRule{
			DomainSuffix: withRootDot(googleWarpUDP.DomainSuffix), DomainRegex: googleWarpUDP.domainRegex,
		}
		domains.Network = []string{N.NetworkUDP}
		domains.Port = googleWarpUDP.Port
		route.Rules = append(route.Rules, rejectRule(domains))
		domains.Network = []string{N.NetworkTCP}
		domains.Port = nil
		route.Rules = append(route.Rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RawDefaultRule: domains,
			RuleAction:     option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: "warp"}},
		}})
	}
	if len(ipRules) > 0 {
		// Check resolved destinations before direct dialing can reach an internal address.
		route.Rules = append(route.Rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{Action: C.RuleActionTypeResolve},
		}})
		route.Rules = append(route.Rules, ipRules...)
	}
	return route
}

func rejectRule(fields option.RawDefaultRule) option.Rule {
	return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
		RawDefaultRule: fields,
		RuleAction: option.RuleAction{
			Action:        C.RuleActionTypeReject,
			RejectOptions: option.RejectActionOptions{Method: C.RuleActionRejectMethodDefault, NoDrop: true},
		},
	}}
}

func withRootDot(domains []string) []string {
	var matches []string
	for _, domain := range domains {
		matches = append(matches, domain, domain+".")
	}
	return matches
}

type packetOutboundRule struct {
	ports    []uint16
	domains  *domain.Matcher
	prefixes []netip.Prefix
	regexes  []*regexp.Regexp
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
		for _, prefix := range rule.IPCIDR {
			match.prefixes = append(match.prefixes, netip.MustParsePrefix(prefix))
		}
		for _, expression := range rule.domainRegex {
			match.regexes = append(match.regexes, regexp.MustCompile(expression))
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
		if len(rule.prefixes) > 0 && !slices.ContainsFunc(rule.prefixes, func(prefix netip.Prefix) bool {
			return prefix.Contains(destination.Addr.Unmap())
		}) {
			continue
		}
		if (rule.domains != nil || len(rule.regexes) > 0) &&
			!(rule.domains != nil && rule.domains.Match(host)) &&
			!slices.ContainsFunc(rule.regexes, func(expression *regexp.Regexp) bool { return expression.MatchString(host) }) {
			continue
		}
		return M.Socksaddr{}, errOutboundPacketRejected
	}
	return destination, nil
}
