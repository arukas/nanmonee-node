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
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/domain"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type outboundRule struct {
	Action        string   `json:"action"`
	Outbound      string   `json:"outbound,omitempty"`
	Network       []string `json:"network,omitempty"`
	Port          []uint16 `json:"port,omitempty"`
	Protocol      []string `json:"protocol,omitempty"`
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	RuleSet       []string `json:"rule_set,omitempty"`
}

var outboundHostname = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func parseOutboundRules(raw string, hasWarp bool) ([]outboundRule, error) {
	if raw == "" {
		return nil, nil
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var rules []outboundRule
	if err := decoder.Decode(&rules); err != nil || rules == nil || len(rules) > 128 || decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("%w: outbound rules must be an array of at most 128 rules", ErrInvalidArgument)
	}
	for i := range rules {
		rule := &rules[i]
		if rule.Action == "" && rule.Outbound != "" {
			rule.Action = C.RuleActionTypeRoute
		}
		switch rule.Action {
		case C.RuleActionTypeReject:
			if rule.Outbound != "" {
				return nil, fmt.Errorf("%w: outbound rule %d reject cannot specify outbound", ErrInvalidArgument, i+1)
			}
		case C.RuleActionTypeRoute:
			if rule.Outbound != "warp" && rule.Outbound != "direct" {
				return nil, fmt.Errorf("%w: outbound rule %d route requires warp or direct outbound", ErrInvalidArgument, i+1)
			}
			if rule.Outbound == "warp" && !hasWarp {
				return nil, fmt.Errorf("%w: outbound rule %d references warp without WARP configuration", ErrInvalidArgument, i+1)
			}
		default:
			return nil, fmt.Errorf("%w: outbound rule %d has unsupported action", ErrInvalidArgument, i+1)
		}

		domainSelectors := len(rule.Domain) + len(rule.DomainSuffix) + len(rule.DomainKeyword) + len(rule.DomainRegex)
		totalSelectors := len(rule.Network) + len(rule.Port) + len(rule.Protocol) + domainSelectors + len(rule.IPCIDR) + len(rule.RuleSet)
		if totalSelectors == 0 ||
			len(rule.Network) > 2 || len(rule.Port) > 64 || len(rule.Protocol) > 16 || len(rule.Domain) > 64 ||
			len(rule.DomainSuffix) > 64 || len(rule.DomainKeyword) > 64 ||
			len(rule.DomainRegex) > 32 || len(rule.IPCIDR) > 64 || len(rule.RuleSet) > 64 {
			return nil, fmt.Errorf("%w: outbound rule %d needs valid destination matches", ErrInvalidArgument, i+1)
		}
		for _, tag := range rule.RuleSet {
			if !ruleSetTag.MatchString(tag) {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid rule-set tag", ErrInvalidArgument, i+1)
			}
		}
		if len(rule.IPCIDR) > 0 && domainSelectors > 0 {
			return nil, fmt.Errorf("%w: outbound rule %d cannot combine ip_cidr with domain matches", ErrInvalidArgument, i+1)
		}
		for j, network := range rule.Network {
			lower := strings.ToLower(network)
			if lower != N.NetworkTCP && lower != N.NetworkUDP {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid network", ErrInvalidArgument, i+1)
			}
			rule.Network[j] = lower
		}
		for j, protocol := range rule.Protocol {
			lower := strings.ToLower(protocol)
			if lower != C.ProtocolBitTorrent {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid protocol", ErrInvalidArgument, i+1)
			}
			rule.Protocol[j] = lower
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
			for j, value := range domains {
				lower := strings.ToLower(value)
				if len(lower) > 253 || strings.Trim(lower, "0123456789.") == "" || !outboundHostname.MatchString(lower) {
					return nil, fmt.Errorf("%w: outbound rule %d has an invalid domain", ErrInvalidArgument, i+1)
				}
				domains[j] = lower
			}
		}
		for _, keyword := range rule.DomainKeyword {
			if keyword == "" || len(keyword) > 128 || hasControlChar(keyword) {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid domain_keyword", ErrInvalidArgument, i+1)
			}
		}
		for _, expression := range rule.DomainRegex {
			if expression == "" || len(expression) > 256 || hasControlChar(expression) {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid domain_regex", ErrInvalidArgument, i+1)
			}
			if _, err := regexp.Compile(expression); err != nil {
				return nil, fmt.Errorf("%w: outbound rule %d has an invalid domain_regex", ErrInvalidArgument, i+1)
			}
		}
	}
	return rules, nil
}

func hasControlChar(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return true
		}
	}
	return false
}

func outboundRoute(rules []outboundRule, hasWarp bool) *option.RouteOptions {
	route := &option.RouteOptions{Final: "direct"}
	resolveServer := ""
	if hasWarp {
		resolveServer = "local"
		route.DefaultDomainResolver = &option.DomainResolveOptions{Server: "local"}
	}

	hasDomainRules := false
	var protocolSniffers []string
	for _, rule := range rules {
		if hasDomainMatcher(rule) {
			hasDomainRules = true
		}
		for _, protocol := range rule.Protocol {
			if !slices.Contains(protocolSniffers, protocol) {
				protocolSniffers = append(protocolSniffers, protocol)
			}
		}
	}

	// Pass 1: Evaluate leading reject rules (which include all global rules) before
	// sniffing so spoofed SNI cannot bypass requested-destination rejects and
	// literal IP CIDR rejects take effect immediately without DNS. Rules that match
	// sniffed protocol metadata cannot match before Pass 2 and run in Pass 3.
	leadingRejects := 0
	for _, rule := range rules {
		if rule.Action != C.RuleActionTypeReject {
			break
		}
		if len(rule.Protocol) == 0 {
			route.Rules = append(route.Rules, rejectRule(ruleToRawFields(rule)))
		}
		leadingRejects++
	}

	// Pass 2: Sniff TLS/HTTP/QUIC hostnames whenever any rule matches domains, and
	// enable protocol sniffers (e.g. bittorrent) whenever any rule matches protocol.
	var sniffers []string
	if hasDomainRules {
		sniffers = append(sniffers, C.ProtocolTLS, C.ProtocolHTTP, C.ProtocolQUIC)
	}
	for _, protocol := range protocolSniffers {
		if !slices.Contains(sniffers, protocol) {
			sniffers = append(sniffers, protocol)
		}
	}
	if len(sniffers) > 0 {
		route.Rules = append(route.Rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{
				Action:       C.RuleActionTypeSniff,
				SniffOptions: option.RouteActionSniff{Sniffer: sniffers},
			},
		}})
	}

	// Pass 3: Evaluate rules in declared order. Leading reject rules with domain
	// or protocol matchers are applied after sniffing; direct route rules respect any
	// preceding IP CIDR reject rules before dialing direct; warp route rules
	// skip host DNS resolution so WARP traffic resolves inside the WARP tunnel.
	var precedingIPRejects []option.Rule
	var unresolvedIPRules []option.Rule
	for i, rule := range rules {
		fields := ruleToRawFields(rule)
		if rule.Action == C.RuleActionTypeReject {
			compiled := rejectRule(fields)
			if i >= leadingRejects || (hasDomainRules && hasDomainMatcher(rule)) || len(rule.Protocol) > 0 {
				route.Rules = append(route.Rules, compiled)
			}
			if len(rule.IPCIDR) > 0 || len(rule.RuleSet) > 0 {
				precedingIPRejects = append(precedingIPRejects, compiled)
				unresolvedIPRules = append(unresolvedIPRules, compiled)
			}
			continue
		}
		if rule.Outbound == "direct" && len(precedingIPRejects) > 0 && len(rule.IPCIDR) == 0 {
			route.Rules = append(route.Rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
				RawDefaultRule: fields,
				RuleAction: option.RuleAction{
					Action:         C.RuleActionTypeResolve,
					ResolveOptions: option.RouteActionResolve{Server: resolveServer},
				},
			}})
			route.Rules = append(route.Rules, precedingIPRejects...)
		}
		compiled := routeRule(fields, rule.Outbound)
		route.Rules = append(route.Rules, compiled)
		if len(rule.IPCIDR) > 0 || len(rule.RuleSet) > 0 {
			unresolvedIPRules = append(unresolvedIPRules, compiled)
		}
	}

	// Pass 4: Check resolved destinations against IP CIDR rules before falling through to direct.
	if len(unresolvedIPRules) > 0 {
		route.Rules = append(route.Rules, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{
				Action:         C.RuleActionTypeResolve,
				ResolveOptions: option.RouteActionResolve{Server: resolveServer},
			},
		}})
		route.Rules = append(route.Rules, unresolvedIPRules...)
	}
	return route
}

func hasDomainMatcher(rule outboundRule) bool {
	return len(rule.Domain)+len(rule.DomainSuffix)+len(rule.DomainKeyword)+len(rule.DomainRegex)+len(rule.RuleSet) > 0
}

func ruleToRawFields(rule outboundRule) option.RawDefaultRule {
	return option.RawDefaultRule{
		Network:       rule.Network,
		Port:          rule.Port,
		Protocol:      rule.Protocol,
		Domain:        withRootDot(rule.Domain),
		DomainSuffix:  withRootDot(rule.DomainSuffix),
		DomainKeyword: rule.DomainKeyword,
		DomainRegex:   rule.DomainRegex,
		IPCIDR:        rule.IPCIDR,
		RuleSet:       rule.RuleSet,
	}
}

func routeRule(fields option.RawDefaultRule, outbound string) option.Rule {
	return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
		RawDefaultRule: fields,
		RuleAction: option.RuleAction{
			Action:       C.RuleActionTypeRoute,
			RouteOptions: option.RouteActionOptions{Outbound: outbound},
		},
	}}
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
	for _, value := range domains {
		matches = append(matches, value, value+".")
	}
	return matches
}

type packetOutboundRule struct {
	ports     []uint16
	protocols []string
	domains   *domain.Matcher
	keywords  []string
	prefixes  []netip.Prefix
	regexes   []*regexp.Regexp
}

type outboundPacketTracker struct {
	adapter.ConnectionTracker
	rules          []packetOutboundRule
	ruleSetRejects []adapter.Rule
}

func withOutboundPacketRules(tracker adapter.ConnectionTracker, rules []outboundRule) adapter.ConnectionTracker {
	var packetRules []packetOutboundRule
	hasRuleSetRejects := false
	for _, rule := range rules {
		if rule.Action != C.RuleActionTypeReject {
			continue
		}
		if len(rule.Network) > 0 && !slices.Contains(rule.Network, N.NetworkUDP) {
			continue
		}
		if len(rule.RuleSet) > 0 {
			hasRuleSetRejects = true
			continue
		}
		match := packetOutboundRule{ports: rule.Port, protocols: rule.Protocol}
		if len(rule.Domain)+len(rule.DomainSuffix) > 0 {
			match.domains = domain.NewMatcher(rule.Domain, rule.DomainSuffix, false)
		}
		for _, keyword := range rule.DomainKeyword {
			match.keywords = append(match.keywords, strings.ToLower(keyword))
		}
		for _, prefix := range rule.IPCIDR {
			match.prefixes = append(match.prefixes, netip.MustParsePrefix(prefix))
		}
		for _, expression := range rule.DomainRegex {
			match.regexes = append(match.regexes, regexp.MustCompile(expression))
		}
		packetRules = append(packetRules, match)
	}
	if len(packetRules) == 0 && !hasRuleSetRejects {
		return tracker
	}
	return &outboundPacketTracker{ConnectionTracker: tracker, rules: packetRules}
}

func (t *outboundPacketTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, rule adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	// The router selects a UDP association once. Check each packet before accounting and forwarding.
	return t.ConnectionTracker.RoutedPacketConnection(ctx, &outboundPacketConn{PacketConn: conn, rules: t.rules, ruleSetRejects: t.ruleSetRejects}, metadata, rule, outbound)
}

type outboundPacketConn struct {
	N.PacketConn
	rules          []packetOutboundRule
	ruleSetRejects []adapter.Rule
}

func (c *outboundPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *outboundPacketConn) ReaderReplaceable() bool {
	return false
}

func (c *outboundPacketConn) WriterReplaceable() bool {
	return true
}

var errOutboundPacketRejected = errors.New("UDP destination rejected by outbound rules")

func (c *outboundPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	if len(c.ruleSetRejects) > 0 {
		for _, rule := range c.ruleSetRejects {
			metadata := adapter.InboundContext{Network: N.NetworkUDP, Destination: destination}
			_ = sniff.UDPTracker(context.Background(), &metadata, buffer.Bytes())
			if rule.Match(&metadata) {
				return M.Socksaddr{}, errOutboundPacketRejected
			}
		}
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
		hasDomainRule := rule.domains != nil || len(rule.keywords) > 0 || len(rule.regexes) > 0
		if hasDomainRule {
			matched := (rule.domains != nil && rule.domains.Match(host)) ||
				slices.ContainsFunc(rule.keywords, func(keyword string) bool { return host != "" && strings.Contains(host, keyword) }) ||
				slices.ContainsFunc(rule.regexes, func(expression *regexp.Regexp) bool { return host != "" && expression.MatchString(host) })
			if !matched {
				continue
			}
		}
		if len(rule.protocols) > 0 {
			// Per-packet checks on reused UDP associations only sniff the 96-bit
			// BEP-0015 UDP tracker magic to avoid false positives on mid-stream
			// encrypted UDP protocols (such as QUIC). First-packet uTP and
			// UDPTracker sniffing is already enforced by the sing-box router.
			matched := false
			if slices.Contains(rule.protocols, C.ProtocolBitTorrent) {
				var metadata adapter.InboundContext
				if sniff.UDPTracker(context.Background(), &metadata, buffer.Bytes()) == nil {
					matched = true
				}
			}
			if !matched {
				continue
			}
		}
		return M.Socksaddr{}, errOutboundPacketRejected
	}
	return destination, nil
}
