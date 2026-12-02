package runtime

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

const (
	defaultWarpMTU        uint32 = 1280
	defaultWarpWorkers           = 1
	defaultWarpKeepalive  uint16 = 25
	defaultWarpUDPTimeout        = 5 * time.Minute
)

type warpConfig struct {
	PrivateKey          string   `json:"private_key"`
	Address             []string `json:"address"`
	PeerPublicKey       string   `json:"peer_public_key"`
	EndpointAddress     string   `json:"endpoint_address"`
	EndpointPort        uint16   `json:"endpoint_port"`
	AllowedIPs          []string `json:"allowed_ips,omitempty"`
	MTU                 uint32   `json:"mtu,omitempty"`
	Workers             int      `json:"workers,omitempty"`
	PersistentKeepalive uint16   `json:"persistent_keepalive,omitempty"`
	Reserved            []int    `json:"reserved,omitempty"`
	IPv6Enabled         bool     `json:"ipv6_enabled,omitempty"`
}

type parsedWarpConfig struct {
	privateKey          string
	peerPublicKey       string
	endpointAddress     string
	endpointPort        uint16
	addresses           []netip.Prefix
	allowedIPs          []netip.Prefix
	mtu                 uint32
	workers             int
	persistentKeepalive uint16
	reserved            []uint8
	ipv6Enabled         bool
	hasIPv4             bool
	hasIPv6             bool
}

func parseWarpConfig(raw string) (*parsedWarpConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var cfg warpConfig
	if err := decoder.Decode(&cfg); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("%w: warp configuration must be a valid JSON object", ErrInvalidArgument)
	}
	if !validWireGuardKey(cfg.PrivateKey) {
		return nil, fmt.Errorf("%w: warp private_key must be a 32-byte base64 key", ErrInvalidArgument)
	}
	if !validWireGuardKey(cfg.PeerPublicKey) {
		return nil, fmt.Errorf("%w: warp peer_public_key must be a 32-byte base64 key", ErrInvalidArgument)
	}
	if cfg.EndpointPort == 0 {
		return nil, fmt.Errorf("%w: warp endpoint_port must be between 1 and 65535", ErrInvalidArgument)
	}
	endpointAddr := strings.TrimSpace(cfg.EndpointAddress)
	if endpointAddr == "" || len(endpointAddr) > 253 {
		return nil, fmt.Errorf("%w: warp endpoint_address is invalid", ErrInvalidArgument)
	}
	if _, err := netip.ParseAddr(endpointAddr); err != nil && !outboundHostname.MatchString(strings.ToLower(endpointAddr)) {
		return nil, fmt.Errorf("%w: warp endpoint_address must be a valid IP or hostname", ErrInvalidArgument)
	}
	if len(cfg.Address) == 0 || len(cfg.Address) > 2 {
		return nil, fmt.Errorf("%w: warp address must contain 1 or 2 CIDR prefixes", ErrInvalidArgument)
	}
	var addresses []netip.Prefix
	var hasIPv4, hasIPv6 bool
	for _, item := range cfg.Address {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, fmt.Errorf("%w: warp address contains an invalid CIDR", ErrInvalidArgument)
		}
		if prefix.Addr().Is6() && !cfg.IPv6Enabled {
			continue
		}
		if prefix.Addr().Is4() {
			hasIPv4 = true
		} else {
			hasIPv6 = true
		}
		addresses = append(addresses, prefix)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("%w: warp address has no usable prefix for the selected IP version", ErrInvalidArgument)
	}

	rawAllowed := cfg.AllowedIPs
	if len(rawAllowed) == 0 {
		rawAllowed = []string{"0.0.0.0/0", "::/0"}
	}
	if len(rawAllowed) > 16 {
		return nil, fmt.Errorf("%w: warp allowed_ips exceeds 16 prefixes", ErrInvalidArgument)
	}
	var allowedIPs []netip.Prefix
	for _, item := range rawAllowed {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, fmt.Errorf("%w: warp allowed_ips contains an invalid CIDR", ErrInvalidArgument)
		}
		if prefix.Addr().Is6() && (!cfg.IPv6Enabled || !hasIPv6) {
			continue
		}
		if prefix.Addr().Is4() && !hasIPv4 {
			continue
		}
		allowedIPs = append(allowedIPs, prefix)
	}
	if len(allowedIPs) == 0 {
		return nil, fmt.Errorf("%w: warp allowed_ips has no usable prefix for the selected IP version", ErrInvalidArgument)
	}

	mtu := cfg.MTU
	if mtu == 0 {
		mtu = defaultWarpMTU
	}
	if mtu < 576 || mtu > 1500 {
		return nil, fmt.Errorf("%w: warp mtu must be between 576 and 1500", ErrInvalidArgument)
	}

	workers := cfg.Workers
	if workers == 0 {
		workers = defaultWarpWorkers
	}
	if workers < 1 || workers > 16 {
		return nil, fmt.Errorf("%w: warp workers must be between 1 and 16", ErrInvalidArgument)
	}

	var reserved []uint8
	if len(cfg.Reserved) > 0 {
		if len(cfg.Reserved) != 3 {
			return nil, fmt.Errorf("%w: warp reserved must contain exactly 3 bytes", ErrInvalidArgument)
		}
		reserved = make([]uint8, 3)
		for i, value := range cfg.Reserved {
			if value < 0 || value > 255 {
				return nil, fmt.Errorf("%w: warp reserved byte out of range", ErrInvalidArgument)
			}
			reserved[i] = uint8(value)
		}
	}

	return &parsedWarpConfig{
		privateKey:          strings.TrimSpace(cfg.PrivateKey),
		peerPublicKey:       strings.TrimSpace(cfg.PeerPublicKey),
		endpointAddress:     endpointAddr,
		endpointPort:        cfg.EndpointPort,
		addresses:           addresses,
		allowedIPs:          allowedIPs,
		mtu:                 mtu,
		workers:             workers,
		persistentKeepalive: cfg.PersistentKeepalive,
		reserved:            reserved,
		ipv6Enabled:         cfg.IPv6Enabled,
		hasIPv4:             hasIPv4,
		hasIPv6:             hasIPv6,
	}, nil
}

func validWireGuardKey(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > 64 {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	return err == nil && len(decoded) == 32
}

func buildWarpEndpoint(cfg *parsedWarpConfig) option.Endpoint {
	return option.Endpoint{
		Type: C.TypeWireGuard,
		Tag:  "warp",
		Options: &option.WireGuardEndpointOptions{
			System:     false,
			MTU:        cfg.mtu,
			Address:    cfg.addresses,
			PrivateKey: cfg.privateKey,
			Peers: []option.WireGuardPeer{{
				Address:                     cfg.endpointAddress,
				Port:                        cfg.endpointPort,
				PublicKey:                   cfg.peerPublicKey,
				AllowedIPs:                  cfg.allowedIPs,
				PersistentKeepaliveInterval: cfg.persistentKeepalive,
				Reserved:                    cfg.reserved,
			}},
			UDPTimeout: badoption.Duration(defaultWarpUDPTimeout),
			Workers:    cfg.workers,
			DialerOptions: option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					DomainResolver: &option.DomainResolveOptions{Server: "local"},
				},
			},
		},
	}
}

func buildWarpDNS(cfg *parsedWarpConfig) *option.DNSOptions {
	var strategy option.DomainStrategy
	dnsServer := "1.1.1.1"
	switch {
	case cfg.hasIPv4 && cfg.hasIPv6:
		strategy = option.DomainStrategy(C.DomainStrategyPreferIPv4)
	case cfg.hasIPv4:
		strategy = option.DomainStrategy(C.DomainStrategyIPv4Only)
	default:
		strategy = option.DomainStrategy(C.DomainStrategyIPv6Only)
		dnsServer = "2606:4700:4700::1111"
	}
	return &option.DNSOptions{
		RawDNSOptions: option.RawDNSOptions{
			Servers: []option.DNSServerOptions{
				{
					Tag:     "local",
					Type:    C.DNSTypeLocal,
					Options: &option.LocalDNSServerOptions{},
				},
				{
					Tag:  "warp-dns",
					Type: C.DNSTypeUDP,
					Options: &option.RemoteDNSServerOptions{
						DNSServerAddressOptions: option.DNSServerAddressOptions{
							Server:     dnsServer,
							ServerPort: 53,
						},
						RawLocalDNSServerOptions: option.RawLocalDNSServerOptions{
							DialerOptions: option.DialerOptions{Detour: "warp"},
						},
					},
				},
			},
			Final: "warp-dns",
			DNSClientOptions: option.DNSClientOptions{
				Strategy: strategy,
			},
		},
	}
}
