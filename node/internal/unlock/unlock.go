// Package unlock probes direct-egress region attribution and service
// availability from this VPS host without relying on third-party IP databases.
//
// Each requested address family (ipv4 / ipv6) dials explicitly via tcp4 or
// tcp6 with system proxies disabled so dual-stack Happy Eyeballs cannot mix
// results across families.
package unlock

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// Protocol identifies the unlock task and report wire contract.
	Protocol = "nanmonee-unlock-v1"

	StatusUnlocked   = "unlocked"
	StatusRestricted = "restricted"
	StatusBlocked    = "blocked"
	StatusError      = "error"

	defaultTimeout     = 8 * time.Second
	defaultConcurrency = 4
	maxBodyBytes       = 2 << 20
	browserUserAgent   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// Entry is the verdict for one service over one IP family.
type Entry struct {
	Status string  `json:"status"`
	Region *string `json:"region"`
	Detail *string `json:"detail"`
}

// ServiceResult holds the IPv4 and optional IPv6 verdicts for one service.
type ServiceResult struct {
	IPv4 *Entry `json:"ipv4"`
	IPv6 *Entry `json:"ipv6"`
}

// Report is the payload POSTed to /api/node/v1/unlock.
type Report struct {
	Protocol     string                   `json:"protocol"`
	AgentVersion string                   `json:"agent_version"`
	SampledAt    int64                    `json:"sampled_at"`
	EgressIPv4   *string                  `json:"egress_ipv4"`
	EgressIPv6   *string                  `json:"egress_ipv6"`
	Services     map[string]ServiceResult `json:"services"`
}

// Request describes one unlock run assigned by the panel.
type Request struct {
	Services []string
	Families []string
	Timeout  time.Duration
}

// Endpoints lets tests redirect every probe to a local httptest.Server.
type Endpoints struct {
	EgressIPv4       string
	EgressIPv6       string
	CloudflareTrace  string
	GoogleHome       string
	GoogleSearch     string
	YouTubePremium   string
	FacebookHome     string
	XHome            string
	InstagramHome    string
	TikTokHome       string
	RedditHome       string
	OpenAITrace      string
	OpenAIStatus     string
	ClaudeTrace      string
	ClaudeLogin      string
	GeminiHome       string
	NetflixTitle     string
	NetflixOriginals string
	DisneyPlusAPI    string
	DisneyPlusHome   string
	PrimeVideoHome   string
	SpotifySignup    string
	SpotifyHome      string
}

// DefaultEndpoints returns the production public probe URLs.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		EgressIPv4:       "https://api4.ipify.org/",
		EgressIPv6:       "https://api6.ipify.org/",
		CloudflareTrace:  "https://www.cloudflare.com/cdn-cgi/trace",
		GoogleHome:       "https://www.google.com/",
		GoogleSearch:     "https://www.google.com/search?q=www.google.com",
		YouTubePremium:   "https://www.youtube.com/premium",
		FacebookHome:     "https://www.facebook.com/",
		XHome:            "https://x.com/",
		InstagramHome:    "https://www.instagram.com/",
		TikTokHome:       "https://www.tiktok.com/explore",
		RedditHome:       "https://www.reddit.com/",
		OpenAITrace:      "https://chatgpt.com/cdn-cgi/trace",
		OpenAIStatus:     "https://ios.chat.openai.com/public-api/mobile/server_status/v1",
		ClaudeTrace:      "https://claude.ai/cdn-cgi/trace",
		ClaudeLogin:      "https://claude.ai/login",
		GeminiHome:       "https://gemini.google.com/",
		NetflixTitle:     "https://www.netflix.com/title/70143836",
		NetflixOriginals: "https://www.netflix.com/title/81280792",
		DisneyPlusAPI:    "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
		DisneyPlusHome:   "https://www.disneyplus.com/",
		PrimeVideoHome:   "https://www.primevideo.com/",
		SpotifySignup:    "https://spclient.wg.spotify.com/signup/public/v1/account",
		SpotifyHome:      "https://www.spotify.com/",
	}
}

// Checker executes unlock probes using explicit per-family direct HTTP clients.
type Checker struct {
	AgentVersion string
	Endpoints    Endpoints
	Concurrency  int
	// ClientFactory overrides HTTP client creation in tests.
	ClientFactory func(family string, timeout time.Duration, followRedirects bool) *http.Client
	Now           func() time.Time
}

// NewChecker returns a Checker configured with production endpoints.
func NewChecker(agentVersion string) *Checker {
	return &Checker{
		AgentVersion: agentVersion,
		Endpoints:    DefaultEndpoints(),
		Concurrency:  defaultConcurrency,
		Now:          time.Now,
	}
}

// Run executes all requested services across the requested address families.
func (c *Checker) Run(ctx context.Context, req Request) Report {
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	concurrency := c.Concurrency
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	wantV4, wantV6 := parseFamilies(req.Families)
	services := filterSupportedServices(req.Services)

	var egressV4, egressV6 *string
	var wg sync.WaitGroup
	if wantV4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			egressV4 = c.detectEgressIP(ctx, "ipv4", timeout)
		}()
	}
	if wantV6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			egressV6 = c.detectEgressIP(ctx, "ipv6", timeout)
		}()
	}
	wg.Wait()

	// Only probe IPv6 when the host actually has working public IPv6 egress.
	runV4 := wantV4
	runV6 := wantV6 && egressV6 != nil

	results := make(map[string]ServiceResult, len(services))
	var mu sync.Mutex
	sem := make(chan struct{}, concurrency)

	var jobs sync.WaitGroup
	for _, svc := range services {
		svc := svc
		jobs.Add(1)
		go func() {
			defer jobs.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var pair ServiceResult
			if runV4 {
				entry := c.probeService(ctx, svc, "ipv4", timeout)
				pair.IPv4 = &entry
			}
			if runV6 {
				entry := c.probeService(ctx, svc, "ipv6", timeout)
				if !isMissingIPv6Record(entry) {
					pair.IPv6 = &entry
				}
			}

			mu.Lock()
			results[svc] = pair
			mu.Unlock()
		}()
	}
	jobs.Wait()

	// Share Meta's geo-attribution between Instagram and Facebook without
	// issuing duplicate requests to Instagram (which can trigger HTTP 429).
	if fb, hasFB := results["facebook"]; hasFB {
		if ig, hasIG := results["instagram"]; hasIG {
			if fb.IPv4 != nil && fb.IPv4.Region == nil && ig.IPv4 != nil && ig.IPv4.Region != nil {
				r := *ig.IPv4.Region
				fb.IPv4.Region = &r
			}
			if fb.IPv6 != nil && fb.IPv6.Region == nil && ig.IPv6 != nil && ig.IPv6.Region != nil {
				r := *ig.IPv6.Region
				fb.IPv6.Region = &r
			}
			results["facebook"] = fb
		}
	}

	return Report{
		Protocol:     Protocol,
		AgentVersion: c.AgentVersion,
		SampledAt:    nowFn().Unix(),
		EgressIPv4:   egressV4,
		EgressIPv6:   egressV6,
		Services:     results,
	}
}

func parseFamilies(families []string) (v4 bool, v6 bool) {
	if len(families) == 0 {
		return true, true
	}
	for _, f := range families {
		switch strings.ToLower(strings.TrimSpace(f)) {
		case "ipv4":
			v4 = true
		case "ipv6":
			v6 = true
		}
	}
	return v4, v6
}

func (c *Checker) newClient(family string, timeout time.Duration, followRedirects bool) *http.Client {
	if c.ClientFactory != nil {
		return c.ClientFactory(family, timeout, followRedirects)
	}
	network := "tcp4"
	if family == "ipv6" {
		network = "tcp6"
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
	if !followRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			return nil
		}
	}
	return client
}

type httpReply struct {
	status   int
	finalURL string
	location string
	headers  http.Header
	body     string
}

func (c *Checker) fetch(ctx context.Context, family string, timeout time.Duration, rawURL string, followRedirects bool, extraHeaders map[string]string) (httpReply, error) {
	return c.doRequest(ctx, http.MethodGet, family, timeout, rawURL, "", followRedirects, extraHeaders)
}

func (c *Checker) post(ctx context.Context, family string, timeout time.Duration, rawURL string, body string, contentType string, extraHeaders map[string]string) (httpReply, error) {
	headers := map[string]string{
		"Content-Type": contentType,
		"Accept":       "application/json, text/plain, */*",
	}
	for k, v := range extraHeaders {
		headers[k] = v
	}
	return c.doRequest(ctx, http.MethodPost, family, timeout, rawURL, body, false, headers)
}

func (c *Checker) doRequest(ctx context.Context, method, family string, timeout time.Duration, rawURL string, reqBody string, followRedirects bool, extraHeaders map[string]string) (httpReply, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if reqBody != "" {
		bodyReader = strings.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, bodyReader)
	if err != nil {
		return httpReply{}, err
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if method == http.MethodGet {
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "none")
		req.Header.Set("Sec-Fetch-User", "?1")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	client := c.newClient(family, timeout, followRedirects)
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}

	resp, err := client.Do(req)
	if err != nil {
		return httpReply{}, err
	}
	defer resp.Body.Close()

	limited, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return httpReply{}, err
	}

	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	return httpReply{
		status:   resp.StatusCode,
		finalURL: finalURL,
		location: resp.Header.Get("Location"),
		headers:  resp.Header.Clone(),
		body:     string(limited),
	}, nil
}

func isMissingIPv6Record(entry Entry) bool {
	if entry.Status != StatusError || entry.Detail == nil {
		return false
	}
	lower := strings.ToLower(*entry.Detail)
	return strings.Contains(lower, "dial tcp6") && strings.Contains(lower, "no such host")
}

func (c *Checker) detectEgressIP(ctx context.Context, family string, timeout time.Duration) *string {
	primary := c.Endpoints.EgressIPv4
	if family == "ipv6" {
		primary = c.Endpoints.EgressIPv6
	}
	if primary != "" {
		if reply, err := c.fetch(ctx, family, timeout, primary, false, nil); err == nil && reply.status == http.StatusOK {
			if ip, ok := parsePublicIP(strings.TrimSpace(reply.body), family); ok {
				return &ip
			}
		}
	}
	if c.Endpoints.CloudflareTrace != "" {
		if reply, err := c.fetch(ctx, family, timeout, c.Endpoints.CloudflareTrace, false, nil); err == nil && reply.status == http.StatusOK {
			if raw := parseTraceField(reply.body, "ip"); raw != "" {
				if ip, ok := parsePublicIP(raw, family); ok {
					return &ip
				}
			}
		}
	}
	return nil
}

func parsePublicIP(raw string, family string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	if family == "ipv4" && !addr.Is4() {
		return "", false
	}
	if family == "ipv6" && (!addr.Is6() || addr.Is4In6()) {
		return "", false
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return "", false
	}
	return addr.String(), true
}

func parseTraceField(body, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func strPtr(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}

func regionPtr(code string) *string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 {
		return nil
	}
	if code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return nil
	}
	// Reject placeholder codes such as XX / T1 / ZZ.
	if code == "XX" || code == "ZZ" {
		return nil
	}
	return &code
}

func errorEntry(err error) Entry {
	msg := "request failed"
	if err != nil {
		msg = shorten(err.Error(), 120)
	}
	return Entry{
		Status: StatusError,
		Region: nil,
		Detail: strPtr(msg),
	}
}

func shorten(value string, max int) string {
	runes := []rune(strings.TrimSpace(value))
	if len(runes) <= max {
		return string(runes)
	}
	return string(runes[:max])
}

func formatStatusDetail(prefix string, status int) *string {
	return strPtr(fmt.Sprintf("%s (HTTP %d)", prefix, status))
}
