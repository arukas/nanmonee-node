package unlock

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newFixtureChecker(t *testing.T, handler http.HandlerFunc, hasIPv6 bool) (*Checker, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	base := srv.URL
	checker := &Checker{
		AgentVersion: "0.19.0",
		Concurrency:  4,
		Now:          func() time.Time { return time.Unix(1796288800, 0) },
		Endpoints: Endpoints{
			EgressIPv4:       base + "/ip4",
			EgressIPv6:       base + "/ip6",
			CloudflareTrace:  base + "/cf-trace",
			GoogleHome:       base + "/google",
			GoogleSearch:     base + "/google-search",
			YouTubePremium:   base + "/youtube",
			FacebookHome:     base + "/facebook",
			XHome:            base + "/x",
			InstagramHome:    base + "/instagram",
			TikTokHome:       base + "/tiktok",
			RedditHome:       base + "/reddit",
			OpenAITrace:      base + "/openai-trace",
			OpenAIStatus:     base + "/openai-status",
			ClaudeTrace:      base + "/claude-trace",
			ClaudeLogin:      base + "/claude-login",
			GeminiHome:       base + "/gemini",
			NetflixTitle:     base + "/netflix-nonorig",
			NetflixOriginals: base + "/netflix-orig",
			DisneyPlusAPI:    base + "/disney-api",
			DisneyPlusHome:   base + "/disney",
			PrimeVideoHome:   base + "/prime",
			SpotifySignup:    base + "/spotify-signup",
			SpotifyHome:      base + "/spotify",
		},
		ClientFactory: func(family string, timeout time.Duration, followRedirects bool) *http.Client {
			if family == "ipv6" && !hasIPv6 {
				// Simulate a host with no IPv6 connectivity by pointing at an unreachable transport.
				return &http.Client{
					Timeout: 100 * time.Millisecond,
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						return nil, context.DeadlineExceeded
					}),
				}
			}
			cl := &http.Client{
				Timeout:   timeout,
				Transport: srv.Client().Transport,
			}
			if !followRedirects {
				cl.CheckRedirect = func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				}
			}
			return cl
		},
	}
	return checker, srv
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCheckerAllFourteenServicesIPv4Only(t *testing.T) {
	checker, _ := newFixtureChecker(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip4":
			_, _ = w.Write([]byte("1.1.1.1\n"))
		case "/google-search":
			_, _ = w.Write([]byte(`<html><div class="uU7dJb">China</div></html>`))
		case "/google":
			_, _ = w.Write([]byte(`<html><div class="uU7dJb">China</div></html>`))
		case "/youtube":
			_, _ = w.Write([]byte(`{"INNERTUBE_CONTEXT_GL":"US"}`))
		case "/facebook":
			_, _ = w.Write([]byte(`{"country_code":"US"}`))
		case "/x":
			w.Header().Set("Cf-Ipcountry", "US")
			_, _ = w.Write([]byte(`<html>ok</html>`))
		case "/instagram":
			_, _ = w.Write([]byte(`{"country_code":"US"}`))
		case "/tiktok":
			_, _ = w.Write([]byte(`{"region":"JP"}`))
		case "/reddit":
			_, _ = w.Write([]byte(`<html>welcome</html>`))
		case "/openai-trace":
			_, _ = w.Write([]byte("ip=1.1.1.1\nloc=US\n"))
		case "/openai-status":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/claude-trace":
			_, _ = w.Write([]byte("ip=1.1.1.1\nloc=US\n"))
		case "/claude-login":
			_, _ = w.Write([]byte(`<html>login</html>`))
		case "/gemini":
			_, _ = w.Write([]byte(`45631641,null,true,"countryCode":"US"`))
		case "/netflix-nonorig":
			w.WriteHeader(http.StatusNotFound)
		case "/netflix-orig":
			http.Redirect(w, r, "/jp-en/title/81280792", http.StatusMovedPermanently)
		case "/jp-en/title/81280792":
			w.Header().Set("X-Originating-URL", "http://www.netflix.com/title/81280792")
			w.WriteHeader(http.StatusOK)
		case "/disney-api":
			// JWT payload: {"location":{"countryCode":"SG"}}
			_, _ = w.Write([]byte(`{"data":{"registerDevice":{"grant":{"grantType":"urn","assertion":"e30.eyJsb2NhdGlvbiI6eyJjb3VudHJ5Q29kZSI6IlNHIn19.sig"}}}}`))
		case "/prime":
			_, _ = w.Write([]byte(`{"currentTerritory":"US"}`))
		case "/spotify-signup":
			_, _ = w.Write([]byte(`{"status":311,"country":"JP"}`))
		default:
			http.NotFound(w, r)
		}
	}, false)

	report := checker.Run(context.Background(), Request{
		Services: supportedOrder,
		Families: []string{"ipv4", "ipv6"},
		Timeout:  3 * time.Second,
	})

	if report.Protocol != Protocol {
		t.Fatalf("protocol = %q, want %q", report.Protocol, Protocol)
	}
	if report.EgressIPv4 == nil || *report.EgressIPv4 != "1.1.1.1" {
		t.Fatalf("egress_ipv4 = %v, want 1.1.1.1", report.EgressIPv4)
	}
	if report.EgressIPv6 != nil {
		t.Fatalf("egress_ipv6 = %v, want nil when IPv6 is unavailable", report.EgressIPv6)
	}
	if len(report.Services) != 14 {
		t.Fatalf("services count = %d, want 14", len(report.Services))
	}

	assertVerdict := func(svc, wantStatus, wantRegion string) {
		t.Helper()
		pair, ok := report.Services[svc]
		if !ok || pair.IPv4 == nil {
			t.Fatalf("%s missing ipv4 result", svc)
		}
		if pair.IPv6 != nil {
			t.Fatalf("%s unexpectedly probed ipv6", svc)
		}
		if pair.IPv4.Status != wantStatus {
			t.Fatalf("%s status = %q, want %q (detail=%v)", svc, pair.IPv4.Status, wantStatus, pair.IPv4.Detail)
		}
		gotRegion := ""
		if pair.IPv4.Region != nil {
			gotRegion = *pair.IPv4.Region
		}
		if gotRegion != wantRegion {
			t.Fatalf("%s region = %q, want %q", svc, gotRegion, wantRegion)
		}
	}

	assertVerdict("google", StatusRestricted, "CN")
	assertVerdict("youtube", StatusUnlocked, "US")
	assertVerdict("facebook", StatusUnlocked, "US")
	assertVerdict("x", StatusUnlocked, "US")
	assertVerdict("instagram", StatusUnlocked, "US")
	assertVerdict("tiktok", StatusUnlocked, "JP")
	assertVerdict("reddit", StatusUnlocked, "")
	assertVerdict("openai", StatusUnlocked, "US")
	assertVerdict("claude", StatusUnlocked, "US")
	assertVerdict("gemini", StatusUnlocked, "US")
	assertVerdict("netflix", StatusRestricted, "JP")
	assertVerdict("disney_plus", StatusUnlocked, "SG")
	assertVerdict("prime_video", StatusUnlocked, "US")
	assertVerdict("spotify", StatusUnlocked, "JP")
}

func TestCheckerBlocksAndDualStack(t *testing.T) {
	checker, _ := newFixtureChecker(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip4":
			_, _ = w.Write([]byte("8.8.8.8"))
		case "/ip6":
			_, _ = w.Write([]byte("2606:4700:4700::1111"))
		case "/google-search":
			http.Redirect(w, r, "https://www.google.com/sorry/index", http.StatusFound)
		case "/google":
			_, _ = w.Write([]byte(`<html>"gl":"US"</html>`))
		case "/reddit":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("You've been blocked by network security"))
		case "/openai-trace":
			_, _ = w.Write([]byte("loc=HK\n"))
		case "/openai-status":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"unsupported_country"}`))
		case "/netflix-nonorig":
			w.Header().Set("X-Originating-URL", "https://www.netflix.com/title/70143836")
			w.WriteHeader(http.StatusOK)
		case "/disney-api":
			_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"Forbidden location"}]}`))
		case "/spotify-signup":
			_, _ = w.Write([]byte(`{"status":320,"errors":{"generic_error":"proxy"}}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}, true)

	report := checker.Run(context.Background(), Request{
		Services: []string{"google", "reddit", "openai", "netflix", "disney_plus", "spotify"},
		Families: []string{"ipv4", "ipv6"},
		Timeout:  3 * time.Second,
	})

	if report.EgressIPv6 == nil || *report.EgressIPv6 != "2606:4700:4700::1111" {
		t.Fatalf("egress_ipv6 = %v", report.EgressIPv6)
	}
	for _, svc := range []string{"google", "reddit", "openai", "netflix", "disney_plus", "spotify"} {
		pair := report.Services[svc]
		if pair.IPv4 == nil || pair.IPv6 == nil {
			t.Fatalf("%s missing dual-stack verdict: %+v", svc, pair)
		}
	}
	if report.Services["google"].IPv4.Status != StatusRestricted {
		t.Fatalf("google status = %q, want restricted on /sorry", report.Services["google"].IPv4.Status)
	}
	if report.Services["reddit"].IPv4.Status != StatusBlocked {
		t.Fatalf("reddit status = %q, want blocked", report.Services["reddit"].IPv4.Status)
	}
	if report.Services["openai"].IPv4.Status != StatusBlocked || *report.Services["openai"].IPv4.Region != "HK" {
		t.Fatalf("openai = %+v, want blocked HK", report.Services["openai"].IPv4)
	}
	if report.Services["netflix"].IPv4.Status != StatusUnlocked || *report.Services["netflix"].IPv4.Region != "US" {
		t.Fatalf("netflix = %+v, want unlocked US", report.Services["netflix"].IPv4)
	}
	if report.Services["disney_plus"].IPv4.Status != StatusBlocked {
		t.Fatalf("disney_plus = %+v, want blocked", report.Services["disney_plus"].IPv4)
	}
	if report.Services["spotify"].IPv4.Status != StatusBlocked {
		t.Fatalf("spotify = %+v, want blocked", report.Services["spotify"].IPv4)
	}
}

func TestCheckerClaudeChallengeInSupportedRegionOmitsDetail(t *testing.T) {
	checker, _ := newFixtureChecker(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ip4":
			_, _ = w.Write([]byte("1.1.1.1"))
		case "/claude-trace":
			_, _ = w.Write([]byte("ip=1.1.1.1\nloc=JP\n"))
		case "/claude-login":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<html><title>Just a moment...</title></html>`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}, false)

	report := checker.Run(context.Background(), Request{
		Services: []string{"claude"},
		Families: []string{"ipv4"},
		Timeout:  3 * time.Second,
	})

	entry := report.Services["claude"].IPv4
	if entry == nil {
		t.Fatal("claude missing ipv4 result")
	}
	if entry.Status != StatusUnlocked {
		t.Fatalf("claude status = %q, want %q", entry.Status, StatusUnlocked)
	}
	if entry.Region == nil || *entry.Region != "JP" {
		t.Fatalf("claude region = %v, want JP", entry.Region)
	}
	if entry.Detail != nil {
		t.Fatalf("claude detail = %q, want nil", *entry.Detail)
	}
}
