package unlock

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var supportedOrder = []string{
	"google",
	"youtube",
	"facebook",
	"x",
	"instagram",
	"tiktok",
	"reddit",
	"openai",
	"claude",
	"gemini",
	"netflix",
	"disney_plus",
	"prime_video",
	"spotify",
}

var (
	reGoogleGl        = regexp.MustCompile(`(?i)(?:"gl"\s*:\s*"|gl=|countryCode"\s*:\s*"|country"\s*:\s*")([A-Z]{2})(?:"|&|\b)`)
	reGoogleCountryEl = regexp.MustCompile(`<div class="uU7dJb">([^<]{2,40})</div>`)
	reYouTubeGl       = regexp.MustCompile(`(?:"INNERTUBE_CONTEXT_GL"\s*:\s*"|"countryCode"\s*:\s*"|"gl"\s*:\s*")([A-Z]{2})"`)
	reMetaCountry     = regexp.MustCompile(`(?i)(?:"country_code"\s*:\s*"|"isoCountryCode"\s*:\s*"|"country"\s*:\s*"|"CURRENT_COUNTRY"\s*:\s*")([A-Z]{2})"`)
	reTikTokRegion    = regexp.MustCompile(`"(?:region|locationCreated)"\s*:\s*"([A-Z]{2})"`)
	rePrimeTerritory  = regexp.MustCompile(`"(?:currentTerritory|territory)"\s*:\s*"([A-Z]{2})"`)
	reGeminiRegion    = regexp.MustCompile(`(?:"countryCode"\s*:\s*"|"gl"\s*:\s*"|,"([A-Z]{2})",)(?:([A-Z]{2})")?`)
	rePathLocale      = regexp.MustCompile(`/([a-z]{2})-([a-z]{2})(?:/|$|\?)`)
	reNetflixOrigin   = regexp.MustCompile(`/([a-z]{2})(?:-[a-z]{2})?/title/`)
	reSpotifyMarket   = regexp.MustCompile(`(?:"market"\s*:\s*"|"country"\s*:\s*")([A-Z]{2})"`)
)

var googleCountryNameMap = map[string]string{
	"china":          "CN",
	"hong kong":      "HK",
	"taiwan":         "TW",
	"japan":          "JP",
	"singapore":      "SG",
	"united states":  "US",
	"united kingdom": "GB",
	"germany":        "DE",
	"france":         "FR",
	"netherlands":    "NL",
	"south korea":    "KR",
	"korea":          "KR",
	"canada":         "CA",
	"australia":      "AU",
	"india":          "IN",
	"brazil":         "BR",
	"malaysia":       "MY",
	"thailand":       "TH",
	"vietnam":        "VN",
	"indonesia":      "ID",
	"philippines":    "PH",
	"turkey":         "TR",
	"russia":         "RU",
	"switzerland":    "CH",
	"sweden":         "SE",
	"ireland":        "IE",
	"italy":          "IT",
	"spain":          "ES",
	"poland":         "PL",
}

var openaiBlockedRegions = map[string]bool{
	"CN": true, "HK": true, "MO": true, "RU": true, "BY": true, "KP": true, "IR": true, "SY": true,
}

var claudeBlockedRegions = map[string]bool{
	"CN": true, "HK": true, "MO": true, "RU": true, "BY": true, "KP": true, "IR": true, "SY": true,
}

func filterSupportedServices(requested []string) []string {
	if len(requested) == 0 {
		return append([]string(nil), supportedOrder...)
	}
	allowed := make(map[string]bool, len(supportedOrder))
	for _, key := range supportedOrder {
		allowed[key] = true
	}
	seen := make(map[string]bool, len(requested))
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		key := strings.TrimSpace(raw)
		if allowed[key] && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func (c *Checker) probeService(ctx context.Context, service, family string, timeout time.Duration) Entry {
	switch service {
	case "google":
		return c.probeGoogle(ctx, family, timeout)
	case "youtube":
		return c.probeYouTube(ctx, family, timeout)
	case "facebook":
		return c.probeFacebook(ctx, family, timeout)
	case "x":
		return c.probeX(ctx, family, timeout)
	case "instagram":
		return c.probeInstagram(ctx, family, timeout)
	case "tiktok":
		return c.probeTikTok(ctx, family, timeout)
	case "reddit":
		return c.probeReddit(ctx, family, timeout)
	case "openai":
		return c.probeOpenAI(ctx, family, timeout)
	case "claude":
		return c.probeClaude(ctx, family, timeout)
	case "gemini":
		return c.probeGemini(ctx, family, timeout)
	case "netflix":
		return c.probeNetflix(ctx, family, timeout)
	case "disney_plus":
		return c.probeDisneyPlus(ctx, family, timeout)
	case "prime_video":
		return c.probePrimeVideo(ctx, family, timeout)
	case "spotify":
		return c.probeSpotify(ctx, family, timeout)
	default:
		return Entry{Status: StatusError, Detail: strPtr("unsupported service")}
	}
}

func (c *Checker) probeGoogle(ctx context.Context, family string, timeout time.Duration) Entry {
	captcha := false
	var region *string

	if c.Endpoints.GoogleSearch != "" {
		reply, err := c.fetch(ctx, family, timeout, c.Endpoints.GoogleSearch, false, map[string]string{
			"Cookie": "CONSENT=YES+cb",
		})
		if err != nil {
			return errorEntry(err)
		}
		if reply.status == http.StatusTooManyRequests ||
			strings.Contains(strings.ToLower(reply.location), "/sorry/") ||
			strings.Contains(strings.ToLower(reply.body), "google.com/sorry") ||
			strings.Contains(strings.ToLower(reply.body), "g-recaptcha") {
			captcha = true
		}
		region = extractGoogleRegion(reply)
	}

	if region == nil && c.Endpoints.GoogleHome != "" {
		reply, err := c.fetch(ctx, family, timeout, c.Endpoints.GoogleHome, true, map[string]string{
			"Cookie": "CONSENT=YES+cb",
		})
		if err != nil && !captcha {
			return errorEntry(err)
		}
		if err == nil {
			if reply.status == http.StatusTooManyRequests ||
				strings.Contains(strings.ToLower(reply.finalURL), "/sorry/") ||
				strings.Contains(strings.ToLower(reply.body), "google.com/sorry") {
				captcha = true
			}
			region = extractGoogleRegion(reply)
		}
	}

	// Fallback: YouTube GL shares Google's geo-attribution when Google homepage omits a country footer.
	if region == nil && c.Endpoints.YouTubePremium != "" {
		if yt, err := c.fetch(ctx, family, timeout, c.Endpoints.YouTubePremium, true, nil); err == nil {
			if match := reYouTubeGl.FindStringSubmatch(yt.body); len(match) == 2 {
				region = regionPtr(match[1])
			}
		}
	}

	if region != nil && *region == "CN" {
		detail := "Google 地区归属 CN（送中）"
		if captcha {
			detail = "Google 归属 CN（送中）且触发人机验证"
		}
		return Entry{Status: StatusRestricted, Region: region, Detail: strPtr(detail)}
	}
	if captcha {
		return Entry{Status: StatusRestricted, Region: region, Detail: strPtr("触发 Google 人机验证")}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func extractGoogleRegion(reply httpReply) *string {
	for _, candidate := range []string{reply.location, reply.finalURL} {
		if code := googleDomainRegion(candidate); code != nil {
			return code
		}
	}
	if match := reGoogleCountryEl.FindStringSubmatch(reply.body); len(match) == 2 {
		name := strings.ToLower(strings.TrimSpace(match[1]))
		if code, ok := googleCountryNameMap[name]; ok {
			return regionPtr(code)
		}
	}
	if match := reGoogleGl.FindStringSubmatch(reply.body); len(match) == 2 {
		return regionPtr(match[1])
	}
	return nil
}

func googleDomainRegion(raw string) *string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	host := strings.ToLower(parsed.Hostname())
	switch {
	case strings.HasSuffix(host, ".google.cn"):
		return regionPtr("CN")
	case strings.HasSuffix(host, ".google.com.hk"):
		return regionPtr("HK")
	case strings.HasSuffix(host, ".google.com.tw"):
		return regionPtr("TW")
	case strings.HasSuffix(host, ".google.co.jp"):
		return regionPtr("JP")
	case strings.HasSuffix(host, ".google.com.sg"):
		return regionPtr("SG")
	case strings.HasSuffix(host, ".google.co.uk"):
		return regionPtr("GB")
	case strings.HasSuffix(host, ".google.de"):
		return regionPtr("DE")
	case strings.HasSuffix(host, ".google.fr"):
		return regionPtr("FR")
	case strings.HasSuffix(host, ".google.co.kr"):
		return regionPtr("KR")
	case strings.HasSuffix(host, ".google.ca"):
		return regionPtr("CA")
	case strings.HasSuffix(host, ".google.com.au"):
		return regionPtr("AU")
	}
	return nil
}

func (c *Checker) probeYouTube(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.YouTubePremium, true, map[string]string{
		"Cookie": "CONSENT=YES+cb",
	})
	if err != nil {
		return errorEntry(err)
	}
	if reply.status >= 400 {
		return Entry{Status: StatusBlocked, Detail: formatStatusDetail("YouTube 请求受阻", reply.status)}
	}
	var region *string
	if match := reYouTubeGl.FindStringSubmatch(reply.body); len(match) == 2 {
		region = regionPtr(match[1])
	}
	lower := strings.ToLower(reply.body)
	if region != nil && *region == "CN" {
		return Entry{Status: StatusRestricted, Region: region, Detail: strPtr("YouTube 地区归属 CN（送中）")}
	}
	if strings.Contains(lower, "youtube premium is not available in your country") ||
		strings.Contains(lower, "premium_not_available") {
		return Entry{Status: StatusRestricted, Region: region, Detail: strPtr("YouTube Premium 地区不支持")}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func (c *Checker) probeFacebook(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.FacebookHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	if reply.status == http.StatusForbidden || reply.status == http.StatusUnavailableForLegalReasons {
		return Entry{Status: StatusBlocked, Detail: formatStatusDetail("Facebook 访问被拒", reply.status)}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("Facebook 上游异常", reply.status)}
	}
	var region *string
	if match := reMetaCountry.FindStringSubmatch(reply.body); len(match) == 2 {
		region = regionPtr(match[1])
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func (c *Checker) probeX(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.XHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	lower := strings.ToLower(reply.body)
	if reply.status == http.StatusForbidden || reply.status == http.StatusUnavailableForLegalReasons {
		return Entry{Status: StatusBlocked, Detail: formatStatusDetail("X 访问受阻", reply.status)}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("X 上游异常", reply.status)}
	}
	var region *string
	if h := reply.headers.Get("Cf-Ipcountry"); h != "" {
		region = regionPtr(h)
	}
	if region == nil {
		if match := reMetaCountry.FindStringSubmatch(reply.body); len(match) == 2 {
			region = regionPtr(match[1])
		}
	}
	if strings.Contains(lower, "challenge-platform") || strings.Contains(lower, "cf-chl") {
		return Entry{Status: StatusRestricted, Region: region, Detail: strPtr("触发 Cloudflare 验证")}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func (c *Checker) probeInstagram(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.InstagramHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	if reply.status == http.StatusForbidden || reply.status == http.StatusUnavailableForLegalReasons {
		return Entry{Status: StatusBlocked, Detail: formatStatusDetail("Instagram 访问被拒", reply.status)}
	}
	if reply.status == http.StatusTooManyRequests {
		return Entry{Status: StatusRestricted, Detail: strPtr("Instagram 触发限流")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("Instagram 上游异常", reply.status)}
	}
	var region *string
	if match := reMetaCountry.FindStringSubmatch(reply.body); len(match) == 2 {
		region = regionPtr(match[1])
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func (c *Checker) probeTikTok(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.TikTokHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	lower := strings.ToLower(reply.body)
	var region *string
	if match := reTikTokRegion.FindStringSubmatch(reply.body); len(match) == 2 {
		region = regionPtr(match[1])
	}
	if reply.status == http.StatusForbidden || reply.status == http.StatusUnavailableForLegalReasons ||
		strings.Contains(lower, "service is not available") ||
		(region != nil && (*region == "CN" || *region == "HK")) {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("地区不支持或被拦截")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("TikTok 上游异常", reply.status)}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func (c *Checker) probeReddit(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.RedditHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	lower := strings.ToLower(reply.body)
	if reply.status == http.StatusForbidden ||
		strings.Contains(lower, "blocked by network security") ||
		strings.Contains(lower, "whoa there, pardner") {
		return Entry{Status: StatusBlocked, Detail: strPtr("IP 被 Reddit 安全策略拦截")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("Reddit 上游异常", reply.status)}
	}
	return Entry{Status: StatusUnlocked}
}

func (c *Checker) probeOpenAI(ctx context.Context, family string, timeout time.Duration) Entry {
	var region *string
	if c.Endpoints.OpenAITrace != "" {
		if trace, err := c.fetch(ctx, family, timeout, c.Endpoints.OpenAITrace, false, nil); err == nil && trace.status == http.StatusOK {
			region = regionPtr(parseTraceField(trace.body, "loc"))
		}
	}

	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.OpenAIStatus, false, nil)
	if err != nil {
		return errorEntry(err)
	}
	lower := strings.ToLower(reply.body)
	if strings.Contains(lower, "unsupported_country") || strings.Contains(lower, "country_not_supported") ||
		(region != nil && openaiBlockedRegions[*region]) {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("OpenAI 地区不支持")}
	}
	if reply.status == http.StatusForbidden || strings.Contains(lower, "access denied") || strings.Contains(lower, "cf-chl") {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("OpenAI IP 被拦截")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Region: region, Detail: formatStatusDetail("OpenAI 上游异常", reply.status)}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func (c *Checker) probeClaude(ctx context.Context, family string, timeout time.Duration) Entry {
	var region *string
	if c.Endpoints.ClaudeTrace != "" {
		if trace, err := c.fetch(ctx, family, timeout, c.Endpoints.ClaudeTrace, false, nil); err == nil && trace.status == http.StatusOK {
			region = regionPtr(parseTraceField(trace.body, "loc"))
		}
	}

	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.ClaudeLogin, false, nil)
	if err != nil {
		return errorEntry(err)
	}
	lowerLoc := strings.ToLower(reply.location)
	lowerBody := strings.ToLower(reply.body)
	if strings.Contains(lowerLoc, "unavailable") || strings.Contains(lowerBody, "app-unavailable") ||
		strings.Contains(lowerBody, "not available in your") ||
		(region != nil && claudeBlockedRegions[*region]) {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Claude 地区不支持")}
	}
	if reply.status == http.StatusForbidden {
		// Cloudflare bot challenge on /login for a supported region is reported as restricted rather than geo-blocked.
		if strings.Contains(lowerBody, "just a moment") || strings.Contains(lowerBody, "cf-chl") {
			if region != nil && !claudeBlockedRegions[*region] {
				return Entry{Status: StatusUnlocked, Region: region, Detail: strPtr("地区支持（网页需浏览器验证）")}
			}
			return Entry{Status: StatusRestricted, Region: region, Detail: strPtr("触发 Cloudflare 验证")}
		}
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Claude 访问被拒")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Region: region, Detail: formatStatusDetail("Claude 上游异常", reply.status)}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func (c *Checker) probeGemini(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.GeminiHome, true, map[string]string{
		"Cookie": "CONSENT=YES+cb",
	})
	if err != nil {
		return errorEntry(err)
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("Gemini 上游异常", reply.status)}
	}
	var region *string
	if match := reGeminiRegion.FindStringSubmatch(reply.body); len(match) >= 2 {
		if match[1] != "" {
			region = regionPtr(match[1])
		} else if len(match) >= 3 && match[2] != "" {
			region = regionPtr(match[2])
		}
	}
	if region == nil && c.Endpoints.YouTubePremium != "" {
		if yt, err := c.fetch(ctx, family, timeout, c.Endpoints.YouTubePremium, true, nil); err == nil {
			if match := reYouTubeGl.FindStringSubmatch(yt.body); len(match) == 2 {
				region = regionPtr(match[1])
			}
		}
	}

	lowerURL := strings.ToLower(reply.finalURL)
	lowerBody := strings.ToLower(reply.body)
	if reply.status == http.StatusForbidden ||
		strings.Contains(lowerURL, "/faq") ||
		strings.Contains(lowerBody, "isn't currently supported in your country") ||
		strings.Contains(lowerBody, "not supported in your country") ||
		(region != nil && (*region == "CN" || *region == "HK" || *region == "RU")) {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Gemini 地区不支持")}
	}
	if strings.Contains(reply.body, "45631641,null,true") || reply.status == http.StatusOK {
		return Entry{Status: StatusUnlocked, Region: region}
	}
	return Entry{Status: StatusRestricted, Region: region, Detail: formatStatusDetail("Gemini 状态异常", reply.status)}
}

func (c *Checker) probeNetflix(ctx context.Context, family string, timeout time.Duration) Entry {
	nonOrig, err := c.fetch(ctx, family, timeout, c.Endpoints.NetflixTitle, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	if nonOrig.status == http.StatusOK {
		region := extractNetflixRegion(nonOrig)
		return Entry{Status: StatusUnlocked, Region: region, Detail: strPtr("完整解锁")}
	}
	if nonOrig.status == http.StatusForbidden {
		return Entry{Status: StatusBlocked, Detail: strPtr("Netflix IP 被封锁")}
	}

	// Non-original returned 404/unavailable; check an originals-only title.
	orig, err := c.fetch(ctx, family, timeout, c.Endpoints.NetflixOriginals, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	if orig.status == http.StatusOK {
		region := extractNetflixRegion(orig)
		return Entry{Status: StatusRestricted, Region: region, Detail: strPtr("仅解锁自制剧")}
	}
	return Entry{Status: StatusBlocked, Detail: strPtr("Netflix 不可用")}
}

func extractNetflixRegion(reply httpReply) *string {
	// Check explicit locale prefixes first so a bare X-Originating-URL never masks /jp-en/title/.
	for _, raw := range []string{reply.location, reply.finalURL, reply.headers.Get("X-Originating-URL")} {
		if raw == "" {
			continue
		}
		if match := reNetflixOrigin.FindStringSubmatch(strings.ToLower(raw)); len(match) == 2 {
			return regionPtr(match[1])
		}
	}
	for _, raw := range []string{reply.finalURL, reply.location, reply.headers.Get("X-Originating-URL")} {
		if strings.Contains(strings.ToLower(raw), "/title/") {
			return regionPtr("US")
		}
	}
	return nil
}

const disneyClientToken = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"

func (c *Checker) probeDisneyPlus(ctx context.Context, family string, timeout time.Duration) Entry {
	if c.Endpoints.DisneyPlusAPI != "" {
		payload := `{"query":"mutation registerDevice($input: RegisterDeviceInput!) { registerDevice(registerDevice: $input) { grant { grantType assertion } } }","variables":{"input":{"applicationRuntime":"chrome","attributes":{"operatingSystem":"Windows","operatingSystemVersion":"10.0"},"deviceFamily":"browser","deviceLanguage":"en","deviceProfile":"macosx"}}}`
		reply, err := c.post(ctx, family, timeout, c.Endpoints.DisneyPlusAPI, payload, "application/json", map[string]string{
			"Authorization": "Bearer " + disneyClientToken,
		})
		if err != nil {
			return errorEntry(err)
		}
		lower := strings.ToLower(reply.body)
		if reply.status == http.StatusForbidden ||
			strings.Contains(lower, "forbidden location") ||
			strings.Contains(lower, "unauthorized.client") ||
			strings.Contains(lower, "not available in your") {
			return Entry{Status: StatusBlocked, Detail: strPtr("Disney+ 地区不支持或 IP 被封锁")}
		}
		var doc struct {
			Data struct {
				RegisterDevice struct {
					Grant struct {
						Assertion string `json:"assertion"`
					} `json:"grant"`
				} `json:"registerDevice"`
			} `json:"data"`
		}
		if json.Unmarshal([]byte(reply.body), &doc) == nil && doc.Data.RegisterDevice.Grant.Assertion != "" {
			region := extractJWTCountry(doc.Data.RegisterDevice.Grant.Assertion)
			return Entry{Status: StatusUnlocked, Region: region}
		}
	}

	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.DisneyPlusHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	lowerURL := strings.ToLower(reply.finalURL)
	lowerBody := strings.ToLower(reply.body)
	region := extractLocaleRegion(reply.finalURL)
	if reply.status == http.StatusForbidden ||
		strings.Contains(lowerURL, "unavailable") ||
		strings.Contains(lowerURL, "/sorry") ||
		strings.Contains(lowerURL, "/preview") ||
		strings.Contains(lowerBody, "not available in your region") {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Disney+ 地区不支持或被封锁")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("Disney+ 上游异常", reply.status)}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func extractJWTCountry(token string) *string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims struct {
		Location struct {
			CountryCode string `json:"countryCode"`
		} `json:"location"`
		Country string `json:"country"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	if code := regionPtr(claims.Location.CountryCode); code != nil {
		return code
	}
	return regionPtr(claims.Country)
}

func (c *Checker) probePrimeVideo(ctx context.Context, family string, timeout time.Duration) Entry {
	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.PrimeVideoHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	lowerBody := strings.ToLower(reply.body)
	var region *string
	if match := rePrimeTerritory.FindStringSubmatch(reply.body); len(match) == 2 {
		region = regionPtr(match[1])
	}
	if reply.status == http.StatusForbidden ||
		strings.Contains(lowerBody, "isgeoblocked\":true") ||
		strings.Contains(lowerBody, "not available in your location") {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Prime Video 地区不支持或被封锁")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("Prime Video 上游异常", reply.status)}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

const spotifySignupPayload = "birth_day=11&birth_month=11&birth_year=1999&collect_personal_info=undefined&creation_flow=&creation_point=https%3A%2F%2Fwww.spotify.com%2Fhk-en%2F&displayname=test&gender=male&iagree=1&key=a1e486e2729f46d6bb368d6b2bcda326&platform=www&referrer=&send-email=0&thirdpartyemail=0&identifier_token=AgE6TUhGOFFg"

func (c *Checker) probeSpotify(ctx context.Context, family string, timeout time.Duration) Entry {
	if c.Endpoints.SpotifySignup != "" {
		reply, err := c.post(ctx, family, timeout, c.Endpoints.SpotifySignup, spotifySignupPayload, "application/x-www-form-urlencoded", nil)
		if err != nil {
			return errorEntry(err)
		}
		var doc struct {
			Status  int    `json:"status"`
			Country string `json:"country"`
		}
		if json.Unmarshal([]byte(reply.body), &doc) == nil && doc.Status != 0 {
			region := regionPtr(doc.Country)
			switch doc.Status {
			case 320:
				return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Spotify 识别为代理/机房 IP")}
			case 301:
				return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Spotify 地区不支持")}
			default:
				if region != nil || doc.Status == 1 || doc.Status == 311 {
					return Entry{Status: StatusUnlocked, Region: region}
				}
			}
		}
	}

	reply, err := c.fetch(ctx, family, timeout, c.Endpoints.SpotifyHome, true, nil)
	if err != nil {
		return errorEntry(err)
	}
	lowerBody := strings.ToLower(reply.body)
	region := extractLocaleRegion(reply.finalURL)
	if region == nil {
		if match := reSpotifyMarket.FindStringSubmatch(reply.body); len(match) == 2 {
			region = regionPtr(match[1])
		}
	}
	if reply.status == http.StatusForbidden ||
		strings.Contains(lowerBody, "spotify is currently not available in your country") {
		return Entry{Status: StatusBlocked, Region: region, Detail: strPtr("Spotify 地区不支持")}
	}
	if reply.status >= 500 {
		return Entry{Status: StatusError, Detail: formatStatusDetail("Spotify 上游异常", reply.status)}
	}
	return Entry{Status: StatusUnlocked, Region: region}
}

func extractLocaleRegion(raw string) *string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	path := strings.ToLower(parsed.Path)
	if match := rePathLocale.FindStringSubmatch(path); len(match) == 3 {
		first, second := match[1], match[2]
		switch {
		case isLanguageOnly(first) && !isLanguageOnly(second):
			return regionPtr(second)
		case isLanguageOnly(second) && !isLanguageOnly(first):
			return regionPtr(first)
		default:
			return regionPtr(second)
		}
	}
	return nil
}

func isLanguageOnly(code string) bool {
	switch code {
	case "en", "zh", "ja", "ko", "pt", "es", "hi", "ar", "vi":
		return true
	default:
		return false
	}
}
