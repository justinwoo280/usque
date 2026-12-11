package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	stdhtml "html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	xhtml "golang.org/x/net/html"
)

const (
	zeroTrustAuthPath        = "/warp"
	zeroTrustDefaultRefresh  = 15 * time.Second
	zeroTrustResponseMaxSize = 256 << 10
)

// ZeroTrustEnrollmentToken is the short-lived Access assertion returned by
// the Zero Trust /warp enrollment page. It is intentionally not persisted in
// a usque config: it is only an input to the registration API.
type ZeroTrustEnrollmentToken struct {
	Value     string
	ExpiresAt time.Time
}

// ZeroTrustServiceTokenProvider obtains and briefly caches enrollment JWTs
// using an Access Service Token. The service-token secret is kept in memory
// only; callers are responsible for obtaining it from a secure source.
type ZeroTrustServiceTokenProvider struct {
	teamDomain    string
	clientID      string
	clientSecret  string
	client        *http.Client
	refreshBefore time.Duration

	mu     sync.Mutex
	cached ZeroTrustEnrollmentToken
}

// NewZeroTrustServiceTokenProvider creates a provider for a single-label
// Cloudflare Zero Trust team name, or a full *.cloudflareaccess.com domain.
func NewZeroTrustServiceTokenProvider(team, clientID, clientSecret string) (*ZeroTrustServiceTokenProvider, error) {
	domain, err := zeroTrustTeamDomain(team)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(clientID) == "" {
		return nil, errors.New("zero trust service-token client ID is empty")
	}
	if strings.TrimSpace(clientSecret) == "" {
		return nil, errors.New("zero trust service-token client secret is empty")
	}

	return &ZeroTrustServiceTokenProvider{
		teamDomain:    domain,
		clientID:      clientID,
		clientSecret:  clientSecret,
		client:        &http.Client{Timeout: 15 * time.Second},
		refreshBefore: zeroTrustDefaultRefresh,
	}, nil
}

// Token returns a valid enrollment assertion, refreshing it when it is close
// to expiry. A request is made at most once per valid cached assertion under
// normal sequential use.
func (p *ZeroTrustServiceTokenProvider) Token(ctx context.Context) (ZeroTrustEnrollmentToken, error) {
	if p == nil {
		return ZeroTrustEnrollmentToken{}, errors.New("nil zero trust token provider")
	}

	p.mu.Lock()
	cached := p.cached
	p.mu.Unlock()
	if tokenUsable(cached, time.Now(), p.refreshBefore) {
		return cached, nil
	}

	fresh, err := fetchZeroTrustEnrollmentToken(ctx, p.client, p.teamDomain, p.clientID, p.clientSecret)
	if err != nil {
		return ZeroTrustEnrollmentToken{}, err
	}

	p.mu.Lock()
	p.cached = fresh
	p.mu.Unlock()
	return fresh, nil
}

// Refresh discards the cached assertion and obtains a new one immediately.
// This is useful after the registration endpoint reports an expired JWT.
func (p *ZeroTrustServiceTokenProvider) Refresh(ctx context.Context) (ZeroTrustEnrollmentToken, error) {
	if p == nil {
		return ZeroTrustEnrollmentToken{}, errors.New("nil zero trust token provider")
	}
	p.mu.Lock()
	p.cached = ZeroTrustEnrollmentToken{}
	p.mu.Unlock()
	return p.Token(ctx)
}

// FetchZeroTrustEnrollmentToken performs one uncached Service Token exchange.
func FetchZeroTrustEnrollmentToken(ctx context.Context, team, clientID, clientSecret string) (ZeroTrustEnrollmentToken, error) {
	domain, err := zeroTrustTeamDomain(team)
	if err != nil {
		return ZeroTrustEnrollmentToken{}, err
	}
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" {
		return ZeroTrustEnrollmentToken{}, errors.New("zero trust service-token credentials are incomplete")
	}
	return fetchZeroTrustEnrollmentToken(ctx, &http.Client{Timeout: 15 * time.Second}, domain, clientID, clientSecret)
}

func fetchZeroTrustEnrollmentToken(ctx context.Context, client *http.Client, teamDomain, clientID, clientSecret string) (ZeroTrustEnrollmentToken, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// The enrollment JWT is carried in the Location header. Following the
		// custom com.cloudflare.warp scheme would hide it or fail in net/http.
		return http.ErrUseLastResponse
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, teamDomain+zeroTrustAuthPath, nil)
	if err != nil {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("create Zero Trust enrollment request: %w", err)
	}
	req.Header.Set("CF-Access-Client-Id", clientID)
	req.Header.Set("CF-Access-Client-Secret", clientSecret)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")

	resp, err := clientCopy.Do(req)
	if err != nil {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("request Zero Trust enrollment token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := resp.Header.Get("Location")
		if location == "" {
			return ZeroTrustEnrollmentToken{}, fmt.Errorf("Zero Trust enrollment returned %s without a callback Location", resp.Status)
		}
		return parseZeroTrustEnrollmentCallback(location, teamDomain)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, zeroTrustResponseMaxSize+1))
	if err != nil {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("read Zero Trust enrollment response: %w", err)
	}
	if len(body) > zeroTrustResponseMaxSize {
		return ZeroTrustEnrollmentToken{}, errors.New("Zero Trust enrollment response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("Zero Trust enrollment returned %s", resp.Status)
	}

	callback, err := callbackFromHTML(body)
	if err != nil {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("parse Zero Trust enrollment response: %w", err)
	}
	return parseZeroTrustEnrollmentCallback(callback, teamDomain)
}

func zeroTrustTeamDomain(team string) (string, error) {
	raw := strings.TrimSpace(team)
	if raw == "" {
		return "", errors.New("Zero Trust team is empty")
	}
	if !strings.Contains(raw, "://") {
		if strings.ContainsAny(raw, "/?#") {
			return "", fmt.Errorf("invalid Zero Trust team %q", team)
		}
		if !strings.HasSuffix(strings.ToLower(raw), ".cloudflareaccess.com") {
			raw += ".cloudflareaccess.com"
		}
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() != "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid Zero Trust team %q: use a team name or https://<team>.cloudflareaccess.com", team)
	}
	if !strings.HasSuffix(strings.ToLower(u.Hostname()), ".cloudflareaccess.com") {
		return "", fmt.Errorf("invalid Zero Trust team %q: host must end in .cloudflareaccess.com", team)
	}
	return "https://" + strings.ToLower(u.Hostname()), nil
}

func parseZeroTrustEnrollmentCallback(raw, teamDomain string) (ZeroTrustEnrollmentToken, error) {
	u, err := url.Parse(strings.TrimSpace(stdhtml.UnescapeString(raw)))
	if err != nil {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("invalid callback URL: %w", err)
	}
	teamURL, err := url.Parse(teamDomain)
	if err != nil {
		return ZeroTrustEnrollmentToken{}, err
	}
	if !strings.EqualFold(u.Hostname(), teamURL.Hostname()) || u.Path != "/auth" {
		return ZeroTrustEnrollmentToken{}, errors.New("callback is for a different Zero Trust team or has an unexpected path")
	}
	if u.Scheme != "com.cloudflare.warp" && u.Scheme != "https" {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("unexpected Zero Trust callback scheme %q", u.Scheme)
	}
	token := strings.TrimSpace(u.Query().Get("token"))
	if token == "" {
		return ZeroTrustEnrollmentToken{}, errors.New("Zero Trust callback has no token")
	}
	if len(token) > zeroTrustResponseMaxSize || strings.Count(token, ".") != 2 {
		return ZeroTrustEnrollmentToken{}, errors.New("Zero Trust callback token is not a compact JWT")
	}
	expiresAt, err := jwtExpiry(token)
	if err != nil {
		return ZeroTrustEnrollmentToken{}, fmt.Errorf("decode Zero Trust JWT expiry: %w", err)
	}
	if !expiresAt.After(time.Now()) {
		return ZeroTrustEnrollmentToken{}, errors.New("Zero Trust enrollment JWT is already expired")
	}
	return ZeroTrustEnrollmentToken{Value: token, ExpiresAt: expiresAt}, nil
}

func callbackFromHTML(body []byte) (string, error) {
	doc, err := xhtml.Parse(strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	var callback string
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		if callback != "" {
			return
		}
		if node.Type == xhtml.ElementNode {
			for _, attr := range node.Attr {
				value := strings.TrimSpace(stdhtml.UnescapeString(attr.Val))
				if strings.HasPrefix(strings.ToLower(value), "com.cloudflare.warp://") {
					callback = value
					return
				}
				if strings.EqualFold(node.Data, "meta") && strings.EqualFold(attr.Key, "content") {
					if index := strings.Index(strings.ToLower(value), "url="); index >= 0 {
						candidate := strings.Trim(strings.TrimSpace(value[index+4:]), "\"'")
						if strings.HasPrefix(strings.ToLower(candidate), "com.cloudflare.warp://") {
							callback = candidate
							return
						}
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	if callback == "" {
		return "", errors.New("no com.cloudflare.warp callback found")
	}
	return callback, nil
}

func jwtExpiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("JWT must have three segments")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		if payload, err = base64.URLEncoding.DecodeString(parts[1]); err != nil {
			return time.Time{}, err
		}
	}
	var claims struct {
		Exp json.Number `json:"exp"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.UseNumber()
	if err := decoder.Decode(&claims); err != nil {
		return time.Time{}, err
	}
	seconds, err := claims.Exp.Int64()
	if err != nil || seconds <= 0 {
		return time.Time{}, errors.New("JWT has no valid exp claim")
	}
	return time.Unix(seconds, 0), nil
}

func tokenUsable(token ZeroTrustEnrollmentToken, now time.Time, refreshBefore time.Duration) bool {
	return token.Value != "" && token.ExpiresAt.After(now.Add(refreshBefore))
}
