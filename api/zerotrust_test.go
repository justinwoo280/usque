package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testJWT(exp time.Time) string {
	encode := func(value string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(value))
	}
	return encode(`{"alg":"RS256","typ":"JWT"}`) + "." + encode(fmt.Sprintf(`{"exp":%d}`, exp.Unix())) + ".signature"
}

func TestParseZeroTrustEnrollmentCallback(t *testing.T) {
	expiry := time.Now().Add(time.Minute)
	token := testJWT(expiry)
	got, err := parseZeroTrustEnrollmentCallback(
		"com.cloudflare.warp://team.cloudflareaccess.com/auth?token="+token,
		"https://team.cloudflareaccess.com",
	)
	if err != nil {
		t.Fatal(err)
	}
	if got.Value != token || got.ExpiresAt.Unix() != expiry.Unix() {
		t.Fatalf("unexpected token: %#v", got)
	}
}

func TestZeroTrustTeamDomain(t *testing.T) {
	for _, team := range []string{
		"opcoia",
		"opcoia.cloudflareaccess.com",
		"https://opcoia.cloudflareaccess.com",
	} {
		got, err := zeroTrustTeamDomain(team)
		if err != nil {
			t.Fatalf("team %q: %v", team, err)
		}
		if got != "https://opcoia.cloudflareaccess.com" {
			t.Fatalf("team %q normalized to %q", team, got)
		}
	}
}

func TestParseZeroTrustEnrollmentCallbackRejectsWrongTeamAndExpired(t *testing.T) {
	valid := testJWT(time.Now().Add(time.Minute))
	if _, err := parseZeroTrustEnrollmentCallback("com.cloudflare.warp://other.cloudflareaccess.com/auth?token="+valid, "https://team.cloudflareaccess.com"); err == nil {
		t.Fatal("accepted callback for another team")
	}
	if _, err := parseZeroTrustEnrollmentCallback("com.cloudflare.warp://team.cloudflareaccess.com/auth?token="+testJWT(time.Now().Add(-time.Minute)), "https://team.cloudflareaccess.com"); err == nil {
		t.Fatal("accepted expired JWT")
	}
}

func TestZeroTrustServiceTokenProviderReadsRedirectAndCaches(t *testing.T) {
	token := testJWT(time.Now().Add(time.Minute))
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("CF-Access-Client-Id") != "id.access" || r.Header.Get("CF-Access-Client-Secret") != "secret" {
			t.Fatalf("missing service-token headers")
		}
		w.Header().Set("Location", "com.cloudflare.warp://"+r.Host+"/auth?token="+token)
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()

	p := &ZeroTrustServiceTokenProvider{
		teamDomain:    strings.TrimSuffix(server.URL, "/"),
		clientID:      "id.access",
		clientSecret:  "secret",
		client:        server.Client(),
		refreshBefore: 15 * time.Second,
	}
	// The test server cannot use the production team host. Exercise the same
	// exchange through the low-level helper with the test endpoint instead.
	got, err := fetchZeroTrustEnrollmentToken(context.Background(), server.Client(), p.teamDomain, p.clientID, p.clientSecret)
	if err != nil {
		t.Fatal(err)
	}
	if got.Value != token {
		t.Fatalf("unexpected fetched token: %q", got.Value)
	}

	// Validate the provider cache independently of its network endpoint.
	p.teamDomain = "https://team.cloudflareaccess.com"
	p.client = &http.Client{}
	p.cached = ZeroTrustEnrollmentToken{Value: token, ExpiresAt: time.Now().Add(time.Minute)}
	cached, err := p.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cached.Value != token {
		t.Fatalf("provider did not return cached token")
	}
	if requests.Load() != 1 {
		t.Fatalf("unexpected test server requests: %d", requests.Load())
	}
}

func TestCallbackFromHTML(t *testing.T) {
	token := testJWT(time.Now().Add(time.Minute))
	body := `<html><head><meta http-equiv="refresh" content="0;url=com.cloudflare.warp://team.cloudflareaccess.com/auth?token=` + token + `"></head></html>`
	callback, err := callbackFromHTML([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(callback, token) {
		t.Fatalf("callback does not contain token: %q", callback)
	}
}
