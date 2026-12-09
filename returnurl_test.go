package google_oidc_auth_middleware

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// testCookieSecret is the HMAC key in the secret file of setTestSecretFiles.
const testCookieSecret = "test-secret"

// setTestSecretFiles writes the cookie secret and the client secret to files
// and sets the file options of c.
func setTestSecretFiles(t *testing.T, c *Config) {
	t.Helper()
	c.Cookie.SecretFile = writeSecretFile(t, testCookieSecret)
	c.OIDC.ClientSecretFile = writeSecretFile(t, "test-client-secret")
}

func testReturnURLConfig(t *testing.T) *Config {
	t.Helper()
	c := CreateConfig()
	setTestSecretFiles(t, c)
	c.OIDC.ClientID = "test-client"
	c.Authorized.Emails = []string{"user@example.com"}
	return c
}

func TestReturnURLIgnoresUntrustedForwardedOrigin(t *testing.T) {
	c := testReturnURLConfig(t)
	h, err := New(context.Background(), http.NotFoundHandler(), c, "test")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/resource?x=1", nil)
	r.Host = "app.example.com"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "outside.example.net")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	csrf, err := newCSRFCookieFromRequest(cookieRequest(w.Result().Cookies()), newCookieSigner(testCookieSecret), csrfCookieName(c.Cookie.Name))
	if err != nil {
		t.Fatal(err)
	}
	if csrf.RedirectURL != "/resource?x=1" {
		t.Errorf("signed return URL = %q, want same-origin relative URL", csrf.RedirectURL)
	}
}

func cookieRequest(cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func TestReturnURLRejectsNetworkPath(t *testing.T) {
	for _, path := range []string{"//outside.example.net/path", "/\\outside.example.net/path", "/%2foutside.example.net/path", "/%5coutside.example.net/path"} {
		t.Run(path, func(t *testing.T) {
			c := testReturnURLConfig(t)
			h, err := New(context.Background(), http.NotFoundHandler(), c, "test")
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("X-Forwarded-Host", "app.example.com")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", w.Code)
			}
			for _, cookie := range w.Result().Cookies() {
				if cookie.Name == csrfCookieName(c.Cookie.Name) {
					t.Error("signed a return URL for an unsafe path")
				}
			}
		})
	}
}

func TestCentralReturnDefaultsToCookieDomain(t *testing.T) {
	c := testReturnURLConfig(t)
	c.OIDC.RedirectHost = "auth.example.com"
	c.Cookie.Domain = ".example.com"
	h, err := New(context.Background(), http.NotFoundHandler(), c, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, proto, host, want string
		status                  int
	}{
		{"sibling app", "https", "app1.example.com", "https://app1.example.com/resource", http.StatusSeeOther},
		{"new sibling app", "https", "new.example.com", "https://new.example.com/resource", http.StatusSeeOther},
		{"parent domain", "https", "example.com", "https://example.com/resource", http.StatusSeeOther},
		{"nested subdomain with port", "https", "app.team.example.com:8443", "https://app.team.example.com:8443/resource", http.StatusSeeOther},
		{"unrelated host", "https", "outside.net", "", http.StatusBadRequest},
		{"lookalike suffix", "https", "notexample.com", "", http.StatusBadRequest},
		{"suffix with extra label", "https", "app.example.com.outside.net", "", http.StatusBadRequest},
		{"wrong scheme", "http", "app.example.com", "", http.StatusBadRequest},
		{"userinfo", "https", "app.example.com@outside.net", "", http.StatusBadRequest},
		{"host list", "https", "app.example.com, outside.net", "", http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/resource", nil)
			r.Header.Set("X-Forwarded-Proto", tt.proto)
			r.Header.Set("X-Forwarded-Host", tt.host)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d", w.Code, tt.status)
			}
			if tt.want == "" {
				if len(w.Result().Cookies()) != 0 {
					t.Error("signed a disallowed return origin")
				}
				return
			}
			csrf, err := newCSRFCookieFromRequest(cookieRequest(w.Result().Cookies()), newCookieSigner(testCookieSecret), csrfCookieName(c.Cookie.Name))
			if err != nil {
				t.Fatal(err)
			}
			if csrf.RedirectURL != tt.want {
				t.Errorf("signed return URL = %q, want %q", csrf.RedirectURL, tt.want)
			}
		})
	}
}

func TestCentralReturnDefaultsToHTTPWhenInsecure(t *testing.T) {
	c := testReturnURLConfig(t)
	c.OIDC.RedirectHost = "auth.localhost"
	c.Cookie.Domain = ".localhost"
	c.Cookie.Insecure = true
	for _, host := range []string{"localhost", "app.localhost"} {
		if !allowedReturnOrigin("http://"+host, c) {
			t.Errorf("HTTP return origin at %s was rejected", host)
		}
	}
	if allowedReturnOrigin("http://notlocalhost", c) {
		t.Error("lookalike localhost origin was accepted")
	}
}

func TestCentralReturnURL(t *testing.T) {
	c := testReturnURLConfig(t)
	c.OIDC.RedirectHost = "auth.example.com"
	c.Cookie.Domain = ".example.com"
	c.OIDC.ReturnURLOrigins = []string{"https://app1.example.com", "https://app2.example.com:8443"}
	h, err := New(context.Background(), http.NotFoundHandler(), c, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, proto, host, want string
		status                  int
	}{
		{"listed subdomain", "https", "app1.example.com", "https://app1.example.com/resource?x=1", http.StatusSeeOther},
		{"listed subdomain with port", "https", "app2.example.com:8443", "https://app2.example.com:8443/resource?x=1", http.StatusSeeOther},
		{"unlisted sibling", "https", "app3.example.com", "", http.StatusBadRequest},
		{"different scheme", "http", "app1.example.com", "", http.StatusBadRequest},
		{"suffix lookalike", "https", "app1.example.com.outside.net", "", http.StatusBadRequest},
		{"user info", "https", "app1.example.com@outside.net", "", http.StatusBadRequest},
		{"forwarded host list", "https", "app1.example.com, outside.net", "", http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/resource?x=1", nil)
			r.Header.Set("X-Forwarded-Proto", tt.proto)
			r.Header.Set("X-Forwarded-Host", tt.host)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d", w.Code, tt.status)
			}
			if tt.want == "" {
				if len(w.Result().Cookies()) != 0 {
					t.Error("signed an unlisted return origin")
				}
				return
			}
			csrf, err := newCSRFCookieFromRequest(cookieRequest(w.Result().Cookies()), newCookieSigner(testCookieSecret), csrfCookieName(c.Cookie.Name))
			if err != nil {
				t.Fatal(err)
			}
			if csrf.RedirectURL != tt.want {
				t.Errorf("signed return URL = %q, want %q", csrf.RedirectURL, tt.want)
			}
		})
	}
}

func TestReturnOriginConfigValidation(t *testing.T) {
	for _, tt := range []struct {
		origin string
		valid  bool
	}{
		{"https://app.example.com", true},
		{"https://app.example.com:8443", true},
		{"http://localhost:8080", false},
		{"https://*.example.com", false},
		{"https://app.example.com/", false},
		{"https://app.example.com/path", false},
		{"https://app.example.com?next=x", false},
		{"https://app.example.com#fragment", false},
		{"https://user@app.example.com", false},
		{"https://app.example.com@outside.net", false},
		{"https://app.example.com:bad", false},
		{"https://App.Example.com", false},
		{"https://app.example.com:443", false},
		{"https://app.example.com:80", true},
		{"https://example.com", true},
		{"https://a.b.example.com", true},
		{"https://outside.net", false},
		{"https://notexample.com", false},
		{"https://example.com.outside.net", false},
		{"https://com", false},
	} {
		t.Run(tt.origin, func(t *testing.T) {
			c := testReturnURLConfig(t)
			c.OIDC.RedirectHost = "auth.example.com"
			c.Cookie.Domain = ".example.com"
			c.OIDC.ReturnURLOrigins = []string{tt.origin}
			_, err := New(context.Background(), http.NotFoundHandler(), c, "test")
			if (err == nil) != tt.valid {
				t.Errorf("New() error = %v, want valid = %v", err, tt.valid)
			}
		})
	}
	c := testReturnURLConfig(t)
	c.OIDC.ReturnURLOrigins = []string{"https://app.example.com"}
	if _, err := New(context.Background(), http.NotFoundHandler(), c, "test"); err == nil || !strings.Contains(err.Error(), "requires oidc.redirectHost") {
		t.Errorf("New() error = %v, want returnURLOrigins requires redirectHost", err)
	}
	c = testReturnURLConfig(t)
	c.OIDC.RedirectHost = "auth.example.com"
	c.Cookie.Domain = ".example.com"
	c.OIDC.ReturnURLOrigins = []string{"https://app1.example.com", "https://outside.net"}
	if _, err := New(context.Background(), http.NotFoundHandler(), c, "test"); err == nil ||
		!strings.Contains(err.Error(), `"https://outside.net"`) || !strings.Contains(err.Error(), `".example.com"`) {
		t.Errorf("New() error = %v, want error naming the entry and cookie.domain", err)
	}
	c = testReturnURLConfig(t)
	c.Cookie.Insecure = true
	c.Cookie.Domain = ".example.com"
	c.OIDC.RedirectHost = "auth.example.com"
	c.OIDC.ReturnURLOrigins = []string{"http://app.example.com:8080"}
	if _, err := New(context.Background(), http.NotFoundHandler(), c, "test"); err != nil {
		t.Errorf("New() with cookie.insecure and HTTP return origin: %v", err)
	}
}

func TestHostInCookieDomain(t *testing.T) {
	for _, tt := range []struct {
		host, domain string
		want         bool
	}{
		{"example.com", ".example.com", true},
		{"app.example.com", ".example.com", true},
		{"App.Example.COM", ".example.com", true},
		{"a.b.example.com", ".example.com", true},
		{"notexample.com", ".example.com", false},
		{"example.com.outside.net", ".example.com", false},
		{"outside.net", ".example.com", false},
		{"com", ".example.com", false},
		{"app.example.com", "", false},
	} {
		if got := hostInCookieDomain(tt.host, tt.domain); got != tt.want {
			t.Errorf("hostInCookieDomain(%q, %q) = %v, want %v", tt.host, tt.domain, got, tt.want)
		}
	}
}

func TestValidateReturnURL(t *testing.T) {
	for _, tt := range []struct {
		name, raw     string
		central, list bool
		valid         bool
	}{
		{"same-origin path", "/resource?x=1", false, false, true},
		{"absolute destination without central callback", "https://app.example.com/resource", false, false, false},
		{"allowed central destination", "https://app.example.com/resource", true, true, true},
		{"relative central destination", "/resource", true, true, false},
		{"external destination", "https://outside.net/resource", true, true, false},
		{"new sibling without list", "https://new.example.com/resource", true, false, true},
		{"lookalike sibling without list", "https://notexample.com/resource", true, false, false},
		{"external destination without central callback", "https://outside.net/resource", false, false, false},
		{"scheme-relative", "//outside.net/resource", false, false, false},
		{"backslash", "/\\outside.net/resource", false, false, false},
		{"encoded network path", "/%2foutside.net/resource", false, false, false},
		{"url fragment", "/resource#fragment", false, false, false},
		{"javascript scheme", "javascript:alert(1)", false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := testReturnURLConfig(t)
			if tt.central {
				c.OIDC.RedirectHost = "auth.example.com"
				c.Cookie.Domain = ".example.com"
				if tt.list {
					c.OIDC.ReturnURLOrigins = []string{"https://app.example.com"}
				}
			}
			if err := validateReturnURL(tt.raw, c); (err == nil) != tt.valid {
				t.Errorf("validateReturnURL(%q) error = %v, want valid = %v", tt.raw, err, tt.valid)
			}
		})
	}
}

func TestCallbackValidatesSignedReturnURL(t *testing.T) {
	for _, tt := range []struct {
		name, raw string
		central   bool
		allowed   bool
	}{
		{"relative return on callback origin", "/resource?x=1", false, true},
		{"listed central return origin", "https://app.example.com/resource", true, true},
		{"unlisted central return origin", "https://outside.example.net/landing", true, false},
		{"old signed external return URL", "https://outside.example.net/landing", false, false},
		{"network-path return", "//outside.example.net/landing", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := testReturnURLConfig(t)
			if tt.central {
				c.OIDC.RedirectHost = "auth.example.com"
				c.Cookie.Domain = ".example.com"
				c.OIDC.ReturnURLOrigins = []string{"https://app.example.com"}
			}
			provider := newTestProvider(t, c.OIDC.ClientID)
			provider.setNonce("state")
			h := &oidcCallbackHandler{
				debug: log.New(io.Discard, "", 0), config: c, signer: newCookieSigner(testCookieSecret),
				tokenEndpoint: provider.tokenURL, jwksEndpoint: provider.jwksURL,
			}
			// A valid signature does not make a URL from a previous flow safe to use.
			value, err := newCSRFCookie(h.signer, time.Now().Add(time.Hour), "state", tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/oidc/callback?state=state&code=code", nil)
			r.AddCookie(&http.Cookie{Name: csrfCookieName(c.Cookie.Name), Value: value})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			called := provider.tokenCalls() != 0
			if tt.allowed {
				if w.Code != http.StatusFound || !called || w.Header().Get("Location") != tt.raw {
					t.Errorf("status = %d, token endpoint called = %v, Location = %q; want 302 to %q", w.Code, called, w.Header().Get("Location"), tt.raw)
				}
				return
			}
			if w.Code != http.StatusUnauthorized || called {
				t.Errorf("status = %d, token endpoint called = %v; want 401 before token exchange", w.Code, called)
			}
			if got := w.Header().Get("Location"); got != "" {
				t.Errorf("Location = %q, want no redirect", got)
			}
		})
	}
}

func TestReturnURLRejectionIsLogged(t *testing.T) {
	c := testReturnURLConfig(t)
	c.OIDC.RedirectHost = "auth.example.com"
	c.Cookie.Domain = ".example.com"
	var buf strings.Builder
	h := &authnRedirectHandler{debug: log.New(&buf, "", 0), config: c, signer: newCookieSigner(testCookieSecret)}
	r := httptest.NewRequest("GET", "/resource", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "outside.net")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(buf.String(), `X-Forwarded-Host="outside.net"`) {
		t.Errorf("debug log = %q, want the rejected host", buf.String())
	}
}

// The user must return to the exact URL of the original request.
func TestReturnURLRoundTripKeepsPath(t *testing.T) {
	for _, path := range []string{
		"/resource?x=1",
		"/proxy/https://example.org/x?u=//a",
		"/a/../b",
		"/a/./b/",
		"/files/a%5Cb",
		"/a%2F..%2Fb",
		"/x?",
		"/search?q=caf\xc3\xa9",
	} {
		t.Run(path, func(t *testing.T) {
			c := testReturnURLConfig(t)
			h, err := New(context.Background(), http.NotFoundHandler(), c, "test")
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("X-Forwarded-Host", "app.example.com")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("login start status = %d, want 303", w.Code)
			}

			authURL, err := url.Parse(w.Result().Header.Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			state := authURL.Query().Get("state")
			provider := newTestProvider(t, c.OIDC.ClientID)
			provider.setNonce(authURL.Query().Get("nonce"))
			cb := &oidcCallbackHandler{
				debug: log.New(io.Discard, "", 0), config: c, signer: newCookieSigner(testCookieSecret),
				tokenEndpoint: provider.tokenURL, jwksEndpoint: provider.jwksURL,
			}
			r = httptest.NewRequest("GET", "/oidc/callback?code=code&state="+url.QueryEscape(state), nil)
			for _, cookie := range w.Result().Cookies() {
				r.AddCookie(cookie)
			}
			w = httptest.NewRecorder()
			cb.ServeHTTP(w, r)
			want := strings.ReplaceAll(path, "\xc3\xa9", "%C3%A9")
			if got := w.Header().Get("Location"); w.Code != http.StatusFound || got != want {
				t.Errorf("status = %d, Location = %q; want 302 to %q", w.Code, got, want)
			}
		})
	}
}
