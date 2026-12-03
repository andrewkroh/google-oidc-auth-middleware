// Licensed to Andrew Kroh under one or more agreements.
// Andrew Kroh licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package google_oidc_auth_middleware

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCallbackRejectsUnverifiedIDToken(t *testing.T) {
	claims, err := json.Marshal(map[string]any{
		"email": "user@example.com", "email_verified": true,
		"nonce": "not-the-cookie-nonce", "iss": "https://accounts.google.com",
		"aud": "client-id", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(claims) + "."
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"id_token": unsigned})
	}))
	defer server.Close()

	config := CreateConfig()
	config.OIDC.ClientID = "client-id"
	config.Cookie.Secret = "test-secret"
	config.Cookie.duration = time.Hour
	signer := newCookieSigner(config.Cookie.Secret)
	h := &oidcCallbackHandler{
		debug: log.New(io.Discard, "", 0), config: config,
		tokenEndpoint: server.URL, signer: signer,
	}
	value, err := newCSRFCookie(signer, time.Now().Add(time.Hour), "cookie-nonce", "/")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/oidc/callback?code=test&state=cookie-nonce", nil)
	r.AddCookie(&http.Cookie{Name: csrfCookieName(config.Cookie.Name), Value: value})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("callback status = %d, want 401; unverified token was accepted", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == config.Cookie.Name {
			t.Error("callback issued an auth cookie for an unverified token")
		}
	}
}

func TestCallbackValidatesGoogleIDToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(v any) string {
		t.Helper()
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	sign := func(claims map[string]any, signingKey *rsa.PrivateKey) string {
		t.Helper()
		input := encode(map[string]string{"alg": "RS256", "kid": "key-1"}) + "." + encode(claims)
		hash := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, signingKey, crypto.SHA256, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	keys := encode(map[string]any{"keys": []any{map[string]string{
		"kid": "key-1", "kty": "RSA", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	keyBody, err := base64.RawURLEncoding.DecodeString(keys)
	if err != nil {
		t.Fatal(err)
	}
	var tokenResponse string
	var jwksResponse []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			io.WriteString(w, tokenResponse)
		case "/keys":
			w.Write(jwksResponse)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	config := CreateConfig()
	config.OIDC.ClientID = "client-id"
	config.Cookie.Secret = "test-secret"
	config.Cookie.duration = time.Hour
	signer := newCookieSigner(config.Cookie.Secret)
	handler := &oidcCallbackHandler{
		debug: log.New(io.Discard, "", 0), config: config,
		tokenEndpoint: server.URL + "/token", jwksEndpoint: server.URL + "/keys", signer: signer,
	}
	claims := func() map[string]any {
		return map[string]any{
			"iss": "https://accounts.google.com", "aud": "client-id",
			"exp": time.Now().Add(time.Hour).Unix(), "nonce": "cookie-nonce",
			"email": "user@example.com", "email_verified": true, "hd": "example.com",
		}
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		change   func(map[string]any)
		key      *rsa.PrivateKey
		response string
		jwks     []byte
		wantOK   bool
	}{
		{name: "valid", wantOK: true},
		{name: "other Google issuer", change: func(c map[string]any) { c["iss"] = "accounts.google.com" }, wantOK: true},
		{name: "wrong issuer", change: func(c map[string]any) { c["iss"] = "https://example.com" }},
		{name: "wrong audience", change: func(c map[string]any) { c["aud"] = "other-client" }},
		{name: "missing audience", change: func(c map[string]any) { delete(c, "aud") }},
		{name: "expired", change: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }},
		{name: "missing expiration", change: func(c map[string]any) { delete(c, "exp") }},
		{name: "quoted expiration", change: func(c map[string]any) { c["exp"] = "9999999999" }},
		{name: "wrong nonce", change: func(c map[string]any) { c["nonce"] = "another" }},
		{name: "missing nonce", change: func(c map[string]any) { delete(c, "nonce") }},
		{name: "unverified email", change: func(c map[string]any) { c["email_verified"] = false }},
		{name: "missing email", change: func(c map[string]any) { delete(c, "email") }},
		{name: "wrong signature", key: otherKey},
		{name: "missing signing key", jwks: []byte(`{"keys":[]}`)},
		{name: "malformed keys", jwks: []byte(`not json`)},
		{name: "oversized keys", jwks: []byte(strings.Repeat(" ", maxJWKSResponseBytes+1))},
		{name: "null token response", response: "null"},
		{name: "missing token response", response: `{}`},
		{name: "malformed token response", response: `not json`},
		{name: "oversized token response", response: strings.Repeat(" ", maxTokenResponseBytes+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A failed key fetch in one case must not throttle the next case.
			handler.jwksLastFailedFetch = time.Time{}
			handler.jwksLastUnknownRefresh = time.Time{}
			jwksResponse = keyBody
			if tt.jwks != nil {
				jwksResponse = tt.jwks
			}
			c := claims()
			if tt.change != nil {
				tt.change(c)
			}
			if tt.response != "" {
				tokenResponse = tt.response
			} else {
				signingKey := key
				if tt.key != nil {
					signingKey = tt.key
				}
				tokenResponse = `{"id_token":"` + sign(c, signingKey) + `"}`
			}
			value, err := newCSRFCookie(signer, time.Now().Add(time.Hour), "cookie-nonce", "/")
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodGet, "/oidc/callback?code=test&state=cookie-nonce", nil)
			r.AddCookie(&http.Cookie{Name: csrfCookieName(config.Cookie.Name), Value: value})
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			want := http.StatusUnauthorized
			if tt.wantOK {
				want = http.StatusFound
			}
			if w.Code != want {
				t.Errorf("callback status = %d, want %d", w.Code, want)
			}
			var authCookie *http.Cookie
			for _, cookie := range w.Result().Cookies() {
				if cookie.Name == config.Cookie.Name {
					authCookie = cookie
				}
			}
			if (authCookie != nil) != tt.wantOK {
				t.Fatalf("auth cookie issued = %v, want %v", authCookie != nil, tt.wantOK)
			}
			if tt.wantOK {
				var got *AuthCookie
				if err := signer.Decode(authCookie.Value, &got); err != nil {
					t.Fatal(err)
				}
				if got.Email != "user@example.com" || got.Domain != "example.com" {
					t.Errorf("cookie identity = %q %q", got.Email, got.Domain)
				}
			}
		})
	}
}

func TestCallbackTokenEndpointTimeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer func() { close(release); server.Close() }()
	config := CreateConfig()
	config.OIDC.ClientID = "client-id"
	config.Cookie.Secret = "test-secret"
	signer := newCookieSigner(config.Cookie.Secret)
	h := &oidcCallbackHandler{
		debug: log.New(io.Discard, "", 0), config: config,
		tokenEndpoint: server.URL, signer: signer,
	}
	value, err := newCSRFCookie(signer, time.Now().Add(time.Hour), "cookie-nonce", "/")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/oidc/callback?code=test&state=cookie-nonce", nil)
	r.AddCookie(&http.Cookie{Name: csrfCookieName(config.Cookie.Name), Value: value})
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("callback status = %d, want 401", w.Code)
	}
}

func TestJWKSCacheUsesResponseFreshnessAndRefreshesUnknownKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encodeJWKSet := func(kid string, key *rsa.PrivateKey) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{"keys": []any{map[string]string{
			"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var stateMu sync.Mutex
	var fetches int
	body := encodeJWKSet("key-1", key)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stateMu.Lock()
		fetches++
		responseBody := body
		stateMu.Unlock()
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Write(responseBody)
	}))
	defer server.Close()
	h := &oidcCallbackHandler{jwksEndpoint: server.URL}

	if _, err := h.googlePublicKey(context.Background(), "key-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.googlePublicKey(context.Background(), "key-1"); err != nil {
		t.Fatal(err)
	}
	stateMu.Lock()
	gotFetches := fetches
	stateMu.Unlock()
	if gotFetches != 1 {
		t.Fatalf("JWKS fetches = %d, want 1 for cached key", gotFetches)
	}

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	stateMu.Lock()
	body = encodeJWKSet("key-2", rotated)
	stateMu.Unlock()
	// The first unknown key ID after a good fetch refreshes immediately.
	if _, err := h.googlePublicKey(context.Background(), "key-2"); err != nil {
		t.Fatalf("refresh for rotated key failed: %v", err)
	}
	stateMu.Lock()
	gotFetches = fetches
	stateMu.Unlock()
	if gotFetches != 2 {
		t.Fatalf("JWKS fetches = %d, want 2 after unknown key refresh", gotFetches)
	}
	if _, err := h.googlePublicKey(context.Background(), "key-2"); err != nil {
		t.Fatal(err)
	}
	stateMu.Lock()
	gotFetches = fetches
	stateMu.Unlock()
	if gotFetches != 2 {
		t.Fatalf("JWKS fetches = %d, want 2 after refreshed key cache hit", gotFetches)
	}

	// A key ID that the fresh key set does not hold is throttled, so repeated
	// unknown key IDs cannot force a fetch on every callback.
	for i := 0; i < 3; i++ {
		if _, err := h.googlePublicKey(context.Background(), "key-3"); err != errSigningKeyNotFound {
			t.Fatalf("googlePublicKey(unknown) error = %v, want %v", err, errSigningKeyNotFound)
		}
	}
	stateMu.Lock()
	gotFetches = fetches
	stateMu.Unlock()
	if gotFetches != 3 {
		t.Fatalf("JWKS fetches = %d, want 3 after repeated unknown key IDs", gotFetches)
	}
	h.jwksLastUnknownRefresh = time.Now().Add(-unknownKeyRefreshWait)
	if _, err := h.googlePublicKey(context.Background(), "key-3"); err != errSigningKeyNotFound {
		t.Fatalf("googlePublicKey(unknown) error = %v, want %v", err, errSigningKeyNotFound)
	}
	stateMu.Lock()
	gotFetches = fetches
	stateMu.Unlock()
	if gotFetches != 4 {
		t.Fatalf("JWKS fetches = %d, want 4 after the unknown key wait", gotFetches)
	}
}

// A failed key fetch must not block logins after the endpoint recovers.
func TestJWKSFailedFetchDoesNotBlockLogins(t *testing.T) {
	provider := newTestProvider(t, "client-id")
	var stateMu sync.Mutex
	fail := true
	fetches := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stateMu.Lock()
		fetches++
		failNow := fail
		stateMu.Unlock()
		if failNow {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "max-age=60")
		w.Write(provider.jwks)
	}))
	defer server.Close()
	h := &oidcCallbackHandler{jwksEndpoint: server.URL}

	if _, err := h.googlePublicKey(context.Background(), testKeyID); err == nil {
		t.Fatal("googlePublicKey() succeeded with a failed key endpoint")
	}
	// The short wait after a failure stops a second request.
	if _, err := h.googlePublicKey(context.Background(), testKeyID); err == nil {
		t.Fatal("googlePublicKey() succeeded with a failed key endpoint")
	}
	stateMu.Lock()
	gotFetches := fetches
	fail = false
	stateMu.Unlock()
	if gotFetches != 1 {
		t.Fatalf("JWKS fetches = %d, want 1 during the wait after a failure", gotFetches)
	}

	h.jwksLastFailedFetch = time.Now().Add(-failedKeyFetchWait)
	if _, err := h.googlePublicKey(context.Background(), testKeyID); err != nil {
		t.Fatalf("googlePublicKey() after the endpoint recovered: %v", err)
	}
}

// The first caller can disconnect during the key fetch. The fetch serves all
// waiting callbacks, so it must finish and must not count as a failure.
func TestJWKSFetchIgnoresCallerCancellation(t *testing.T) {
	provider := newTestProvider(t, "client-id")
	h := &oidcCallbackHandler{jwksEndpoint: provider.jwksURL}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.googlePublicKey(ctx, testKeyID); err != nil {
		t.Fatalf("googlePublicKey() with a cancelled caller: %v", err)
	}
	if !h.jwksLastFailedFetch.IsZero() {
		t.Error("a cancelled caller was recorded as a failed fetch")
	}
}

func TestTokenEndpointErrorIsReported(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"redirect_uri_mismatch","error_description":"Bad Request"}`)
	}))
	defer server.Close()
	h := &oidcCallbackHandler{config: CreateConfig(), tokenEndpoint: server.URL}
	_, err := h.exchangeToken(context.Background(), "code", "https://app.example.com/oidc/callback")
	if err == nil || !strings.Contains(err.Error(), `status=400, error="redirect_uri_mismatch", error_description="Bad Request"`) {
		t.Errorf("exchangeToken() error = %v, want the status and the OAuth error fields", err)
	}
}

const testKeyID = "test-key"

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

// testProvider is a local OIDC provider. Its token endpoint returns an ID
// token that is signed with the key that its keys endpoint serves.
type testProvider struct {
	tokenURL string
	jwksURL  string
	jwks     []byte

	mu    sync.Mutex
	nonce string
	calls int
}

// newTestProvider starts a provider that issues valid tokens for clientID.
// Call setNonce with the nonce of the CSRF cookie before the callback.
func newTestProvider(t *testing.T, clientID string) *testProvider {
	t.Helper()
	testKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		testKey = key
	})
	encode := func(v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []any{map[string]string{
		"kid": testKeyID, "kty": "RSA", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(testKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(testKey.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	p := &testProvider{jwks: jwks}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			p.mu.Lock()
			p.calls++
			nonce := p.nonce
			p.mu.Unlock()
			input := encode(map[string]string{"alg": "RS256", "kid": testKeyID}) + "." + encode(map[string]any{
				"iss": "https://accounts.google.com", "aud": clientID,
				"exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce,
				"email": "user@example.com", "email_verified": true,
			})
			hash := sha256.Sum256([]byte(input))
			sig, err := rsa.SignPKCS1v15(rand.Reader, testKey, crypto.SHA256, hash[:])
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"id_token": input + "." + base64.RawURLEncoding.EncodeToString(sig)})
		case "/keys":
			w.Header().Set("Cache-Control", "max-age=60")
			w.Write(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	p.tokenURL = server.URL + "/token"
	p.jwksURL = server.URL + "/keys"
	return p
}

func (p *testProvider) setNonce(nonce string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nonce = nonce
}

func (p *testProvider) tokenCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func TestJWKSCacheLifetime(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name   string
		header http.Header
		want   time.Duration
	}{
		{"max-age", http.Header{"Cache-Control": []string{"public, max-age=60"}}, 60 * time.Second},
		{"max-age minus age", http.Header{"Cache-Control": []string{"max-age=60"}, "Age": []string{"10"}}, 50 * time.Second},
		{"expires", http.Header{"Date": []string{now.Format(http.TimeFormat)}, "Expires": []string{now.Add(time.Minute).Format(http.TimeFormat)}}, time.Minute},
		{"no-cache", http.Header{"Cache-Control": []string{"no-cache, max-age=60"}}, 0},
		{"no-store", http.Header{"Cache-Control": []string{"no-store, max-age=60"}}, 0},
		{"missing freshness", make(http.Header), 0},
		{"bounded max age", http.Header{"Cache-Control": []string{"max-age=999999999"}}, maxJWKSCacheLifetime},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := jwksCacheLifetime(tt.header, now); got != tt.want {
				t.Errorf("jwksCacheLifetime() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestJWKSCacheCoalescesConcurrentFetches(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"keys": []any{map[string]string{
		"kid": "key-1", "kty": "RSA", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var fetchMu sync.Mutex
	fetches := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchMu.Lock()
		fetches++
		fetchMu.Unlock()
		w.Header().Set("Cache-Control", "max-age=60")
		w.Write(body)
	}))
	defer server.Close()
	h := &oidcCallbackHandler{jwksEndpoint: server.URL}
	const readers = 12
	var wait sync.WaitGroup
	for i := 0; i < readers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := h.googlePublicKey(context.Background(), "key-1"); err != nil {
				t.Errorf("googlePublicKey(): %v", err)
			}
		}()
	}
	wait.Wait()
	fetchMu.Lock()
	gotFetches := fetches
	fetchMu.Unlock()
	if gotFetches != 1 {
		t.Errorf("JWKS fetches = %d, want 1 concurrent fetch", gotFetches)
	}
}
