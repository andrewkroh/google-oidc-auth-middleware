// Licensed to Andrew Kroh under one or more agreements.
// Andrew Kroh licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package google_oidc_auth_middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

type myType struct {
	User string `json:"user"`
}

func (m myType) Base64() string {
	j, _ := json.Marshal(m)
	return base64.RawURLEncoding.EncodeToString(j)
}

// Golden cookies for key "hello" and myType{User: "john"}. They were computed
// independently of this package. They pin the stored cookie formats: a change
// to these values signs out users with existing cookies, and breaks rolling
// upgrades between versions.
const (
	goldenPayload      = "eyJ1c2VyIjoiam9obiJ9"
	goldenSHA256Cookie = "bugPlC67mEMgv2aBP5oGPEtM0NAWOMgisLUHg6v-M-Q." + goldenPayload
	goldenSHA384MAC    = "Go8HArt09ufL-kUnmpzLjee6idtFCi_80Z8wTX0i0qibdgK39ogJ9REY2pHv2dcx"
	goldenSHA384Cookie = "v2-sha384." + goldenSHA384MAC + "." + goldenPayload
	// goldenSHA384NoMarkerMAC is the HMAC-SHA-384 of the payload alone,
	// without the marker.
	goldenSHA384NoMarkerMAC = "WI7YZ_k8e0xWFzAHDdzRHSwtNY_qTtczTw7_JSs0NxBlGw26_n92OVWs_VEtovzD"
)

func TestSignedCookieEncodeFormat(t *testing.T) {
	got, err := newCookieSigner("hello").Encode(&myType{User: "john"})
	if err != nil {
		t.Fatal(err)
	}
	if got != goldenSHA384Cookie {
		t.Errorf("Encode() = %q, want %q", got, goldenSHA384Cookie)
	}

	// toLegacyCookie must produce the cookie that v0.x writes.
	if got := toLegacyCookie(t, newCookieSigner("hello"), got); got != goldenSHA256Cookie {
		t.Errorf("toLegacyCookie() = %q, want %q", got, goldenSHA256Cookie)
	}
}

// toLegacyCookie signs the payload of a v2-sha384 cookie again in the legacy
// HMAC-SHA-256 format, which v0.x versions write by default. The middleware
// no longer writes that format, but it still reads it.
func toLegacyCookie(t *testing.T, s *cookieSigner, v2 string) string {
	t.Helper()
	parts := strings.Split(v2, ".")
	if len(parts) != 3 || parts[0] != cookieV2SHA384Marker {
		t.Fatalf("cookie %q is not in the v2-sha384 format", v2)
	}
	return base64.RawURLEncoding.EncodeToString(s.macSHA256(parts[2])) + "." + parts[2]
}

func TestSignedCookie(t *testing.T) {
	value := &myType{User: "john"}

	// flipFirstByte returns a well formed but wrong MAC.
	flipFirstByte := func(sig string) string {
		mac, err := base64.RawURLEncoding.DecodeString(sig)
		if err != nil {
			t.Fatal(err)
		}
		mac[0] ^= 0xff
		return base64.RawURLEncoding.EncodeToString(mac)
	}
	goldenSHA256MAC, _, _ := strings.Cut(goldenSHA256Cookie, ".")
	otherPayload := myType{User: "mallory"}.Base64()

	tests := []struct {
		name    string
		data    string
		wantErr error // nil means valid. errMalformed means any error.
	}{
		{name: "legacy sha256", data: goldenSHA256Cookie},
		{name: "v2 sha384", data: goldenSHA384Cookie},

		// Legacy format.
		{name: "sha256 tampered MAC", data: flipFirstByte(goldenSHA256MAC) + "." + goldenPayload, wantErr: errInvalidCookieSignature},
		{name: "sha256 tampered payload", data: goldenSHA256MAC + "." + otherPayload, wantErr: errInvalidCookieSignature},
		{name: "sha256 MAC is not base64", data: "not base64!!." + goldenPayload, wantErr: errInvalidCookieSignature},
		{name: "sha256 empty MAC", data: "." + goldenPayload, wantErr: errInvalidCookieSignature},

		// v2 format.
		{name: "sha384 tampered MAC", data: "v2-sha384." + flipFirstByte(goldenSHA384MAC) + "." + goldenPayload, wantErr: errInvalidCookieSignature},
		{name: "sha384 tampered payload", data: "v2-sha384." + goldenSHA384MAC + "." + otherPayload, wantErr: errInvalidCookieSignature},
		{name: "sha384 MAC is not base64", data: "v2-sha384.not base64!!." + goldenPayload, wantErr: errInvalidCookieSignature},
		{name: "sha384 empty MAC", data: "v2-sha384.." + goldenPayload, wantErr: errInvalidCookieSignature},
		{name: "sha384 MAC without the marker in the input", data: "v2-sha384." + goldenSHA384NoMarkerMAC + "." + goldenPayload, wantErr: errInvalidCookieSignature},

		// Marker and format confusion.
		{name: "sha384 MAC in legacy format", data: goldenSHA384MAC + "." + goldenPayload, wantErr: errInvalidCookieSignature},
		{name: "sha256 MAC under v2 marker", data: "v2-sha384." + goldenSHA256MAC + "." + goldenPayload, wantErr: errInvalidCookieSignature},
		{name: "unknown marker", data: "v2-sha512." + goldenSHA384MAC + "." + goldenPayload, wantErr: errMalformed},
		{name: "changed marker case", data: "V2-SHA384." + goldenSHA384MAC + "." + goldenPayload, wantErr: errMalformed},
		{name: "one part", data: goldenPayload, wantErr: errMalformed},
		{name: "four parts", data: goldenSHA384Cookie + ".x", wantErr: errMalformed},
		{name: "empty", data: "", wantErr: errMalformed},
	}

	// The reader accepts both formats.
	s := newCookieSigner("hello")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got *myType
			err := s.Decode(tt.data, &got)

			switch {
			case tt.wantErr == nil:
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(value, got) {
					t.Errorf("want=%+v got=%+v", value, got)
				}
			case tt.wantErr == errMalformed:
				if err == nil {
					t.Fatal("want an error")
				}
			default:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("want=%v got=%v", tt.wantErr, err)
				}
			}
		})
	}

	// A cookie signed with a different key is rejected in both formats.
	other := newCookieSigner("goodbye")
	v2, err := other.Encode(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{v2, toLegacyCookie(t, other, v2)} {
		var got *myType
		if err := s.Decode(data, &got); !errors.Is(err, errInvalidCookieSignature) {
			t.Errorf("different key, cookie %q: want=%v got=%v", data, errInvalidCookieSignature, err)
		}
	}
}

// errMalformed marks test cases that only need Decode to return an error.
var errMalformed = errors.New("any error")

// TestNew_CookieFormat checks that the middleware writes CSRF cookies in the
// HMAC-SHA-384 format and reads auth cookies in both formats.
func TestNew_CookieFormat(t *testing.T) {
	c := testReturnURLConfig(t)
	h, err := New(context.Background(), http.NotFoundHandler(), c, "test")
	if err != nil {
		t.Fatal(err)
	}

	// An unauthenticated request starts a login and sets the CSRF cookie.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/resource", nil))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	var csrf *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == csrfCookieName(c.Cookie.Name) {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("no CSRF cookie")
	}
	if !strings.HasPrefix(csrf.Value, "v2-sha384.") {
		t.Errorf("CSRF cookie %q does not start with %q", csrf.Value, "v2-sha384.")
	}

	// Auth cookies in both formats are accepted.
	signer := newCookieSigner(testCookieSecret)
	v2, err := newAuthCookie(signer, time.Now().Add(time.Hour), "user@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{v2, toLegacyCookie(t, signer, v2)} {
		r := httptest.NewRequest(http.MethodGet, "/resource", nil)
		r.AddCookie(&http.Cookie{Name: c.Cookie.Name, Value: v})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Errorf("auth cookie %q: status = %d, want 404 from the next handler", v, w.Code)
		}
	}
}

// TestCookieAlgorithmMigration checks the cookie flows that a rolling upgrade
// from v0.5.1 depends on: an in-flight login with a legacy CSRF cookie from a
// v0.5.1 instance, and the auth cookie that the callback issues.
func TestCookieAlgorithmMigration(t *testing.T) {
	config := CreateConfig()
	config.Cookie.duration = time.Hour
	signer := newCookieSigner(testCookieSecret)

	// A CSRF cookie in the legacy format is accepted.
	v2, err := newCSRFCookie(signer, time.Now().Add(time.Hour), "nonce", "/")
	if err != nil {
		t.Fatal(err)
	}
	value := toLegacyCookie(t, signer, v2)
	r := httptest.NewRequest(http.MethodGet, "/oidc/callback", nil)
	r.AddCookie(&http.Cookie{Name: csrfCookieName(config.Cookie.Name), Value: value})
	got, err := newCSRFCookieFromRequest(r, signer, csrfCookieName(config.Cookie.Name))
	if err != nil {
		t.Fatalf("CSRF cookie %q: %v", value, err)
	}
	if got.Nonce != "nonce" {
		t.Errorf("nonce = %q", got.Nonce)
	}

	// An expired legacy cookie is still rejected as expired.
	v2, err = newCSRFCookie(signer, time.Now().Add(-time.Minute), "nonce", "/")
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodGet, "/oidc/callback", nil)
	r.AddCookie(&http.Cookie{Name: csrfCookieName(config.Cookie.Name), Value: toLegacyCookie(t, signer, v2)})
	if _, err := newCSRFCookieFromRequest(r, signer, csrfCookieName(config.Cookie.Name)); !errors.Is(err, errExpiredCookie) {
		t.Errorf("expired legacy CSRF cookie: want=%v got=%v", errExpiredCookie, err)
	}

	// The callback issues the auth cookie in the HMAC-SHA-384 format.
	h := &oidcCallbackHandler{debug: log.New(io.Discard, "", 0), config: config, signer: signer}
	w := httptest.NewRecorder()
	if err := h.setCookie(w, "user@example.com", ""); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Value, "v2-sha384.") {
		t.Fatalf("auth cookies = %v, want one v2-sha384 cookie", cookies)
	}
	ac, _, err := newAuthCookieFromRequest(cookieRequest(cookies), signer, config.Cookie.Name)
	if err != nil {
		t.Fatal(err)
	}
	if ac.Email != "user@example.com" {
		t.Errorf("email = %q", ac.Email)
	}
}
