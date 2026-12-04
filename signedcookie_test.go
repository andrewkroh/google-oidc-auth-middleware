// Licensed to Andrew Kroh under one or more agreements.
// Andrew Kroh licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package google_oidc_auth_middleware

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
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
	value := &myType{User: "john"}
	tests := []struct {
		algorithm cookieAlgorithm
		want      string
	}{
		{cookieAlgorithmSHA256, goldenSHA256Cookie},
		{cookieAlgorithmSHA384, goldenSHA384Cookie},
	}
	for _, tt := range tests {
		s := &cookieSigner{key: []byte("hello"), algorithm: tt.algorithm}
		got, err := s.Encode(value)
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("algorithm %d: Encode() = %q, want %q", tt.algorithm, got, tt.want)
		}
	}

	// The default signer writes the legacy format.
	got, err := newCookieSigner("hello").Encode(value)
	if err != nil {
		t.Fatal(err)
	}
	if got != goldenSHA256Cookie {
		t.Errorf("default signer: Encode() = %q, want %q", got, goldenSHA256Cookie)
	}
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

	// Readers accept both formats regardless of the write algorithm.
	for _, alg := range []cookieAlgorithm{cookieAlgorithmSHA256, cookieAlgorithmSHA384} {
		s := &cookieSigner{key: []byte("hello"), algorithm: alg}
		for _, tt := range tests {
			t.Run(fmt.Sprintf("writer=%d/%s", alg, tt.name), func(t *testing.T) {
				var got *myType
				err := s.Decode(tt.data, &got)

				switch {
				case tt.wantErr == nil:
					if err != nil {
						t.Fatalf("algorithm %d: %v", alg, err)
					}
					if !reflect.DeepEqual(value, got) {
						t.Errorf("algorithm %d: want=%+v got=%+v", alg, value, got)
					}
				case tt.wantErr == errMalformed:
					if err == nil {
						t.Fatalf("algorithm %d: want an error", alg)
					}
				default:
					if !errors.Is(err, tt.wantErr) {
						t.Fatalf("algorithm %d: want=%v got=%v", alg, tt.wantErr, err)
					}
				}
			})
		}
	}

	// A cookie signed with a different key is rejected in both formats.
	for _, alg := range []cookieAlgorithm{cookieAlgorithmSHA256, cookieAlgorithmSHA384} {
		other := &cookieSigner{key: []byte("goodbye"), algorithm: alg}
		data, err := other.Encode(value)
		if err != nil {
			t.Fatal(err)
		}
		var got *myType
		if err := newCookieSigner("hello").Decode(data, &got); !errors.Is(err, errInvalidCookieSignature) {
			t.Errorf("algorithm %d: different key: want=%v got=%v", alg, errInvalidCookieSignature, err)
		}
	}
}

// errMalformed marks test cases that only need Decode to return an error.
var errMalformed = errors.New("any error")

func TestParseCookieAlgorithm(t *testing.T) {
	tests := []struct {
		value   string
		want    cookieAlgorithm
		wantErr bool
	}{
		{value: "", want: cookieAlgorithmSHA256},
		{value: "sha256", want: cookieAlgorithmSHA256},
		{value: "sha384", want: cookieAlgorithmSHA384},
		{value: " SHA384 ", want: cookieAlgorithmSHA384},
		{value: "sha512", wantErr: true},
		{value: "hmac-sha384", wantErr: true},
		{value: "sha-384", wantErr: true},
	}
	for _, tt := range tests {
		got, err := parseCookieAlgorithm(tt.value)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseCookieAlgorithm(%q) error = %v, wantErr %v", tt.value, err, tt.wantErr)
			continue
		}
		if !tt.wantErr && got != tt.want {
			t.Errorf("parseCookieAlgorithm(%q) = %d, want %d", tt.value, got, tt.want)
		}
	}
}

// TestNew_CookieAlgorithmEnv checks that New reads the feature flag
// from the environment, and that the middleware writes CSRF cookies in the
// selected format and reads auth cookies in both formats.
func TestNew_CookieAlgorithmEnv(t *testing.T) {
	tests := []struct {
		env        string
		wantPrefix string
	}{
		{env: "", wantPrefix: ""},
		{env: "sha256", wantPrefix: ""},
		{env: "sha384", wantPrefix: "v2-sha384."},
	}
	for _, tt := range tests {
		t.Run("env="+tt.env, func(t *testing.T) {
			setenv(t, cookieAlgorithmEnvVar, tt.env)
			c := testReturnURLConfig()
			h, err := New(context.Background(), http.NotFoundHandler(), c, "test")
			if err != nil {
				t.Fatal(err)
			}

			// An unauthenticated request starts a login and sets the CSRF
			// cookie.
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
			if got := strings.Count(csrf.Value, "."); tt.wantPrefix == "" && got != 1 {
				t.Errorf("CSRF cookie %q is not in the legacy format", csrf.Value)
			}
			if tt.wantPrefix != "" && !strings.HasPrefix(csrf.Value, tt.wantPrefix) {
				t.Errorf("CSRF cookie %q does not start with %q", csrf.Value, tt.wantPrefix)
			}

			// Auth cookies in both formats are accepted.
			for _, alg := range []cookieAlgorithm{cookieAlgorithmSHA256, cookieAlgorithmSHA384} {
				signer := &cookieSigner{key: []byte(c.Cookie.Secret), algorithm: alg}
				v, err := newAuthCookie(signer, time.Now().Add(time.Hour), "user@example.com", "")
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest(http.MethodGet, "/resource", nil)
				r.AddCookie(&http.Cookie{Name: c.Cookie.Name, Value: v})
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusNotFound {
					t.Errorf("auth cookie algorithm %d: status = %d, want 404 from the next handler", alg, w.Code)
				}
			}
		})
	}

	t.Run("invalid", func(t *testing.T) {
		setenv(t, cookieAlgorithmEnvVar, "md5")
		_, err := New(context.Background(), http.NotFoundHandler(), testReturnURLConfig(), "test")
		if err == nil || !strings.Contains(err.Error(), cookieAlgorithmEnvVar) {
			t.Fatalf("New() error = %v, want an error that names %s", err, cookieAlgorithmEnvVar)
		}
	})
}

// TestCookieAlgorithmMigration checks the cookie flows that a rolling upgrade
// depends on: an in-flight login with a legacy CSRF cookie, and the auth
// cookie that the callback issues.
func TestCookieAlgorithmMigration(t *testing.T) {
	config := CreateConfig()
	config.Cookie.Secret = "test-secret"
	config.Cookie.duration = time.Hour
	legacy := newCookieSigner(config.Cookie.Secret)
	v2 := &cookieSigner{key: []byte(config.Cookie.Secret), algorithm: cookieAlgorithmSHA384}

	// A CSRF cookie from a SHA-256 instance is accepted by a SHA-384
	// instance, and the reverse.
	for _, pair := range []struct{ writer, reader *cookieSigner }{{legacy, v2}, {v2, legacy}} {
		value, err := newCSRFCookie(pair.writer, time.Now().Add(time.Hour), "nonce", "/")
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/oidc/callback", nil)
		r.AddCookie(&http.Cookie{Name: csrfCookieName(config.Cookie.Name), Value: value})
		got, err := newCSRFCookieFromRequest(r, pair.reader, csrfCookieName(config.Cookie.Name))
		if err != nil {
			t.Fatalf("CSRF cookie %q: %v", value, err)
		}
		if got.Nonce != "nonce" {
			t.Errorf("nonce = %q", got.Nonce)
		}
	}

	// An expired legacy cookie is still rejected as expired.
	value, err := newCSRFCookie(legacy, time.Now().Add(-time.Minute), "nonce", "/")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/oidc/callback", nil)
	r.AddCookie(&http.Cookie{Name: csrfCookieName(config.Cookie.Name), Value: value})
	if _, err := newCSRFCookieFromRequest(r, v2, csrfCookieName(config.Cookie.Name)); !errors.Is(err, errExpiredCookie) {
		t.Errorf("expired legacy CSRF cookie: want=%v got=%v", errExpiredCookie, err)
	}

	// The callback issues the auth cookie in the configured format.
	h := &oidcCallbackHandler{debug: log.New(io.Discard, "", 0), config: config, signer: v2}
	w := httptest.NewRecorder()
	if err := h.setCookie(w, "user@example.com", ""); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Value, "v2-sha384.") {
		t.Fatalf("auth cookies = %v, want one v2-sha384 cookie", cookies)
	}
	ac, _, err := newAuthCookieFromRequest(cookieRequest(cookies), legacy, config.Cookie.Name)
	if err != nil {
		t.Fatal(err)
	}
	if ac.Email != "user@example.com" {
		t.Errorf("email = %q", ac.Email)
	}
}

// setenv sets an environment variable for the duration of the test. It does
// not use t.Setenv because, under Yaegi, interpreted code reads its own copy
// of the environment, and t.Setenv only changes the process environment.
// Calls to os.Setenv from interpreted code change the copy.
func setenv(t *testing.T, key, value string) {
	t.Helper()
	old, ok := os.LookupEnv(key)
	if err := os.Setenv(key, value); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if ok {
			os.Setenv(key, old)
		} else {
			os.Unsetenv(key)
		}
	})
}
