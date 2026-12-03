// Licensed to Andrew Kroh under one or more agreements.
// Andrew Kroh licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package google_oidc_auth_middleware

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	maxTokenResponseBytes = 64 << 10
	maxJWKSResponseBytes  = 1 << 20
	maxIDTokenBytes       = 16 << 10
	maxJWKSCacheLifetime  = 24 * time.Hour
	unknownKeyRefreshWait = 30 * time.Second
	failedKeyFetchWait    = time.Second
)

var errSigningKeyNotFound = errors.New("Google signing key not found")

// The production handler uses Google's fixed endpoints. Do not follow a redirect
// from either endpoint to a different host when retrieving identity material.
var oidcHTTPClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("OIDC response exceeds size limit")
	}
	return data, nil
}

type idTokenHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

type idTokenClaims struct {
	Issuer        string          `json:"iss"`
	Audience      json.RawMessage `json:"aud"`
	Expires       json.RawMessage `json:"exp"`
	Nonce         string          `json:"nonce"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
	Domain        string          `json:"hd"`
}

type jwkSet struct {
	Keys []struct {
		KeyID     string `json:"kid"`
		KeyType   string `json:"kty"`
		Algorithm string `json:"alg"`
		Use       string `json:"use"`
		Modulus   string `json:"n"`
		Exponent  string `json:"e"`
	} `json:"keys"`
}

// verifyIDToken verifies Google's RS256 signature before trusting any claims.
// The endpoints are fields of the private callback handler so tests can serve
// keys locally without adding a provider URL to the public plugin configuration.
func (h *oidcCallbackHandler) verifyIDToken(ctx context.Context, token, nonce string) (string, string, error) {
	if nonce == "" || len(token) > maxIDTokenBytes {
		return "", "", errors.New("invalid ID token or nonce")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", errors.New("invalid ID token segments")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", fmt.Errorf("invalid ID token header: %w", err)
	}
	var header idTokenHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Algorithm != "RS256" || header.KeyID == "" {
		return "", "", errors.New("invalid ID token algorithm or key ID")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", fmt.Errorf("invalid ID token signature encoding: %w", err)
	}
	key, err := h.googlePublicKey(ctx, header.KeyID)
	if err != nil {
		return "", "", err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return "", "", fmt.Errorf("invalid ID token signature: %w", err)
	}
	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", fmt.Errorf("invalid ID token claims encoding: %w", err)
	}
	var claims idTokenClaims
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return "", "", fmt.Errorf("invalid ID token claims: %w", err)
	}
	if claims.Issuer != "https://accounts.google.com" && claims.Issuer != "accounts.google.com" {
		return "", "", errors.New("invalid ID token issuer")
	}
	var audience string
	if err := json.Unmarshal(claims.Audience, &audience); err != nil || audience == "" || audience != h.config.OIDC.ClientID {
		return "", "", errors.New("invalid ID token audience")
	}
	// An OIDC expiration is a JSON number, not a quoted string or a float.
	var expires int64
	if len(claims.Expires) == 0 || claims.Expires[0] == '"' {
		return "", "", errors.New("invalid ID token expiration")
	}
	err = json.Unmarshal(claims.Expires, &expires)
	if err != nil || time.Now().Unix() >= expires {
		return "", "", errors.New("expired or invalid ID token")
	}
	if claims.Nonce != nonce {
		return "", "", errors.New("ID token nonce does not match CSRF cookie")
	}
	if !claims.EmailVerified {
		return "", "", errEmailNotVerified
	}
	if claims.Email == "" {
		return "", "", errEmailClaimMissing
	}
	return claims.Email, claims.Domain, nil
}

// googlePublicKey returns the Google signing key with the given key ID. It
// holds the mutex during a fetch, so concurrent callbacks share one request.
func (h *oidcCallbackHandler) googlePublicKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	h.jwksMu.Lock()
	defer h.jwksMu.Unlock()
	now := time.Now()

	key := h.jwksKeys[kid]
	if key != nil && now.Before(h.jwksExpires) {
		return key, nil
	}
	// Refresh for an unknown key to support key rotation. After a key set that
	// does not hold the key ID, wait before the next refresh, so arbitrary kid
	// values cannot force a fetch on every callback.
	if key == nil && now.Sub(h.jwksLastUnknownRefresh) < unknownKeyRefreshWait {
		return nil, errSigningKeyNotFound
	}
	// Wait a short time after a failed fetch, so repeated callbacks cannot
	// hammer an unavailable endpoint. The wait is short because a transient
	// failure must not block logins after the endpoint recovers.
	if now.Sub(h.jwksLastFailedFetch) < failedKeyFetchWait {
		return nil, errors.New("Google keys are unavailable: a recent request to the keys endpoint failed")
	}

	// The result serves every waiting callback, so the fetch must not stop
	// when the first caller disconnects. The HTTP client timeout still applies.
	keys, lifetime, err := h.fetchGooglePublicKeys(context.WithoutCancel(ctx), now)
	if err != nil {
		h.jwksLastFailedFetch = now
		return nil, err
	}
	h.jwksKeys = keys
	h.jwksExpires = now.Add(lifetime)
	key = keys[kid]
	if key == nil {
		h.jwksLastUnknownRefresh = now
		return nil, errSigningKeyNotFound
	}
	return key, nil
}

// fetchGooglePublicKeys retrieves the key set and returns its usable RSA
// signing keys with the freshness lifetime of the response.
func (h *oidcCallbackHandler) fetchGooglePublicKeys(ctx context.Context, now time.Time) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.jwksEndpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to retrieve Google keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("Google keys endpoint returned status %d", resp.StatusCode)
	}
	body, err := readBounded(resp.Body, maxJWKSResponseBytes)
	if err != nil {
		return nil, 0, err
	}
	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, 0, fmt.Errorf("invalid Google keys response: %w", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	seenKeyIDs := make(map[string]struct{}, len(set.Keys))
	duplicates := make(map[string]struct{})
	for _, jwk := range set.Keys {
		if jwk.KeyID == "" {
			continue
		}
		if _, found := seenKeyIDs[jwk.KeyID]; found {
			delete(keys, jwk.KeyID)
			duplicates[jwk.KeyID] = struct{}{}
			continue
		}
		seenKeyIDs[jwk.KeyID] = struct{}{}
		if jwk.KeyType != "RSA" || (jwk.Use != "" && jwk.Use != "sig") ||
			(jwk.Algorithm != "" && jwk.Algorithm != "RS256") {
			continue
		}
		n, err := base64.RawURLEncoding.DecodeString(jwk.Modulus)
		if err != nil || len(n) > 512 {
			continue
		}
		e, err := base64.RawURLEncoding.DecodeString(jwk.Exponent)
		if err != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e)
		if modulus.BitLen() < 2048 || exponent.Int64() < 3 || exponent.Int64() > 1<<31-1 || exponent.Int64()%2 == 0 {
			continue
		}
		if _, duplicate := duplicates[jwk.KeyID]; !duplicate {
			keys[jwk.KeyID] = &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}
		}
	}
	if len(keys) == 0 {
		return nil, 0, errors.New("Google keys response contains no usable RSA signing keys")
	}
	return keys, jwksCacheLifetime(resp.Header, now), nil
}

// jwksCacheLifetime returns a bounded freshness lifetime from HTTP cache
// headers. Responses without an explicit freshness lifetime are not cached.
func jwksCacheLifetime(header http.Header, now time.Time) time.Duration {
	var lifetime time.Duration
	maxAgeSeen := false
	cacheControl := header.Get("Cache-Control")
	for _, directive := range strings.Split(cacheControl, ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(name) {
		case "no-cache", "no-store":
			return 0
		case "max-age":
			if maxAgeSeen {
				return 0
			}
			maxAgeSeen = true
			seconds, err := strconv.ParseInt(strings.Trim(value, `"`), 10, 64)
			if err != nil || seconds <= 0 {
				return 0
			}
			if seconds > int64(maxJWKSCacheLifetime/time.Second) {
				lifetime = maxJWKSCacheLifetime
			} else {
				lifetime = time.Duration(seconds) * time.Second
			}
		}
	}
	if !maxAgeSeen {
		if expires, err := http.ParseTime(header.Get("Expires")); err == nil {
			base := now
			if date, err := http.ParseTime(header.Get("Date")); err == nil {
				base = date
			}
			lifetime = expires.Sub(base)
		}
	}
	age := int64(0)
	if seconds, err := strconv.ParseInt(strings.TrimSpace(header.Get("Age")), 10, 64); err == nil && seconds > 0 {
		age = seconds
	}
	if date, err := http.ParseTime(header.Get("Date")); err == nil && now.After(date) {
		dateAge := int64(now.Sub(date) / time.Second)
		if dateAge > age {
			age = dateAge
		}
	}
	if age > int64(lifetime/time.Second) {
		return 0
	}
	if age > 0 {
		lifetime -= time.Duration(age) * time.Second
	}
	if lifetime <= 0 {
		return 0
	}
	if lifetime > maxJWKSCacheLifetime {
		return maxJWKSCacheLifetime
	}
	return lifetime
}
