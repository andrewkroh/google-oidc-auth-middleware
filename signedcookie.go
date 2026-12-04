// Licensed to Andrew Kroh under one or more agreements.
// Andrew Kroh licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package google_oidc_auth_middleware

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// cookieAlgorithm is the HMAC algorithm that signs new cookies.
//
// Cookie format by algorithm:
//
//	cookieAlgorithmSHA256: <mac>.<payload>
//	cookieAlgorithmSHA384: v2-sha384.<mac>.<payload>
//
// The MAC and the payload are unpadded base64url. The SHA-256 format is the
// legacy format, which has no version marker. The SHA-384 MAC is computed
// over "v2-sha384.<payload>", so the marker is authenticated together with
// the payload.
//
// Migration plan to HMAC-SHA-384 (CNSA 2.0):
//
//   - v0.x: write SHA-256 by default, and read both formats.
//     cookieAlgorithmEnvVar selects the write algorithm.
//   - v1.0: write SHA-384 only, and remove cookieAlgorithmEnvVar. Keep
//     reading both formats, so that a rolling upgrade from v0.x does not
//     sign users out.
//   - v1.2 (planned cutoff): remove the legacy SHA-256 read path in Decode.
//     Cookies in the legacy format are then rejected, even if they are not
//     expired.
type cookieAlgorithm int

const (
	cookieAlgorithmSHA256 cookieAlgorithm = iota // Zero value. Legacy format.
	cookieAlgorithmSHA384
)

// cookieV2SHA384Marker is the first part of a cookie in the SHA-384 format.
// It is part of a stored format: do not change it.
const cookieV2SHA384Marker = "v2-sha384"

// cookieAlgorithmEnvVar is the name of the environment variable that selects
// the algorithm for new cookies. The values are "sha256" (the default) and
// "sha384". It is a temporary, undocumented feature flag: it is not a
// configuration option because it is removed in v1.0, when SHA-384 becomes
// the only write algorithm.
const cookieAlgorithmEnvVar = "GOOGLE_OIDC_AUTH_COOKIE_ALGORITHM"

// parseCookieAlgorithm returns the algorithm for the value of
// cookieAlgorithmEnvVar. An empty value selects the default, SHA-256.
func parseCookieAlgorithm(value string) (cookieAlgorithm, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "sha256":
		return cookieAlgorithmSHA256, nil
	case "sha384":
		return cookieAlgorithmSHA384, nil
	default:
		return cookieAlgorithmSHA256, fmt.Errorf("invalid %s value %q: must be sha256 or sha384", cookieAlgorithmEnvVar, value)
	}
}

type base64er interface {
	Base64() string
}

// cookieSigner encodes and decodes cookies with integrity protection.
// Decode accepts all supported formats. The algorithm field selects only
// the format that Encode writes.
type cookieSigner struct {
	key       []byte
	algorithm cookieAlgorithm
}

func newCookieSigner(key string) *cookieSigner {
	return &cookieSigner{key: []byte(key)}
}

func (s *cookieSigner) Encode(cookie base64er) (string, error) {
	// NOTE: This interface is only necessary under Yaegi. Passing a
	// generic interface{} value breaks the ability to encode. Even
	// json.Marshal fails in a strange way by returning '{}'.
	v := cookie.Base64()

	switch s.algorithm {
	case cookieAlgorithmSHA384:
		sig := base64.RawURLEncoding.EncodeToString(s.macSHA384(v))
		return cookieV2SHA384Marker + "." + sig + "." + v, nil
	default:
		sig := base64.RawURLEncoding.EncodeToString(s.macSHA256(v))
		return sig + "." + v, nil
	}
}

func (s *cookieSigner) Decode(data string, value any) error {
	parts := strings.Split(data, ".")

	var sig, v string
	var computedMAC []byte
	switch {
	case len(parts) == 3 && parts[0] == cookieV2SHA384Marker:
		sig, v = parts[1], parts[2]
		computedMAC = s.macSHA384(v)
	case len(parts) == 2:
		// Legacy HMAC-SHA-256 format. Remove this case at the planned
		// cutoff (v1.2).
		sig, v = parts[0], parts[1]
		computedMAC = s.macSHA256(v)
	default:
		return errors.New("malformed value: unknown cookie format")
	}

	// Compare the raw MAC bytes so that the comparison takes the same
	// amount of time regardless of how many leading bytes match.
	providedMAC, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(computedMAC, providedMAC) {
		return errInvalidCookieSignature
	}

	jsonBytes, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return fmt.Errorf("failed decoding base64 cookie value: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.UseNumber()
	return dec.Decode(value)
}

// macSHA256 returns the HMAC-SHA-256 of the payload, for the legacy format.
func (s *cookieSigner) macSHA256(payload string) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// macSHA384 returns the HMAC-SHA-384 of the marker and the payload, for the
// v2-sha384 format.
func (s *cookieSigner) macSHA384(payload string) []byte {
	m := hmac.New(sha512.New384, s.key)
	m.Write([]byte(cookieV2SHA384Marker + "."))
	m.Write([]byte(payload))
	return m.Sum(nil)
}
