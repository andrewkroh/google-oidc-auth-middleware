// Licensed to Andrew Kroh under one or more agreements.
// Andrew Kroh licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package google_oidc_auth_middleware

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// maxSecretFileSize is the largest secret file, in bytes, that the middleware
// reads.
const maxSecretFileSize = 64 * 1024

// https://accounts.google.com/.well-known/openid-configuration
const (
	authorizationEndpoint = "https://accounts.google.com/o/oauth2/v2/auth"
	tokenEndpoint         = "https://oauth2.googleapis.com/token"
	jwksEndpoint          = "https://www.googleapis.com/oauth2/v3/certs"
)

var (
	errExpiredCookie             = errors.New("cookie is expired")
	errInvalidCookieSignature    = errors.New("invalid cookie signature")
	errConfigMissingCookieSecret = errors.New("cookie.secret or cookie.secretFile must be configured")
	errConfigMissingClientSecret = errors.New("oidc.clientSecret or oidc.clientSecretFile must be configured")
	errConfigConflictSecretFile  = errors.New("a secret file option is mutually exclusive with its inline secret option")
	errConfigEmptySecretFile     = errors.New("secret file is empty")
	errConfigSecretFileTooLarge  = errors.New("secret file is too large")
	errConfigMissingAuthorized   = errors.New("authorized.emails, authorized.domains, or authorized.allowAllAuthenticatedUsers must be configured")
	errConfigConflictAuthorized  = errors.New("authorized.allowAllAuthenticatedUsers is mutually exclusive with authorized.emails and authorized.domains")
	errEmailNotVerified          = errors.New("email address is not verified by OIDC provider")
	errEmailClaimMissing         = errors.New("email address claim missing from OIDC id_token")
)

// Config the plugin configuration.
type Config struct {
	OIDC       OIDCConfig
	Cookie     CookieConfig
	Authorized AuthorizedConfig
	Debug      bool // Enable debug logging to stdout.
}

type CookieConfig struct {
	Name     string // Name of the cookie. It can be customized to avoid collisions when running multiple instances of the middleware.
	Path     string // You can use this to limit the scope of the cookie to a specific path. Defaults to '/'.
	Secret   string // Secret is the HMAC key and helps provide integrity protection for cookies. Not recommended, because Traefik shows the value in its API, dashboard, and debug log. Use SecretFile. Mutually exclusive with SecretFile.
	Duration string // Validity period for new cookies. Users are granted access for this length of time regardless of changes to user's account in the OIDC provider.
	Insecure bool   // Only set this if you are using HTTP.
	SameSite string // SameSite attribute for cookies. Options: "Strict", "Lax", "None". Defaults to "Lax".
	Domain   string // Domain attribute for cookies. Use this to share cookies across subdomains (e.g., ".example.com"). Must start with a dot (which Go strips when sending Set-Cookie headers, but the subdomain-sharing behavior is preserved).

	// SecretFile is the path to a file that contains the HMAC key. This is
	// the recommended option. It keeps the key out of the Traefik
	// configuration, which Traefik shows in its API, dashboard, and debug log.
	// Mutually exclusive with Secret.
	SecretFile string

	duration time.Duration // Parsed Duration value.
	sameSite http.SameSite // Parsed SameSite value.
}

type AuthorizedConfig struct {
	Emails  []string // List of allowed email addresses.
	Domains []string // List of allowed domains.

	// AllowAllAuthenticatedUsers grants access to any user who successfully
	// authenticates with the OIDC provider, without checking Emails or Domains.
	// Only use this when the OAuth client itself restricts who can authenticate
	// (e.g. a Google OAuth client limited to an internal audience). Mutually
	// exclusive with Emails and Domains.
	AllowAllAuthenticatedUsers bool
}

type OIDCConfig struct {
	// The OAuth Client ID from the provider for OIDC roles.
	ClientID string

	// The OAuth Client Secret from the provider for OIDC roles. Not
	// recommended, because Traefik shows the value in its API, dashboard, and
	// debug log. Use ClientSecretFile. Mutually exclusive with
	// ClientSecretFile.
	ClientSecret string

	// ClientSecretFile is the path to a file that contains the OAuth Client
	// Secret. This is the recommended option. It keeps the secret out of the
	// Traefik configuration, which Traefik shows in its API, dashboard, and
	// debug log. Mutually exclusive with ClientSecret.
	ClientSecretFile string

	// The path where the OIDC provider will redirect user after authenticating.
	CallbackPath string

	// RedirectHost is an optional host override for the OIDC redirect URI. When set,
	// all OIDC flows will use this host for the redirect URI instead of the current
	// request's host. This enables using a single, central redirect URI across multiple
	// subdomains (e.g., "auth.example.com"). Requires cookie.domain to be set for
	// cookie sharing across subdomains.
	RedirectHost string

	// ReturnURLOrigins optionally limits post-login redirects with a central
	// callback to these exact origins. Without it, any host within Cookie.Domain
	// is allowed. Neither option proves that a host belongs to a protected router.
	ReturnURLOrigins []string

	// Prompt is an optional, space-delimited, case-sensitive list of prompts to
	// present the user. If you don't specify this parameter, the user will be
	// prompted only the first time your project requests access.
	// Possible values are: 'none', 'consent', 'select_account'.
	Prompt string
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		OIDC: OIDCConfig{
			CallbackPath: "/oidc/callback",
		},
		Cookie: CookieConfig{
			Name:     "oidc_auth",
			Path:     "/",
			Duration: "24h",
			SameSite: "Lax",
		},
	}
}

// New created a new Google OIDC auth middleware plugin.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	var err error
	if config.Cookie.duration, err = time.ParseDuration(config.Cookie.Duration); err != nil {
		return nil, fmt.Errorf("invalid cookie duration: %w", err)
	}

	// Secrets read from files are kept in local variables. They are not written
	// back to config, because Traefik can pass the same config value to New
	// more than once.
	cookieSecret, err := resolveSecret("cookie.secret", config.Cookie.Secret, "cookie.secretFile", config.Cookie.SecretFile)
	if err != nil {
		return nil, err
	}
	if cookieSecret == "" {
		return nil, errConfigMissingCookieSecret
	}
	clientSecret, err := resolveSecret("oidc.clientSecret", config.OIDC.ClientSecret, "oidc.clientSecretFile", config.OIDC.ClientSecretFile)
	if err != nil {
		return nil, err
	}
	if clientSecret == "" {
		// Without the client secret, the exchange of the authorization code
		// fails for each login.
		return nil, errConfigMissingClientSecret
	}

	hasEmails, hasDomains := len(config.Authorized.Emails) > 0, len(config.Authorized.Domains) > 0
	switch {
	case config.Authorized.AllowAllAuthenticatedUsers && (hasEmails || hasDomains):
		var set []string
		if hasEmails {
			set = append(set, "authorized.emails")
		}
		if hasDomains {
			set = append(set, "authorized.domains")
		}
		return nil, fmt.Errorf("%w: authorized.allowAllAuthenticatedUsers=true was set together "+
			"with %s; remove one of them", errConfigConflictAuthorized, strings.Join(set, " and "))
	case !config.Authorized.AllowAllAuthenticatedUsers && !hasEmails && !hasDomains:
		return nil, errConfigMissingAuthorized
	}

	// Parse and validate SameSite attribute.
	switch strings.ToLower(config.Cookie.SameSite) {
	case "strict":
		config.Cookie.sameSite = http.SameSiteStrictMode
	case "lax", "":
		config.Cookie.sameSite = http.SameSiteLaxMode
	case "none":
		config.Cookie.sameSite = http.SameSiteNoneMode
	default:
		return nil, fmt.Errorf("invalid cookie.sameSite value %q: must be Strict, Lax, or None", config.Cookie.SameSite)
	}

	// Validate cookie.domain if set.
	// Note: We require a leading dot for clarity, even though Go's http.Cookie
	// strips it when sending Set-Cookie headers. The leading dot makes the intent
	// explicit that this is for subdomain sharing.
	if config.Cookie.Domain != "" {
		if !strings.HasPrefix(config.Cookie.Domain, ".") {
			return nil, fmt.Errorf("invalid cookie.domain value %q: must start with a dot (e.g., '.example.com')", config.Cookie.Domain)
		}
	}

	// Require cookie.domain when redirectHost is set (cookies must be shared across subdomains).
	if config.OIDC.RedirectHost != "" && config.Cookie.Domain == "" {
		return nil, fmt.Errorf("oidc.redirectHost is set to %q but cookie.domain "+
			"is not configured: cookie.domain is required when using a central "+
			"redirect URI to share cookies across subdomains", config.OIDC.RedirectHost)
	}
	if config.OIDC.RedirectHost == "" && len(config.OIDC.ReturnURLOrigins) != 0 {
		return nil, errors.New("oidc.returnURLOrigins requires oidc.redirectHost; without a central callback, return URLs use relative paths")
	}
	for _, origin := range config.OIDC.ReturnURLOrigins {
		if err := validateConfiguredReturnOrigin(origin, config.Cookie.Insecure, config.Cookie.Domain); err != nil {
			return nil, fmt.Errorf("invalid oidc.returnURLOrigins entry %q: %w", origin, err)
		}
	}

	// Logging is only enabled when debug=true.
	logDestination := io.Discard
	if config.Debug {
		logDestination = os.Stdout
	}
	debug := log.New(logDestination, "["+name+"] ", 0)

	if config.Authorized.AllowAllAuthenticatedUsers {
		log.New(os.Stdout, "["+name+"] ", 0).Printf("WARNING: authorized.allowAllAuthenticatedUsers "+
			"is enabled - any user who can authenticate with OAuth client %s will be granted access",
			config.OIDC.ClientID)
	}

	// The cookie algorithm is a temporary feature flag that is read
	// from the environment. See cookieAlgorithmEnvVar.
	cookieAlg, err := parseCookieAlgorithm(os.Getenv(cookieAlgorithmEnvVar))
	if err != nil {
		return nil, err
	}

	cookieSigner := newCookieSigner(cookieSecret)
	cookieSigner.algorithm = cookieAlg
	if cookieAlg == cookieAlgorithmSHA384 {
		debug.Printf("New cookies are signed with HMAC-SHA-384 (%s=sha384)", cookieAlgorithmEnvVar)
	}

	authnHandler := &authnRedirectHandler{
		debug:                 debug,
		config:                config,
		signer:                cookieSigner,
		authorizationEndpoint: authorizationEndpoint,
	}

	authzHandler := &cookieAuthzHandler{
		debug:        debug,
		cookieName:   config.Cookie.Name,
		cookiePath:   config.Cookie.Path,
		cookieDomain: config.Cookie.Domain,
		cookieSigner: cookieSigner,
		allowEmails:  toMap(config.Authorized.Emails),
		allowDomains: toMap(config.Authorized.Domains),
		allowAll:     config.Authorized.AllowAllAuthenticatedUsers,
		next:         next,
		authN:        authnHandler,
	}

	callbackHandler := &oidcCallbackHandler{
		debug:         debug,
		config:        config,
		clientSecret:  clientSecret,
		tokenEndpoint: tokenEndpoint,
		jwksEndpoint:  jwksEndpoint,
		signer:        cookieSigner,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == config.OIDC.CallbackPath {
			callbackHandler.ServeHTTP(w, r)
			return
		}
		authzHandler.ServeHTTP(w, r)
	}), nil
}

// resolveSecret returns the secret from the inline option or, when the file
// option is set, from that file. The two options are mutually exclusive: an
// inline value that is left in place stays visible in the Traefik
// configuration, which is what the file option exists to prevent.
//
// White space around the file content is removed, because secret files
// usually end with a newline. A file that is missing, unreadable, empty, or
// larger than maxSecretFileSize is an error. The returned errors never
// contain a secret value.
func resolveSecret(inlineOption, inline, fileOption, path string) (string, error) {
	if path == "" {
		return inline, nil
	}
	if inline != "" {
		return "", fmt.Errorf("%w: %s was set together with %s; remove %s",
			errConfigConflictSecretFile, fileOption, inlineOption, inlineOption)
	}

	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %w", fileOption, err)
	}
	defer f.Close()

	// The limit keeps a path to the wrong file, or to a device such as
	// /dev/zero, from using all the memory.
	content, err := io.ReadAll(io.LimitReader(f, maxSecretFileSize+1))
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %w", fileOption, err)
	}
	if len(content) > maxSecretFileSize {
		return "", fmt.Errorf("%w: %s=%s is larger than %d bytes",
			errConfigSecretFileTooLarge, fileOption, path, maxSecretFileSize)
	}

	secret := strings.TrimSpace(string(content))
	if secret == "" {
		return "", fmt.Errorf("%w: %s=%s", errConfigEmptySecretFile, fileOption, path)
	}
	return secret, nil
}

// ############################################
// cookieAuthzHandler
// ############################################

// cookieAuthzHandler checks if requests are authorized by the presence of an
// HMAC signed cookie containing the user's email address. The email address
// must be specified in an allowlist, unless allowAll is set.
type cookieAuthzHandler struct {
	debug        *log.Logger         // Debug logger (enabled via config).
	cookieName   string              // Name of cookie to read.
	cookiePath   string              // Path of the cookie (for deletion purposes).
	cookieDomain string              // Domain of the cookie (for deletion purposes).
	cookieSigner *cookieSigner       // Encoder / decoder for signed cookies.
	allowEmails  map[string]struct{} // Allowed email addresses.
	allowDomains map[string]struct{} // Allowed domains.
	allowAll     bool                // Allow any authenticated user, ignoring allowEmails and allowDomains.
	next         http.Handler        // Handler for authorized requests.
	authN        http.Handler        // Handler to authenticate the user.
}

func (h *cookieAuthzHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Is the request already authorized with a cookie?
	ac, loginHint, err := newAuthCookieFromRequest(r, h.cookieSigner, h.cookieName)
	if err != nil {
		if !errors.Is(err, http.ErrNoCookie) {
			h.debug.Printf("Invalid cookie in request from addr=%s: %v", r.RemoteAddr, err)
		}
		if loginHint != "" {
			r = r.WithContext(context.WithValue(r.Context(), "login_hint", loginHint))
		}
		goto AUTH
	}

	if isAuthorized(ac.Email, ac.Domain, h.allowEmails, h.allowDomains, h.allowAll) {
		h.debug.Printf("Received authorized request from user=%s of domain=%s at addr=%s for path=%s",
			ac.Email, ac.Domain, r.RemoteAddr, r.URL.Path)
		for name := range r.Header {
			if isForwardedUserHeader(name) {
				delete(r.Header, name)
			}
		}
		r.Header.Set("X-Forwarded-User", ac.Email)
		h.next.ServeHTTP(w, r)
		return
	} else {
		h.debug.Printf("Request not authorized for user=%s of domain=%s at addr=%s for path=%s",
			ac.Email, ac.Domain, r.RemoteAddr, r.URL.Path)
		http.Error(w, ac.Email+" is not authorized", http.StatusUnauthorized)
		return
	}

AUTH:
	// Clear the cookie if it exists.
	deleteCookie(w, r, h.cookieName, h.cookiePath, h.cookieDomain)

	// Authenticate.
	h.authN.ServeHTTP(w, r)
}

// isForwardedUserHeader treats valid HTTP field-name punctuation as optional
// separators, so alternate spellings cannot carry another user to the next handler.
func isForwardedUserHeader(name string) bool {
	const identity = "xforwardeduser"
	i := 0
	for j := 0; j < len(name); j++ {
		c := name[j]
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
			continue
		default:
			return false
		}
		if i == len(identity) || c != identity[i] {
			return false
		}
		i++
	}
	return i == len(identity)
}

// ############################################
// authnRedirectHandler
// ############################################

// authnRedirectHandler redirects the user to the OIDC provider to for
// authentication.
type authnRedirectHandler struct {
	debug                 *log.Logger
	config                *Config
	signer                *cookieSigner
	authorizationEndpoint string
}

func (h *authnRedirectHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// For XHR/fetch requests (non-navigation), return 401 instead of redirecting.
	// Redirecting XHR requests to OAuth doesn't work (cross-origin redirect blocked)
	// and would overwrite CSRF cookies from legitimate navigation-based auth flows.
	// The Sec-Fetch-Mode header is set by modern browsers on all requests.
	if r.Header.Get("Sec-Fetch-Mode") != "" && r.Header.Get("Sec-Fetch-Mode") != "navigate" {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}

	n, err := nonce()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	returnURL, err := returnURLForRequest(r, h.config)
	if err != nil {
		h.debug.Printf("Rejected return URL for addr=%s with X-Forwarded-Proto=%q, X-Forwarded-Host=%q, path=%q: %v",
			r.RemoteAddr, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Host"), r.URL.Path, err)
		http.Error(w, "Invalid return URL", http.StatusBadRequest)
		return
	}

	// Set a signed cookie that holds state and provides CSRF protection.
	expires := time.Now().Add(time.Hour)
	csrfCookieValue, err := newCSRFCookie(h.signer, expires, n, returnURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cookie := &http.Cookie{
		Name:     csrfCookieName(h.config.Cookie.Name),
		Value:    csrfCookieValue,
		Path:     h.config.OIDC.CallbackPath,
		Expires:  expires,
		Secure:   !h.config.Cookie.Insecure,
		HttpOnly: true,
		SameSite: h.config.Cookie.sameSite,
	}
	if h.config.Cookie.Domain != "" {
		cookie.Domain = h.config.Cookie.Domain
	}
	http.SetCookie(w, cookie)

	u, _ := url.Parse(h.authorizationEndpoint)
	q := u.Query()
	q.Set("client_id", h.config.OIDC.ClientID)
	q.Set("response_type", "code")
	q.Set("scope", "openid email")
	q.Set("redirect_uri", redirectURI(r, h.config.OIDC.CallbackPath, h.config.OIDC.RedirectHost))
	q.Set("nonce", n)
	q.Set("state", n)
	if loginHint, ok := r.Context().Value("login_hint").(string); ok {
		q.Set("login_hint", loginHint)
	}
	if h.config.OIDC.Prompt != "" {
		q.Set("prompt", h.config.OIDC.Prompt)
	}
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// ############################################
// oidcCallbackHandler
// ############################################

// oidcCallbackHandler handles callbacks from the OIDC provider that contain
// the auth code.
type oidcCallbackHandler struct {
	debug                  *log.Logger
	config                 *Config
	clientSecret           string // OAuth client secret, from oidc.clientSecret or oidc.clientSecretFile.
	tokenEndpoint          string // Provider token endpoint for exchanging token.
	jwksEndpoint           string // Provider key endpoint; fixed by New, replaceable in package tests.
	signer                 *cookieSigner
	jwksMu                 sync.Mutex
	jwksKeys               map[string]*rsa.PublicKey
	jwksExpires            time.Time
	jwksLastUnknownRefresh time.Time // Last key set that did not hold the requested key ID.
	jwksLastFailedFetch    time.Time // Last failed request to the key endpoint.
}

func (h *oidcCallbackHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		h.debug.Println("Missing 'state' query param in oidc callback.")
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		h.debug.Println("Missing 'code' query param in oidc callback.")
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}

	// Check CSRF cookie. There should be a cookie in the request whose nonce
	// matches the data in the state param.
	cookieName := csrfCookieName(h.config.Cookie.Name)
	csrfCookie, err := newCSRFCookieFromRequest(r, h.signer, cookieName)
	if err != nil {
		h.debug.Printf("Invalid CSRF cookie in OIDC callback for addr=%s: %v", r.RemoteAddr, err)
		deleteCookie(w, r, cookieName, h.config.OIDC.CallbackPath, h.config.Cookie.Domain)
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}

	if csrfCookie.Nonce != state {
		h.debug.Printf("OIDC callback state doesn't match CSRF cookie for addr=%s", r.RemoteAddr)
		deleteCookie(w, r, cookieName, h.config.OIDC.CallbackPath, h.config.Cookie.Domain)
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}
	if err := validateReturnURL(csrfCookie.RedirectURL, h.config); err != nil {
		h.debug.Printf("Invalid return URL in OIDC callback for addr=%s: %v", r.RemoteAddr, err)
		deleteCookie(w, r, cookieName, h.config.OIDC.CallbackPath, h.config.Cookie.Domain)
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}

	deleteCookie(w, r, cookieName, h.config.OIDC.CallbackPath, h.config.Cookie.Domain)

	token, err := h.exchangeToken(r.Context(), code, redirectURI(r, h.config.OIDC.CallbackPath, h.config.OIDC.RedirectHost))
	if err != nil {
		h.debug.Println("Failed exchanging auth code for token.", err)
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}

	email, domain, err := h.verifyIDToken(r.Context(), token.IDToken, csrfCookie.Nonce)
	if err != nil {
		h.debug.Println("Failed validating id_token", err)
		http.Error(w, "Not authorized", http.StatusUnauthorized)
		return
	}

	if err = h.setCookie(w, email, domain); err != nil {
		h.debug.Printf("failed to build signed cookie: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	redirectTo(w, csrfCookie.RedirectURL, http.StatusFound)
}

// redirectTo sends a redirect to a validated return URL. It does not use
// http.Redirect because that function cleans the path of a relative URL. The
// cleaning collapses "//" and resolves dot segments, so the user would not
// return to the exact URL of the original request.
func redirectTo(w http.ResponseWriter, location string, code int) {
	// A raw query can hold bytes that are not valid in a header value.
	var b strings.Builder
	for i := 0; i < len(location); i++ {
		if c := location[i]; c >= utf8.RuneSelf {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	w.Header().Set("Location", b.String())
	w.WriteHeader(code)
}

type oauthToken struct {
	// ID tokens are JSON Web Tokens (JWTs) that conform to the OpenID Connect (OIDC) specification.
	IDToken string `json:"id_token"`
}

// exchangeToken communicates with the OIDC provider's token endpoint to
// exchange the code for an id_token which will contain the user's identity.
func (h *oidcCallbackHandler) exchangeToken(ctx context.Context, code, redirectURI string) (*oauthToken, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.tokenEndpoint,
		strings.NewReader(url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {h.config.OIDC.ClientID},
			"client_secret": {h.clientSecret},
			"code":          {code},
			"redirect_uri":  {redirectURI},
		}.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := oidcHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := readBounded(resp.Body, maxTokenResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("failed reading response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		// Report the OAuth error fields only. They identify a setup problem,
		// such as redirect_uri_mismatch, and they never hold a token.
		var oauthErr struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &oauthErr)
		return nil, fmt.Errorf("failure response received from token endpoint: status=%d, error=%q, error_description=%q",
			resp.StatusCode, oauthErr.Error, oauthErr.Description)
	}

	var token oauthToken
	if err := json.Unmarshal(body, &token); err != nil {
		return nil, fmt.Errorf("failed decoding token response: %w", err)
	}
	if token.IDToken == "" {
		return nil, errors.New("token response has no id_token")
	}
	return &token, nil
}

func (h *oidcCallbackHandler) setCookie(w http.ResponseWriter, email, domain string) error {
	expires := time.Now().Add(h.config.Cookie.duration)

	ac, err := newAuthCookie(h.signer, expires, email, domain)
	if err != nil {
		return err
	}

	cookie := &http.Cookie{
		Name:  h.config.Cookie.Name,
		Value: ac,
		Path:  h.config.Cookie.Path,
		// Remember the user's email for 120 days so that we can give a
		// login_hint to OIDC even after their authorization expires.
		Expires:  expires.Add(120 * 24 * time.Hour),
		Secure:   !h.config.Cookie.Insecure,
		HttpOnly: true,
		SameSite: h.config.Cookie.sameSite,
	}
	if h.config.Cookie.Domain != "" {
		cookie.Domain = h.config.Cookie.Domain
	}
	http.SetCookie(w, cookie)
	return nil
}

// ############################################
// authCookie
// ############################################

// AuthCookie represents the data stored in the requestor's cookie jar to
// authenticate future requests.
type AuthCookie struct {
	ExpiresUnixSec int64  `json:"exp"`
	Email          string `json:"email"`
	Domain         string `json:"domain,omitempty"`
}

func newAuthCookie(signer *cookieSigner, expires time.Time, email, domain string) (string, error) {
	c := &AuthCookie{
		ExpiresUnixSec: expires.Unix(),
		Email:          email,
		Domain:         domain,
	}
	value, err := signer.Encode(c)
	if err != nil {
		return "", fmt.Errorf("failed to encode auth cookie: %w", err)
	}
	return value, nil
}

func newAuthCookieFromRequest(r *http.Request, signer *cookieSigner, cookieName string) (c *AuthCookie, loginHint string, err error) {
	// Check all cookies with the given name, not just the first one.
	// Browsers may send multiple cookies with the same name if they were set
	// with different domains (e.g., one without domain and one with a parent domain).
	// We want to find the first valid (non-expired) cookie.
	var lastEmail string
	for _, cookie := range r.Cookies() {
		if cookie.Name != cookieName {
			continue
		}

		var ac *AuthCookie
		if err := signer.Decode(cookie.Value, &ac); err != nil {
			continue // Skip invalid cookies
		}

		lastEmail = ac.Email // Remember for login_hint
		if !ac.Expired() {
			return ac, "", nil
		}
	}

	if lastEmail != "" {
		return nil, lastEmail, fmt.Errorf("cookie for user %q expired: %w", lastEmail, errExpiredCookie)
	}
	return nil, "", fmt.Errorf("cookie %s not found in request: %w", cookieName, http.ErrNoCookie)
}

func (c *AuthCookie) Expired() bool {
	return time.Now().After(time.Unix(c.ExpiresUnixSec, 0))
}

func (c *AuthCookie) Base64() string {
	j, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(j)
}

// ############################################
// csrfCookie
// ############################################

type CSRFCookie struct {
	ExpiresUnixSec int64  `json:"exp"`
	Nonce          string `json:"nonce"`
	RedirectURL    string `json:"url"` // URI to redirect the user after authenticating.
}

func newCSRFCookie(signer *cookieSigner, expires time.Time, nonce, url string) (string, error) {
	c := &CSRFCookie{
		ExpiresUnixSec: expires.Unix(),
		Nonce:          nonce,
		RedirectURL:    url,
	}
	value, err := signer.Encode(c)
	if err != nil {
		return "", fmt.Errorf("failed to encode csrf cookie: %w", err)
	}
	return value, nil
}

func newCSRFCookieFromRequest(r *http.Request, signer *cookieSigner, cookieName string) (*CSRFCookie, error) {
	// Check all cookies with the given name, not just the first one.
	// Browsers may send multiple cookies with the same name if they were set
	// with different domains (e.g., one without domain and one with a parent domain).
	// We want to find the first valid (non-expired) cookie.
	var sawExpired bool
	for _, cookie := range r.Cookies() {
		if cookie.Name != cookieName {
			continue
		}

		var c *CSRFCookie
		if err := signer.Decode(cookie.Value, &c); err != nil {
			continue // Skip invalid cookies.
		}

		if !c.Expired() {
			return c, nil
		}
		sawExpired = true
	}

	if sawExpired {
		return nil, fmt.Errorf("cookie for oidc callback expired: %w", errExpiredCookie)
	}
	return nil, fmt.Errorf("cookie %s not found in request: %w", cookieName, http.ErrNoCookie)
}

func (c *CSRFCookie) Expired() bool {
	return time.Now().After(time.Unix(c.ExpiresUnixSec, 0))
}

func (c *CSRFCookie) Base64() string {
	j, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(j)
}

// ############################################
// Misc Helpers
// ############################################

// deleteCookie "deletes" a cookie if that cookie exists in r.
// When cookieDomain is set, it deletes cookies both with and without the domain
// attribute to clean up any legacy cookies that may have been set differently.
func deleteCookie(w http.ResponseWriter, r *http.Request, cookieName, cookiePath, cookieDomain string) {
	if _, err := r.Cookie(cookieName); err != nil {
		return
	}

	expires := time.Now().Add(-24 * time.Hour)

	// Delete cookie without domain (for host-only cookies)
	http.SetCookie(w, &http.Cookie{
		Name:    cookieName,
		Path:    cookiePath,
		Expires: expires,
	})

	// Also delete cookie with domain if configured (for subdomain cookies)
	if cookieDomain != "" {
		http.SetCookie(w, &http.Cookie{
			Name:    cookieName,
			Path:    cookiePath,
			Domain:  cookieDomain,
			Expires: expires,
		})
	}
}

// toMap converts a list to a set. If the list is empty, then nil is returned.
func toMap[T comparable](items []T) map[T]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[T]struct{}, len(items))
	for _, i := range items {
		m[i] = struct{}{}
	}
	return m
}

// isAuthorized returns true if the email address is found in allowedEmails
// or domain is found in allowedDomains. When allowAllAuthenticated is true,
// any non-empty email is authorized. An empty email is never authorized.
func isAuthorized(email, domain string, allowedEmails, allowedDomains map[string]struct{}, allowAllAuthenticated bool) bool {
	// Checked first so that allowAllAuthenticated means "we have an identity",
	// not "we have a validly signed cookie".
	if email == "" {
		return false
	}
	if allowAllAuthenticated {
		return true
	}

	if _, foundEmail := allowedEmails[email]; foundEmail {
		return true
	}

	_, foundDomain := allowedDomains[domain]
	return foundDomain
}

// nonce generates a random 16-byte hex encoded nonce.
func nonce() (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce), nil
}

// redirectURI builds a URL based on the request scheme/host plus the given
// path. This is used to form the OIDC redirect URI. If redirectHost is provided,
// it overrides the host from the request to enable a central redirect URI across
// multiple subdomains.
func redirectURI(r *http.Request, callbackPath, redirectHost string) string {
	host := r.Header.Get("X-Forwarded-Host")
	if redirectHost != "" {
		host = redirectHost
	}
	u := url.URL{
		Scheme: r.Header.Get("X-Forwarded-Proto"),
		Host:   host,
		Path:   callbackPath,
	}
	return u.String()
}

// validateReturnOrigin requires a canonical, exact origin. In particular, an
// entry cannot contain a path, userinfo, query, fragment, or a wildcard.
func validateReturnOrigin(origin string, insecure bool) error {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" ||
		u.ForceQuery || u.String() != origin || strings.ContainsAny(u.Host, "\\*@") ||
		strings.Contains(u.Host, "..") {
		return errors.New("must be an exact origin without a path, query, fragment, userinfo, or wildcard")
	}
	if u.Scheme != "https" && !(insecure && u.Scheme == "http") {
		return errors.New("must use https (http requires cookie.insecure)")
	}
	// url.Parse does not reject all malformed authorities, including bad ports.
	if _, err := url.ParseRequestURI(origin + "/"); err != nil || strings.ContainsAny(u.Host, " ,;\t\r\n") {
		return errors.New("invalid host or port")
	}
	return nil
}

// validateConfiguredReturnOrigin applies validateReturnOrigin and also rejects
// entries that can never complete a login. The list is matched as exact text,
// and a browser sends a lowercase host without the default port, so such an
// entry would reject every login from that site. A host outside cookieDomain
// never receives the CSRF and auth cookies, so its logins fail at the callback.
func validateConfiguredReturnOrigin(origin string, insecure bool, cookieDomain string) error {
	if err := validateReturnOrigin(origin, insecure); err != nil {
		return err
	}
	u, _ := url.Parse(origin)
	if u.Host != strings.ToLower(u.Host) {
		return errors.New("host must be lowercase")
	}
	if port := u.Port(); (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return errors.New("must omit the default port")
	}
	if !hostInCookieDomain(u.Hostname(), cookieDomain) {
		return fmt.Errorf("host must be within cookie.domain %q", cookieDomain)
	}
	return nil
}

// hostInCookieDomain reports whether a browser sends a cookie with the given
// Domain attribute to host. A cookie with Domain=.example.com is sent to
// example.com and its subdomains. A dot boundary prevents lookalike suffixes
// such as notexample.com from matching.
func hostInCookieDomain(host, cookieDomain string) bool {
	domain := strings.TrimPrefix(cookieDomain, ".")
	return domain != "" && (strings.EqualFold(host, domain) ||
		(len(host) > len(domain) && strings.EqualFold(host[len(host)-len(domain)-1:], "."+domain)))
}

// safeReturnPath requires a path-only URL that a browser cannot read as a
// reference to another host. A backslash is only a risk directly after the
// leading slash, where a browser can treat "/\" as "//".
func safeReturnPath(u *url.URL) error {
	if u == nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" ||
		u.Fragment != "" || u.RawFragment != "" || !strings.HasPrefix(u.Path, "/") ||
		strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.Path, "/\\") ||
		strings.ContainsAny(u.Path, "\r\n") || strings.ContainsAny(u.RawQuery, "\r\n") {
		return errors.New("unsafe return path")
	}
	return nil
}

func allowedReturnOrigin(origin string, config *Config) bool {
	if err := validateReturnOrigin(origin, config.Cookie.Insecure); err != nil {
		return false
	}
	if len(config.OIDC.ReturnURLOrigins) != 0 {
		for _, allowed := range config.OIDC.ReturnURLOrigins {
			if origin == allowed {
				return true
			}
		}
		return false
	}
	u, _ := url.Parse(origin)
	return hostInCookieDomain(u.Hostname(), config.Cookie.Domain)
}

func validateReturnURL(raw string, config *Config) error {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Fragment != "" || u.RawFragment != "" || u.String() != raw || safeReturnPath(&url.URL{
		Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery,
	}) != nil {
		return errors.New("invalid return URL")
	}
	if u.IsAbs() || u.Host != "" || u.User != nil {
		if config.OIDC.RedirectHost == "" {
			return errors.New("return URL must be relative without a central callback")
		}
		origin := u.Scheme + "://" + u.Host
		if u.User != nil || !allowedReturnOrigin(origin, config) {
			return errors.New("invalid return origin")
		}
		return nil
	}
	if config.OIDC.RedirectHost != "" {
		return errors.New("central callback requires an absolute return URL")
	}
	return nil
}

func returnURLForRequest(r *http.Request, config *Config) (string, error) {
	if err := safeReturnPath(r.URL); err != nil {
		return "", err
	}
	path := r.URL.String()
	if config.OIDC.RedirectHost == "" {
		// A relative path returns to the callback's own origin. The forwarded
		// scheme and host are not needed for this flow.
		return path, nil
	}
	origin := r.Header.Get("X-Forwarded-Proto") + "://" + r.Header.Get("X-Forwarded-Host")
	if allowedReturnOrigin(origin, config) {
		return origin + path, nil
	}
	return "", errors.New("return origin is not allowed")
}

// csrfCookieName adds a "_csrf" suffix to the given name.
func csrfCookieName(name string) string { return name + "_csrf" }
