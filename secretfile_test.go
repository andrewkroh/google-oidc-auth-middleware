package google_oidc_auth_middleware

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSecretFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolveSecret(t *testing.T) {
	const inlineOption, fileOption = "cookie.secret", "cookie.secretFile"

	t.Run("inline value is used when no file is set", func(t *testing.T) {
		got, err := resolveSecret(inlineOption, "inline", fileOption, "")
		if err != nil {
			t.Fatal(err)
		}
		if got != "inline" {
			t.Errorf("got %q, want %q", got, "inline")
		}
	})

	t.Run("inline value is not trimmed", func(t *testing.T) {
		got, err := resolveSecret(inlineOption, " inline ", fileOption, "")
		if err != nil {
			t.Fatal(err)
		}
		if got != " inline " {
			t.Errorf("got %q, want %q", got, " inline ")
		}
	})

	t.Run("neither option set gives an empty secret", func(t *testing.T) {
		got, err := resolveSecret(inlineOption, "", fileOption, "")
		if err != nil {
			t.Fatal(err)
		}
		if got != "" {
			t.Errorf("got %q, want empty", got)
		}
	})

	t.Run("file content is used with surrounding white space removed", func(t *testing.T) {
		for _, content := range []string{"from-file", "from-file\n", "from-file\r\n", "\n  from-file \n\n"} {
			got, err := resolveSecret(inlineOption, "", fileOption, writeSecretFile(t, content))
			if err != nil {
				t.Fatalf("content %q: %v", content, err)
			}
			if got != "from-file" {
				t.Errorf("content %q: got %q, want %q", content, got, "from-file")
			}
		}
	})

	t.Run("white space inside the file content is kept", func(t *testing.T) {
		got, err := resolveSecret(inlineOption, "", fileOption, writeSecretFile(t, "two words\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got != "two words" {
			t.Errorf("got %q, want %q", got, "two words")
		}
	})

	t.Run("file together with the inline value is an error", func(t *testing.T) {
		const inline = "inline-secret-value"
		_, err := resolveSecret(inlineOption, inline, fileOption, writeSecretFile(t, "file-secret-value"))
		if !errors.Is(err, errConfigConflictSecretFile) {
			t.Fatalf("error = %v, want %v", err, errConfigConflictSecretFile)
		}
		for _, option := range []string{inlineOption, fileOption} {
			if !strings.Contains(err.Error(), option) {
				t.Errorf("error = %v, want it to name %s", err, option)
			}
		}
		for _, secret := range []string{inline, "file-secret-value"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q contains a secret value", err)
			}
		}
	})

	t.Run("conflict is reported before the file is read", func(t *testing.T) {
		_, err := resolveSecret(inlineOption, "inline", fileOption, filepath.Join(t.TempDir(), "absent"))
		if !errors.Is(err, errConfigConflictSecretFile) {
			t.Errorf("error = %v, want %v", err, errConfigConflictSecretFile)
		}
	})

	t.Run("missing file is an error", func(t *testing.T) {
		_, err := resolveSecret(inlineOption, "", fileOption, filepath.Join(t.TempDir(), "absent"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want %v", err, os.ErrNotExist)
		}
		if !strings.Contains(err.Error(), fileOption) {
			t.Errorf("error = %v, want it to name %s", err, fileOption)
		}
	})

	t.Run("directory is an error", func(t *testing.T) {
		if _, err := resolveSecret(inlineOption, "", fileOption, t.TempDir()); err == nil {
			t.Error("expected an error for a path that is a directory")
		}
	})

	t.Run("file of the maximum size is read", func(t *testing.T) {
		want := strings.Repeat("a", maxSecretFileSize)
		got, err := resolveSecret(inlineOption, "", fileOption, writeSecretFile(t, want))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("got a secret of %d bytes, want %d bytes", len(got), len(want))
		}
	})

	t.Run("file larger than the maximum size is an error", func(t *testing.T) {
		const marker = "secret-marker"
		path := writeSecretFile(t, marker+strings.Repeat("a", maxSecretFileSize))
		_, err := resolveSecret(inlineOption, "", fileOption, path)
		if !errors.Is(err, errConfigSecretFileTooLarge) {
			t.Fatalf("error = %v, want %v", err, errConfigSecretFileTooLarge)
		}
		if !strings.Contains(err.Error(), fileOption) || !strings.Contains(err.Error(), path) {
			t.Errorf("error = %v, want it to name %s and %s", err, fileOption, path)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("error %q contains the file content", err)
		}
	})

	t.Run("endless device is an error", func(t *testing.T) {
		if _, err := os.Stat("/dev/zero"); err != nil {
			t.Skip("/dev/zero is not available")
		}
		_, err := resolveSecret(inlineOption, "", fileOption, "/dev/zero")
		if !errors.Is(err, errConfigSecretFileTooLarge) {
			t.Errorf("error = %v, want %v", err, errConfigSecretFileTooLarge)
		}
	})

	t.Run("empty file is an error", func(t *testing.T) {
		for _, content := range []string{"", "\n", " \t\r\n"} {
			path := writeSecretFile(t, content)
			_, err := resolveSecret(inlineOption, "", fileOption, path)
			if !errors.Is(err, errConfigEmptySecretFile) {
				t.Fatalf("content %q: error = %v, want %v", content, err, errConfigEmptySecretFile)
			}
			if !strings.Contains(err.Error(), fileOption) || !strings.Contains(err.Error(), path) {
				t.Errorf("error = %v, want it to name %s and %s", err, fileOption, path)
			}
		}
	})
}

// TestNew_SecretFiles checks the behavior of the handler that New returns,
// not the content of the config, because New must not write secrets to it.
func TestNew_SecretFiles(t *testing.T) {
	const email = "john@example.com"

	newConfig := func() *Config {
		config := CreateConfig()
		config.OIDC.ClientID = "test-client-id"
		config.OIDC.ClientSecret = "inline-client-secret"
		config.Authorized.Emails = []string{email}
		return config
	}

	// request sends a cookie signed with key and reports if the request
	// reached the next handler.
	request := func(t *testing.T, h http.Handler, reached *bool, key string) bool {
		t.Helper()
		*reached = false
		v, err := newAuthCookie(newCookieSigner(key), time.Now().Add(time.Hour), email, "")
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: "oidc_auth", Value: v})
		h.ServeHTTP(httptest.NewRecorder(), r)
		return *reached
	}

	newHandler := func(t *testing.T, config *Config, reached *bool) http.Handler {
		t.Helper()
		// The parameters have names because Yaegi v0.16.1 fails on a closure
		// with unnamed parameters that writes to a captured variable.
		next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { *reached = true })
		h, err := New(context.Background(), next, config, "test")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	t.Run("cookies are verified with the key from the file", func(t *testing.T) {
		config := newConfig()
		config.Cookie.SecretFile = writeSecretFile(t, "key-from-file\n")

		var reached bool
		h := newHandler(t, config, &reached)

		if !request(t, h, &reached, "key-from-file") {
			t.Error("cookie signed with the key from the file was rejected")
		}
		if request(t, h, &reached, "another-key") {
			t.Error("cookie signed with another key was accepted")
		}
		if request(t, h, &reached, "") {
			t.Error("cookie signed with an empty key was accepted")
		}
	})

	t.Run("secrets are not written to the config", func(t *testing.T) {
		config := newConfig()
		config.Cookie.SecretFile = writeSecretFile(t, "key-from-file")
		config.OIDC.ClientSecret = ""
		config.OIDC.ClientSecretFile = writeSecretFile(t, "client-secret-from-file")

		var reached bool
		newHandler(t, config, &reached)

		if config.Cookie.Secret != "" {
			t.Errorf("cookie.secret = %q, want it empty", config.Cookie.Secret)
		}
		if config.OIDC.ClientSecret != "" {
			t.Errorf("oidc.clientSecret = %q, want it empty", config.OIDC.ClientSecret)
		}
	})

	// Traefik keeps the decoded config and can pass the same value to New
	// for each handler that it builds.
	t.Run("New can be called again with the same config", func(t *testing.T) {
		config := newConfig()
		config.Cookie.SecretFile = writeSecretFile(t, "key-from-file")
		config.OIDC.ClientSecret = ""
		config.OIDC.ClientSecretFile = writeSecretFile(t, "client-secret-from-file")

		var reached bool
		newHandler(t, config, &reached)
		h := newHandler(t, config, &reached)

		if !request(t, h, &reached, "key-from-file") {
			t.Error("cookie signed with the key from the file was rejected")
		}
	})

	t.Run("inline cookie secret still works", func(t *testing.T) {
		config := newConfig()
		config.Cookie.Secret = "inline-key"

		var reached bool
		h := newHandler(t, config, &reached)

		if !request(t, h, &reached, "inline-key") {
			t.Error("cookie signed with the inline key was rejected")
		}
	})

	errorCases := []struct {
		name   string
		modify func(t *testing.T, c *Config)
		want   error
	}{
		{
			name:   "no cookie secret and no cookie secret file",
			modify: func(_ *testing.T, _ *Config) {},
			want:   errConfigMissingCookieSecret,
		},
		{
			name: "no client secret and no client secret file",
			modify: func(_ *testing.T, c *Config) {
				c.Cookie.Secret = "inline"
				c.OIDC.ClientSecret = ""
			},
			want: errConfigMissingClientSecret,
		},
		{
			name: "cookie secret together with cookie secret file",
			modify: func(t *testing.T, c *Config) {
				c.Cookie.Secret = "inline"
				c.Cookie.SecretFile = writeSecretFile(t, "from-file")
			},
			want: errConfigConflictSecretFile,
		},
		{
			name: "client secret together with client secret file",
			modify: func(t *testing.T, c *Config) {
				c.Cookie.Secret = "inline"
				c.OIDC.ClientSecret = "inline"
				c.OIDC.ClientSecretFile = writeSecretFile(t, "from-file")
			},
			want: errConfigConflictSecretFile,
		},
		{
			name: "missing cookie secret file",
			modify: func(t *testing.T, c *Config) {
				c.Cookie.SecretFile = filepath.Join(t.TempDir(), "absent")
			},
			want: os.ErrNotExist,
		},
		{
			name: "missing client secret file",
			modify: func(t *testing.T, c *Config) {
				c.Cookie.Secret = "inline"
				c.OIDC.ClientSecret = ""
				c.OIDC.ClientSecretFile = filepath.Join(t.TempDir(), "absent")
			},
			want: os.ErrNotExist,
		},
		{
			name: "empty cookie secret file",
			modify: func(t *testing.T, c *Config) {
				c.Cookie.SecretFile = writeSecretFile(t, "\n")
			},
			want: errConfigEmptySecretFile,
		},
		{
			name: "empty client secret file",
			modify: func(t *testing.T, c *Config) {
				c.Cookie.Secret = "inline"
				c.OIDC.ClientSecret = ""
				c.OIDC.ClientSecretFile = writeSecretFile(t, "\n")
			},
			want: errConfigEmptySecretFile,
		},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newConfig()
			tc.modify(t, config)

			h, err := New(context.Background(), nil, config, "test")
			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if h != nil {
				t.Error("New returned a handler together with an error")
			}
		})
	}
}

func TestExchangeToken_ClientSecret(t *testing.T) {
	var gotID, gotSecret string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID, gotSecret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
		io.WriteString(w, `{"id_token":"token"}`)
	}))
	defer srv.Close()

	// The inline option is not set. The handler must send the resolved value.
	config := CreateConfig()
	config.OIDC.ClientID = "test-client-id"

	h := &oidcCallbackHandler{
		debug:         log.New(io.Discard, "", 0),
		config:        config,
		clientSecret:  "client-secret-from-file",
		tokenEndpoint: srv.URL,
	}

	if _, err := h.exchangeToken(context.Background(), "code", "http://localhost/oidc/callback"); err != nil {
		t.Fatal(err)
	}
	if gotID != "test-client-id" {
		t.Errorf("client_id = %q, want %q", gotID, "test-client-id")
	}
	if gotSecret != "client-secret-from-file" {
		t.Errorf("client_secret = %q, want %q", gotSecret, "client-secret-from-file")
	}
}
