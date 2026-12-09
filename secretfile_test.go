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

func TestReadSecretFile(t *testing.T) {
	const fileOption = "cookie.secretFile"

	t.Run("file content is used with surrounding white space removed", func(t *testing.T) {
		for _, content := range []string{"from-file", "from-file\n", "from-file\r\n", "\n  from-file \n\n"} {
			got, err := readSecretFile(fileOption, writeSecretFile(t, content))
			if err != nil {
				t.Fatalf("content %q: %v", content, err)
			}
			if got != "from-file" {
				t.Errorf("content %q: got %q, want %q", content, got, "from-file")
			}
		}
	})

	t.Run("white space inside the file content is kept", func(t *testing.T) {
		got, err := readSecretFile(fileOption, writeSecretFile(t, "two words\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got != "two words" {
			t.Errorf("got %q, want %q", got, "two words")
		}
	})

	t.Run("missing file is an error", func(t *testing.T) {
		_, err := readSecretFile(fileOption, filepath.Join(t.TempDir(), "absent"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want %v", err, os.ErrNotExist)
		}
		if !strings.Contains(err.Error(), fileOption) {
			t.Errorf("error = %v, want it to name %s", err, fileOption)
		}
	})

	t.Run("directory is an error", func(t *testing.T) {
		if _, err := readSecretFile(fileOption, t.TempDir()); err == nil {
			t.Error("expected an error for a path that is a directory")
		}
	})

	t.Run("file of the maximum size is read", func(t *testing.T) {
		want := strings.Repeat("a", maxSecretFileSize)
		got, err := readSecretFile(fileOption, writeSecretFile(t, want))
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
		_, err := readSecretFile(fileOption, path)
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
		_, err := readSecretFile(fileOption, "/dev/zero")
		if !errors.Is(err, errConfigSecretFileTooLarge) {
			t.Errorf("error = %v, want %v", err, errConfigSecretFileTooLarge)
		}
	})

	t.Run("empty file is an error", func(t *testing.T) {
		for _, content := range []string{"", "\n", " \t\r\n"} {
			path := writeSecretFile(t, content)
			_, err := readSecretFile(fileOption, path)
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

	// newConfig sets the client secret file. Each test sets the cookie
	// secret file.
	newConfig := func(t *testing.T) *Config {
		config := CreateConfig()
		config.OIDC.ClientID = "test-client-id"
		config.OIDC.ClientSecretFile = writeSecretFile(t, "client-secret-from-file")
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
		config := newConfig(t)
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

	// Traefik keeps the decoded config and can pass the same value to New
	// for each handler that it builds.
	t.Run("New can be called again with the same config", func(t *testing.T) {
		config := newConfig(t)
		config.Cookie.SecretFile = writeSecretFile(t, "key-from-file")

		var reached bool
		newHandler(t, config, &reached)
		h := newHandler(t, config, &reached)

		if !request(t, h, &reached, "key-from-file") {
			t.Error("cookie signed with the key from the file was rejected")
		}
	})

	// A configuration from before v1.0 can still set the removed inline
	// options. The error must tell the user what to do, and it must not
	// contain the secret.
	t.Run("removed inline options are an error", func(t *testing.T) {
		const inline = "inline-secret-value"
		for _, tc := range []struct {
			option, fileOption string
			modify             func(c *Config)
		}{
			{"cookie.secret", "cookie.secretFile", func(c *Config) { c.Cookie.Secret = inline }},
			{"oidc.clientSecret", "oidc.clientSecretFile", func(c *Config) { c.OIDC.ClientSecret = inline }},
		} {
			// The file options are also set, so that the error comes from
			// the removed option and not from a missing file option.
			config := newConfig(t)
			config.Cookie.SecretFile = writeSecretFile(t, "key-from-file")
			tc.modify(config)

			h, err := New(context.Background(), nil, config, "test")
			if !errors.Is(err, errConfigRemovedSecret) {
				t.Fatalf("%s: error = %v, want %v", tc.option, err, errConfigRemovedSecret)
			}
			if h != nil {
				t.Errorf("%s: New returned a handler together with an error", tc.option)
			}
			for _, want := range []string{tc.option, tc.fileOption} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want it to name %s", err, want)
				}
			}
			if strings.Contains(err.Error(), inline) {
				t.Errorf("error %q contains the secret value", err)
			}
		}
	})

	errorCases := []struct {
		name   string
		modify func(t *testing.T, c *Config)
		want   error
	}{
		{
			name:   "no cookie secret file",
			modify: func(_ *testing.T, _ *Config) {},
			want:   errConfigMissingCookieSecret,
		},
		{
			name: "no client secret file",
			modify: func(t *testing.T, c *Config) {
				c.Cookie.SecretFile = writeSecretFile(t, "from-file")
				c.OIDC.ClientSecretFile = ""
			},
			want: errConfigMissingClientSecret,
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
				c.Cookie.SecretFile = writeSecretFile(t, "from-file")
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
				c.Cookie.SecretFile = writeSecretFile(t, "from-file")
				c.OIDC.ClientSecretFile = writeSecretFile(t, "\n")
			},
			want: errConfigEmptySecretFile,
		},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newConfig(t)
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

	// The handler must send the secret that New read from the file.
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
