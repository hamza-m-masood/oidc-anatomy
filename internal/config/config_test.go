package config

import "testing"

func TestOr(t *testing.T) {
	t.Run("primary wins and is trimmed", func(t *testing.T) {
		t.Setenv("TEST_PRIMARY", "  primary-value  ")
		t.Setenv("TEST_FALLBACK", "fallback-value")
		if got := Or("TEST_PRIMARY", "TEST_FALLBACK"); got != "primary-value" {
			t.Fatalf("expected primary-value, got %q", got)
		}
	})

	t.Run("blank primary falls back", func(t *testing.T) {
		t.Setenv("TEST_PRIMARY", "   ")
		t.Setenv("TEST_FALLBACK", " fallback-value ")
		if got := Or("TEST_PRIMARY", "TEST_FALLBACK"); got != "fallback-value" {
			t.Fatalf("expected fallback-value, got %q", got)
		}
	})

	t.Run("both unset returns empty string", func(t *testing.T) {
		t.Setenv("TEST_PRIMARY", "")
		t.Setenv("TEST_FALLBACK", "")
		if got := Or("TEST_PRIMARY", "TEST_FALLBACK"); got != "" {
			t.Fatalf("expected empty string, got %q", got)
		}
	})
}

func TestIssuerURL(t *testing.T) {
	t.Run("OIDC_ISSUER_URL takes precedence", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "http://localhost:8081/realms/demo")
		t.Setenv("AUTH0_DOMAIN", "legacy.auth0.com")
		if got := IssuerURL(); got != "http://localhost:8081/realms/demo" {
			t.Fatalf("expected OIDC_ISSUER_URL, got %q", got)
		}
	})

	t.Run("AUTH0_DOMAIN without scheme becomes https URL", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "")
		t.Setenv("AUTH0_DOMAIN", "legacy.auth0.com")
		if got := IssuerURL(); got != "https://legacy.auth0.com/" {
			t.Fatalf("expected https://legacy.auth0.com/, got %q", got)
		}
	})

	t.Run("AUTH0_DOMAIN trailing slash is not doubled", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "")
		t.Setenv("AUTH0_DOMAIN", "legacy.auth0.com/")
		if got := IssuerURL(); got != "https://legacy.auth0.com/" {
			t.Fatalf("expected https://legacy.auth0.com/, got %q", got)
		}
	})

	t.Run("AUTH0_DOMAIN with scheme is kept as-is", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "")
		t.Setenv("AUTH0_DOMAIN", "https://custom.example.com/issuer")
		if got := IssuerURL(); got != "https://custom.example.com/issuer" {
			t.Fatalf("expected scheme URL untouched, got %q", got)
		}
	})

	t.Run("both unset returns empty string", func(t *testing.T) {
		t.Setenv("OIDC_ISSUER_URL", "")
		t.Setenv("AUTH0_DOMAIN", "")
		if got := IssuerURL(); got != "" {
			t.Fatalf("expected empty string, got %q", got)
		}
	})
}

func TestObserverURL(t *testing.T) {
	t.Setenv("OBSERVER_URL", " http://localhost:4000/ ")
	if got := ObserverURL(); got != "http://localhost:4000" {
		t.Fatalf("expected trimmed observer URL, got %q", got)
	}
	t.Setenv("OBSERVER_URL", "   ")
	if got := ObserverURL(); got != "" {
		t.Fatalf("expected empty observer URL, got %q", got)
	}
}

func TestHostAndListenAddr(t *testing.T) {
	t.Run("defaults to loopback", func(t *testing.T) {
		t.Setenv("HOST", "")
		if got := Host(); got != "127.0.0.1" {
			t.Fatalf("expected 127.0.0.1, got %q", got)
		}
		if got := ListenAddr("3000"); got != "127.0.0.1:3000" {
			t.Fatalf("expected 127.0.0.1:3000, got %q", got)
		}
	})

	t.Run("HOST overrides bind host", func(t *testing.T) {
		t.Setenv("HOST", " 0.0.0.0 ")
		if got := ListenAddr("8080"); got != "0.0.0.0:8080" {
			t.Fatalf("expected 0.0.0.0:8080, got %q", got)
		}
	})

	t.Run("IPv6 host is bracketed", func(t *testing.T) {
		t.Setenv("HOST", "::1")
		if got := ListenAddr("3000"); got != "[::1]:3000" {
			t.Fatalf("expected [::1]:3000, got %q", got)
		}
	})

	t.Run("CLIENT_PORT overrides default", func(t *testing.T) {
		t.Setenv("CLIENT_PORT", "3300")
		if got := ClientPort(); got != "3300" {
			t.Fatalf("expected 3300, got %q", got)
		}
		t.Setenv("CLIENT_PORT", "")
		if got := ClientPort(); got != "3000" {
			t.Fatalf("expected default 3000, got %q", got)
		}
	})
}

func TestSecureCookies(t *testing.T) {
	t.Run("https issuer defaults secure", func(t *testing.T) {
		t.Setenv("COOKIE_SECURE", "")
		if !SecureCookies("https://tenant.auth0.com/") {
			t.Fatal("expected https issuer to use secure cookies")
		}
	})

	t.Run("http issuer defaults insecure", func(t *testing.T) {
		t.Setenv("COOKIE_SECURE", "")
		if SecureCookies("http://localhost:5555/") {
			t.Fatal("expected http localhost issuer to use insecure cookies")
		}
	})

	t.Run("COOKIE_SECURE true overrides http issuer", func(t *testing.T) {
		t.Setenv("COOKIE_SECURE", "true")
		if !SecureCookies("http://localhost:5555/") {
			t.Fatal("expected COOKIE_SECURE=true to force secure cookies")
		}
	})

	t.Run("COOKIE_SECURE false overrides https issuer", func(t *testing.T) {
		t.Setenv("COOKIE_SECURE", "0")
		if SecureCookies("https://tenant.auth0.com/") {
			t.Fatal("expected COOKIE_SECURE=0 to force insecure cookies")
		}
	})
}
