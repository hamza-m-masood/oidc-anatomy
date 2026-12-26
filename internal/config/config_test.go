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
