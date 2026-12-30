package main

import (
	"net/http"
	"testing"
	"time"
)

func TestNewClientServerTimeouts(t *testing.T) {
	handler := http.NewServeMux()
	srv := newClientServer("127.0.0.1:3000", handler)

	if srv.Addr != "127.0.0.1:3000" {
		t.Fatalf("expected addr 127.0.0.1:3000, got %q", srv.Addr)
	}
	if srv.Handler != handler {
		t.Fatal("expected handler to be preserved")
	}
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("expected 10s ReadHeaderTimeout, got %s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != 30*time.Second {
		t.Fatalf("expected 30s ReadTimeout, got %s", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 60*time.Second {
		t.Fatalf("expected 60s WriteTimeout, got %s", srv.WriteTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Fatalf("expected 120s IdleTimeout, got %s", srv.IdleTimeout)
	}
}

func TestInitSessionStoreSecureCookie(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret-32-bytes-long!")
	t.Setenv("COOKIE_SECURE", "")

	initSessionStore("https://tenant.auth0.com/")
	if store == nil || store.Options == nil {
		t.Fatal("expected session store options to be initialized")
	}
	if !store.Options.Secure {
		t.Fatal("expected HTTPS issuer to mark session cookie Secure")
	}
	if !store.Options.HttpOnly || store.Options.SameSite != http.SameSiteLaxMode {
		t.Fatal("expected HttpOnly + SameSite=Lax to remain set")
	}

	initSessionStore("http://localhost:5555/")
	if store.Options.Secure {
		t.Fatal("expected local HTTP issuer to leave session cookie non-Secure")
	}

	t.Setenv("COOKIE_SECURE", "true")
	initSessionStore("http://localhost:5555/")
	if !store.Options.Secure {
		t.Fatal("expected COOKIE_SECURE=true to force Secure")
	}
}
