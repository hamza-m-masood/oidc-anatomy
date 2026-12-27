package main

import (
	"os"
	"strings"

	"github.com/hamza-m-masood/oidc-anatomy/internal/config"
)

// envOrFallback returns the first non-blank environment variable value.
func envOrFallback(primary, fallback string) string {
	return config.Or(primary, fallback)
}

// resolveOIDCIssuerURL reads OIDC_ISSUER_URL, falling back to the legacy
// AUTH0_DOMAIN variable (which is turned into https://<domain>/).
func resolveOIDCIssuerURL() string {
	return config.IssuerURL()
}

// apiBaseURL returns the base URL of the protected resource API (:8080).
func apiBaseURL() string {
	if val := os.Getenv("API_BASE_URL"); val != "" {
		return strings.TrimRight(val, "/")
	}
	apiPort := os.Getenv("API_PORT")
	if apiPort == "" {
		apiPort = config.DefaultAPIPort
	}
	return "http://localhost:" + apiPort
}

// observerURL returns the Traffic Observer address the client forwards to
// (OBSERVER_URL), or "" when the observer is disabled.
func observerURL() string {
	return config.ObserverURL()
}

// apiRequiredScope returns the scope enforced by /api/private-scoped.
func apiRequiredScope() string {
	if val := os.Getenv("API_REQUIRED_SCOPE"); val != "" {
		return val
	}
	return config.DefaultAPIRequiredScope
}

// oidcAudience returns the expected access-token audience for display.
func oidcAudience() string {
	return envOrFallback("OIDC_AUDIENCE", "AUTH0_AUDIENCE")
}

// requiredScopeFor returns the scope shown to the user, preferring the
// authenticator's configured value when it is available.
func requiredScopeFor(auth *Authenticator) string {
	if auth != nil && auth.RequiredScope != "" {
		return auth.RequiredScope
	}
	return apiRequiredScope()
}

// audienceFor returns the audience shown to the user. When an authenticator
// exists its configured Audience is authoritative, matching NewAuthenticator.
func audienceFor(auth *Authenticator) string {
	if auth != nil {
		return auth.Audience
	}
	return oidcAudience()
}

// providerHostFor returns the issuer host for display, or "" when unknown.
func providerHostFor(auth *Authenticator) string {
	if auth == nil {
		return ""
	}
	return auth.ProviderHost()
}
