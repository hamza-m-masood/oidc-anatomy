// Package config holds the environment-variable helpers and defaults shared
// by the three OIDC Anatomy binaries (client, protected API and observer).
package config

import (
	"os"
	"strings"
)

// Default values used when the corresponding environment variable is unset.
const (
	DefaultAPIRequiredScope = "read:messages"
	DefaultAudienceParam    = "audience"
	DefaultBaseScopes       = "openid profile email"
	DefaultCallbackURL      = "http://localhost:3000/callback"
	DefaultAPIPort          = "8080"
)

// Or returns the trimmed value of primary, falling back to fallback when
// primary is unset or blank.
func Or(primary, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(fallback))
}

// ObserverURL returns OBSERVER_URL with trailing slashes removed, or "" when
// Traffic Observer forwarding is disabled.
func ObserverURL() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("OBSERVER_URL")), "/")
}

// IssuerURL returns OIDC_ISSUER_URL, or derives an Auth0-style issuer URL from
// the legacy AUTH0_DOMAIN variable (https://<domain>/).
func IssuerURL() string {
	if v := strings.TrimSpace(os.Getenv("OIDC_ISSUER_URL")); v != "" {
		return v
	}
	domain := strings.TrimSpace(os.Getenv("AUTH0_DOMAIN"))
	if domain == "" {
		return ""
	}
	if strings.Contains(domain, "://") {
		return domain
	}
	return "https://" + strings.TrimSuffix(domain, "/") + "/"
}
