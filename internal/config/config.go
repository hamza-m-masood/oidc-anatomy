// Package config holds the environment-variable helpers and defaults shared
// by the three OIDC Anatomy binaries (client, protected API and observer).
package config

import (
	"net"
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
	DefaultClientPort       = "3000"
	DefaultHost             = "127.0.0.1"
)

// Or returns the trimmed value of primary, falling back to fallback when
// primary is unset or blank.
func Or(primary, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(fallback))
}

// Host returns the bind host for the client and API servers. It defaults to
// loopback (127.0.0.1) because the workbench records tokens and secrets; set
// HOST=0.0.0.0 only when you deliberately want to expose it on your network.
func Host() string {
	if v := strings.TrimSpace(os.Getenv("HOST")); v != "" {
		return v
	}
	return DefaultHost
}

// ClientPort returns CLIENT_PORT (default 3000) for the web client server.
func ClientPort() string {
	if v := strings.TrimSpace(os.Getenv("CLIENT_PORT")); v != "" {
		return v
	}
	return DefaultClientPort
}

// ListenAddr joins the configured bind host with port.
func ListenAddr(port string) string {
	return net.JoinHostPort(Host(), port)
}

// SecureCookies reports whether the session cookie should carry the Secure
// flag. COOKIE_SECURE (true/false/1/0/yes/no/on/off) overrides the default,
// which is true for an https:// issuer and false for local http:// labs.
func SecureCookies(issuerURL string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("COOKIE_SECURE"))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(issuerURL)), "https://")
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
