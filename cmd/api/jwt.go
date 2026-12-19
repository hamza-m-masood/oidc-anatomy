package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	jwtmiddleware "github.com/auth0/go-jwt-middleware/v3"
	"github.com/auth0/go-jwt-middleware/v3/jwks"
	"github.com/auth0/go-jwt-middleware/v3/validator"
)

// CustomClaims represents Auth0-specific access token claims beyond RFC 7519 registered claims.
type CustomClaims struct {
	Scope       string   `json:"scope"`
	Permissions []string `json:"permissions"`
	GrantType   string   `json:"gty,omitempty"`
}

// Validate satisfies the validator.CustomClaims interface.
func (c *CustomClaims) Validate(ctx context.Context) error {
	return nil
}

// Scopes returns the space-separated scope claim as a slice.
func (c *CustomClaims) Scopes() []string {
	return strings.Fields(c.Scope)
}

// HasScope reports whether the token's scope claim contains expectedScope.
func (c *CustomClaims) HasScope(expectedScope string) bool {
	for _, s := range c.Scopes() {
		if s == expectedScope {
			return true
		}
	}
	return false
}

// HasPermission reports whether the token's RBAC permissions claim contains expectedPerm.
func (c *CustomClaims) HasPermission(expectedPerm string) bool {
	for _, p := range c.Permissions {
		if p == expectedPerm {
			return true
		}
	}
	return false
}

// HasScopeOrPermission checks both standard OAuth scopes and Auth0 RBAC permissions.
func (c *CustomClaims) HasScopeOrPermission(expected string) bool {
	return c.HasScope(expected) || c.HasPermission(expected)
}

// NewJWTMiddleware configures JWKS-backed RS256 access token validation for an Auth0 tenant.
func NewJWTMiddleware(domain, audience string) (*jwtmiddleware.JWTMiddleware, error) {
	if domain == "" {
		return nil, errors.New("AUTH0_DOMAIN is required")
	}
	if strings.Contains(domain, "://") {
		return nil, errors.New("AUTH0_DOMAIN must not include https:// (use your-tenant.auth0.com)")
	}
	if audience == "" {
		return nil, errors.New("AUTH0_AUDIENCE is required")
	}

	// Auth0 access tokens include a trailing slash in the iss claim.
	issuerURL, err := url.Parse("https://" + strings.TrimSuffix(domain, "/") + "/")
	if err != nil {
		return nil, fmt.Errorf("failed to parse issuer URL: %w", err)
	}

	provider, err := jwks.NewCachingProvider(
		jwks.WithIssuerURL(issuerURL),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to set up JWKS provider: %w", err)
	}

	return NewJWTMiddlewareFromKeyFunc(issuerURL.String(), audience, provider.KeyFunc)
}

// NewJWTMiddlewareFromKeyFunc builds the JWT middleware with a caller-supplied key function.
func NewJWTMiddlewareFromKeyFunc(
	issuer, audience string,
	keyFunc func(context.Context) (any, error),
) (*jwtmiddleware.JWTMiddleware, error) {
	jwtValidator, err := validator.New(
		validator.WithKeyFunc(keyFunc),
		validator.WithAlgorithm(validator.RS256),
		validator.WithIssuer(issuer),
		validator.WithAudience(audience),
		validator.WithCustomClaims(func() validator.CustomClaims {
			return &CustomClaims{}
		}),
		validator.WithAllowedClockSkew(time.Minute),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to set up JWT validator: %w", err)
	}

	mw, err := jwtmiddleware.New(
		jwtmiddleware.WithValidator(jwtValidator),
		jwtmiddleware.WithErrorHandler(jwtErrorHandler),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to set up JWT middleware: %w", err)
	}

	return mw, nil
}

func jwtErrorHandler(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("JWT validation failed for %s %s: %v", r.Method, r.URL.Path, err)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)

	if errors.Is(err, jwtmiddleware.ErrJWTMissing) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "missing_token",
			"message": "Authorization header with a Bearer access token is required.",
		})
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   "invalid_token",
		"message": "Access token validation failed (invalid signature, expired, wrong issuer, or wrong audience).",
	})
}
