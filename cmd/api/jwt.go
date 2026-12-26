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

// ScopeList decodes OIDC/OAuth scope claims that providers emit either as a
// JSON array of strings (Okta/Cognito scp) or as a space-delimited string (Entra ID scp).
type ScopeList []string

func (s *ScopeList) UnmarshalJSON(data []byte) error {
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*s = arr
		return nil
	}
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*s = strings.Fields(str)
		return nil
	}
	return nil
}

// CustomClaims represents provider-agnostic access token claims beyond RFC 7519 registered claims.
type CustomClaims struct {
	Scope       string    `json:"scope"`
	Scp         ScopeList `json:"scp"`
	Permissions []string  `json:"permissions"`
	GrantType   string    `json:"gty,omitempty"`
}

// Validate satisfies the validator.CustomClaims interface.
func (c *CustomClaims) Validate(ctx context.Context) error {
	return nil
}

// Scopes returns all scopes from both standard "scope" and provider "scp" claims.
func (c *CustomClaims) Scopes() []string {
	raw := append(strings.Fields(c.Scope), c.Scp...)
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, s := range raw {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// HasScope reports whether the token's scope or scp claim contains expectedScope.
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

// HasScopeOrPermission checks standard OAuth scopes (scope/scp) and RBAC permissions.
func (c *CustomClaims) HasScopeOrPermission(expected string) bool {
	return c.HasScope(expected) || c.HasPermission(expected)
}

var defaultAsymmetricAlgorithms = []validator.SignatureAlgorithm{
	validator.RS256,
	validator.RS384,
	validator.RS512,
	validator.ES256,
	validator.ES384,
	validator.ES512,
	validator.PS256,
	validator.EdDSA,
}

func parseAlgorithms(raw string) []validator.SignatureAlgorithm {
	if strings.TrimSpace(raw) == "" {
		return defaultAsymmetricAlgorithms
	}
	var out []validator.SignatureAlgorithm
	for _, part := range strings.Split(raw, ",") {
		alg := strings.TrimSpace(part)
		if alg != "" {
			out = append(out, validator.SignatureAlgorithm(alg))
		}
	}
	if len(out) == 0 {
		return defaultAsymmetricAlgorithms
	}
	return out
}

// NewJWTMiddleware configures JWKS-backed OIDC access token validation for any
// standard OpenID Connect issuer via /.well-known/openid-configuration.
//
// The constructors in this file are layered so callers (and tests) only need
// the shortest one that fits:
//
//	NewJWTMiddleware                      issuer + audience, default algorithms
//	NewJWTMiddlewareWithAlgorithms        ... plus an explicit algorithm list
//	NewJWTMiddlewareWithAlgorithmsAndClient ... plus a recording HTTP client
//	NewJWTMiddlewareFromKeyFunc           caller-supplied key lookup (tests)
//	NewJWTMiddlewareFromKeyFuncWithAlgorithms ... plus an explicit algorithm list
func NewJWTMiddleware(issuer, audience string) (*jwtmiddleware.JWTMiddleware, error) {
	return NewJWTMiddlewareWithAlgorithms(issuer, audience, defaultAsymmetricAlgorithms)
}

// NewJWTMiddlewareWithAlgorithms configures OIDC Discovery JWKS JWT validation
// with an explicit list of allowed signature algorithms.
func NewJWTMiddlewareWithAlgorithms(
	issuer, audience string,
	algorithms []validator.SignatureAlgorithm,
) (*jwtmiddleware.JWTMiddleware, error) {
	return NewJWTMiddlewareWithAlgorithmsAndClient(issuer, audience, algorithms, nil)
}

// NewJWTMiddlewareWithAlgorithmsAndClient is NewJWTMiddlewareWithAlgorithms
// with a caller-supplied HTTP client for the provider's discovery and JWKS
// fetches. The protected resource passes a recording client here so its own
// OIDC calls show up in the Traffic Observer - labelled Resource -> OIDC
// Provider, telling them apart from the client's calls.
func NewJWTMiddlewareWithAlgorithmsAndClient(
	issuer, audience string,
	algorithms []validator.SignatureAlgorithm,
	httpClient *http.Client,
) (*jwtmiddleware.JWTMiddleware, error) {
	if strings.TrimSpace(issuer) == "" {
		return nil, errors.New("OIDC_ISSUER_URL (or AUTH0_DOMAIN) is required")
	}
	issuerURL, err := url.Parse(strings.TrimSpace(issuer))
	if err != nil || (issuerURL.Scheme != "https" && issuerURL.Scheme != "http") || issuerURL.Host == "" {
		return nil, fmt.Errorf("OIDC_ISSUER_URL must be a valid http(s) URL (got %q)", issuer)
	}
	if strings.TrimSpace(audience) == "" {
		return nil, errors.New("OIDC_AUDIENCE (or AUTH0_AUDIENCE) is required")
	}

	providerOpts := []any{jwks.WithIssuerURL(issuerURL)}
	if httpClient != nil {
		providerOpts = append(providerOpts, jwks.WithCustomClient(httpClient))
	}
	provider, err := jwks.NewCachingProvider(providerOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to set up JWKS provider: %w", err)
	}

	return NewJWTMiddlewareFromKeyFuncWithAlgorithms(issuerURL.String(), audience, provider.KeyFunc, algorithms)
}

// NewJWTMiddlewareFromKeyFunc builds the JWT middleware with a caller-supplied
// single-key function (defaulting to RS256 for raw public keys).
func NewJWTMiddlewareFromKeyFunc(
	issuer, audience string,
	keyFunc func(context.Context) (any, error),
) (*jwtmiddleware.JWTMiddleware, error) {
	return NewJWTMiddlewareFromKeyFuncWithAlgorithms(
		issuer,
		audience,
		keyFunc,
		[]validator.SignatureAlgorithm{validator.RS256},
	)
}

// NewJWTMiddlewareFromKeyFuncWithAlgorithms builds the JWT middleware with a
// caller-supplied key function and allowed signing algorithms.
func NewJWTMiddlewareFromKeyFuncWithAlgorithms(
	issuer, audience string,
	keyFunc func(context.Context) (any, error),
	algorithms []validator.SignatureAlgorithm,
) (*jwtmiddleware.JWTMiddleware, error) {
	if len(algorithms) == 0 {
		algorithms = defaultAsymmetricAlgorithms
	}
	var algOpt validator.Option
	if len(algorithms) == 1 {
		algOpt = validator.WithAlgorithm(algorithms[0])
	} else {
		algOpt = validator.WithAlgorithms(algorithms)
	}
	jwtValidator, err := validator.New(
		validator.WithKeyFunc(keyFunc),
		algOpt,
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
