package main

import (
	"encoding/json"
	"net/http"
	"time"

	jwtmiddleware "github.com/auth0/go-jwt-middleware/v3"
	"github.com/auth0/go-jwt-middleware/v3/validator"

	"github.com/hamza-m-masood/oidc-anatomy/internal/config"
)

// Config controls the behavior of the demo API HTTP server.
type Config struct {
	RequiredScope     string
	CORSAllowedOrigin string
}

type claimsSummary struct {
	Subject         string   `json:"sub"`
	Issuer          string   `json:"iss"`
	Audience        []string `json:"aud"`
	IssuedAt        int64    `json:"iat"`
	IssuedAtRFC3339 string   `json:"iat_readable,omitempty"`
	Expiry          int64    `json:"exp"`
	ExpiryRFC3339   string   `json:"exp_readable,omitempty"`
	AuthorizedParty string   `json:"azp,omitempty"`
	GrantType       string   `json:"gty,omitempty"`
	Scope           string   `json:"scope"`
	Scopes          []string `json:"scopes"`
	Permissions     []string `json:"permissions"`
}

// NewHandler wires the API endpoints, JWT middleware, and outermost CORS middleware.
func NewHandler(mw *jwtmiddleware.JWTMiddleware, cfg Config) http.Handler {
	requiredScope := cfg.RequiredScope
	if requiredScope == "" {
		requiredScope = config.DefaultAPIRequiredScope
	}
	allowedOrigin := cfg.CORSAllowedOrigin
	if allowedOrigin == "" {
		allowedOrigin = "http://localhost:3000"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", healthHandler)
	mux.HandleFunc("/api/public", publicHandler)
	mux.Handle("/api/private", mw.CheckJWT(http.HandlerFunc(privateHandler)))
	mux.Handle("/api/private-scoped", mw.CheckJWT(http.HandlerFunc(privateScopedHandler(requiredScope))))

	return corsMiddleware(allowedOrigin, mux)
}

func corsMiddleware(allowedOrigin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		w.Header().Set("Access-Control-Max-Age", "86400")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func publicHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"message":   "Hello from a public endpoint! No access token is required.",
		"protected": false,
	})
}

func privateHandler(w http.ResponseWriter, r *http.Request) {
	claims, ok := validatedClaims(w, r)
	if !ok {
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"message":   "Hello from a private endpoint! Your access token is valid.",
		"protected": true,
		"claims":    summarizeClaims(claims),
	})
}

func privateScopedHandler(requiredScope string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := validatedClaims(w, r)
		if !ok {
			return
		}

		customClaims, ok := claims.CustomClaims.(*CustomClaims)
		if !ok || !customClaims.HasScopeOrPermission(requiredScope) {
			grantedScopes := []string{}
			grantedPermissions := []string{}
			if ok {
				if scopes := customClaims.Scopes(); scopes != nil {
					grantedScopes = scopes
				}
				if customClaims.Permissions != nil {
					grantedPermissions = customClaims.Permissions
				}
			}

			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":               "insufficient_scope",
				"message":             "Access token is valid, but does not contain the required scope or permission.",
				"required_scope":      requiredScope,
				"granted_scopes":      grantedScopes,
				"granted_permissions": grantedPermissions,
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"message":        "Hello from a scoped endpoint! Your token is valid and includes the required scope.",
			"protected":      true,
			"required_scope": requiredScope,
			"claims":         summarizeClaims(claims),
		})
	}
}

// validatedClaims reads the claims stored on the request context by the JWT
// middleware, writing the shared 500 JSON error when they are missing.
func validatedClaims(w http.ResponseWriter, r *http.Request) (*validator.ValidatedClaims, bool) {
	claims, err := jwtmiddleware.GetClaims[*validator.ValidatedClaims](r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":   "claims_unavailable",
			"message": "Failed to read validated token claims from request context.",
		})
		return nil, false
	}
	return claims, true
}

func summarizeClaims(claims *validator.ValidatedClaims) claimsSummary {
	reg := claims.RegisteredClaims
	summary := claimsSummary{
		Subject:         reg.Subject,
		Issuer:          reg.Issuer,
		Audience:        reg.Audience,
		IssuedAt:        reg.IssuedAt,
		Expiry:          reg.Expiry,
		AuthorizedParty: reg.AuthorizedParty,
		Scopes:          []string{},
		Permissions:     []string{},
	}

	if reg.IssuedAt > 0 {
		summary.IssuedAtRFC3339 = time.Unix(reg.IssuedAt, 0).UTC().Format(time.RFC3339)
	}
	if reg.Expiry > 0 {
		summary.ExpiryRFC3339 = time.Unix(reg.Expiry, 0).UTC().Format(time.RFC3339)
	}

	if custom, ok := claims.CustomClaims.(*CustomClaims); ok && custom != nil {
		summary.Scope = custom.Scope
		if scopes := custom.Scopes(); scopes != nil {
			summary.Scopes = scopes
		}
		summary.GrantType = custom.GrantType
		if custom.Permissions != nil {
			summary.Permissions = custom.Permissions
		}
	}

	return summary
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
