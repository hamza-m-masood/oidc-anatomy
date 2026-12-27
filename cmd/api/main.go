package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"

	"github.com/hamza-m-masood/oidc-anatomy/internal/config"
	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

// envOrFallback returns the first non-blank environment variable value.
func envOrFallback(primary, fallback string) string {
	return config.Or(primary, fallback)
}

// resolveIssuerURL reads OIDC_ISSUER_URL, falling back to the legacy
// AUTH0_DOMAIN variable.
func resolveIssuerURL() string {
	return config.IssuerURL()
}

func main() {
	// .env is optional; try repo root when running from cmd/api as well.
	_ = godotenv.Load()
	if os.Getenv("OIDC_ISSUER_URL") == "" && os.Getenv("AUTH0_DOMAIN") == "" {
		_ = godotenv.Load("../../.env")
	}

	issuerURL := resolveIssuerURL()
	audience := envOrFallback("OIDC_AUDIENCE", "AUTH0_AUDIENCE")
	algorithms := strings.TrimSpace(os.Getenv("OIDC_JWT_ALGORITHMS"))
	port := strings.TrimSpace(os.Getenv("API_PORT"))
	if port == "" {
		port = config.DefaultAPIPort
	}
	requiredScope := strings.TrimSpace(os.Getenv("API_REQUIRED_SCOPE"))
	if requiredScope == "" {
		requiredScope = config.DefaultAPIRequiredScope
	}
	corsOrigin := strings.TrimSpace(os.Getenv("CORS_ALLOWED_ORIGIN"))

	// The protected resource fetches OIDC discovery + JWKS from the issuer to
	// validate access tokens. When OBSERVER_URL is set, those calls go
	// through a recording HTTP client and are forwarded to the Traffic
	// Observer - the only calls this server makes that are worth watching,
	// and the proof that client and resource fetch the SAME JWKS.
	oidcHTTPClient := &http.Client{Timeout: 15 * time.Second}
	if observerURL := config.ObserverURL(); observerURL != "" {
		recorder := traffic.NewTrafficRecorder(traffic.DefaultMaxTrafficEntries)
		oidcHTTPClient = recorder.BackchannelClient("Protected Resource → OIDC Provider", 15*time.Second)
		forwarder := traffic.NewForwarderWithSource(recorder, observerURL, nil, "resource")
		go forwarder.Run(context.Background())
		log.Printf("Forwarding the resource's OIDC calls to the Traffic Observer at %s", observerURL)
	}

	mw, err := NewJWTMiddlewareWithAlgorithmsAndClient(issuerURL, audience, parseAlgorithms(algorithms), oidcHTTPClient)
	if err != nil {
		log.Fatalf("Failed to initialize JWT middleware: %v", err)
	}

	handler := NewHandler(mw, Config{
		RequiredScope:     requiredScope,
		CORSAllowedOrigin: corsOrigin,
	})

	srv := &http.Server{
		Addr:              config.ListenAddr(port),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	log.Printf("Protected API listening on http://%s/", srv.Addr)
	log.Printf("  OIDC Issuer:    %s", issuerURL)
	log.Printf("  Audience:       %s", audience)
	log.Printf("  Required scope: %s (for /api/private-scoped)", requiredScope)
	log.Printf("  Endpoints:      GET /health, GET /api/public, GET /api/private, GET /api/private-scoped")

	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("API server error: %v", err)
	}
}
