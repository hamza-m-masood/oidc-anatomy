package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

func envOrFallback(primary, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(fallback))
}

func resolveIssuerURL() string {
	if v := strings.TrimSpace(os.Getenv("OIDC_ISSUER_URL")); v != "" {
		return v
	}
	if domain := strings.TrimSpace(os.Getenv("AUTH0_DOMAIN")); domain != "" {
		if strings.Contains(domain, "://") {
			return domain
		}
		return "https://" + strings.TrimSuffix(domain, "/") + "/"
	}
	return ""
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
		port = "8080"
	}
	requiredScope := strings.TrimSpace(os.Getenv("API_REQUIRED_SCOPE"))
	if requiredScope == "" {
		requiredScope = "read:messages"
	}
	corsOrigin := strings.TrimSpace(os.Getenv("CORS_ALLOWED_ORIGIN"))

	mw, err := NewJWTMiddlewareWithAlgorithms(issuerURL, audience, parseAlgorithms(algorithms))
	if err != nil {
		log.Fatalf("Failed to initialize JWT middleware: %v", err)
	}

	handler := NewHandler(mw, Config{
		RequiredScope:     requiredScope,
		CORSAllowedOrigin: corsOrigin,
	})

	srv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("Protected API listening on http://localhost:%s/", port)
	log.Printf("  OIDC Issuer:    %s", issuerURL)
	log.Printf("  Audience:       %s", audience)
	log.Printf("  Required scope: %s (for /api/private-scoped)", requiredScope)
	log.Printf("  Endpoints:      GET /health, GET /api/public, GET /api/private, GET /api/private-scoped")

	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("API server error: %v", err)
	}
}

