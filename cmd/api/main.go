package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/joho/godotenv"
)

func main() {
	// .env is optional; try repo root when running from cmd/api as well.
	_ = godotenv.Load()
	if os.Getenv("AUTH0_DOMAIN") == "" {
		_ = godotenv.Load("../../.env")
	}

	domain := os.Getenv("AUTH0_DOMAIN")
	audience := os.Getenv("AUTH0_AUDIENCE")
	port := os.Getenv("API_PORT")
	requiredScope := os.Getenv("API_REQUIRED_SCOPE")
	corsOrigin := os.Getenv("CORS_ALLOWED_ORIGIN")

	mw, err := NewJWTMiddleware(domain, audience)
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
	log.Printf("  Issuer:         https://%s/", domain)
	log.Printf("  Audience:       %s", audience)
	log.Printf("  Required scope: %s (for /api/private-scoped)", requiredScope)
	log.Printf("  Endpoints:      GET /health, GET /api/public, GET /api/private, GET /api/private-scoped")

	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("API server error: %v", err)
	}
}
