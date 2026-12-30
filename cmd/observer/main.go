package main

import (
	"embed"
	"encoding/json"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/joho/godotenv"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

// The observer's templates and favicon assets are embedded into the binary, so
// it renders the same page whether it is run via `go run ./cmd/observer`,
// `./bin/observer` from the repo root (make demo), or anywhere else.
//
//go:embed templates/*.html assets/*
var embeddedTemplates embed.FS

// writeJSON is the observer's small JSON helper (the client has its own).
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// uiHandler renders the observer page.
func uiHandler(tmpl *template.Template, clientBaseURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := tmpl.ExecuteTemplate(w, "index.html", map[string]any{
			"client_base_url": clientBaseURL,
		}); err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			log.Printf("render index.html: %v", err)
		}
	}
}

// newObserverMux builds the observer's routes from the embedded templates and
// assets, making the full route table easy to exercise in tests.
func newObserverMux(recorder *traffic.TrafficRecorder, clientBaseURL string) (*http.ServeMux, error) {
	templates, err := template.ParseFS(embeddedTemplates, "templates/*.html")
	if err != nil {
		return nil, err
	}
	assetsFS, err := fs.Sub(embeddedTemplates, "assets")
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", uiHandler(templates, clientBaseURL))
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/assets/favicon.ico", http.StatusFound)
	})
	mux.Handle("/assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(assetsFS))))
	mux.Handle("/traffic", traffic.TrafficHandler(recorder))
	mux.Handle("/traffic/stream", traffic.TrafficStreamHandler(recorder))
	mux.Handle(traffic.IngestPath, IngestHandler(recorder))
	mux.Handle("/jwt/verify", JWTVerifyProxy(clientBaseURL, &http.Client{Timeout: 15 * time.Second}))
	return mux, nil
}

// newObserverServer keeps the observer's HTTP timeouts in one place.
func newObserverServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No WriteTimeout: /traffic/stream is a long-lived SSE response.
	}
}

func main() {
	// .env is optional; also try the repo root so `go run ./cmd/observer`
	// picks up OBSERVER_ADDR / CLIENT_BASE_URL from a root .env file.
	// godotenv.Load never overrides variables that are already set.
	_ = godotenv.Load()
	_ = godotenv.Load("../../.env")

	addr := envOr("OBSERVER_ADDR", "127.0.0.1:4000")
	clientBaseURL := envOr("CLIENT_BASE_URL", "http://localhost:3000")

	recorder := traffic.NewTrafficRecorder(traffic.DefaultMaxTrafficEntries)
	mux, err := newObserverMux(recorder, clientBaseURL)
	if err != nil {
		log.Fatalf("Failed to initialize the observer UI: %v", err)
	}
	srv := newObserverServer(addr, mux)

	log.Printf("OIDC Anatomy Traffic Observer listening on http://%s/", addr)
	log.Printf("  Watching client: %s (open the client in one tab, this page in another)", clientBaseURL)
	log.Printf("  Ingest endpoint: POST http://%s%s (set OBSERVER_URL=http://localhost:4000 on the client)", addr, traffic.IngestPath)

	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("observer server error: %v", err)
	}
}
