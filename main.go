package main

import (
	"context"
	"embed"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"time"

	"github.com/joho/godotenv"

	"github.com/hamza-m-masood/oidc-anatomy/internal/config"
	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

// The client embeds its HTML templates and static assets so bin/client works
// from any directory (not just the repo root), matching the observer.
//
//go:embed templates/*.html assets/*
var embeddedFiles embed.FS

// clientAssetsFS is the embedded assets/ subtree served at /assets/.
var clientAssetsFS = mustSubFS(embeddedFiles, "assets")

func mustSubFS(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

// loadClientTemplates parses every embedded HTML page. Tests can still swap
// the package-level templates variable directly when needed.
func loadClientTemplates() (*template.Template, error) {
	return template.ParseFS(embeddedFiles, "templates/*.html")
}

// templates holds every parsed HTML page from templates/*.html. It is set once
// at startup (and by tests) because handlers are simple closures over it.
var templates *template.Template

func main() {
	// .env file is optional; in Docker, env vars come from --env-file flag.
	_ = godotenv.Load()

	// Wrap the client's outbound OIDC calls in a recorder so the Traffic
	// Observer can show every discovery, JWKS, token and userinfo exchange.
	recorder := traffic.NewTrafficRecorder(traffic.DefaultMaxTrafficEntries)
	oidcClient := recorder.BackchannelClient("Client → OIDC Provider", 15*time.Second)

	initCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	auth, err := NewAuthenticator(initCtx, oidcClient)
	cancel()
	if err != nil {
		log.Fatalf("Failed to initialize the OIDC authenticator: %v", err)
	}

	initSessionStore(auth.IssuerURL)

	templates = template.Must(loadClientTemplates())

	mux := newServerMux(auth, recorder)

	// Traffic Observer: forward captured exchanges to the standalone observer
	// UI (go run ./cmd/observer). Disabled when OBSERVER_URL is unset.
	observerBaseURL := observerURL()
	if observerBaseURL != "" {
		forwarder := traffic.NewForwarderWithSource(recorder, observerBaseURL, nil, "client")
		go forwarder.Run(context.Background())
		log.Printf("Forwarding captured traffic to the Traffic Observer at %s", observerBaseURL)
	} else {
		log.Print("Traffic Observer disabled (set OBSERVER_URL=http://localhost:4000 to view captured traffic)")
	}

	addr := config.ListenAddr(config.DefaultClientPort)
	srv := newClientServer(addr, mux)

	log.Printf("OIDC Anatomy listening on http://%s/ (provider: %s)", addr, auth.IssuerURL)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("There was an error with the http server: %v", err)
	}
}

// newClientServer keeps the client's HTTP timeouts in one place and makes the
// server settings easy to test without opening a socket.
func newClientServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

func newServerMux(auth *Authenticator, recorder *traffic.TrafficRecorder) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", HomeHandler(auth))
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, embeddedFiles, "assets/favicon.ico")
	})
	mux.Handle("/assets/", http.StripPrefix("/assets/", http.FileServer(http.FS(clientAssetsFS))))
	mux.Handle("/login", recorder.WrapFrontchannel(LoginHandler(auth)))
	mux.Handle("/callback", recorder.WrapFrontchannel(CallbackHandler(auth)))
	mux.Handle("/user", recorder.WrapFrontchannel(UserHandler(auth)))
	mux.Handle("/lab", recorder.WrapFrontchannel(LabHandler(auth)))
	mux.HandleFunc("/call-api", NewCallAPIHandler(apiBaseURL(), recorder.BackchannelClient("Client → Protected Resource", 5*time.Second)))
	mux.HandleFunc("/session/tokens", SessionTokensHandler(auth, recorder))
	mux.HandleFunc("/oauth/refresh", RefreshTokenHandler(auth))
	mux.HandleFunc("/oauth/replay-code", ReplayAuthCodeHandler(auth))
	mux.HandleFunc("/jwt/verify", VerifyJWTHandler(auth, recorder))
	mux.Handle("/logout", recorder.WrapFrontchannel(LogoutHandler(auth)))
	return mux
}
