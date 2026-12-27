package main

import (
	"context"
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/joho/godotenv"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

// templates holds every parsed HTML page from templates/*.html. It is set once
// at startup (and by tests) because handlers are simple closures over it.
var templates *template.Template

func main() {
	// .env file is optional; in Docker, env vars come from --env-file flag.
	_ = godotenv.Load()

	initSessionStore()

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

	templates = template.Must(template.ParseGlob("templates/*.html"))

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

	log.Printf("OIDC Anatomy listening on http://localhost:3000/ (provider: %s)", auth.IssuerURL)
	if err := http.ListenAndServe("0.0.0.0:3000", mux); err != nil {
		log.Fatalf("There was an error with the http server: %v", err)
	}
}

func newServerMux(auth *Authenticator, recorder *traffic.TrafficRecorder) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", HomeHandler(auth))
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "assets/favicon.ico")
	})
	mux.Handle("/assets/", http.StripPrefix("/assets/", http.FileServer(http.Dir("assets"))))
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
