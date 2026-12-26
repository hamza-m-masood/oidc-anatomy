package main

import (
	"context"
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/joho/godotenv"
)

var templates *template.Template

func main() {
	// .env file is optional; in Docker, env vars come from --env-file flag.
	_ = godotenv.Load()

	initSessionStore()

	traffic := NewTrafficRecorder(defaultMaxTrafficEntries)
	oidcClient := traffic.BackchannelClient("Client → OIDC Provider", 15*time.Second)

	initCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	auth, err := NewAuthenticator(initCtx, oidcClient)
	cancel()
	if err != nil {
		log.Fatalf("Failed to initialize the OIDC authenticator: %v", err)
	}

	templates = template.Must(template.ParseGlob("templates/*.html"))

	mux := newServerMux(auth, traffic)

	log.Printf("OIDC Anatomy listening on http://localhost:3000/ (provider: %s)", auth.IssuerURL)
	if err := http.ListenAndServe("0.0.0.0:3000", mux); err != nil {
		log.Fatalf("There was an error with the http server: %v", err)
	}
}

func newServerMux(auth *Authenticator, traffic *TrafficRecorder) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", HomeHandler(auth))
	mux.Handle("/login", traffic.WrapFrontchannel(LoginHandler(auth)))
	mux.Handle("/callback", traffic.WrapFrontchannel(CallbackHandler(auth)))
	mux.Handle("/user", traffic.WrapFrontchannel(UserHandler(auth)))
	mux.HandleFunc("/call-api", NewCallAPIHandler(apiBaseURL(), traffic.BackchannelClient("Client → Resource API", 5*time.Second)))
	mux.HandleFunc("/session/tokens", SessionTokensHandler(auth, traffic))
	mux.HandleFunc("/oauth/refresh", RefreshTokenHandler(auth))
	mux.HandleFunc("/oauth/replay-code", ReplayAuthCodeHandler(auth))
	mux.HandleFunc("/jwt/verify", VerifyJWTHandler(auth, traffic))
	mux.Handle("/logout", traffic.WrapFrontchannel(LogoutHandler(auth)))
	mux.HandleFunc("/traffic", TrafficHandler(traffic))
	mux.HandleFunc("/traffic/stream", TrafficStreamHandler(traffic))
	return mux
}
