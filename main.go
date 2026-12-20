package main

import (
	"html/template"
	"log"
	"net/http"
	"time"

	"github.com/auth0/go-auth0/v2/authentication"
	"github.com/joho/godotenv"
)

var templates *template.Template

func main() {
	// .env file is optional; in Docker, env vars come from --env-file flag.
	godotenv.Load()

	initSessionStore()

	traffic := NewTrafficRecorder(defaultMaxTrafficEntries)
	auth0Client := traffic.BackchannelClient("Client → Auth0", 0)

	auth, err := NewAuthenticator(
		authentication.WithClient(auth0Client),
	)
	if err != nil {
		log.Fatalf("Failed to initialize the authenticator: %v", err)
	}
	auth.HTTPClient = auth0Client

	templates = template.Must(template.ParseGlob("templates/*.html"))

	mux := newServerMux(auth, traffic)

	log.Print("Server listening on http://localhost:3000/")
	if err := http.ListenAndServe("0.0.0.0:3000", mux); err != nil {
		log.Fatalf("There was an error with the http server: %v", err)
	}
}

func newServerMux(auth *Authenticator, traffic *TrafficRecorder) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", HomeHandler)
	mux.Handle("/login", traffic.WrapFrontchannel(LoginHandler(auth)))
	mux.Handle("/callback", traffic.WrapFrontchannel(CallbackHandler(auth)))
	mux.HandleFunc("/user", UserHandler)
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
