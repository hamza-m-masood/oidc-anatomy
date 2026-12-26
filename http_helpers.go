package main

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/sessions"
)

// sessionCookieName is the browser cookie that holds the signed session data.
const sessionCookieName = "hamza-session"

// getSession loads the signed browser session cookie. A missing or invalid
// cookie yields an empty session, which callers treat as signed out.
func getSession(r *http.Request) *sessions.Session {
	session, _ := store.Get(r, sessionCookieName)
	return session
}

// signedInSession returns the browser session when the visitor has a stored
// profile, or writes the standard 401 JSON error and returns false.
func signedInSession(w http.ResponseWriter, r *http.Request) (*sessions.Session, bool) {
	session := getSession(r)
	if session.Values["profile"] == nil {
		writeJSONError(w, http.StatusUnauthorized, "not_authenticated", "Please sign in first.")
		return nil, false
	}
	return session, true
}

// sessionProfile returns the profile claims stored in the browser session, or
// false when the visitor has not signed in yet.
func sessionProfile(r *http.Request) (map[string]interface{}, bool) {
	profile, ok := getSession(r).Values["profile"].(map[string]interface{})
	return profile, ok
}

// requireMethod writes a 405 JSON error unless the request uses method.
func requireMethod(w http.ResponseWriter, r *http.Request, method, usage string) bool {
	if r.Method == method {
		return true
	}
	writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", usage)
	return false
}

// writeJSONError writes the {"error": code, "message": message} JSON shape
// shared by the lab endpoints.
func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	writeProxyJSON(w, status, map[string]string{
		"error":   code,
		"message": message,
	})
}

// writeProxyJSON writes a plain JSON response for the lab endpoints.
func writeProxyJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
