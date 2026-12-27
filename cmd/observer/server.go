package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

// ingestBodyLimit caps a single forwarded batch at 32 MiB — far beyond
// anything the demo client sends, but it stops a runaway client from
// exhausting the observer's memory.
const ingestBodyLimit = 32 << 20

// verifyBodyLimit matches the client's own /jwt/verify request cap (1 MiB).
const verifyBodyLimit = 1 << 20

// IngestHandler accepts forwarded TrafficEntry batches from the OIDC client
// and stores them in the observer's recorder. Entries arrive twice (once
// in-flight, once completed), so entries are upserted by ID.
func IngestHandler(recorder *traffic.TrafficRecorder) http.HandlerFunc {
	return ingestHandler(recorder, ingestBodyLimit)
}

func ingestHandler(recorder *traffic.TrafficRecorder, bodyLimit int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use POST /internal/entries",
			})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
		var payload struct {
			Entries []traffic.TrafficEntry `json:"entries"`
		}
		dec := json.NewDecoder(r.Body)
		if err := dec.Decode(&payload); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
					"error":   "request_too_large",
					"message": fmt.Sprintf("Request body exceeds the %d-byte ingest limit.", bodyLimit),
				})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_json",
				"message": fmt.Sprintf("Expected JSON body %q: %v", `{"entries":[...]}`, err),
			})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_json",
				"message": "Expected a single JSON object in the request body.",
			})
			return
		}
		for _, e := range payload.Entries {
			recorder.Upsert(e)
		}
		writeJSON(w, http.StatusOK, map[string]any{"stored": len(payload.Entries)})
	}
}

// JWTVerifyProxy relays the inspector UI's "Verify JWT" button to the client.
// The observer serves it same-origin for its page, but the actual
// verification still happens inside the client so that any JWKS fetch the
// verifier performs is captured in the traffic you are watching.
func JWTVerifyProxy(clientBaseURL string, client *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
				"error":   "method_not_allowed",
				"message": "Use POST /jwt/verify",
			})
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, verifyBodyLimit))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_body",
				"message": "Could not read request body.",
			})
			return
		}

		req, err := http.NewRequest(http.MethodPost, clientBaseURL+"/jwt/verify", bytes.NewReader(body))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error":   "proxy_error",
				"message": err.Error(),
			})
			return
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":   "client_unreachable",
				"message": "The OIDC web client is not reachable at " + clientBaseURL + ". Start it and retry.",
			})
			return
		}
		defer resp.Body.Close()

		for _, v := range resp.Header.Values("Content-Type") {
			w.Header().Add("Content-Type", v)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
}
