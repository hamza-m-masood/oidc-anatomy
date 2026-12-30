package main

import (
	"bufio"
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

func TestIngestBodyLimit(t *testing.T) {
	recorder := traffic.NewTrafficRecorder(5)
	handler := ingestHandler(recorder, 64)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, traffic.IngestPath, strings.NewReader(`{"entries":[{"id":1,"flow":"`+strings.Repeat("x", 100)+`"}]}`)))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversize body, got %d (%s)", w.Code, w.Body.String())
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if payload["error"] != "request_too_large" {
		t.Errorf("expected request_too_large, got %v", payload)
	}
	if got := len(recorder.List()); got != 0 {
		t.Errorf("oversize body should not be stored, got %d entries", got)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, traffic.IngestPath, strings.NewReader(`{"entries":[{"id":2,"path":"/ok"}]}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("expected small body to be accepted, got %d", w.Code)
	}
}

func TestIngestRejectsTrailingJSON(t *testing.T) {
	recorder := traffic.NewTrafficRecorder(5)
	handler := IngestHandler(recorder)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, traffic.IngestPath, strings.NewReader(`{"entries":[]}{"entries":[]}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for trailing JSON, got %d", w.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if payload["error"] != "invalid_json" {
		t.Errorf("expected invalid_json, got %v", payload)
	}
}

func TestObserverMuxRoutes(t *testing.T) {
	recorder := traffic.NewTrafficRecorder(5)
	mux, err := newObserverMux(recorder, "http://localhost:3000")
	if err != nil {
		t.Fatalf("newObserverMux: %v", err)
	}

	t.Run("root page", func(t *testing.T) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if !strings.Contains(w.Body.String(), `id="traffic-inspector"`) {
			t.Error("root page missing traffic inspector")
		}
	})

	t.Run("favicon redirects to embedded asset", func(t *testing.T) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
		if w.Code != http.StatusFound {
			t.Fatalf("expected 302, got %d", w.Code)
		}
		if got := w.Header().Get("Location"); got != "/assets/favicon.ico" {
			t.Errorf("expected /assets/favicon.ico, got %q", got)
		}
	})

	t.Run("embedded assets served", func(t *testing.T) {
		for _, path := range []string{"/assets/favicon.ico", "/assets/favicon-32.png", "/assets/favicon-64.png"} {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK || w.Body.Len() == 0 {
				t.Errorf("%s: expected 200 with body, got %d (%d bytes)", path, w.Code, w.Body.Len())
			}
		}
	})

	t.Run("traffic handler", func(t *testing.T) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/traffic", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/traffic", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/traffic", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 on DELETE, got %d", w.Code)
		}
	})

	t.Run("ingest route", func(t *testing.T) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, traffic.IngestPath, strings.NewReader(`{"entries":[{"id":1,"channel":"backchannel","flow":"Client → OIDC Provider","method":"GET","path":"/.well-known/openid-configuration","status_code":200,"completed":true}]}`)))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", w.Code)
		}
		if got := len(recorder.List()); got != 1 {
			t.Fatalf("expected 1 stored entry, got %d", got)
		}
	})

	t.Run("jwt verify rejects GET", func(t *testing.T) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/jwt/verify", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", w.Code)
		}
	})

	t.Run("unknown path 404", func(t *testing.T) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/nope", nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", w.Code)
		}
	})
}

func readSSEEvent(r *bufio.Reader) (string, string, error) {
	var event, data string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if event != "" || data != "" {
				return event, data, nil
			}
			continue
		}
		if strings.HasPrefix(line, "event:") {
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			data += strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
}

func TestTrafficStreamSnapshotsIncludeNotes(t *testing.T) {
	recorder := traffic.NewTrafficRecorder(5)
	recorder.Upsert(traffic.TrafficEntry{
		ID: 1, Source: "client", Channel: traffic.ChannelBackchannel,
		Flow: "Client → Protected Resource", Summary: "Protected Resource Call",
		Method: "GET", Path: "/api/private", StatusCode: 401, Completed: true,
	})
	srv := httptest.NewServer(traffic.TrafficStreamHandler(recorder))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected SSE content type, got %q", ct)
	}
	reader := bufio.NewReader(resp.Body)

	event, data, err := readSSEEvent(reader)
	if err != nil {
		t.Fatalf("read initial event: %v", err)
	}
	if event != "snapshot" {
		t.Fatalf("expected snapshot event, got %q", event)
	}
	var payload struct {
		Entries []traffic.TrafficEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(data), &payload); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(payload.Entries) != 1 || len(payload.Entries[0].WhatToNotice) == 0 {
		t.Fatalf("expected entry with explanations, got %+v", payload.Entries)
	}

	recorder.Upsert(traffic.TrafficEntry{
		ID: 2, Source: "resource", Channel: traffic.ChannelBackchannel,
		Flow: "Protected Resource → OIDC Provider", Summary: "OIDC Discovery",
		Method: "GET", Path: "/.well-known/openid-configuration", StatusCode: 200, Completed: true,
	})
	event, data, err = readSSEEvent(reader)
	if err != nil {
		t.Fatalf("read update event: %v", err)
	}
	if event != "snapshot" || !strings.Contains(data, `"id":2`) {
		t.Fatalf("expected updated snapshot with 2 entries, got event=%q data=%s", event, data[:min(len(data), 200)])
	}
	cancel()
	_, _ = io.Copy(io.Discard, resp.Body)
}

func TestTrafficStreamRejectsNonGET(t *testing.T) {
	recorder := traffic.NewTrafficRecorder(5)
	w := httptest.NewRecorder()
	traffic.TrafficStreamHandler(recorder).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/traffic/stream", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestUIHandlerRenderError(t *testing.T) {
	// Missing index.html makes ExecuteTemplate fail; the handler should
	// return a clean 500 rather than leaking template internals.
	tmpl := template.Must(template.New("other").Parse(`{{define "other"}}x{{end}}`))
	handler := uiHandler(tmpl, "http://localhost:3000")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}
}

func TestJWTVerifyProxyInvalidClientURL(t *testing.T) {
	handler := JWTVerifyProxy("://bad-url", &http.Client{})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/jwt/verify", strings.NewReader(`{}`)))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for invalid client URL, got %d", w.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload["error"] != "proxy_error" {
		t.Errorf("expected proxy_error, got %v", payload)
	}
}

func TestNewObserverServerTimeouts(t *testing.T) {
	handler := http.NewServeMux()
	srv := newObserverServer("127.0.0.1:4000", handler)
	if srv.Addr != "127.0.0.1:4000" {
		t.Errorf("addr = %q", srv.Addr)
	}
	if srv.ReadHeaderTimeout != 10*time.Second || srv.ReadTimeout != 30*time.Second || srv.IdleTimeout != 120*time.Second {
		t.Errorf("unexpected timeouts: %+v", srv)
	}
	if srv.WriteTimeout != 0 {
		t.Error("observer must not set WriteTimeout because /traffic/stream is long-lived SSE")
	}
}
