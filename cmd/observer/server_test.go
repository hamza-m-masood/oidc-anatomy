package main

import (
	"bytes"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

// TestIngestHandlerUpsertsByEntryID verifies forwarded entries arrive twice
// (in-flight, then completed) and end up stored once, completed.
func TestIngestHandlerUpsertsByEntryID(t *testing.T) {
	recorder := traffic.NewTrafficRecorder(0)
	srv := httptest.NewServer(IngestHandler(recorder))
	defer srv.Close()

	post := func(body string) int {
		resp, err := http.Post(srv.URL, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("ingest post: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	inflight := `{"entries":[{"id":7,"channel":"frontchannel","flow":"Authorization Server → Browser → Client","summary":"Authorization Callback","method":"GET","url":"http://localhost:3000/callback","host":"localhost:3000","path":"/callback","completed":false}]}`
	completed := `{"entries":[{"id":7,"channel":"frontchannel","flow":"Authorization Server → Browser → Client","summary":"Authorization Callback","method":"GET","url":"http://localhost:3000/callback","host":"localhost:3000","path":"/callback","status_code":307,"response_body":"moved","completed":true}]}`

	if code := post(inflight); code != http.StatusOK {
		t.Fatalf("ingest inflight: status %d", code)
	}
	if code := post(completed); code != http.StatusOK {
		t.Fatalf("ingest completed: status %d", code)
	}

	entries := recorder.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 stored entry, got %d", len(entries))
	}
	if entries[0].ID != 7 || !entries[0].Completed || entries[0].StatusCode != 307 {
		t.Errorf("stored entry wrong: %+v", entries[0])
	}

	// Same ID from a different source (client vs resource) is a DIFFERENT
	// entry - each process numbers its own entries from 1.
	if code := post(`{"entries":[{"id":7,"source":"resource","channel":"backchannel","flow":"Protected Resource → OIDC Provider","summary":"JWKS Public Keys","method":"GET","path":"/jwks","completed":true}]}`); code != http.StatusOK {
		t.Fatalf("ingest second source: status %d", code)
	}
	entries = recorder.List()
	if len(entries) != 2 {
		t.Fatalf("expected 2 stored entries (one per source), got %d", len(entries))
	}
	if entries[0].Source != "" || entries[1].Source != "resource" {
		t.Errorf("sources wrong: %q and %q", entries[0].Source, entries[1].Source)
	}

	if code := post(`{"entries":` + "not-json"); code != http.StatusBadRequest {
		t.Errorf("invalid JSON should 400, got %d", code)
	}
}

// TestJWTVerifyProxyRelaysToClient checks the observer's verify button is
// proxied to the client, including status and body.
func TestJWTVerifyProxyRelaysToClient(t *testing.T) {
	client := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwt/verify" {
			t.Errorf("client got path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"valid":false,"reason":"signature_mismatch"}`))
	}))
	defer client.Close()

	proxy := JWTVerifyProxy(client.URL, client.Client())
	srv := httptest.NewServer(proxy)
	defer srv.Close()

	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{"token":"x"}`))
	if err != nil {
		t.Fatalf("proxy post: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("expected relayed status 422, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "signature_mismatch") {
		t.Errorf("expected relayed body, got %s", body)
	}

	// Unreachable client → 502 with a helpful message.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	deadProxy := httptest.NewServer(JWTVerifyProxy(deadURL, &http.Client{}))
	defer deadProxy.Close()
	resp2, err := http.Post(deadProxy.URL, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("proxy post 2: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Errorf("expected 502 when client down, got %d", resp2.StatusCode)
	}
}

// TestObserverTemplatesRender verifies the observer UI page renders with the
// inspector panel, styles and script includes.
func TestObserverTemplatesRender(t *testing.T) {
	tmpl, err := template.ParseFS(embeddedTemplates, "templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	// Mirror main.go's template set-up: the embedded template dir.
	var buf bytes.Buffer
	data := map[string]any{"client_base_url": "http://localhost:3000"}
	if err := tmpl.ExecuteTemplate(&buf, "index.html", data); err != nil {
		t.Fatalf("render index.html: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		`id="traffic-inspector"`,
		"Backchannel",
		"Frontchannel",
		`data-filter="all"`,
		"/traffic/stream",
		"http://localhost:3000",
		"/assets/favicon-32.png",
		`id="ti-redact-toggle"`,
		`id="ti-export-all-btn"`,
		`id="ti-download-json"`,
		"ti-notice",
		"What to notice",
		"what_to_notice",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}
	for _, unwanted := range []string{
		"Incoming Request",
		"Outgoing Request",
		"Incoming Response",
		"Outgoing Response",
		"ti-flow-chip",
		"ti-count-all",
	} {
		if strings.Contains(html, unwanted) {
			t.Errorf("index.html still contains %q", unwanted)
		}
	}
	if !strings.Contains(html, "ti-flow-arrow") {
		t.Error("index.html should render the enlarged flow arrow in the detail panel")
	}
	if !strings.Contains(html, "ti-item-flow") {
		t.Error("index.html should name the flow direction in each list row")
	}
}

func TestObserverFaviconAssetsEmbedded(t *testing.T) {
	for _, name := range []string{
		"assets/favicon.ico",
		"assets/favicon-32.png",
		"assets/favicon-64.png",
	} {
		data, err := embeddedTemplates.ReadFile(name)
		if err != nil {
			t.Errorf("read embedded %s: %v", name, err)
			continue
		}
		if len(data) == 0 {
			t.Errorf("embedded %s is empty", name)
		}
	}
}
