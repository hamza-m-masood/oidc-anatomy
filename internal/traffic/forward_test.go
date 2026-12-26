package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestForwarderDeliversEntriesToObserver spins up an ingest server, records
// traffic through a wrapped handler + backchannel client, and verifies the
// observer receives both the in-flight and completed forms of each entry.
func TestForwarderDeliversEntriesToObserver(t *testing.T) {
	ingestedCh := make(chan TrafficEntry, 64)

	ingest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != IngestPath {
			t.Errorf("unexpected ingest path: %s", r.URL.Path)
		}
		var payload struct {
			Entries []TrafficEntry `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode ingest payload: %v", err)
		}
		for _, e := range payload.Entries {
			ingestedCh <- e
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ingest.Close()

	recorder := NewTrafficRecorder(0)
	forwarder := NewForwarderWithSource(recorder, ingest.URL, ingest.Client(), "client")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go forwarder.Run(ctx)

	// frontchannel hop
	h := recorder.WrapFrontchannel(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	rec := httptest.NewRequest(http.MethodGet, "/user", nil)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, rec)

	// backchannel call against its own upstream server
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	client := recorder.BackchannelClient("Client → Test", 5*time.Second)
	resp, err := client.Get(upstream.URL + "/upstream")
	if err != nil {
		t.Fatalf("backchannel call: %v", err)
	}
	_ = resp.Body.Close()

	// The recorder numbers entries 1, 2, ... in capture order, so the
	// frontchannel hop is ID 1 and the backchannel call is ID 2. Both arrive
	// twice (in-flight, then completed): collect them until the completed
	// form of both has been upserted.
	ingested := map[int64]TrafficEntry{}
	deadline := time.After(5 * time.Second)
	for len(ingested) < 2 || !ingested[1].Completed || !ingested[2].Completed {
		select {
		case e := <-ingestedCh:
			ingested[e.ID] = e
		case <-deadline:
			t.Fatalf("timed out waiting for ingested entries: %+v", ingested)
		}
	}

	if len(ingested) != 2 {
		t.Fatalf("expected 2 ingested entries, got %d: %+v", len(ingested), ingested)
	}
	for id, e := range ingested {
		if e.Source != "client" {
			t.Errorf("entry %d should carry source %q, got %q", id, "client", e.Source)
		}
	}
	for id := int64(1); id <= 2; id++ {
		if !ingested[id].Completed {
			t.Errorf("entry %d should have arrived completed, got %+v", id, ingested[id])
		}
	}
	foundFront, foundBack := false, false
	for _, e := range ingested {
		if e.Channel == ChannelFrontchannel && e.Path == "/user" {
			foundFront = true
		}
		if e.Channel == ChannelBackchannel && e.Path == "/upstream" {
			foundBack = true
		}
	}
	if !foundFront || !foundBack {
		t.Errorf("expected one frontchannel /user and one backchannel /upstream entry, got front=%v back=%v", foundFront, foundBack)
	}
}

// TestForwarderSurvivesObserverOutage verifies capture keeps working (and
// entries eventually sync) when the observer is down when a hop is captured.
func TestForwarderSurvivesObserverOutage(t *testing.T) {
	recorder := NewTrafficRecorder(0)

	// Forwarder pointing at a server that is already closed.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	forwarder := NewForwarder(recorder, deadURL, &http.Client{Timeout: 500 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go forwarder.Run(ctx)

	h := recorder.WrapFrontchannel(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/login", nil))
	entries := recorder.List()
	if len(entries) != 1 || !entries[0].Completed {
		t.Fatalf("capture must work while observer is down, got %+v", entries)
	}

	// Observer comes back up: entries sync.
	ingested := make(chan TrafficEntry, 16)
	alive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Entries []TrafficEntry `json:"entries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		for _, e := range payload.Entries {
			ingested <- e
		}
	}))
	defer alive.Close()
	forwarder2 := NewForwarder(recorder, alive.URL, alive.Client())
	go forwarder2.Run(context.Background())

	select {
	case e := <-ingested:
		if e.Path != "/login" || !e.Completed {
			t.Errorf("synced entry wrong: %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("entries never synced after observer came back")
	}
}
