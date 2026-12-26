package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// IngestPath is the observer endpoint that forwarded entries are POSTed to.
const IngestPath = "/internal/entries"

// Forwarder ships every exchange captured by a TrafficRecorder to the
// standalone Traffic Observer server (cmd/observer) — the page you watch in
// your second browser tab.
//
// It works in three steps:
//
//  1. The TrafficRecorder pings us whenever an exchange is captured (when it
//     starts) or finishes (when it completes).
//  2. On every ping we POST the not-yet-delivered entries to the observer's
//     ingest endpoint.
//  3. The observer stores entries by ID, so an entry is expected to arrive
//     twice: once while still in flight, and once completed.
//
// Nothing here may block or break the OAuth flow itself. The Forwarder runs
// on its own goroutine, and if the observer is down we simply retry on the
// next tick — captured traffic is never lost, just delayed.
type Forwarder struct {
	recorder *TrafficRecorder // where the captured entries live
	endpoint string           // full URL of the observer's ingest endpoint
	client   *http.Client     // HTTP client used for the POSTs

	mu       sync.Mutex     // guards the two fields below
	sentIDs  map[int64]bool // IDs of completed entries already delivered
	lastWarn time.Time      // rate-limits the "observer unreachable" log line

	// source labels forwarded entries so the observer can tell processes
	// apart; empty leaves entries unlabelled (backwards compatible).
	source string
}

// NewForwarder creates a Forwarder targeting observerBaseURL, for example
// "http://localhost:4000". A nil client falls back to a short-timeout default.
func NewForwarder(recorder *TrafficRecorder, observerBaseURL string, client *http.Client) *Forwarder {
	return newForwarder(recorder, observerBaseURL, client, "")
}

// NewForwarderWithSource labels every forwarded entry with source (for
// example "client" or "resource"), so entries forwarded from several
// processes can coexist in one observer even though each process numbers
// its entries 1, 2, 3... independently.
func NewForwarderWithSource(recorder *TrafficRecorder, observerBaseURL string, client *http.Client, source string) *Forwarder {
	return newForwarder(recorder, observerBaseURL, client, source)
}

func newForwarder(recorder *TrafficRecorder, observerBaseURL string, client *http.Client, source string) *Forwarder {
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	return &Forwarder{
		recorder: recorder,
		endpoint: strings.TrimRight(observerBaseURL, "/") + IngestPath,
		client:   client,
		source:   source,
		sentIDs:  make(map[int64]bool),
	}
}

// Run blocks, forwarding entries as they are captured, until ctx is cancelled.
func (f *Forwarder) Run(ctx context.Context) {
	// The recorder pings this channel whenever an entry is added or updated.
	updates, stop := f.recorder.Subscribe()
	defer stop()

	// Wake up once a second as well, so we also notice events that happened
	// while we were busy POSTing, or an observer that just came back up.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	f.flush(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-updates:
			f.flush(ctx)
		case <-ticker.C:
			f.flush(ctx)
		}
	}
}

// flush POSTs every entry that still needs delivering. An entry is delivered
// while it is in flight, and one final time when it completes — after which
// it is marked as sent and never leaves the client again.
func (f *Forwarder) flush(ctx context.Context) {
	pending := f.collectPending()
	if len(pending) == 0 {
		return
	}

	body, err := json.Marshal(map[string]any{"entries": pending})
	if err != nil {
		log.Printf("traffic forwarder: %v", err)
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint, bytes.NewReader(body))
	if err != nil {
		log.Printf("traffic forwarder: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := f.client.Do(req)
	if err != nil {
		f.warnOnce(err)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		f.warnOnce(fmt.Errorf("ingest returned %s", resp.Status))
		return
	}

	f.markDelivered(pending)
}

// collectPending returns the entries that still need to be sent: new entries,
// plus in-flight entries whose completed form has not been delivered yet.
func (f *Forwarder) collectPending() []TrafficEntry {
	entries := f.recorder.List()

	f.mu.Lock()
	defer f.mu.Unlock()

	pending := make([]TrafficEntry, 0, len(entries))
	for _, e := range entries {
		if f.sentIDs[e.ID] && e.Completed {
			continue // already delivered in its final, completed form
		}
		if f.source != "" {
			e.Source = f.source
		}
		pending = append(pending, e)
	}
	return pending
}

// markDelivered remembers which completed entries reached the observer. The
// observer upserts by ID, so an occasional redelivery is harmless.
func (f *Forwarder) markDelivered(pending []TrafficEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, e := range pending {
		if e.Completed {
			f.sentIDs[e.ID] = true
		}
	}
	// sentIDs only grows while the process runs, so cap it to keep a
	// week-long session from leaking memory. Resetting is harmless: the
	// observer stores entries by ID, so redelivery is always safe.
	if len(f.sentIDs) > 4096 {
		f.sentIDs = make(map[int64]bool)
	}
}

// warnOnce logs at most one "observer unreachable" line every 30 seconds, so
// a down observer cannot flood the client's log.
func (f *Forwarder) warnOnce(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.lastWarn) < 30*time.Second {
		return
	}
	f.lastWarn = time.Now()
	log.Printf("traffic forwarder: observer unreachable at %s: %v (captured entries sync once it returns)", f.endpoint, err)
}
