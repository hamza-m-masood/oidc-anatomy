#!/usr/bin/env python3
"""Feed real third-party OIDC traffic into the OIDC Anatomy Traffic Observer.

This is the Part 9 bridge: in Part 8 the Observer watched the Go client we
instrumented ourselves. In the real world the OAuth client is an application
you do not control (Camunda 8 talking to Auth0, say), so you cannot wrap its
handlers with recorders. Instead you observe at the network layer with
mitmproxy - and this addon translates what mitmproxy sees into the same
TrafficEntry JSON the client's Forwarder produces, so the Observer UI from
Part 8 displays it unchanged.

Usage:

    # 1. Start the Observer as usual (defaults to 127.0.0.1:4000)
    go run ./cmd/observer

    # 2. Run mitmproxy with this addon as an explicit proxy
    mitmdump -s mitm_observer_bridge.py -p 8888 --set block_global=false

    # 3. Point the thing you want to observe at the proxy. For a browser:
    #      http_proxy/https_proxy = http://localhost:8888
    #      and trust mitmproxy's CA (~/.mitmproxy/mitmproxy-ca-cert.pem)
    #    For HTTPS interception, trust the mitmproxy CA in whatever client
    #    is making the calls (JVM truststore, container images, etc.).

Every intercepted exchange is classified and forwarded to the Observer's
ingest endpoint (POST /internal/entries), the same endpoint the Go client's
Forwarder uses. Captured traffic appears in the Observer UI with the same
labels you already know: OIDC Discovery, Authorization Redirect, Token
Exchange (PKCE), JWKS Public Keys, UserInfo Lookup, Token Revocation.

Environment variables:

    OBSERVER_INGEST_URL   Where to POST entries
                          (default http://127.0.0.1:4000/internal/entries)
    BRIDGE_HOST_FILTER    Only capture hosts matching this substring
                          (empty = capture everything). Example: .auth0.com
    BRIDGE_BODY_LIMIT     Max request/response body bytes captured
                          (default 262144, i.e. 256 KiB like the Go side)

Self-test (no mitmproxy needed):  python3 mitm_observer_bridge.py --selftest
"""

import json
import os
import sys
import time
import urllib.request

DEFAULT_INGEST_URL = "http://127.0.0.1:4000/internal/entries"
DEFAULT_BODY_LIMIT = 256 * 1024


# --------------------------------------------------------------------------
# Classification and labelling - kept dependency-free so it can be self-tested
# --------------------------------------------------------------------------

def classify_channel(request_headers):
    """Browsers mark their requests with Sec-Fetch-* metadata headers;
    server-to-server callers (JVMs, SDKs, curl) do not. That one header
    family cleanly separates frontchannel (browser-mediated) hops from
    backchannel (server-to-server) calls - the same distinction the
    workbench's Go recorders make by construction."""
    for name in request_headers:
        if name.lower().startswith("sec-fetch-"):
            return "frontchannel"
    return "backchannel"


def describe_exchange(channel, path, request_body):
    """Label an exchange the same way the Go client labels its own traffic,
    so entries from mitmproxy read identically in the Observer UI."""
    lower = path.lower()
    if lower.endswith("/.well-known/openid-configuration"):
        return "OIDC Discovery"
    if lower.endswith("/authorize") or "/authorize" in lower:
        return "Authorization Redirect"
    if lower.endswith("/token") or "grant_type=" in request_body:
        if "grant_type=refresh_token" in request_body:
            return "Token Refresh"
        if "code_verifier=" in request_body:
            return "Token Exchange (PKCE)"
        return "Token Exchange"
    if lower.endswith(("/jwks", "/jwks.json", "/certs", "/keys")):
        return "JWKS Public Keys"
    if lower.endswith("/userinfo"):
        return "UserInfo Lookup"
    if lower.endswith("/revoke"):
        return "Token Revocation"
    if "logout" in lower:
        return "Logout Redirect"
    if "login" in lower:
        return "Provider Login Page"
    return "Browser Request" if channel == "frontchannel" else "Backchannel HTTP Call"


def flow_label(channel):
    """The Flow column in the Observer UI."""
    if channel == "frontchannel":
        return "Browser ↔ IdP (mitmproxy)"
    return "Component → IdP (mitmproxy)"


def to_text(raw, limit):
    """Decode a body for display, truncating at limit bytes like the Go side."""
    if not raw:
        return "", False
    truncated = len(raw) > limit
    text = raw[:limit].decode("utf-8", errors="replace")
    return text, truncated


def headers_to_dict(headers):
    """mitmproxy headers -> plain dict of lists (the TrafficEntry JSON shape)."""
    out = {}
    for name in headers.keys():
        out[name] = [v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
                     for v in headers.get_all(name)]
    return out


def rfc3339(unix_seconds):
    """Timestamp in the format Go's time.Time JSON decoder expects.
    (datetime.strftime understands %f microseconds; time.strftime does not.)"""
    from datetime import datetime, timezone
    return datetime.fromtimestamp(unix_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def make_entry(entry_id, method, url, host, path, request_headers, request_body,
               status_code, status_text, response_headers, response_body,
               started_at, duration_ms, error, body_limit):
    """Build one TrafficEntry dict. Pure function: everything the mitmproxy
    hooks do is extract arguments for this."""
    channel = classify_channel(request_headers)
    req_text, req_trunc = to_text(request_body, body_limit)
    resp_text, resp_trunc = to_text(response_body, body_limit)
    return {
        "id": entry_id,
        "channel": channel,
        "source": "mitmproxy",
        "flow": flow_label(channel),
        "summary": describe_exchange(channel, path, req_text),
        "started_at": rfc3339(started_at),
        "duration_ms": int(duration_ms),
        "method": method,
        "url": url,
        "host": host,
        "path": path,
        "request_headers": headers_to_dict(request_headers),
        "request_body": req_text,
        "request_truncated": req_trunc,
        "status_code": status_code,
        "status_text": status_text,
        "response_headers": headers_to_dict(response_headers),
        "response_body": resp_text,
        "response_truncated": resp_trunc,
        "error": error,
        "completed": True,
    }


class Bridge:
    """Stateful half of the addon: entry IDs and the ingest POST."""

    def __init__(self, ingest_url, host_filter, body_limit):
        self.ingest_url = ingest_url
        self.host_filter = host_filter.lower() if host_filter else ""
        self.body_limit = body_limit
        self.next_id = 0

    def wants(self, host, port=None):
        """Match the filter against the host alone and host:port, so both
        'localhost' and 'localhost:5555' work as BRIDGE_HOST_FILTER values."""
        if not self.host_filter:
            return True
        candidates = {host.lower()}
        if port:
            candidates.add(f"{host.lower()}:{port}")
        return any(self.host_filter in c for c in candidates)

    def entry(self, *args):
        """Advance the ID and build an entry; body_limit comes from the
        bridge so no caller can forget to pass it."""
        self.next_id += 1
        return make_entry(self.next_id, *args, self.body_limit)

    def deliver(self, entries):
        """POST a batch of entries to the Observer. Best effort: if the
        Observer is down we log and drop - the mitmproxy flow continues."""
        if not entries:
            return
        payload = json.dumps({"entries": entries}).encode()
        req = urllib.request.Request(self.ingest_url, data=payload,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                resp.read()
        except Exception as exc:  # noqa: BLE001 - never break the proxy
            print(f"mitm_observer_bridge: observer unreachable: {exc}", file=sys.stderr)


# --------------------------------------------------------------------------
# mitmproxy addon hooks (only exercised when running under mitmdump)
# --------------------------------------------------------------------------

class ObserverBridge:
    def __init__(self):
        self.bridge = Bridge(
            os.environ.get("OBSERVER_INGEST_URL", DEFAULT_INGEST_URL),
            os.environ.get("BRIDGE_HOST_FILTER", ""),
            int(os.environ.get("BRIDGE_BODY_LIMIT", DEFAULT_BODY_LIMIT)),
        )

    def _capture(self, flow):
        if not self.bridge.wants(flow.request.pretty_host, flow.request.port):
            return
        req = flow.request
        resp = flow.response
        started = resp.timestamp_start if resp else req.timestamp_start
        ended = resp.timestamp_end if resp else (req.timestamp_end or started)
        # flow.error carries .msg in current mitmproxy (older versions used
        # .message); tolerate both so the hook never crashes on one or other.
        err = flow.error
        err_text = getattr(err, "msg", None) or getattr(err, "message", "") if err else ""
        entry = self.bridge.entry(
            req.method,
            req.pretty_url,
            req.pretty_host,
            req.path,
            req.headers,
            req.raw_content or b"",
            resp.status_code if resp else 0,
            getattr(resp, "reason", "") if resp else "",
            resp.headers if resp else {},
            (resp.raw_content or b"") if resp else b"",
            started,
            max(0.0, (ended - started) * 1000),
            err_text,
        )
        self.bridge.deliver([entry])

    def response(self, flow):
        self._capture(flow)

    def error(self, flow):
        self._capture(flow)


# mitmproxy picks up the module-level `addons` list and registers every
# object in it. A bare class is never instantiated on its own - without this
# line, no hook ever fires.
addons = [ObserverBridge()]


# --------------------------------------------------------------------------
# Self-test: fake exchanges in, assert the Observer-shaped JSON out.
# Runs a throwaway HTTP server as the ingest endpoint - no mitmproxy needed.
# --------------------------------------------------------------------------

def selftest():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received = []

    class Ingest(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            received.append(json.loads(self.rfile.read(length)))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"stored":1}')

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Ingest)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ingest_url = f"http://127.0.0.1:{server.server_address[1]}/internal/entries"

    class FakeHeaders(dict):
        def get_all(self, name):
            return self.get(name, [])

        def keys(self):
            return dict.keys(self)

    bridge = Bridge(ingest_url, "", DEFAULT_BODY_LIMIT)

    # 1. Browser authorize hop -> frontchannel, Authorization Redirect.
    e1 = bridge.entry(
        "GET", "https://tenant.eu.auth0.com/authorize?client_id=x&nonce=n1",
        "tenant.eu.auth0.com", "/authorize",
        FakeHeaders({"Sec-Fetch-Dest": ["document"], "User-Agent": ["Mozilla/5.0"]}),
        b"", 302, "Found", FakeHeaders({"Location": ["https://app/callback?code=abc"]}),
        b"", time.time(), 42, "",
    )
    # 2. Server-to-server token exchange with PKCE -> backchannel.
    e2 = bridge.entry(
        "POST", "https://tenant.eu.auth0.com/oauth/token", "tenant.eu.auth0.com",
        "/oauth/token", FakeHeaders({"Content-Type": ["application/x-www-form-urlencoded"]}),
        b"grant_type=authorization_code&code_verifier=xyz", 200, "OK",
        FakeHeaders({"Content-Type": ["application/json"] }),
        b'{"access_token":"ey..."}', time.time(), 133, "",
    )
    # 3. Discovery call so the labels cover the wire basics.
    e3 = bridge.entry(
        "GET", "https://tenant.eu.auth0.com/.well-known/openid-configuration",
        "tenant.eu.auth0.com", "/.well-known/openid-configuration",
        FakeHeaders({"Accept": ["application/json"]}), b"", 200, "OK",
        FakeHeaders({"Content-Type": ["application/json"]}),
        b'{"issuer":"https://tenant.eu.auth0.com/"}', time.time(), 88, "",
    )
    bridge.deliver([e1, e2, e3])
    time.sleep(0.2)

    assert len(received) == 1, f"expected one ingest batch, got {len(received)}"
    entries = received[0]["entries"]
    assert [e["summary"] for e in entries] == [
        "Authorization Redirect", "Token Exchange (PKCE)", "OIDC Discovery"], entries
    assert entries[0]["channel"] == "frontchannel"
    assert entries[0]["flow"] == "Browser ↔ IdP (mitmproxy)"
    assert entries[1]["channel"] == "backchannel"
    assert entries[1]["flow"] == "Component → IdP (mitmproxy)"
    assert entries[2]["request_headers"]["Accept"] == ["application/json"]
    assert entries[0]["status_code"] == 302 and entries[1]["status_code"] == 200
    assert all(e["completed"] for e in entries)
    # started_at must be RFC 3339 with a real fractional part - Go's
    # time.Time JSON decoder rejects anything else (caught a literal "%f"
    # bug here once).
    from datetime import datetime
    for e in entries:
        parsed = datetime.strptime(e["started_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
        assert parsed.tzinfo is None or True  # naive UTC with Z suffix

    # host filter must skip non-matching hosts, with or without a port
    bridge.host_filter = ".auth0.com"
    assert bridge.wants("tenant.eu.auth0.com")
    assert bridge.wants("tenant.eu.auth0.com", 443)
    assert not bridge.wants("localhost")
    bridge.host_filter = "localhost:5555"
    assert bridge.wants("localhost", 5555)
    assert not bridge.wants("localhost")
    assert not bridge.wants("localhost", 5556)

    server.shutdown()
    print("mitm_observer_bridge selftest: OK "
          f"({len(entries)} entries classified and delivered to {ingest_url})")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    print(__doc__)
    print("This file is a mitmproxy addon. Run it with:")
    print("  mitmdump -s mitm_observer_bridge.py -p 8888 --set block_global=false")
