<p align="center">
  <img src="assets/oidc-gopher.png" alt="OIDC Anatomy Gopher Mascot" width="180" />
</p>

<h1 align="center">OIDC Anatomy</h1>

<p align="center">
  An interactive, provider-agnostic Go workbench for dissecting <strong>OpenID Connect (OIDC)</strong> and <strong>OAuth 2.0</strong> flows end to end.
</p>

<p align="center">
  <img src="assets/demo.gif" alt="OIDC Anatomy demo: sign in, then inspect every hop in the Traffic Observer" width="900" />
</p>

<p align="center">
  <a href="docs/demo-video-script.md">75-second demo video script</a> · <a href="docs/keycloak-smoke.md">Keycloak smoke test</a>
</p>

Separates an **OIDC Web Client** (`:3000`) with a live frontchannel/backchannel HTTP Traffic Observer from a **Protected Resource API** (`:8080`) that validates JWT access tokens against any OIDC provider's discovered JWKS.

Works with **any standard OIDC provider** supporting Discovery (`/.well-known/openid-configuration`), including **Keycloak**, **Auth0**, **Okta**, **Microsoft Entra ID**, **Google**, **Amazon Cognito**, and **Dex**.

## Quick start

```bash
make demo          # fake IdP + client + Observer + protected API, one Ctrl+C to stop
```

Then open http://localhost:3000, sign in, and watch the traffic land in the
Observer at http://localhost:4000 — no Auth0 tenant needed (the built-in fake
IdP in `tools/fake_idp.py` does the whole authorization-code + PKCE dance).

Against your real provider (Auth0 or any OIDC IdP), everything comes from `.env`:

```bash
cp .env.example .env    # fill in issuer, client id/secret, audience
make run                 # client + Observer + API, one Ctrl+C to stop
make pull-run            # git pull + rebuild + run, all in one command
```

Individual pieces (`make help` lists everything):

```bash
make client        # just the client on :3000        (reads .env)
make observer      # just the Traffic Observer on :4000
make api           # just the protected resource on :8080  (reads .env)
make idp           # just the fake IdP on :5555
make test          # go tests + bridge selftest
```

To run against a real provider, copy `.env.example` to `.env` and use
`make client` / `make api` (they read `.env`; `make demo`'s fake settings
never touch it).

## Architecture

```
Browser ──► Web Client (:3000) ──► Any OIDC Provider (via /.well-known/openid-configuration)
                 │                  authorization_endpoint, token_endpoint,
                 │                  userinfo_endpoint, jwks_uri, end_session_endpoint
                 │
                 │  Authorization: Bearer <access_token>
                 ▼
            Resource Server API (:8080)
                 │  Discovers jwks_uri via <OIDC_ISSUER_URL>/.well-known/openid-configuration
                 ▼
            Validates RS*/ES*/PS*/EdDSA signature, iss, aud, exp, and scope/scp/permissions

Web Client (:3000) ──forwards captured exchanges──► Traffic Observer (:4000, cmd/observer)
                 open http://localhost:4000 in a second tab to watch the live flow
```

Notice that the Resource Server (`cmd/api`) **only** needs `OIDC_ISSUER_URL` and `OIDC_AUDIENCE`. It never needs `OIDC_CLIENT_SECRET` or `SESSION_SECRET`—it discovers public signing keys dynamically via OIDC Discovery and verifies access tokens cryptographically.

## Configuration

Copy `.env.example` to `.env` and configure your OIDC provider:

| Variable | Required | Description |
|---|---|---|
| `OIDC_ISSUER_URL` | Yes | Issuer base URL (e.g. `http://localhost:8081/realms/demo`, `https://your-tenant.auth0.com/`, `https://your-org.okta.com/oauth2/default`) |
| `OIDC_CLIENT_ID` | Web Client | Registered OIDC client ID |
| `OIDC_CLIENT_SECRET` | Confidential clients | Client secret (leave empty for public PKCE-only clients) |
| `OIDC_CALLBACK_URL` | No | Redirect URI (default `http://localhost:3000/callback`) |
| `OIDC_AUDIENCE` | API Server | Expected JWT `aud` claim for `:8080` (and optional authorize param on `:3000`) |
| `OIDC_AUDIENCE_PARAM` | No | Authorize query param for `OIDC_AUDIENCE`: `audience` (default, Auth0), `resource` (RFC 8707), or `none` (Keycloak/Okta/Google) |
| `OIDC_SCOPES` | No | Base scopes (default `openid profile email`) |
| `OIDC_LOGOUT_URL` | No | Optional override for discovered `end_session_endpoint` |
| `OIDC_JWT_ALGORITHMS` | No | Comma-separated JWT algorithms allowed by `:8080` (default: `RS256,RS384,RS512,ES256,ES384,ES512,PS256,EdDSA`) |
| `SESSION_SECRET` | Web Client | Secret key for signing the `HttpOnly` session cookie |
| `COOKIE_SECURE` | No | Force the session cookie `Secure` flag (`true`/`false`); defaults to `true` when `OIDC_ISSUER_URL` is `https://` |
| `HOST` | No | Bind host for the Web Client (`:3000`) and API (`:8080`); default `127.0.0.1` (loopback only) |
| `CLIENT_PORT` | No | Web Client port (default `3000`; update `OIDC_CALLBACK_URL` to match if changed) |
| `API_REQUIRED_SCOPE` | No | Scope/permission enforced by `/api/private-scoped` (default `read:messages`) |
| `OBSERVER_URL` | No | Web Client: forward captured traffic to the Traffic Observer (default `http://localhost:4000`; empty disables) |
| `OBSERVER_ADDR` | Observer | Bind address for the Traffic Observer (default `127.0.0.1:4000`) |
| `CLIENT_BASE_URL` | Observer | Where the observer finds the web client for its `/jwt/verify` proxy (default `http://localhost:3000`) |

> **Local lab only.** This workbench deliberately records access tokens, ID tokens, cookies, client secrets, and authorization codes so you can inspect them. The client and API bind to `127.0.0.1` by default, and the observer only binds to `127.0.0.1:4000`. Do **not** expose these services (or the observer's `/internal/entries` ingest endpoint) to the public internet. If you need to reach the lab from another device, set `HOST=0.0.0.0` deliberately and understand that anyone on that network can read the captured traffic.

> **Backward compatibility:** Existing `AUTH0_DOMAIN`, `AUTH0_AUDIENCE`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`, and `AUTH0_CALLBACK_URL` environment variables continue to work automatically as fallbacks.

### Provider Quick Notes

- **Keycloak**: Set `OIDC_ISSUER_URL=http://localhost:8081/realms/<realm>`, `OIDC_AUDIENCE_PARAM=none`, and configure an Audience mapper (matching `OIDC_AUDIENCE`) plus a `read:messages` client scope if testing `/api/private-scoped`.
- **Auth0**: Set `OIDC_ISSUER_URL=https://<tenant>.auth0.com/` (note trailing slash) and `OIDC_AUDIENCE=https://myapp-api`. To test `/api/private-scoped`, add `read:messages` under your API's **Permissions**. To test `offline_access` / `POST /oauth/refresh`, enable **Allow Offline Access** on the API and **Refresh Token** under the Application's Grant Types.
- **Okta**: Set `OIDC_ISSUER_URL=https://<org>.okta.com/oauth2/default`, `OIDC_AUDIENCE=api://default`, and `OIDC_AUDIENCE_PARAM=none`. The Resource API supports Okta's `scp` array claim automatically.
- **Microsoft Entra ID**: Set `OIDC_ISSUER_URL=https://login.microsoftonline.com/<tenant-id>/v2.0`, `OIDC_AUDIENCE_PARAM=none`, and set `API_REQUIRED_SCOPE` to your exposed API scope (e.g. `api://<app-id>/read:messages`). The Resource API supports Entra's space-delimited `scp` claim automatically.
- **Google**: Set `OIDC_ISSUER_URL=https://accounts.google.com`, `OIDC_AUDIENCE_PARAM=none`, and `API_REQUIRED_SCOPE=` (empty) to inspect Google OIDC login, PKCE, ID token verification, and UserInfo (Google issues opaque access tokens, so `:8080` JWT calls are skipped).

## Running the Demo

Start the three servers in separate terminals:

```bash
# Terminal 1 — Protected Resource API (http://localhost:8080)
go run ./cmd/api

# Terminal 2 — OIDC Web Client (http://localhost:3000)
go run .

# Terminal 3 — Traffic Observer (http://localhost:4000)
go run ./cmd/observer
```

Then open the **client** at http://localhost:3000 in one tab and the **Traffic
Observer** at http://localhost:4000 in another: every OAuth hop the client makes
streams into the observer live while you click through the login flow.

## Web Client Routes (`:3000`)

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Login Flow Options bar (`pkce`, `offline_access`, `omit_audience`, `drop_scope`, `break_state`, `break_nonce`) |
| `/login` | `GET` | Starts Authorization Code flow against the discovered `authorization_endpoint` |
| `/callback` | `GET` | Verifies `state`, exchanges `code` (with PKCE `code_verifier` when enabled), cryptographically validates `id_token` via discovered JWKS, checks the `nonce` claim against the value sent on `/authorize` (replay guard), and loads profile via `userinfo_endpoint` (or ID token claims) |
| `/user` | `GET` | Authenticated **profile page** — "Hello, \<name\>" rendered from the verified session claims, with links to the lab and the Traffic Observer |
| `/lab` | `GET` | Authenticated **API & Attack Lab** and **Session & Tokens** workspace |
| `/call-api` | `POST` | Server-side proxy to `:8080` (`?target=public\|private\|private-scoped\|private-no-token\|private-tampered`) |
| `/session/tokens` | `GET` | Returns current server-side token bundle, PKCE parameters, refresh history, and captured JWKS entry ID |
| `/oauth/refresh` | `POST` | Executes `grant_type=refresh_token` against the discovered `token_endpoint` and records refresh-token rotation |
| `/oauth/replay-code` | `POST` | Replays the consumed authorization code against the discovered `token_endpoint` to demonstrate `invalid_grant` |
| `/jwt/verify` | `POST` | Cryptographically verifies a JWT signature (`RS256`–`RS512`, `ES256`–`ES512`) against the discovered `jwks_uri` |
| `/logout` | `GET` | Clears session cookie and in-memory token vault, redirects to discovered `end_session_endpoint` (OIDC RP-Initiated Logout) |
| `/traffic`, `/traffic/stream` | `GET` / `DELETE` | JSON snapshot, SSE live stream, and clear endpoint for the HTTP Traffic Inspector |

## API Endpoints (`:8080`)

> With `OBSERVER_URL` set, the protected resource also forwards the OIDC calls it makes itself - discovery and JWKS fetches for token validation, labelled `Protected Resource → OIDC Provider` in the Observer, next to the client's `Client → OIDC Provider` and `Client → Protected Resource` entries. Client and protected resource fetching the same JWKS is Part 7's validation story happening twice.

| Endpoint | Auth Required | Behavior |
|---|---|---|
| `GET /health` | None | Health check (`200 OK`) |
| `GET /api/public` | None | Public JSON message (`200 OK`) |
| `GET /api/private` | Valid JWT | Validates signature, `iss`, `aud`, `exp` and returns decoded claims (`200 OK` / `401 Unauthorized`) |
| `GET /api/private-scoped` | Valid JWT + required scope | Also enforces `API_REQUIRED_SCOPE` in `scope`, `scp` (array or string), or `permissions` (`200 OK` / `401` / `403 Forbidden`) |

## Demo Scenarios

### 1. Interactive Browser Demo

1. Visit `http://localhost:3000`, pick your **Login Flow Options** (PKCE `S256` is enabled by default), and click **Sign in with OIDC**.
2. Open the **API & Attack Lab** at `http://localhost:3000/lab` (linked from `/user`) to test:
   - `GET /api/public` → `200 OK`
   - `GET /api/private` (session access token) → `200 OK` with verified JWT claims (`sub`, `iss`, `aud`, `iat`, `exp`, `scope`, `permissions`)
   - `GET /api/private-scoped` → `200 OK` (if required scope granted) or `403 Forbidden` (`insufficient_scope`)
   - `GET /api/private` (no token) → `401 Unauthorized` (`missing_token`)
   - `GET /api/private` (tampered token) → `401 Unauthorized` (`invalid_token`) — check the API server terminal to see the detailed validation failure log
   - `POST /oauth/refresh` → exchanges `refresh_token` for a new `access_token` and tracks rotation
   - `POST /oauth/replay-code` → replays the already-redeemed authorization code (`invalid_grant`)
3. Switch to the **Session & Tokens** tab to compare the **ID Token**, **Access Token**, and **Refresh Token** side by side with live expiry countdowns, PKCE details, and one-click **Verify vs. JWKS** checks.

### 2. Direct `curl` Testing

```bash
# Public endpoint (200 OK)
curl -i http://localhost:8080/api/public

# Protected endpoint without token (401 missing_token)
curl -i http://localhost:8080/api/private

# Protected endpoint with tampered token (401 invalid_token)
curl -i -H "Authorization: Bearer tampered-token" http://localhost:8080/api/private

# Protected endpoint with a real access token (200 OK)
curl -i -H "Authorization: Bearer <ACCESS_TOKEN>" http://localhost:8080/api/private
```

### 3. Interactive OAuth Learning Lab (`/` and `/lab`)

- **Login Flow Options (`/`)**: Toggle **PKCE (`S256`)** (`code_verifier`/`code_challenge`), **`offline_access`** (refresh tokens), **Omit `audience`** (triggers an opaque access token on providers that support `audience`), **Drop required API scope** (`403` on `/api/private-scoped`), **Break `state`** (triggers CSRF protection `400` at `/callback` with expected-vs-received `state`), and **Break `nonce`** (triggers `400` with expected-vs-received `nonce` from the ID token).
- **Session & Tokens Inspector (`/lab`)**: Side-by-side comparison of **ID Token**, **Access Token**, and **Refresh Token** with live expiry countdowns, active PKCE/flow parameters, decoded claims, and **Verify vs. JWKS** cryptographic signature checks (`RS256`/`RS384`/`RS512`/`ES256`/`ES384`/`ES512`) linked directly to the captured JWKS entry.
- **Token Lifecycle & Attack Lab (`/lab`)**: Trigger `POST /oauth/refresh` (with refresh-token rotation history) and `POST /oauth/replay-code` (replays the already-redeemed authorization code to observe `invalid_grant`).

### 4. OAuth HTTP Traffic Observer (`http://localhost:4000`)

The **Traffic Observer** (`cmd/observer`) is a standalone server that watches the client without participating in the flow — like `mitmproxy`, but purpose-built for this lab. The client forwards every captured exchange to the observer's ingest endpoint (`POST /internal/entries`) and keeps no traffic UI of its own, so its pages stay plain OAuth pages.

- **Backchannel (Blue — Server → Server)**: Captures server-to-server HTTP requests from the Go web client to the OIDC provider (`/.well-known/openid-configuration`, token endpoint, JWKS URI, userinfo endpoint) and the Resource Server API (`/api/*`), together with the responses returned.
- **Frontchannel (Ochre — Browser → Client)**: Captures browser-mediated OAuth hops hitting the Go client (`/login`, `/callback`, `/logout`), including query parameters, cookies, and `Location` redirects. `/callback` is labelled **`Authorization Server → Browser → Client`** because the authorization server redirects the browser to the client; the captured HTTP request itself is the browser's `GET /callback`.
- **Explicit directions**: every exchange is labelled with its full path — `Browser → Client`, `Authorization Server → Browser → Client`, `Client → OIDC Provider`, `Client → Protected Resource`, or `Protected Resource → OIDC Provider` — instead of ambiguous incoming/outgoing wording. Sidebar stripes and flow labels use only the front/back channel colours; HTTP verbs and status badges keep their own semantics; the detail header keeps flow-specific colours.
- **What to notice**: each exchange gets a quiet, plain-language explanation of what the hop teaches — discovery vs. JWKS, PKCE proof, client authentication, token audience/scope, 401 vs. 403, state/nonce checks, and why the protected resource repeats discovery/JWKS validation.
- **Shareable traces**: **Copy URL**, **Copy cURL**, per-exchange **Download JSON**, and **Export JSON** for the whole timeline. The **Redact secrets** toggle is on by default and masks tokens, cookies, client secrets, authorization codes, and sensitive query/body fields; turn it off only when you deliberately need the raw values.
- Includes live SSE updates (`GET /traffic/stream`), `All` / `Backchannel` / `Frontchannel` filters, search, parsed form/query/redirect tables, and collapsible decoded JWT inspection with one-click JWKS signature verification.
- The observer's **Verify JWT** button is proxied back into the client (`CLIENT_BASE_URL` + `/jwt/verify`), so signature verification — and any JWKS fetch it triggers — happens inside the client and shows up in the traffic you are watching.

### 4b. Observing third-party apps: the mitmproxy bridge (`mitm_observer_bridge.py`)

The Observer watches the client because we instrumented the client. For an application you *don't* control — Camunda 8 talking to Auth0, say — the observer moves to the network layer: run [mitmproxy](https://mitmproxy.org/) as an explicit proxy and let this addon translate what it intercepts into the same `TrafficEntry` JSON the client's Forwarder produces. The Part 8 Observer UI then displays the third-party traffic with the identical labels.

```bash
# Terminal 1 — the Observer as usual
go run ./cmd/observer

# Terminal 2 — mitmproxy with the bridge addon
mitmdump -s mitm_observer_bridge.py -p 8888 --set block_global=false

# Terminal 3+ — point the thing under test at the proxy
#   browser:        http_proxy/https_proxy = http://localhost:8888
#                   (trust ~/.mitmproxy/mitmproxy-ca-cert.pem for HTTPS)
#   JVM component:  -Dhttp.proxyHost=localhost -Dhttp.proxyPort=8888 etc.
```

Every intercepted exchange is classified — requests carrying `Sec-Fetch-*` metadata are frontchannel (browser-mediated) hops, everything else is backchannel (server-to-server) — labelled (`OIDC Discovery`, `Authorization Redirect`, `Token Exchange (PKCE)`, `JWKS Public Keys`, `UserInfo Lookup`, `Token Revocation`), and POSTed to the Observer's ingest endpoint.

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `OBSERVER_INGEST_URL` | `http://127.0.0.1:4000/internal/entries` | Where entries are POSTed |
| `BRIDGE_HOST_FILTER` | *(empty = capture everything)* | Only capture hosts matching this substring, e.g. `.auth0.com` or `localhost:5555` |
| `BRIDGE_BODY_LIMIT` | `262144` (256 KiB) | Max captured request/response body bytes |

Dependency-free self-test (classification, JSON shape, ingest delivery): `python3 mitm_observer_bridge.py --selftest`

For the full Camunda 8 → Auth0 walkthrough (Auth0 tenant prep, the Helm values that route component traffic through the proxy, the JVM truststore recipe, and what each hop should look like in the Observer), see **[docs/observing-camunda.md](docs/observing-camunda.md)**.
- **Local development only**: the observer intentionally displays raw headers, cookies, secrets, and tokens in the page for educational debugging (exports are redacted by default). Do not expose `/traffic`, `/traffic/stream`, `/internal/entries`, or `/session/tokens` in production. The client, API, and observer bind to `127.0.0.1` by default.

### 5. MITM Token-Tampering Demo (`modify_token.py`)

`modify_token.py` is a `mitmproxy` addon that replaces `access_token` in token endpoint (`*/token`) responses with `"tampered-token"`, illustrating why cryptographic JWT verification at the Resource Server catches modified tokens.

### 6. Real-provider smoke test (Keycloak)

The fake IdP keeps the demo dependency-free, and a real Keycloak smoke test keeps provider integration honest:

```bash
docker compose -f docker-compose.keycloak.yml up -d
make keycloak-smoke
docker compose -f docker-compose.keycloak.yml down -v
```

`make keycloak-smoke` verifies real discovery/JWKS, a Keycloak-issued token's `aud`/`scope`/`iss`, the protected API's `200`/`401` decisions, and the client's PKCE/state/nonce authorize redirect. See **[docs/keycloak-smoke.md](docs/keycloak-smoke.md)** for the demo realm values and how to run it interactively.

## Tests

CI runs the same checks you can run locally:

```bash
make check           # gofmt check, go vet, go test -race, mitm bridge selftest
make e2e             # full-stack smoke test against the fake IdP
make keycloak-smoke  # real-provider smoke test (start docker-compose.keycloak.yml first)
```

- **Unit/race tests**: 100% config coverage, ~90% client/traffic coverage, ~80% observer coverage.
- **End-to-end smoke** (`tools/e2e_smoke.py`): starts the built fake IdP, observer, API, and client on free loopback ports; drives a real authorization-code + PKCE login; calls `/api/private` and `/api/private-scoped`; checks the observer received all four flow directions with `what_to_notice` explanations; exercises the break-state and break-nonce 400 pages.
- **CI** (`.github/workflows/ci.yml`): `check`, `e2e`, and `keycloak-smoke` jobs on every push to `main` and every pull request.
- **Portable binaries**: both client and observer embed their templates/assets, so `bin/client` and `bin/observer` run from any directory; only `.env` / environment variables are needed.
