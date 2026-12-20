# OIDC Anatomy

An interactive Go workbench for dissecting **OpenID Connect (OIDC)** and **OAuth 2.0** flows end to end—separating an **OIDC Web Client** (`:3000`) with a live frontchannel/backchannel HTTP Traffic Inspector from a **Protected Resource API** (`:8080`) that validates JWT access tokens against Auth0's JWKS.

## Architecture

```
Browser ──► Web Client (:3000) ──► Auth0 Universal Login (/authorize, /oauth/token)
                 │
                 │  Authorization: Bearer <access_token>
                 ▼
            Resource Server API (:8080)
                 │  Fetches public signing keys from
                 │  https://<AUTH0_DOMAIN>/.well-known/jwks.json
                 ▼
            Validates RS256 signature, iss, aud, exp, and scope/permissions
```

Notice that the Resource Server (`cmd/api`) **only** needs `AUTH0_DOMAIN` and `AUTH0_AUDIENCE`. It never needs `AUTH0_CLIENT_SECRET` or `SESSION_SECRET`—it verifies access tokens cryptographically using Auth0's public JWKS keys.

## Prerequisites

1. Copy `.env.example` to `.env` and populate your Auth0 values.
2. In your Auth0 Dashboard (**Applications → APIs**), ensure you have an API resource with identifier `https://myapp-api` (or your `AUTH0_AUDIENCE`).
3. To test `200 OK` on `/api/private-scoped`, add the `read:messages` permission to your Auth0 API under **Permissions** (and enable RBAC / grant it if using RBAC). Without that scope/permission, `/api/private-scoped` demonstrates a `403 Forbidden (insufficient_scope)` response.
4. To test `offline_access` and `POST /oauth/refresh`:
   - In **Applications → APIs → your API → Settings → Access Settings**, enable **Allow Offline Access**.
   - In **Applications → Applications → your app → Settings → Advanced Settings → Grant Types**, ensure **Refresh Token** is checked (and optionally enable **Refresh Token Rotation** under **Settings** to observe rotation in the Session & Tokens inspector).

## Running the Demo

Start both servers in separate terminals:

```bash
# Terminal 1 — Protected Resource API (http://localhost:8080)
go run ./cmd/api

# Terminal 2 — OAuth Web Client (http://localhost:3000)
go run .
```

## Web Client Routes (`:3000`)

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Login Flow Options bar (`pkce`, `offline_access`, `omit_audience`, `drop_scope`, `break_state`) + Traffic Inspector |
| `/login` | `GET` | Starts Authorization Code flow (supports `?pkce=1&offline_access=1&omit_audience=1&drop_scope=1&break_state=1`) |
| `/callback` | `GET` | Verifies `state`, exchanges `code` (with PKCE `code_verifier` when enabled), renders error page on CSRF/OAuth failures |
| `/user` | `GET` | Authenticated **API & Attack Lab** and **Session & Tokens** workspace + Traffic Inspector |
| `/call-api` | `POST` | Server-side proxy to `:8080` (`?target=public\|private\|private-scoped\|private-no-token\|private-tampered`) |
| `/session/tokens` | `GET` | Returns current server-side token bundle, PKCE parameters, refresh history, and captured JWKS entry ID |
| `/oauth/refresh` | `POST` | Executes `grant_type=refresh_token` against Auth0 and records refresh-token rotation |
| `/oauth/replay-code` | `POST` | Replays the consumed authorization code against `/oauth/token` to demonstrate `invalid_grant` |
| `/jwt/verify` | `POST` | Cryptographically verifies a JWT signature (`RS256`–`RS512`, `ES256`–`ES512`) against `/.well-known/jwks.json` |
| `/logout` | `GET` | Clears session cookie and in-memory token vault, redirects to Auth0 `/v2/logout` |
| `/traffic`, `/traffic/stream` | `GET` / `DELETE` | JSON snapshot, SSE live stream, and clear endpoint for the HTTP Traffic Inspector |

## API Endpoints (`:8080`)

| Endpoint | Auth Required | Behavior |
|---|---|---|
| `GET /health` | None | Health check (`200 OK`) |
| `GET /api/public` | None | Public JSON message (`200 OK`) |
| `GET /api/private` | Valid JWT | Validates signature, `iss`, `aud`, `exp` and returns decoded claims (`200 OK` / `401 Unauthorized`) |
| `GET /api/private-scoped` | Valid JWT + `read:messages` | Also enforces `read:messages` in `scope` or `permissions` (`200 OK` / `401` / `403 Forbidden`) |

## Demo Scenarios

### 1. Interactive Browser Demo

1. Visit `http://localhost:3000`, pick your **Login Flow Options** (PKCE `S256` is enabled by default), and click **Sign in with Auth0**.
2. On `/user`, use the **API & Attack Lab** tab to test:
   - `GET /api/public` → `200 OK`
   - `GET /api/private` (session access token) → `200 OK` with verified JWT claims (`sub`, `iss`, `aud`, `iat`, `exp`, `scope`, `permissions`)
   - `GET /api/private-scoped` → `200 OK` (if `read:messages` granted) or `403 Forbidden` (`insufficient_scope`)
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

### 3. Interactive OAuth Learning Lab (`/` and `/user`)

- **Login Flow Options (`/`)**: Toggle **PKCE (`S256`)** (`code_verifier`/`code_challenge`), **`offline_access`** (refresh tokens), **Omit `audience`** (triggers an opaque access token), **Drop required API scope** (`403` on `/api/private-scoped`), and **Break `state`** (triggers CSRF protection `400` at `/callback` with an expected vs. received `state` comparison page).
- **Session & Tokens Inspector (`/user`)**: Side-by-side comparison of **ID Token**, **Access Token**, and **Refresh Token** with live expiry countdowns, active PKCE/flow parameters, decoded claims, and **Verify vs. JWKS** cryptographic signature checks (`RS256`/`RS384`/`RS512`/`ES256`/`ES384`/`ES512`) linked directly to the captured `/.well-known/jwks.json` entry.
- **Token Lifecycle & Attack Lab (`/user`)**: Trigger `POST /oauth/refresh` (with refresh-token rotation history) and `POST /oauth/replay-code` (replays the already-redeemed authorization code to observe `invalid_grant`).

### 4. Built-in OAuth HTTP Traffic Inspector (`/` and `/user`)

Both `/`, `/user`, and `/callback` error pages include a live **OAuth HTTP Traffic Inspector** panel so you can inspect the client's HTTP traffic directly in the browser without running `mitmproxy`.

- **Backchannel (Blue — Server ↔ Server)**: Captures outgoing HTTP requests from the Go web client to Auth0 (`/oauth/token`, `/.well-known/jwks.json`, `/userinfo`) and the Resource Server API (`/api/*`), along with their incoming responses.
- **Frontchannel (Ochre — Browser ↔ Client)**: Captures browser-mediated OAuth hops hitting the Go client (`/login`, `/callback`, `/logout`), including query parameters, cookies, and `Location` redirects.
- Includes live SSE updates (`GET /traffic/stream`), `All` / `Backchannel` / `Frontchannel` filters, parsed form/query/redirect tables, and collapsible decoded JWT inspection with one-click JWKS signature verification.
- **Local development only**: The inspector intentionally displays full unredacted headers, cookies, secrets, and tokens for educational debugging. Do not expose `/traffic`, `/traffic/stream`, or `/session/tokens` in production.

### 5. MITM Token-Tampering Demo (`modify_token.py`)

`modify_token.py` is a `mitmproxy` addon that replaces `access_token` in Auth0's `/oauth/token` response with `"tampered-token"`, illustrating why cryptographic JWT verification at the Resource Server catches modified tokens.

## Tests

```bash
go test ./...
```
