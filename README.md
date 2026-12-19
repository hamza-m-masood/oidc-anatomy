# Auth0 OAuth 2.0 Client + Protected Resource API Demo

An educational Go project demonstrating the separation between an **OAuth 2.0 Web Client** (`:3000`) and a **Protected Resource Server / API** (`:8080`) that validates Auth0 JWT access tokens.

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

## Running the Demo

Start both servers in separate terminals:

```bash
# Terminal 1 — Protected Resource API (http://localhost:8080)
go run ./cmd/api

# Terminal 2 — OAuth Web Client (http://localhost:3000)
go run .
```

## API Endpoints (`:8080`)

| Endpoint | Auth Required | Behavior |
|---|---|---|
| `GET /health` | None | Health check (`200 OK`) |
| `GET /api/public` | None | Public JSON message (`200 OK`) |
| `GET /api/private` | Valid JWT | Validates signature, `iss`, `aud`, `exp` and returns decoded claims (`200 OK` / `401 Unauthorized`) |
| `GET /api/private-scoped` | Valid JWT + `read:messages` | Also enforces `read:messages` in `scope` or `permissions` (`200 OK` / `401` / `403 Forbidden`) |

## Demo Scenarios

### 1. Interactive Browser Demo

1. Visit `http://localhost:3000` and click **Sign In**.
2. On `/user`, use the **Protected Resource API Demo** buttons to test:
   - `GET /api/public` → `200 OK`
   - `GET /api/private` (session access token) → `200 OK` with verified JWT claims (`sub`, `iss`, `aud`, `iat`, `exp`, `scope`, `permissions`)
   - `GET /api/private-scoped` → `200 OK` (if `read:messages` granted) or `403 Forbidden` (`insufficient_scope`)
   - `GET /api/private` (no token) → `401 Unauthorized` (`missing_token`)
   - `GET /api/private` (tampered token) → `401 Unauthorized` (`invalid_token`) — check the API server terminal to see the detailed validation failure log.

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

### 3. MITM Token-Tampering Demo (`modify_token.py`)

`modify_token.py` is a `mitmproxy` addon that replaces `access_token` in Auth0's `/oauth/token` response with `"tampered-token"`, illustrating why cryptographic JWT verification at the Resource Server catches modified tokens.

## Tests

```bash
go test ./...
```
