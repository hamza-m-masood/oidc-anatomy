# Real-provider smoke test: Keycloak

The fake IdP covers the happy path and break scenarios, but real providers do
discovery, JWKS, audience mappers and scope claims slightly differently. This
smoke test runs the real `bin/api` and `bin/client` binaries against a real
Keycloak instance so those paths are exercised in CI as well.

## Run it

```bash
docker compose -f docker-compose.keycloak.yml up -d
make keycloak-smoke
docker compose -f docker-compose.keycloak.yml down -v
```

`make keycloak-smoke` waits for Keycloak to import the `demo` realm, makes the
`read:messages` client scope and `api-audience` mapper deterministic through
the Admin REST API, requests a real access token for the demo user, and then
verifies:

- OIDC discovery document and JWKS are reachable and consistent
- the access token has `iss`, `aud=https://api.example.com`, and `scope`
  containing `read:messages`
- `GET /api/private` and `GET /api/private-scoped` return `200` with that token
- missing or tampered tokens return `401`
- the client's `/login?pkce=1` redirect points at Keycloak's authorization
  endpoint with `client_id`, `state`, `nonce`, `S256` PKCE challenge and scope

The same flow runs in the `keycloak-smoke` GitHub Actions job.

## Demo values

`docker-compose.keycloak.yml` imports `tools/keycloak/realm-export.json` on
first start:

| Setting | Value |
|---|---|
| Keycloak URL | `http://localhost:8081` |
| Admin console | `http://localhost:8081` — `admin` / `admin` |
| Realm | `demo` |
| Client ID | `oidc-anatomy` |
| Client secret | `oidc-anatomy-secret` |
| Demo user | `demo` / `demo-password` |
| API audience | `https://api.example.com` |
| API scope | `read:messages` |

These credentials are deliberately simple and local-only. Do not reuse them
for anything publicly reachable.

## Try it interactively

With Keycloak running:

```bash
cp .env.example .env
```

Set these values in `.env`:

```dotenv
OIDC_ISSUER_URL=http://localhost:8081/realms/demo
OIDC_CLIENT_ID=oidc-anatomy
OIDC_CLIENT_SECRET=oidc-anatomy-secret
OIDC_CALLBACK_URL=http://localhost:3000/callback
OIDC_AUDIENCE=https://api.example.com
OIDC_AUDIENCE_PARAM=none
OIDC_SCOPES=openid profile email read:messages
API_REQUIRED_SCOPE=read:messages
```

Then run:

```bash
make run
```

Open `http://localhost:3000`, sign in as `demo` / `demo-password`, and watch
the flow in the observer at `http://localhost:4000`. Keycloak's authorization
endpoint enforces PKCE (`S256`) for this client, so keep PKCE enabled on the
landing page.
