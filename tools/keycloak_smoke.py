#!/usr/bin/env python3
"""Real-provider smoke test against Keycloak (docker-compose.keycloak.yml).

Assumes Keycloak is running at KEYCLOAK_URL (default http://localhost:8081)
with the `demo` realm imported from tools/keycloak/realm-export.json.

It uses Keycloak's Admin REST API to make the `read:messages` client scope and
audience mapper deterministic, requests a token for the demo user, then starts
the real API + client binaries against Keycloak to verify:
  - discovery + JWKS
  - aud / scope / issuer claims on a real Keycloak access token
  - GET /api/private and /api/private-scoped return 200 with that token
  - missing token returns 401
  - client /login redirects to Keycloak's authorization endpoint with PKCE,
    state and nonce

Only the Python standard library is used. Run with `make keycloak-smoke`.
"""
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEYCLOAK_URL = os.environ.get("KEYCLOAK_URL", "http://localhost:8081").rstrip("/")
REALM = "demo"
ISSUER = f"{KEYCLOAK_URL}/realms/{REALM}"
CLIENT_ID = "oidc-anatomy"
CLIENT_SECRET = "oidc-anatomy-secret"
AUDIENCE = "https://api.example.com"
REQUIRED_SCOPE = "read:messages"
DEMO_USER = "demo"
DEMO_PASSWORD = "demo-password"
ADMIN_USER = os.environ.get("KEYCLOAK_ADMIN", "admin")
ADMIN_PASSWORD = os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "admin")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(url, timeout=180, ok_statuses=(200,)):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status in ok_statuses:
                    return
                last = f"HTTP {resp.status}"
        except urllib.error.HTTPError as err:
            if err.code in ok_statuses:
                return
            last = f"HTTP {err.code}"
        except Exception as err:
            last = repr(err)
        time.sleep(0.5)
    raise RuntimeError(f"timed out waiting for {url} ({last})")


def get_json(url, timeout=15):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.load(resp)


def admin_request(method, path, payload=None, token=None, form=False):
    headers = {}
    data = None
    if token:
        headers["Authorization"] = "Bearer " + token
    if payload is not None:
        if form:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            data = urllib.parse.urlencode(payload).encode()
        else:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode()
    req = urllib.request.Request(KEYCLOAK_URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        raise RuntimeError(f"{method} {path} -> HTTP {err.code}: {raw}") from err


def admin_token():
    _, payload = admin_request(
        "POST",
        "/realms/master/protocol/openid-connect/token",
        {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": ADMIN_USER,
            "password": ADMIN_PASSWORD,
        },
        form=True,
    )
    return payload["access_token"]


def ensure_client_scope(token, client_id, scope_name, description):
    _, scopes = admin_request("GET", f"/admin/realms/{REALM}/client-scopes", token=token)
    scope = next((s for s in scopes if s.get("name") == scope_name), None)
    if scope is None:
        admin_request(
            "POST",
            f"/admin/realms/{REALM}/client-scopes",
            {
                "name": scope_name,
                "description": description,
                "protocol": "openid-connect",
                "attributes": {
                    "include.in.token.scope": "true",
                    "display.on.consent.screen": "false",
                },
            },
            token=token,
        )
        _, scopes = admin_request("GET", f"/admin/realms/{REALM}/client-scopes", token=token)
        scope = next((s for s in scopes if s.get("name") == scope_name), None)
    if scope is None:
        raise RuntimeError(f"could not find or create client scope {scope_name!r}")
    _, defaults = admin_request(
        "GET", f"/admin/realms/{REALM}/clients/{client_id}/default-client-scopes", token=token
    )
    if not any(d.get("id") == scope["id"] for d in defaults):
        admin_request(
            "PUT",
            f"/admin/realms/{REALM}/clients/{client_id}/default-client-scopes/{scope['id']}",
            token=token,
        )
    return scope


def ensure_audience_mapper(token, client_id):
    _, mappers = admin_request(
        "GET", f"/admin/realms/{REALM}/clients/{client_id}/protocol-mappers/models", token=token
    )
    if any(m.get("name") == "api-audience" for m in mappers):
        return
    admin_request(
        "POST",
        f"/admin/realms/{REALM}/clients/{client_id}/protocol-mappers/models",
        {
            "name": "api-audience",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "consentRequired": False,
            "config": {
                "included.custom.audience": AUDIENCE,
                "access.token.claim": "true",
                "id.token.claim": "false",
                "introspection.token.claim": "true",
            },
        },
        token=token,
    )


def ensure_demo_user(token):
    _, users = admin_request(
        "GET",
        f"/admin/realms/{REALM}/users?username={urllib.parse.quote(DEMO_USER)}&exact=true",
        token=token,
    )
    user = next((u for u in users if u.get("username") == DEMO_USER), None)
    if user is None:
        admin_request(
            "POST",
            f"/admin/realms/{REALM}/users",
            {
                "username": DEMO_USER,
                "enabled": True,
                "emailVerified": True,
                "firstName": "Demo",
                "lastName": "User",
                "email": "demo@example.com",
            },
            token=token,
        )
        _, users = admin_request(
            "GET",
            f"/admin/realms/{REALM}/users?username={urllib.parse.quote(DEMO_USER)}&exact=true",
            token=token,
        )
        user = next((u for u in users if u.get("username") == DEMO_USER), None)
    if user is None:
        raise RuntimeError(f"could not find or create demo user {DEMO_USER!r}")
    admin_request(
        "PUT",
        f"/admin/realms/{REALM}/users/{user['id']}/reset-password",
        {"type": "password", "value": DEMO_PASSWORD, "temporary": False},
        token=token,
    )


def decode_jwt_payload(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise AssertionError("access token is not a JWT")
    padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(padded).decode())


def password_token():
    data = urllib.parse.urlencode({
        "grant_type": "password",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "username": DEMO_USER,
        "password": DEMO_PASSWORD,
        "scope": f"openid profile email {REQUIRED_SCOPE}",
    }).encode()
    req = urllib.request.Request(
        f"{ISSUER}/protocol/openid-connect/token",
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as err:
        raise RuntimeError(f"password grant failed: HTTP {err.code}: {err.read().decode()}") from err


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def api_get(api_url, path, token=None):
    req = urllib.request.Request(api_url + path)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace")
        try:
            return err.code, json.loads(raw)
        except json.JSONDecodeError:
            return err.code, raw


def main():
    for binary in ("bin/client", "bin/api"):
        if not (ROOT / binary).exists():
            sys.exit(f"missing {binary}; run `make build` or `make keycloak-smoke` first")

    # Wait for Keycloak + imported realm.
    wait_http(f"{ISSUER}/.well-known/openid-configuration", timeout=240)

    # 1. Discovery + JWKS are reachable and self-consistent.
    discovery = get_json(f"{ISSUER}/.well-known/openid-configuration")
    if discovery.get("issuer") != ISSUER:
        raise AssertionError(f"unexpected issuer {discovery.get('issuer')!r}, want {ISSUER!r}")
    jwks = get_json(discovery["jwks_uri"])
    if not jwks.get("keys"):
        raise AssertionError("Keycloak JWKS has no keys")
    print("keycloak smoke: discovery + JWKS OK")

    # 2. Make the demo client deterministic via Admin REST API.
    token = admin_token()
    _, clients = admin_request(
        "GET", f"/admin/realms/{REALM}/clients?clientId={urllib.parse.quote(CLIENT_ID)}", token=token
    )
    client = next((c for c in clients if c.get("clientId") == CLIENT_ID), None)
    if client is None:
        raise AssertionError(f"client {CLIENT_ID!r} was not imported into realm {REALM!r}")
    for scope_name, description in (
        ("read:messages", "Protected Resource API scope (read:messages)"),
        ("profile", "Built-in profile claims"),
        ("email", "Built-in email claims"),
    ):
        try:
            ensure_client_scope(token, client["id"], scope_name, description)
        except RuntimeError as err:
            # Built-in scopes are expected to exist; a missing one should be
            # reported rather than silently producing a misleading token.
            raise AssertionError(f"ensuring scope {scope_name!r} failed: {err}") from err
    ensure_audience_mapper(token, client["id"])
    ensure_demo_user(token)

    # 3. Real Keycloak token has the expected aud / scope / issuer claims.
    tokens = password_token()
    payload = decode_jwt_payload(tokens["access_token"])
    aud = payload.get("aud")
    aud_values = aud if isinstance(aud, list) else [aud]
    if AUDIENCE not in aud_values:
        raise AssertionError(f"access token aud missing {AUDIENCE!r}: {aud!r}")
    scope = payload.get("scope", "")
    if REQUIRED_SCOPE not in scope.split():
        raise AssertionError(f"access token scope missing {REQUIRED_SCOPE!r}: {scope!r}")
    if payload.get("iss") != ISSUER:
        raise AssertionError(f"access token iss {payload.get('iss')!r} != {ISSUER!r}")
    print("keycloak smoke: password token aud/scope/iss OK")

    api_port = free_port()
    client_port = free_port()
    log_dir = Path(tempfile.mkdtemp(prefix="oidc-anatomy-keycloak-smoke-"))
    procs = []

    def start(label, argv, env):
        log_path = log_dir / f"{label}.log"
        log_file = open(log_path, "w")
        proc = subprocess.Popen(
            argv,
            cwd=str(ROOT),
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
        procs.append((label, proc, log_file, log_path))
        return proc, log_path

    base_env = os.environ.copy()
    base_env.update({
        "HOST": "127.0.0.1",
        "COOKIE_SECURE": "false",
        "OIDC_ISSUER_URL": ISSUER,
        "OIDC_CLIENT_ID": CLIENT_ID,
        "OIDC_CLIENT_SECRET": CLIENT_SECRET,
        "OIDC_AUDIENCE": AUDIENCE,
        "OIDC_AUDIENCE_PARAM": "none",
        "OIDC_SCOPES": f"openid profile email {REQUIRED_SCOPE}",
        "API_REQUIRED_SCOPE": REQUIRED_SCOPE,
        "SESSION_SECRET": "keycloak-smoke-secret-not-for-production",
        "OBSERVER_URL": "",
    })

    try:
        api_env = dict(base_env, API_PORT=str(api_port), API_BASE_URL=f"http://localhost:{api_port}")
        api, api_log = start("api", [str(ROOT / "bin/api")], api_env)
        api_url = f"http://127.0.0.1:{api_port}"
        wait_http(api_url + "/health", timeout=30)

        status, body = api_get(api_url, "/api/private", tokens["access_token"])
        if status != 200:
            raise AssertionError(f"/api/private expected 200, got {status}: {body}")
        status, body = api_get(api_url, "/api/private-scoped", tokens["access_token"])
        if status != 200:
            raise AssertionError(f"/api/private-scoped expected 200, got {status}: {body}")
        status, _ = api_get(api_url, "/api/private")
        if status != 401:
            raise AssertionError(f"/api/private without token expected 401, got {status}")
        status, _ = api_get(api_url, "/api/private", tokens["access_token"][:-2] + "xx")
        if status != 401:
            raise AssertionError(f"/api/private with tampered token expected 401, got {status}")
        print("keycloak smoke: API validates Keycloak JWT (200/200/401/401) OK")

        client_env = dict(
            base_env,
            CLIENT_PORT=str(client_port),
            OIDC_CALLBACK_URL=f"http://localhost:{client_port}/callback",
            API_BASE_URL=f"http://localhost:{api_port}",
        )
        client, client_log = start("client", [str(ROOT / "bin/client")], client_env)
        client_base = f"http://localhost:{client_port}"
        wait_http(client_base + "/", timeout=30)

        opener = urllib.request.build_opener(NoRedirect())
        try:
            opener.open(client_base + "/login?pkce=1", timeout=20)
            raise AssertionError("/login unexpectedly did not redirect")
        except urllib.error.HTTPError as err:
            if err.code not in (301, 302, 303, 307, 308):
                raise AssertionError(f"/login expected redirect, got {err.code}") from err
            location = err.headers.get("Location", "")
        parsed = urllib.parse.urlparse(location)
        if not parsed.geturl().startswith(discovery["authorization_endpoint"]):
            raise AssertionError(f"/login redirected to {location!r}, not Keycloak authorization endpoint")
        query = urllib.parse.parse_qs(parsed.query)
        for key in ("client_id", "state", "nonce", "code_challenge", "code_challenge_method", "response_type", "scope"):
            if not query.get(key):
                raise AssertionError(f"authorize redirect missing {key!r}: {location}")
        if query.get("code_challenge_method") != ["S256"]:
            raise AssertionError(f"expected PKCE S256, got {query.get('code_challenge_method')}")
        if query.get("client_id") != [CLIENT_ID]:
            raise AssertionError(f"unexpected client_id {query.get('client_id')}")
        if REQUIRED_SCOPE not in " ".join(query.get("scope", [])).split():
            raise AssertionError(f"authorize scope missing {REQUIRED_SCOPE!r}: {query.get('scope')}")
        print("keycloak smoke: client discovery + PKCE/state/nonce authorize redirect OK")
    except Exception:
        for label, _, _, path in procs:
            try:
                sys.stderr.write(f"--- {label} log ({path}) ---\n{path.read_text(errors='replace')[-4000:]}\n")
            except OSError:
                pass
        raise
    finally:
        for _, proc, log_file, _ in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
        for _, proc, log_file, _ in reversed(procs):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            log_file.close()

    print("keycloak smoke OK: real Keycloak discovery/JWKS/token/API/client redirect verified")


if __name__ == "__main__":
    main()
