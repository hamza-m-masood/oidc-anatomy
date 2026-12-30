#!/usr/bin/env python3
"""End-to-end smoke test for the OIDC Anatomy workbench.

Starts the real built binaries (fake IdP + observer + protected API + web
client) on free loopback ports, drives a complete authorization-code + PKCE
login over HTTP, calls the protected API, checks the observer received every
hop with its "what to notice" explanations, and exercises the break-state and
break-nonce error pages (expected-vs-actual table).

It uses only the Python standard library. Run with `make e2e` (which builds
the binaries first) or directly after `make build`.
"""
import http.cookiejar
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
CLIENT_ID = "e2e-client"
CLIENT_SECRET = "e2e-secret"
AUDIENCE = "https://api.example.com"
SCOPES = "openid profile email read:messages"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(url, timeout=30, ok_statuses=(200,)):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status in ok_statuses:
                    return
                last = f"HTTP {resp.status}"
        except urllib.error.HTTPError as err:
            if err.code in ok_statuses:
                return
            last = f"HTTP {err.code}"
        except Exception as err:  # connection refused while starting up
            last = repr(err)
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {url} ({last})")


def opener_for_new_session():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def process_log(proc, log_path: Path, label: str) -> str:
    try:
        text = log_path.read_text(errors="replace")
    except OSError:
        text = ""
    return f"--- {label} log ({log_path}) ---\n{text[-4000:]}\n"


def main():
    for binary in ("bin/client", "bin/observer", "bin/api"):
        if not (ROOT / binary).exists():
            sys.exit(f"missing {binary}; run `make build` or `make e2e` first")

    idp_port = free_port()
    client_port = free_port()
    api_port = free_port()
    observer_port = free_port()

    base_env = os.environ.copy()
    base_env.update({
        "HOST": "127.0.0.1",
        "COOKIE_SECURE": "false",
        "CLIENT_PORT": str(client_port),
        "API_PORT": str(api_port),
        "OBSERVER_ADDR": f"127.0.0.1:{observer_port}",
        "CLIENT_BASE_URL": f"http://localhost:{client_port}",
        "API_BASE_URL": f"http://localhost:{api_port}",
        "OIDC_ISSUER_URL": f"http://localhost:{idp_port}/",
        "OIDC_CLIENT_ID": CLIENT_ID,
        "OIDC_CLIENT_SECRET": CLIENT_SECRET,
        "OIDC_CALLBACK_URL": f"http://localhost:{client_port}/callback",
        "OIDC_AUDIENCE": AUDIENCE,
        "OIDC_SCOPES": SCOPES,
        "API_REQUIRED_SCOPE": "read:messages",
        "SESSION_SECRET": "e2e-session-secret-not-for-production",
        "OBSERVER_URL": f"http://localhost:{observer_port}",
        "FAKE_IDP_PORT": str(idp_port),
        "FAKE_IDP_CLIENT_ID": CLIENT_ID,
        "FAKE_IDP_CLIENT_SECRET": CLIENT_SECRET,
        "FAKE_IDP_REDIRECT_URI": f"http://localhost:{client_port}/callback",
        "FAKE_IDP_API_AUDIENCE": AUDIENCE,
    })

    log_dir = Path(tempfile.mkdtemp(prefix="oidc-anatomy-e2e-"))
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
        return label, proc, log_path

    def dump_logs():
        for label, _, _, path in procs:
            sys.stderr.write(process_log(None, path, label))

    try:
        idp_label, idp, idp_log = start("idp", [sys.executable, "tools/fake_idp.py"], base_env)
        wait_http(f"http://localhost:{idp_port}/.well-known/openid-configuration", timeout=45)

        obs_label, obs, obs_log = start("observer", [str(ROOT / "bin/observer")], base_env)
        wait_http(f"http://localhost:{observer_port}/traffic")

        api_label, api, api_log = start("api", [str(ROOT / "bin/api")], base_env)
        wait_http(f"http://localhost:{api_port}/health")

        client_label, client, client_log = start("client", [str(ROOT / "bin/client")], base_env)
        wait_http(f"http://localhost:{client_port}/")

        # --- Happy path: authorization code + PKCE -------------------------
        browser = opener_for_new_session()
        login_url = f"http://localhost:{client_port}/login?pkce=1"
        with browser.open(login_url, timeout=20) as resp:
            final_url = resp.geturl()
            body = resp.read().decode("utf-8", "replace")
            if resp.status != 200:
                raise AssertionError(f"login ended with HTTP {resp.status} at {final_url}")
        if not final_url.endswith("/user"):
            raise AssertionError(f"login did not land on /user: {final_url}")
        if "Ada Lovelace" not in body and "ada@example.com" not in body:
            raise AssertionError("authenticated user page is missing the fake IdP profile")

        for target, expected_status in (("private", 200), ("private-scoped", 200)):
            req = urllib.request.Request(
                f"http://localhost:{client_port}/call-api?target={target}",
                data=b"",
                method="POST",
            )
            with browser.open(req, timeout=20) as resp:
                api_payload = json.load(resp)
            if api_payload.get("status_code") != expected_status:
                raise AssertionError(
                    f"/call-api target={target}: expected API status {expected_status}, got {api_payload}"
                )

        # --- Break-state flow: 400 with expected-vs-actual state ----------
        broken_state = opener_for_new_session()
        try:
            broken_state.open(f"http://localhost:{client_port}/login?pkce=1&break_state=1", timeout=20)
            raise AssertionError("break_state flow unexpectedly succeeded")
        except urllib.error.HTTPError as err:
            if err.code != 400:
                raise AssertionError(f"break_state: expected 400, got {err.code}") from err
            error_body = err.read().decode("utf-8", "replace")
        for needle in ("CSRF State Mismatch", "Expected state (session)", "Received state (/callback)", 'class="mismatch"'):
            if needle not in error_body:
                raise AssertionError(f"break_state page missing {needle!r}")

        # --- Break-nonce flow: 400 with expected-vs-actual nonce ----------
        broken_nonce = opener_for_new_session()
        try:
            broken_nonce.open(f"http://localhost:{client_port}/login?pkce=1&break_nonce=1", timeout=20)
            raise AssertionError("break_nonce flow unexpectedly succeeded")
        except urllib.error.HTTPError as err:
            if err.code != 400:
                raise AssertionError(f"break_nonce: expected 400, got {err.code}") from err
            nonce_body = err.read().decode("utf-8", "replace")
        for needle in ("Nonce Mismatch", "Expected nonce (session)", "Received nonce (ID token)", 'class="mismatch"'):
            if needle not in nonce_body:
                raise AssertionError(f"break_nonce page missing {needle!r}")

        # --- Observer: every hop arrived with explanations ----------------
        traffic_url = f"http://localhost:{observer_port}/traffic"
        deadline = time.time() + 10
        entries = []
        while time.time() < deadline:
            with urllib.request.urlopen(traffic_url, timeout=3) as resp:
                entries = json.load(resp).get("entries", [])
            summaries = {e.get("summary") for e in entries}
            if {"Token Exchange (PKCE)", "Authorization Redirect", "Authorization Callback"} <= summaries:
                break
            time.sleep(0.25)

        flows = {e.get("flow") for e in entries}
        expected_flows = {
            "Browser → Client",
            "Authorization Server → Browser → Client",
            "Client → OIDC Provider",
            "Client → Protected Resource",
            "Protected Resource → OIDC Provider",
        }
        missing_flows = expected_flows - flows
        if missing_flows:
            raise AssertionError(f"observer missing flows {missing_flows}; got {sorted(x for x in flows if x)}")

        token_entries = [e for e in entries if e.get("path") == "/token" and e.get("status_code") == 200]
        if not token_entries:
            raise AssertionError("observer has no successful /token exchange")
        token_notes = " ".join(token_entries[0].get("what_to_notice") or [])
        for needle in ("code_verifier", "access_token", "id_token"):
            if needle not in token_notes:
                raise AssertionError(f"/token explanation missing {needle!r}: {token_notes}")

        resource_discovery = [
            e for e in entries
            if e.get("flow") == "Protected Resource → OIDC Provider"
            and e.get("path", "").endswith("/.well-known/openid-configuration")
        ]
        if not resource_discovery:
            raise AssertionError("observer has no Protected Resource discovery exchange")
        if not resource_discovery[0].get("what_to_notice"):
            raise AssertionError("resource discovery exchange is missing what_to_notice")

        api_entries = [e for e in entries if e.get("path") == "/api/private-scoped"]
        if not any(e.get("status_code") == 200 for e in api_entries):
            raise AssertionError("observer has no successful /api/private-scoped call")
        scoped_notes = " ".join((api_entries[0].get("what_to_notice") or [])).lower()
        if "scope" not in scoped_notes or "200" not in scoped_notes:
            raise AssertionError(f"/api/private-scoped explanation is missing scope/200 context: {scoped_notes}")

        print(
            f"e2e smoke OK: {len(entries)} exchanges across {len(expected_flows)} flows; "
            "PKCE login, API calls, break-state/break-nonce errors and observer explanations verified"
        )
    except Exception:
        dump_logs()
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


if __name__ == "__main__":
    main()
