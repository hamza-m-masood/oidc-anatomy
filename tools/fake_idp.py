#!/usr/bin/env python3
"""Fake Auth0-shaped OIDC provider - lets `make demo` run the whole lab
without touching a real tenant. Zero dependencies, like the mitmproxy bridge.

Serves plain HTTP by default (http://localhost:5555/), which both the Go
client and the protected resource accept as an issuer. Set FAKE_IDP_CERT and
FAKE_IDP_KEY to serve HTTPS instead.

Endpoints:
  GET  /.well-known/openid-configuration   discovery
  GET  /authorize                          302 back with a code (auto-consent;
                                           remembers state, nonce and the PKCE
                                           challenge for each code)
  POST /token                              RS256 id_token + access token;
                                           verifies client auth (Basic or post),
                                           enforces PKCE and single-use codes
  GET  /jwks                               the RSA public key (kid per run)
  GET  /userinfo                           requires the Bearer access token

Environment:
  FAKE_IDP_PORT             5555
  FAKE_IDP_CLIENT_ID       demo-client
  FAKE_IDP_CLIENT_SECRET    demo-secret
  FAKE_IDP_REDIRECT_URI     http://localhost:3000/callback
  FAKE_IDP_API_AUDIENCE     https://api.example.com
"""
import base64
import hashlib
import json
import os
import random
import ssl
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("FAKE_IDP_PORT", "5555"))
ISSUER = f"http://localhost:{PORT}/"
CLIENT_ID = os.environ.get("FAKE_IDP_CLIENT_ID", "demo-client")
CLIENT_SECRET = os.environ.get("FAKE_IDP_CLIENT_SECRET", "demo-secret")
REDIRECT_URI = os.environ.get("FAKE_IDP_REDIRECT_URI", "http://localhost:3000/callback")
API_AUDIENCE = os.environ.get("FAKE_IDP_API_AUDIENCE", "https://api.example.com")

# ---------------------------------------------------------------------------
# Minimal RSA (RS256) in pure Python: a fresh 2048-bit key per run, signed
# with pow(m, d, n) and published as a JWK. Plenty for a throwaway IdP.
# ---------------------------------------------------------------------------

def _miller_rabin(n, rounds=24):
    if n % 2 == 0:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = random.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits):
    while True:
        p = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _miller_rabin(p):
            return p


def _egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x, y = _egcd(b, a % b)
    return g, y, x - (a // b) * y


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


# EMSA-PKCS1-v1_5 for SHA-256: DigestInfo DER prefix + hash.
_SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


class RSAKey:
    def __init__(self, bits=2048):
        e = 65537
        while True:
            p, q = _gen_prime(bits // 2), _gen_prime(bits // 2)
            if p == q:
                continue
            self.n = p * q
            lam = (p - 1) * (q - 1) // __import__("math").gcd(p - 1, q - 1)
            g, x, _ = _egcd(e, lam)
            if g == 1:
                self.e, self.d = e, x % lam
                return

    def sign_sha256(self, message: bytes) -> bytes:
        # byte_len must round UP: a "2048-bit" modulus can be 2047 bits long,
        # and a signature that happens to use the full modulus would not fit
        # in n.bit_length() // 8 bytes.
        byte_len = (self.n.bit_length() + 7) // 8
        digest = hashlib.sha256(message).digest()
        t = _SHA256_DIGESTINFO + digest
        em = b"\x00\x01" + b"\xff" * (byte_len - len(t) - 3) + b"\x00" + t
        m = int.from_bytes(em, "big")
        return pow(m, self.d, self.n).to_bytes(byte_len, "big")

    def jwk(self, kid):
        size = (self.n.bit_length() + 7) // 8
        return {
            "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": b64url(self.n.to_bytes(size, "big")),
            "e": b64url(self.e.to_bytes(3, "big")),
        }


KID = "fake-idp-key-1"
key = None  # generated in __main__ after the socket is listening


def sign_jwt(claims: dict) -> str:
    header = {"alg": "RS256", "kid": KID, "typ": "JWT"}
    segments = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(claims).encode())
    return segments + "." + b64url(key.sign_sha256(segments.encode()))


# code -> {nonce, challenge}; popped on use so codes are single-use.
issued_codes = {}
issued_tokens = {}  # access token -> sub


class Handler(BaseHTTPRequestHandler):
    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/.well-known/openid-configuration":
            self._json({
                "issuer": ISSUER,
                "authorization_endpoint": ISSUER + "authorize",
                "token_endpoint": ISSUER + "token",
                "jwks_uri": ISSUER + "jwks",
                "userinfo_endpoint": ISSUER + "userinfo",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            })
        elif parsed.path == "/authorize":
            redirect = q["redirect_uri"][0]
            code = "code-%d" % int(time.time() * 1000)
            issued_codes[code] = {
                "nonce": q.get("nonce", [""])[0],
                "challenge": q.get("code_challenge", [""])[0],
            }
            sep = "&" if "?" in redirect else "?"
            back = redirect + sep + "code=" + code
            if q.get("state"):
                back += "&state=" + urllib.parse.quote(q["state"][0])
            self._redirect(back)
        elif parsed.path == "/jwks":
            self._json({"keys": [key.jwk(KID)]})
        elif parsed.path == "/userinfo":
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer ") or auth[7:] not in issued_tokens:
                self._json({"error": "invalid_token"}, 401)
                return
            sub = issued_tokens[auth[7:]]
            self._json({
                "sub": sub,
                "name": "Ada Lovelace",
                "preferred_username": "ada",
                "email": "ada@example.com",
            })
        else:
            self._json({"error": "not_found"}, 404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/token":
            self._json({"error": "not_found"}, 404)
            return
        length = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())

        # Client auth: Basic or client_secret_post (both are legitimate).
        expected_basic = "Basic " + base64.b64encode(
            f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        form_ok = (form.get("client_id", [""])[0] == CLIENT_ID
                   and form.get("client_secret", [""])[0] == CLIENT_SECRET)
        if self.headers.get("Authorization", "") != expected_basic and not form_ok:
            self._json({"error": "invalid_client"}, 401)
            return

        if form.get("grant_type", [""])[0] != "authorization_code":
            self._json({"error": "unsupported_grant_type"}, 400)
            return
        code = form.get("code", [""])[0]
        record = issued_codes.pop(code, None)  # single use, like Auth0
        if record is None:
            self._json({"error": "invalid_grant", "error_description": "Unknown or replayed code"}, 403)
            return

        # PKCE: when the client sent a challenge, verify the verifier.
        verifier = form.get("code_verifier", [""])[0]
        if record["challenge"]:
            digest = hashlib.sha256(verifier.encode()).digest()
            if b64url(digest) != record["challenge"]:
                self._json({"error": "invalid_grant", "error_description": "Failed to verify code verifier"}, 403)
                return

        now = int(time.time())
        sub = "user|12345"
        id_claims = {
            "iss": ISSUER, "sub": sub, "aud": CLIENT_ID,
            "iat": now, "exp": now + 3600,
            "name": "Ada Lovelace", "preferred_username": "ada",
            "email": "ada@example.com",
        }
        if record["nonce"]:
            id_claims["nonce"] = record["nonce"]
        # A real RS256 JWT access token (like Auth0 for a custom API) so the
        # protected resource can validate it and fetch /jwks itself.
        access = sign_jwt({
            "iss": ISSUER, "sub": sub, "aud": API_AUDIENCE,
            "iat": now, "exp": now + 3600,
            "scope": "openid profile email read:messages",
        })
        issued_tokens[access] = sub
        self._json({
            "access_token": access,
            "id_token": sign_jwt(id_claims),
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid profile email",
        })

    def log_message(self, fmt, *args):
        sys.stderr.write("[fake-idp] " + (fmt % args) + "\n")


if __name__ == "__main__":
    # Bind first, generate the signing key second: pure-Python keygen takes a
    # few seconds, and while it runs the kernel's listen backlog holds any
    # early requests (the client's startup discovery) instead of refusing
    # them.
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    key = RSAKey()
    if os.environ.get("FAKE_IDP_CERT") and os.environ.get("FAKE_IDP_KEY"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.environ["FAKE_IDP_CERT"], os.environ["FAKE_IDP_KEY"])
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        ISSUER = f"https://localhost:{PORT}/"
    print(f"fake Auth0-shaped IdP on {ISSUER} (client {CLIENT_ID!r}, "
          f"audience {API_AUDIENCE!r})", flush=True)
    server.serve_forever()
