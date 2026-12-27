package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
)

func testJWKSJSON(t *testing.T, kids ...string) string {
	t.Helper()
	keys := make([]JWK, 0, len(kids))
	for _, kid := range kids {
		keys = append(keys, JWK{KID: kid, KTY: "RSA", Alg: "RS256"})
	}
	raw, err := json.Marshal(JWKS{Keys: keys})
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	return string(raw)
}

func TestFindCapturedJWKS(t *testing.T) {
	rec := traffic.NewTrafficRecorder(50)
	upsert := func(id int64, e traffic.TrafficEntry) {
		e.ID = id
		rec.Upsert(e)
	}

	upsert(1, traffic.TrafficEntry{Completed: false, StatusCode: 200, Path: "/jwks", URL: "https://idp.example.com/jwks", ResponseBody: testJWKSJSON(t, "incomplete")})
	upsert(2, traffic.TrafficEntry{Completed: true, StatusCode: 404, Path: "/jwks", URL: "https://idp.example.com/jwks", ResponseBody: testJWKSJSON(t, "not-found")})
	upsert(3, traffic.TrafficEntry{Completed: true, StatusCode: 200, Path: "/jwks", URL: "https://idp.example.com/jwks", ResponseBody: "{not-json"})
	upsert(4, traffic.TrafficEntry{Completed: true, StatusCode: 200, Path: "/jwks", URL: "https://idp.example.com/jwks", ResponseBody: `{"keys":[]}`})
	upsert(5, traffic.TrafficEntry{Completed: true, StatusCode: 200, Path: "/certs", URL: "https://idp.example.com/certs", ResponseBody: testJWKSJSON(t, "certs-key")})
	upsert(6, traffic.TrafficEntry{Completed: true, StatusCode: 200, Path: "/jwks.json", URL: "https://idp.example.com/jwks.json", ResponseBody: testJWKSJSON(t, "jwks-json-key")})
	upsert(8, traffic.TrafficEntry{Completed: true, StatusCode: 200, Path: "/tenant/foo", URL: "https://idp.example.com/tenant/jwks?x=1", ResponseBody: testJWKSJSON(t, "url-jwks-key")})
	upsert(7, traffic.TrafficEntry{Completed: true, StatusCode: 200, Path: "/custom", URL: "https://idp.example.com/custom-keys", ResponseBody: testJWKSJSON(t, "target-uri-key")})

	t.Run("latest valid entry by path or URL", func(t *testing.T) {
		doc, id := FindCapturedJWKS(rec)
		if doc == nil || len(doc.Keys) != 1 || doc.Keys[0].KID != "url-jwks-key" || id != 8 {
			t.Fatalf("expected entry 8 url-jwks-key, got id=%d doc=%+v", id, doc)
		}
	})

	t.Run("explicit jwks_uri matches non-standard path", func(t *testing.T) {
		doc, id := FindCapturedJWKS(rec, "https://idp.example.com/custom-keys")
		if doc == nil || doc.Keys[0].KID != "target-uri-key" || id != 7 {
			t.Fatalf("expected entry 7 target-uri-key, got id=%d doc=%+v", id, doc)
		}
	})

	t.Run("non-matching jwks_uri falls back to path heuristics", func(t *testing.T) {
		doc, id := FindCapturedJWKS(rec, "https://other.example.com/jwks")
		if doc == nil || doc.Keys[0].KID != "url-jwks-key" || id != 8 {
			t.Fatalf("expected fallback to entry 8, got id=%d doc=%+v", id, doc)
		}
	})

	t.Run("nil recorder and empty recorder", func(t *testing.T) {
		if doc, id := FindCapturedJWKS(nil); doc != nil || id != 0 {
			t.Errorf("expected nil result for nil recorder, got id=%d doc=%+v", id, doc)
		}
		if doc, id := FindCapturedJWKS(traffic.NewTrafficRecorder(5)); doc != nil || id != 0 {
			t.Errorf("expected nil result for empty recorder, got id=%d doc=%+v", id, doc)
		}
	})
}

func b64urlString(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func TestVerifyJWTSignatureErrorCases(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	jwks := &JWKS{Keys: []JWK{
		rsaPublicToJWK(&rsaKey.PublicKey, "rsa-key-1"),
		ecPublicToJWK(&ecKey.PublicKey, "ec-key-1"),
	}}
	rsaJWKS := &JWKS{Keys: []JWK{rsaPublicToJWK(&rsaKey.PublicKey, "rsa-key-1")}}

	t.Run("empty token", func(t *testing.T) {
		res := VerifyJWTSignature("   ", jwks, 5)
		if res.Valid || res.Reason != "No token provided." || res.JWKSEntryID != 5 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("wrong segment count is opaque", func(t *testing.T) {
		res := VerifyJWTSignature("not-a-jwt", jwks, 1)
		if res.Valid || !res.Opaque || !strings.Contains(res.Reason, "3-segment JWT") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("header not base64url", func(t *testing.T) {
		res := VerifyJWTSignature("!!!.payload.signature", jwks, 1)
		if res.Valid || !res.Opaque || res.Reason != "JWT header is not valid base64url." {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("header not JSON", func(t *testing.T) {
		res := VerifyJWTSignature(b64urlString("not-json")+".payload.signature", jwks, 1)
		if res.Valid || !res.Opaque || !strings.Contains(res.Reason, "header is not valid JSON") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("payload not base64url", func(t *testing.T) {
		res := VerifyJWTSignature(b64urlString(`{"alg":"RS256","kid":"rsa-key-1"}`)+".!!!.c2ln", jwks, 1)
		if res.Valid || res.Reason != "JWT payload is not valid base64url." {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("payload not JSON", func(t *testing.T) {
		res := VerifyJWTSignature(b64urlString(`{"alg":"RS256","kid":"rsa-key-1"}`)+"."+b64urlString("not-json")+".c2ln", jwks, 1)
		if res.Valid || res.Reason != "JWT payload is not valid JSON." {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("signature not base64url", func(t *testing.T) {
		header := b64urlString(`{"alg":"RS256","kid":"rsa-key-1"}`)
		payload := b64urlString(`{"sub":"1"}`)
		res := VerifyJWTSignature(header+"."+payload+".!!!", jwks, 1)
		if res.Valid || res.Reason != "JWT signature is not valid base64url." {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("alg none rejected", func(t *testing.T) {
		res := VerifyJWTSignature(b64urlString(`{"alg":"none"}`)+"."+b64urlString(`{"sub":"evil"}`)+".", jwks, 1)
		if res.Valid || !strings.Contains(res.Reason, "alg=none") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("no JWKS keys", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "rsa-key-1", map[string]any{"sub": "1"})
		for _, empty := range []*JWKS{nil, {}} {
			res := VerifyJWTSignature(tok, empty, 1)
			if res.Valid || res.Reason != "No JWKS keys available to verify signature." {
				t.Fatalf("unexpected result for empty JWKS: %+v", res)
			}
		}
	})

	t.Run("unsupported algorithm reports matched key with zero bits", func(t *testing.T) {
		tok := b64urlString(`{"alg":"HS256","kid":"rsa-key-1"}`) + "." + b64urlString(`{"sub":"1"}`) + "." + b64urlString("sig")
		res := VerifyJWTSignature(tok, jwks, 1)
		if res.Valid || !strings.Contains(res.Reason, "Unsupported JWT algorithm") {
			t.Fatalf("unexpected result: %+v", res)
		}
		if res.MatchedKey == nil || res.MatchedKey.KeyBits != 0 || res.MatchedKey.KID != "rsa-key-1" {
			t.Errorf("unexpected matched key info: %+v", res.MatchedKey)
		}
	})

	t.Run("RSA algorithm against EC key is rejected", func(t *testing.T) {
		header := b64urlString(`{"alg":"RS256","kid":"ec-key-1"}`)
		payload := b64urlString(`{"sub":"1"}`)
		res := VerifyJWTSignature(header+"."+payload+"."+b64urlString("sig"), jwks, 1)
		if res.Valid || !strings.Contains(res.Reason, "not a valid RSA public key") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("EC algorithm against RSA key is rejected", func(t *testing.T) {
		header := b64urlString(`{"alg":"ES256","kid":"rsa-key-1"}`)
		payload := b64urlString(`{"sub":"1"}`)
		res := VerifyJWTSignature(header+"."+payload+"."+b64urlString("sig"), jwks, 1)
		if res.Valid || !strings.Contains(res.Reason, "not a valid EC public key") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("EC signature with wrong length is rejected", func(t *testing.T) {
		header := b64urlString(`{"alg":"ES256","kid":"ec-key-1"}`)
		payload := b64urlString(`{"sub":"1"}`)
		res := VerifyJWTSignature(header+"."+payload+"."+base64.RawURLEncoding.EncodeToString(make([]byte, 10)), jwks, 1)
		if res.Valid || !strings.Contains(res.Reason, "signature length") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("invalid RSA JWK values are reported", func(t *testing.T) {
		bad := &JWKS{Keys: []JWK{{KID: "bad-rsa", KTY: "RSA", N: "!!!", E: "AQAB"}}}
		tok := signTestRS256JWT(t, rsaKey, "bad-rsa", map[string]any{"sub": "1"})
		res := VerifyJWTSignature(tok, bad, 1)
		if res.Valid || !strings.Contains(res.Reason, "not a valid RSA public key") {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("token without kid uses the only JWKS key", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "", map[string]any{"sub": "1", "exp": 4102444800})
		res := VerifyJWTSignature(tok, rsaJWKS, 3)
		if !res.Valid || res.MatchedKey == nil || res.MatchedKey.KID != "rsa-key-1" {
			t.Fatalf("expected valid verification with single key fallback: %+v", res)
		}
		if len(res.AvailableKIDs) != 1 || res.AvailableKIDs[0] != "rsa-key-1" {
			t.Errorf("unexpected available kids: %v", res.AvailableKIDs)
		}
	})

	t.Run("available kids lists all JWKS keys when kid misses", func(t *testing.T) {
		tok := signTestRS256JWT(t, rsaKey, "missing-kid", map[string]any{"sub": "1"})
		res := VerifyJWTSignature(tok, jwks, 1)
		if res.Valid || !strings.Contains(res.Reason, "missing-kid") {
			t.Fatalf("unexpected result: %+v", res)
		}
		if len(res.AvailableKIDs) != 2 || res.AvailableKIDs[0] != "rsa-key-1" || res.AvailableKIDs[1] != "ec-key-1" {
			t.Errorf("unexpected available kids: %v", res.AvailableKIDs)
		}
	})
}

func TestRSAHashForAlg(t *testing.T) {
	tests := map[string]crypto.Hash{
		"RS256": crypto.SHA256,
		"RS384": crypto.SHA384,
		"RS512": crypto.SHA512,
		"other": crypto.SHA256,
		"":      crypto.SHA256,
	}
	for alg, want := range tests {
		if got := rsaHashForAlg(alg); got != want {
			t.Errorf("rsaHashForAlg(%q) = %v, want %v", alg, got, want)
		}
	}
}

func TestBuildMatchedJWKInfo(t *testing.T) {
	longModulus := strings.Repeat("a", 30)
	info := buildMatchedJWKInfo(&JWK{
		KID: "kid-1", KTY: "RSA", Alg: "RS256", Use: "sig", N: longModulus, Crv: "P-256",
	}, 2048)
	if info.KID != "kid-1" || info.KeyBits != 2048 || info.Crv != "P-256" || info.RawJWK.N != longModulus {
		t.Errorf("unexpected info: %+v", info)
	}
	if info.ModulusPreview != "aaaaaaaaaaaaaaaa…aaaaaaaa" {
		t.Errorf("unexpected modulus preview %q", info.ModulusPreview)
	}

	short := buildMatchedJWKInfo(&JWK{KID: "kid-2", N: "short"}, 0)
	if short.ModulusPreview != "short" {
		t.Errorf("expected short modulus unchanged, got %q", short.ModulusPreview)
	}
	empty := buildMatchedJWKInfo(&JWK{KID: "kid-3"}, 0)
	if empty.ModulusPreview != "" {
		t.Errorf("expected empty modulus preview, got %q", empty.ModulusPreview)
	}
}
