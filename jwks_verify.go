package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	// Imported for their side effects: crypto.Hash.New needs the SHA-256 and
	// SHA-512 implementations registered before RS*/ES* verification can use them.
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"myapp/internal/traffic"
)

// JWK represents a single JSON Web Key from /.well-known/jwks.json.
type JWK struct {
	KID string   `json:"kid"`
	KTY string   `json:"kty"`
	Alg string   `json:"alg,omitempty"`
	Use string   `json:"use,omitempty"`
	N   string   `json:"n,omitempty"`
	E   string   `json:"e,omitempty"`
	Crv string   `json:"crv,omitempty"`
	X   string   `json:"x,omitempty"`
	Y   string   `json:"y,omitempty"`
	X5C []string `json:"x5c,omitempty"`
}

// JWKS represents a JSON Web Key Set document.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// MatchedJWKInfo summarizes the public key matched from the JWKS for display.
type MatchedJWKInfo struct {
	KID            string `json:"kid"`
	KTY            string `json:"kty"`
	Alg            string `json:"alg,omitempty"`
	Use            string `json:"use,omitempty"`
	KeyBits        int    `json:"key_bits,omitempty"`
	Crv            string `json:"crv,omitempty"`
	ModulusPreview string `json:"modulus_preview,omitempty"`
	RawJWK         JWK    `json:"raw_jwk"`
}

// JWTVerificationResult describes the cryptographic signature check against JWKS.
type JWTVerificationResult struct {
	Valid         bool            `json:"valid"`
	Opaque        bool            `json:"opaque,omitempty"`
	Expired       bool            `json:"expired,omitempty"`
	Alg           string          `json:"alg,omitempty"`
	KID           string          `json:"kid,omitempty"`
	Typ           string          `json:"typ,omitempty"`
	JWKSEntryID   int64           `json:"jwks_entry_id,omitempty"`
	MatchedKey    *MatchedJWKInfo `json:"matched_key,omitempty"`
	AvailableKIDs []string        `json:"available_kids,omitempty"`
	Reason        string          `json:"reason"`
}

// jwtHeader is the subset of a JWS header this workbench inspects.
type jwtHeader struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
	Typ string `json:"typ"`
}

// FindCapturedJWKS finds the most recent successful JWKS response recorded in
// the TrafficRecorder (matching an optional discovered jwksURI or standard JWKS
// endpoint paths such as /jwks.json, /certs, or /keys) and returns the parsed
// JWKS along with its TrafficRecorder entry ID.
func FindCapturedJWKS(rec *traffic.TrafficRecorder, jwksURI ...string) (*JWKS, int64) {
	if rec == nil {
		return nil, 0
	}
	targetURI := ""
	if len(jwksURI) > 0 {
		targetURI = strings.TrimSpace(jwksURI[0])
	}
	entries := rec.List()
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if !e.Completed || e.StatusCode != http.StatusOK || e.ResponseBody == "" {
			continue
		}
		if !looksLikeJWKSEndpoint(e.URL, e.Path, targetURI) {
			continue
		}
		var doc JWKS
		if err := json.Unmarshal([]byte(e.ResponseBody), &doc); err == nil && len(doc.Keys) > 0 {
			return &doc, e.ID
		}
	}
	return nil, 0
}

func looksLikeJWKSEndpoint(entryURL, path, targetURI string) bool {
	if targetURI != "" && entryURL == targetURI {
		return true
	}
	lowerPath := strings.ToLower(path)
	return strings.HasSuffix(lowerPath, "/jwks.json") ||
		strings.HasSuffix(lowerPath, "/jwks") ||
		strings.HasSuffix(lowerPath, "/certs") ||
		strings.HasSuffix(lowerPath, "/keys") ||
		strings.Contains(strings.ToLower(entryURL), "jwks")
}

// VerifyJWTSignature cryptographically checks a compact JWS against the given JWKS.
//
// It is intentionally self-contained so the workbench can show every step of the
// check (parse header, find key by kid, verify signature) without magic.
func VerifyJWTSignature(rawToken string, jwks *JWKS, jwksEntryID int64) JWTVerificationResult {
	token := strings.TrimSpace(rawToken)
	res := JWTVerificationResult{JWKSEntryID: jwksEntryID}

	if token == "" {
		res.Reason = "No token provided."
		return res
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		res.Opaque = true
		res.Reason = "Token is not a 3-segment JWT (it is an opaque token and cannot be verified locally with JWKS)."
		return res
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		res.Opaque = true
		res.Reason = "JWT header is not valid base64url."
		return res
	}
	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		res.Opaque = true
		res.Reason = "JWT header is not valid JSON (likely an encrypted JWE or opaque token)."
		return res
	}
	res.Alg, res.KID, res.Typ = header.Alg, header.KID, header.Typ

	claims, payloadErr := decodeJWTPayload(parts[1])
	if payloadErr != "" {
		res.Reason = payloadErr
		return res
	}
	if expVal, ok := claims["exp"].(float64); ok && expVal > 0 {
		res.Expired = time.Now().Unix() >= int64(expVal)
	}

	if strings.EqualFold(header.Alg, "none") || header.Alg == "" {
		res.Reason = "Unsigned token (alg=none or missing alg) is rejected."
		return res
	}

	if jwks == nil || len(jwks.Keys) == 0 {
		res.Reason = "No JWKS keys available to verify signature."
		return res
	}

	matched, available := matchJWK(jwks, header.KID)
	res.AvailableKIDs = available
	if matched == nil {
		res.Reason = fmt.Sprintf("No matching public key found in JWKS for kid=%q.", header.KID)
		return res
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		res.Reason = "JWT signature is not valid base64url."
		return res
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if reason := verifySignature(header.Alg, matched, signingInput, sigBytes, &res); reason != "" {
		res.Reason = reason
		return res
	}

	res.Valid = true
	if res.Expired {
		res.Reason = fmt.Sprintf("Cryptographic %s signature is valid against JWK kid=%q, but the token exp claim is in the past.", header.Alg, matched.KID)
	} else {
		res.Reason = fmt.Sprintf("Cryptographic %s signature verified using public key kid=%q from /.well-known/jwks.json.", header.Alg, matched.KID)
	}
	return res
}

// decodeJWTPayload decodes the claims segment and returns a human-readable
// reason string when the segment is not valid base64url JSON.
func decodeJWTPayload(segment string) (map[string]any, string) {
	payloadBytes, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, "JWT payload is not valid base64url."
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, "JWT payload is not valid JSON."
	}
	return claims, ""
}

// matchJWK finds the verification key for kid. When the token carries no kid
// and the set has exactly one key, that key is used.
func matchJWK(jwks *JWKS, kid string) (*JWK, []string) {
	available := make([]string, 0, len(jwks.Keys))
	var matched *JWK
	for i := range jwks.Keys {
		k := &jwks.Keys[i]
		if k.KID != "" {
			available = append(available, k.KID)
		}
		if kid != "" && k.KID == kid {
			matched = k
		}
	}
	if matched == nil && kid == "" && len(jwks.Keys) == 1 {
		matched = &jwks.Keys[0]
	}
	return matched, available
}

// verifySignature checks the JWS signature with the matched JWK. On success it
// fills res.MatchedKey and returns ""; otherwise it returns the failure reason.
func verifySignature(alg string, matched *JWK, signingInput, sigBytes []byte, res *JWTVerificationResult) string {
	switch alg {
	case "RS256", "RS384", "RS512":
		pub, err := jwkToRSAPublicKey(matched)
		if err != nil {
			return fmt.Sprintf("Matched JWK kid=%q is not a valid RSA public key: %v", matched.KID, err)
		}
		res.MatchedKey = buildMatchedJWKInfo(matched, pub.N.BitLen())
		hashAlg := rsaHashForAlg(alg)
		h := hashAlg.New()
		h.Write(signingInput)
		if err := rsa.VerifyPKCS1v15(pub, hashAlg, h.Sum(nil), sigBytes); err != nil {
			return fmt.Sprintf("Invalid %s signature against JWK kid=%q — header, payload, or signature does not match.", alg, matched.KID)
		}
		return ""

	case "ES256", "ES384", "ES512":
		key, err := jwkToECDSASigningKey(matched, alg)
		if err != nil {
			return fmt.Sprintf("Matched JWK kid=%q is not a valid EC public key: %v", matched.KID, err)
		}
		res.MatchedKey = buildMatchedJWKInfo(matched, key.pub.Curve.Params().BitSize)
		expectedLen := 2 * key.coordSize
		if len(sigBytes) != expectedLen {
			return fmt.Sprintf("Invalid %s signature length (%d bytes, expected %d).", alg, len(sigBytes), expectedLen)
		}
		r := new(big.Int).SetBytes(sigBytes[:key.coordSize])
		s := new(big.Int).SetBytes(sigBytes[key.coordSize:])
		h := key.hash.New()
		h.Write(signingInput)
		if !ecdsa.Verify(key.pub, h.Sum(nil), r, s) {
			return fmt.Sprintf("Invalid %s signature against JWK kid=%q — header, payload, or signature does not match.", alg, matched.KID)
		}
		return ""

	default:
		res.MatchedKey = buildMatchedJWKInfo(matched, 0)
		return fmt.Sprintf("Unsupported JWT algorithm %q (supported: RS256/384/512, ES256/384/512).", alg)
	}
}

func buildMatchedJWKInfo(k *JWK, bits int) *MatchedJWKInfo {
	modPreview := ""
	if len(k.N) > 24 {
		modPreview = k.N[:16] + "…" + k.N[len(k.N)-8:]
	} else if k.N != "" {
		modPreview = k.N
	}
	return &MatchedJWKInfo{
		KID:            k.KID,
		KTY:            k.KTY,
		Alg:            k.Alg,
		Use:            k.Use,
		KeyBits:        bits,
		Crv:            k.Crv,
		ModulusPreview: modPreview,
		RawJWK:         *k,
	}
}

func rsaHashForAlg(alg string) crypto.Hash {
	switch alg {
	case "RS384":
		return crypto.SHA384
	case "RS512":
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

func jwkToRSAPublicKey(k *JWK) (*rsa.PublicKey, error) {
	if k.KTY != "RSA" {
		return nil, fmt.Errorf("kty=%q, expected RSA", k.KTY)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, fmt.Errorf("invalid modulus n")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 {
		return nil, fmt.Errorf("invalid exponent e")
	}
	eInt := new(big.Int).SetBytes(eBytes)
	if !eInt.IsInt64() || eInt.Int64() <= 0 {
		return nil, fmt.Errorf("invalid exponent value")
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(eInt.Int64()),
	}, nil
}

// ecdsaSigningKey bundles the parsed public key with the hash and signature
// coordinate size required by its JWS algorithm.
type ecdsaSigningKey struct {
	pub       *ecdsa.PublicKey
	hash      crypto.Hash
	coordSize int // bytes in r and s (a JWS ES* signature is r || s)
}

func jwkToECDSASigningKey(k *JWK, alg string) (*ecdsaSigningKey, error) {
	if k.KTY != "EC" {
		return nil, fmt.Errorf("kty=%q, expected EC", k.KTY)
	}
	var curve elliptic.Curve
	var hashAlg crypto.Hash
	var coordSize int
	switch alg {
	case "ES256":
		curve, hashAlg, coordSize = elliptic.P256(), crypto.SHA256, 32
	case "ES384":
		curve, hashAlg, coordSize = elliptic.P384(), crypto.SHA384, 48
	case "ES512":
		curve, hashAlg, coordSize = elliptic.P521(), crypto.SHA512, 66
	default:
		return nil, fmt.Errorf("unsupported EC alg %q", alg)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) == 0 {
		return nil, fmt.Errorf("invalid x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) == 0 {
		return nil, fmt.Errorf("invalid y coordinate")
	}
	pub := &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	if !curve.IsOnCurve(pub.X, pub.Y) {
		return nil, fmt.Errorf("point is not on curve %s", curve.Params().Name)
	}
	return &ecdsaSigningKey{pub: pub, hash: hashAlg, coordSize: coordSize}, nil
}
