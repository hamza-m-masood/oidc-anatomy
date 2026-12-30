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

	"github.com/hamza-m-masood/oidc-anatomy/internal/traffic"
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
		if !looksLikeJWKSEndpoint(e.URL, e.Path, targetURI) {
			continue
		}
		if doc, ok := parseCapturedJWKS(e); ok {
			return doc, e.ID
		}
	}
	return nil, 0
}

// parseCapturedJWKS returns the parsed JWKS from a completed, successful
// capture, or false when the entry is not usable.
func parseCapturedJWKS(e traffic.TrafficEntry) (*JWKS, bool) {
	if !e.Completed || e.StatusCode != http.StatusOK || e.ResponseBody == "" {
		return nil, false
	}
	var doc JWKS
	if err := json.Unmarshal([]byte(e.ResponseBody), &doc); err != nil || len(doc.Keys) == 0 {
		return nil, false
	}
	return &doc, true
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

	header, reason, opaque := parseJWTHeader(parts[0])
	if reason != "" {
		res.Opaque = opaque
		res.Reason = reason
		return res
	}
	res.Alg, res.KID, res.Typ = header.Alg, header.KID, header.Typ

	claims, reason := decodeJWTPayload(parts[1])
	if reason != "" {
		res.Reason = reason
		return res
	}
	res.Expired = jwtExpired(claims)

	if reason, ok := verifyAgainstJWKS(header, parts, jwks, &res); !ok {
		res.Reason = reason
		return res
	}

	res.Valid = true
	res.Reason = verifiedReason(header.Alg, res.KID, res.Expired)
	return res
}

// verifyAgainstJWKS rejects unsigned tokens, finds the matching JWK and checks
// the JWS signature. It returns a failure reason and false when verification
// fails; on success it fills res.MatchedKey and res.AvailableKIDs.
func verifyAgainstJWKS(header jwtHeader, parts []string, jwks *JWKS, res *JWTVerificationResult) (string, bool) {
	if strings.EqualFold(header.Alg, "none") || header.Alg == "" {
		return "Unsigned token (alg=none or missing alg) is rejected.", false
	}
	if jwks == nil || len(jwks.Keys) == 0 {
		return "No JWKS keys available to verify signature.", false
	}

	matched, available := matchJWK(jwks, header.KID)
	res.AvailableKIDs = available
	if matched == nil {
		return fmt.Sprintf("No matching public key found in JWKS for kid=%q.", header.KID), false
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "JWT signature is not valid base64url.", false
	}

	if reason := verifySignature(header.Alg, matched, []byte(parts[0]+"."+parts[1]), sigBytes, res); reason != "" {
		return reason, false
	}
	return "", true
}

// parseJWTHeader decodes the header segment. opaque is true when the segment
// is not a readable JWS header at all (for example an opaque or encrypted token).
func parseJWTHeader(segment string) (header jwtHeader, reason string, opaque bool) {
	headerBytes, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return jwtHeader{}, "JWT header is not valid base64url.", true
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return jwtHeader{}, "JWT header is not valid JSON (likely an encrypted JWE or opaque token).", true
	}
	return header, "", false
}

// jwtExpired reports whether the exp claim (when present) is in the past.
func jwtExpired(claims map[string]any) bool {
	expVal, ok := claims["exp"].(float64)
	return ok && expVal > 0 && time.Now().Unix() >= int64(expVal)
}

// verifiedReason is the human-readable success message shown in the UI.
func verifiedReason(alg, kid string, expired bool) string {
	if expired {
		return fmt.Sprintf("Cryptographic %s signature is valid against JWK kid=%q, but the token exp claim is in the past.", alg, kid)
	}
	return fmt.Sprintf("Cryptographic %s signature verified using public key kid=%q from /.well-known/jwks.json.", alg, kid)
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

// ecdsaAlgorithm describes the curve, hash and coordinate size for one ES* alg.
type ecdsaAlgorithm struct {
	curve     elliptic.Curve
	hash      crypto.Hash
	coordSize int
}

var ecdsaAlgorithms = map[string]ecdsaAlgorithm{
	"ES256": {curve: elliptic.P256(), hash: crypto.SHA256, coordSize: 32},
	"ES384": {curve: elliptic.P384(), hash: crypto.SHA384, coordSize: 48},
	"ES512": {curve: elliptic.P521(), hash: crypto.SHA512, coordSize: 66},
}

func jwkToECDSASigningKey(k *JWK, alg string) (*ecdsaSigningKey, error) {
	if k.KTY != "EC" {
		return nil, fmt.Errorf("kty=%q, expected EC", k.KTY)
	}
	params, ok := ecdsaAlgorithms[alg]
	if !ok {
		return nil, fmt.Errorf("unsupported EC alg %q", alg)
	}
	x, err := decodeJWKCoordinate("x", k.X)
	if err != nil {
		return nil, err
	}
	y, err := decodeJWKCoordinate("y", k.Y)
	if err != nil {
		return nil, err
	}
	pub := &ecdsa.PublicKey{Curve: params.curve, X: x, Y: y}
	if !params.curve.IsOnCurve(pub.X, pub.Y) {
		return nil, fmt.Errorf("point is not on curve %s", params.curve.Params().Name)
	}
	return &ecdsaSigningKey{pub: pub, hash: params.hash, coordSize: params.coordSize}, nil
}

func decodeJWKCoordinate(name, raw string) (*big.Int, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) == 0 {
		return nil, fmt.Errorf("invalid %s coordinate", name)
	}
	return new(big.Int).SetBytes(decoded), nil
}
