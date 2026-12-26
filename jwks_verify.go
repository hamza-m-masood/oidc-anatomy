package main

import (
	"myapp/internal/traffic"

	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"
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
func VerifyJWTSignature(rawToken string, jwks *JWKS, jwksEntryID int64) JWTVerificationResult {
	token := strings.TrimSpace(rawToken)
	if token == "" {
		return JWTVerificationResult{
			Valid:       false,
			JWKSEntryID: jwksEntryID,
			Reason:      "No token provided.",
		}
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return JWTVerificationResult{
			Valid:       false,
			Opaque:      true,
			JWKSEntryID: jwksEntryID,
			Reason:      "Token is not a 3-segment JWT (it is an opaque token and cannot be verified locally with JWKS).",
		}
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return JWTVerificationResult{
			Valid:       false,
			Opaque:      true,
			JWKSEntryID: jwksEntryID,
			Reason:      "JWT header is not valid base64url.",
		}
	}

	var header struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return JWTVerificationResult{
			Valid:       false,
			Opaque:      true,
			JWKSEntryID: jwksEntryID,
			Reason:      "JWT header is not valid JSON (likely an encrypted JWE or opaque token).",
		}
	}

	res := JWTVerificationResult{
		Alg:         header.Alg,
		KID:         header.KID,
		Typ:         header.Typ,
		JWKSEntryID: jwksEntryID,
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		res.Reason = "JWT payload is not valid base64url."
		return res
	}
	var payloadClaims map[string]any
	if err := json.Unmarshal(payloadBytes, &payloadClaims); err != nil {
		res.Reason = "JWT payload is not valid JSON."
		return res
	}
	if expVal, ok := payloadClaims["exp"].(float64); ok && expVal > 0 {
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

	available := make([]string, 0, len(jwks.Keys))
	var matched *JWK
	for i := range jwks.Keys {
		k := &jwks.Keys[i]
		if k.KID != "" {
			available = append(available, k.KID)
		}
		if header.KID != "" && k.KID == header.KID {
			matched = k
		}
	}
	res.AvailableKIDs = available

	if matched == nil && header.KID == "" && len(jwks.Keys) == 1 {
		matched = &jwks.Keys[0]
	}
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

	switch header.Alg {
	case "RS256", "RS384", "RS512":
		pub, err := jwkToRSAPublicKey(matched)
		if err != nil {
			res.Reason = fmt.Sprintf("Matched JWK kid=%q is not a valid RSA public key: %v", matched.KID, err)
			return res
		}
		res.MatchedKey = buildMatchedJWKInfo(matched, pub.N.BitLen())
		hashAlg := rsaHashForAlg(header.Alg)
		h := hashAlg.New()
		h.Write(signingInput)
		if err := rsa.VerifyPKCS1v15(pub, hashAlg, h.Sum(nil), sigBytes); err != nil {
			res.Reason = fmt.Sprintf("Invalid %s signature against JWK kid=%q — header, payload, or signature does not match.", header.Alg, matched.KID)
			return res
		}
	case "ES256", "ES384", "ES512":
		pub, hashAlg, keySize, err := jwkToECDSAPublicKey(matched, header.Alg)
		if err != nil {
			res.Reason = fmt.Sprintf("Matched JWK kid=%q is not a valid EC public key: %v", matched.KID, err)
			return res
		}
		res.MatchedKey = buildMatchedJWKInfo(matched, pub.Curve.Params().BitSize)
		if len(sigBytes) != 2*keySize {
			res.Reason = fmt.Sprintf("Invalid %s signature length (%d bytes, expected %d).", header.Alg, len(sigBytes), 2*keySize)
			return res
		}
		r := new(big.Int).SetBytes(sigBytes[:keySize])
		s := new(big.Int).SetBytes(sigBytes[keySize:])
		h := hashAlg.New()
		h.Write(signingInput)
		if !ecdsa.Verify(pub, h.Sum(nil), r, s) {
			res.Reason = fmt.Sprintf("Invalid %s signature against JWK kid=%q — header, payload, or signature does not match.", header.Alg, matched.KID)
			return res
		}
	default:
		res.MatchedKey = buildMatchedJWKInfo(matched, 0)
		res.Reason = fmt.Sprintf("Unsupported JWT algorithm %q (supported: RS256/384/512, ES256/384/512).", header.Alg)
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

func jwkToECDSAPublicKey(k *JWK, alg string) (*ecdsa.PublicKey, crypto.Hash, int, error) {
	if k.KTY != "EC" {
		return nil, 0, 0, fmt.Errorf("kty=%q, expected EC", k.KTY)
	}
	var curve elliptic.Curve
	var hashAlg crypto.Hash
	var keySize int
	switch alg {
	case "ES256":
		curve, hashAlg, keySize = elliptic.P256(), crypto.SHA256, 32
	case "ES384":
		curve, hashAlg, keySize = elliptic.P384(), crypto.SHA384, 48
	case "ES512":
		curve, hashAlg, keySize = elliptic.P521(), crypto.SHA512, 66
	default:
		return nil, 0, 0, fmt.Errorf("unsupported EC alg %q", alg)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) == 0 {
		return nil, 0, 0, fmt.Errorf("invalid x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) == 0 {
		return nil, 0, 0, fmt.Errorf("invalid y coordinate")
	}
	pub := &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	if !curve.IsOnCurve(pub.X, pub.Y) {
		return nil, 0, 0, fmt.Errorf("point is not on curve %s", curve.Params().Name)
	}
	return pub, hashAlg, keySize, nil
}
