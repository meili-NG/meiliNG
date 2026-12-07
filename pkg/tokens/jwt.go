package tokens

import (
	"crypto"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/meili-NG/meiliNG/v2/internal/utils"
	meilingErrors "github.com/meili-NG/meiliNG/v2/pkg/errors"
)

// JWTManager signs and verifies Meiling's JWTs.
//
// It holds one signing key per algorithm. The first is the primary key: every
// token is signed with it unless the caller asks for another algorithm, which
// is how an OpenID Connect client gets ID tokens signed the way it registered
// (id_token_signed_response_alg). All signing keys and any additional public
// keys kept from a rotation verify tokens and are published in the JWKS.
type JWTManager struct {
	signingKeys      []jwtSigningKey
	verificationKeys []jwtVerificationKey

	acceptingAlgorithms []jose.SignatureAlgorithm

	issuer           string
	acceptingIssuers []string

	claims claimsNamespaces
}

type jwtSigningKey struct {
	Algorithm jose.SignatureAlgorithm
	KeyID     string
	Key       crypto.Signer
	signer    jose.Signer
}

// jwtVerificationKey is a public key tokens may be signed with. Algorithm is
// empty for an additional RSA key no RSA signing key gives an algorithm to;
// it is tried for any accepted algorithm and go-jose rejects a mismatch.
type jwtVerificationKey struct {
	Algorithm jose.SignatureAlgorithm
	KeyID     string
	Key       crypto.PublicKey
}

type JWTGlobalPrivateClaims struct {
	TokenType string `json:"urn:meiling:claims:v2:token_type"`
	GrantType string `json:"urn:meiling:claims:v2:grant_type,omitempty"`

	// Extra are private claims a distribution adds (see AccessTokenClaims),
	// keyed by name without the namespace. They never replace core claims.
	Extra map[string]any `json:"-"`

	// scope is a registered claim, so it carries no namespace.
	Scope string `json:"scope,omitempty"`
}
type ExtendedJWTClaims struct {
	jwt.Claims
	KeyID string `json:"kid,omitempty"`
}

// primary returns the primary signing key.
func (m *JWTManager) primary() jwtSigningKey {
	return m.signingKeys[0]
}

// Algorithm returns the primary signing algorithm.
func (m *JWTManager) Algorithm() string {
	return string(m.primary().Algorithm)
}

// KeyID returns the primary signing key's ID.
func (m *JWTManager) KeyID() string {
	return m.primary().KeyID
}

// SigningAlgorithms lists the algorithms tokens can be signed with, the
// primary first.
func (m *JWTManager) SigningAlgorithms() []string {
	return utils.Map(m.signingKeys, func(k jwtSigningKey) string { return string(k.Algorithm) })
}

// CanSignWith reports whether a signing key for alg is configured.
func (m *JWTManager) CanSignWith(alg string) bool {
	_, ok := m.signingKey(alg)
	return ok
}

// ClientAlgorithm returns the algorithm to sign clientID's ID tokens with: alg,
// its registered id_token_signed_response_alg, when a key for it is still
// configured, and the primary algorithm otherwise.
func (m *JWTManager) ClientAlgorithm(clientID, alg string) string {
	if alg == "" || m.CanSignWith(alg) {
		return alg
	}
	log.Printf("warning: client %s asks for %s-signed ID tokens but no %s signing key is configured; signing with %s", clientID, alg, alg, m.Algorithm())
	return ""
}

func (m *JWTManager) signingKey(alg string) (jwtSigningKey, bool) {
	if alg == "" {
		return m.primary(), true
	}
	for _, key := range m.signingKeys {
		if string(key.Algorithm) == alg {
			return key, true
		}
	}
	return jwtSigningKey{}, false
}

func (m *JWTManager) GetClaims() *ExtendedJWTClaims {
	targetClaims := ExtendedJWTClaims{
		Claims: jwt.Claims{
			Issuer:    m.issuer,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			NotBefore: jwt.NewNumericDate(time.Now()),
		},
		KeyID: m.KeyID(),
	}

	return &targetClaims
}

// GetJWKs returns every verification key as a public JWK, the primary first.
func (m *JWTManager) GetJWKs() []jose.JSONWebKey {
	keys := make([]jose.JSONWebKey, 0, len(m.verificationKeys))
	for _, verificationKey := range m.verificationKeys {
		keys = append(keys, jose.JSONWebKey{
			Key:       verificationKey.Key,
			KeyID:     verificationKey.KeyID,
			Algorithm: string(verificationKey.Algorithm),
			Use:       "sig",
		})
	}

	return keys
}

func (m *JWTManager) GenerateToken(claims *ExtendedJWTClaims, tokenType string) (string, error) {
	return m.GenerateTokenWithPrivateClaims(claims, JWTGlobalPrivateClaims{TokenType: tokenType})
}

func (m *JWTManager) GenerateTokenWithPrivateClaims(claims *ExtendedJWTClaims, privateClaims JWTGlobalPrivateClaims) (string, error) {
	return m.GenerateTokenFromCustomClaimsWithPrivateClaims(claims, privateClaims)
}

func (m *JWTManager) GenerateTokenFromCustomClaims(claims any, tokenType string) (string, error) {
	return m.GenerateTokenFromCustomClaimsWithPrivateClaims(claims, JWTGlobalPrivateClaims{TokenType: tokenType})
}

func (m *JWTManager) GenerateTokenFromCustomClaimsWithPrivateClaims(claims any, privateClaims JWTGlobalPrivateClaims) (string, error) {
	return m.generate("", claims, privateClaims)
}

// GenerateTokenFromCustomClaimsWithAlgorithm signs claims with the key for
// alg, or the primary key when alg is empty. It fails when no key for alg is
// configured.
func (m *JWTManager) GenerateTokenFromCustomClaimsWithAlgorithm(alg string, claims any, tokenType string) (string, error) {
	return m.generate(alg, claims, JWTGlobalPrivateClaims{TokenType: tokenType})
}

func (m *JWTManager) generate(alg string, claims any, privateClaims JWTGlobalPrivateClaims) (string, error) {
	key, ok := m.signingKey(alg)
	if !ok {
		return "", fmt.Errorf("no JWT signing key for algorithm %q is configured", alg)
	}

	payload, err := m.claims.encode(claims)
	if err != nil {
		return "", err
	}
	if privateClaims.TokenType != "" {
		private, err := m.claims.encode(privateClaims)
		if err != nil {
			return "", err
		}
		for key, value := range private {
			payload[key] = value
		}
		if len(privateClaims.Extra) > 0 {
			namespaced := make(map[string]any, len(privateClaims.Extra))
			for key, value := range privateClaims.Extra {
				namespaced[CanonicalClaimsNamespace+key] = value
			}
			extra, err := m.claims.encode(namespaced)
			if err != nil {
				return "", err
			}
			for key, value := range extra {
				if _, taken := payload[key]; !taken {
					payload[key] = value
				}
			}
		}
	}

	// go-jose only accepts structs and map[string]any as claims.
	object := make(map[string]any, len(payload))
	for key, value := range payload {
		object[key] = value
	}
	return jwt.Signed(key.signer).Claims(object).Serialize()
}

// ClaimsNamespace returns the namespace private claims are issued under.
func (m *JWTManager) ClaimsNamespace() string {
	return m.claims.active
}

// GetAcceptableAlgorithms returns the algorithms a token may be signed with:
// those of the signing keys, then any extra accepting algorithms.
func (m *JWTManager) GetAcceptableAlgorithms() []jose.SignatureAlgorithm {
	algorithms := make([]jose.SignatureAlgorithm, 0, len(m.signingKeys)+len(m.acceptingAlgorithms))
	for _, key := range m.signingKeys {
		algorithms = append(algorithms, key.Algorithm)
	}
	for _, alg := range m.acceptingAlgorithms {
		if !slices.Contains(algorithms, alg) {
			algorithms = append(algorithms, alg)
		}
	}
	return algorithms
}

// parseSigned does not verify the signature; ParseTokenClaims does.
func (m *JWTManager) parseSigned(token string) (*jwt.JSONWebToken, error) {
	res, err := jwt.ParseSigned(token, m.GetAcceptableAlgorithms())
	if err != nil {
		return nil, meilingErrors.New(meilingErrors.ErrInvalidToken, err.Error())
	}

	return res, nil
}

// Issuer returns the issuer this manager signs tokens with. Unlike
// validateIssuer it never includes the extra accepting issuers.
func (m *JWTManager) Issuer() string {
	return m.issuer
}

func (m *JWTManager) validateIssuer(claims jwt.Claims) bool {
	if claims.Issuer == m.issuer {
		return true
	}

	return utils.Contains(m.acceptingIssuers, claims.Issuer)
}

func (m *JWTManager) parseAndValidateClaims(token string, destinations ...any) (*jwt.Claims, error) {
	object, err := m.parseSigned(token)
	if err != nil {
		return nil, err
	}

	// Verify into raw bytes first so private claim names can be mapped from
	// the wire namespace to the canonical one the destinations are tagged with.
	var verified stdjson.RawMessage
	if err := m.verify(object, &verified); err != nil {
		return nil, err
	}
	payload, err := m.claims.decode(verified)
	if err != nil {
		return nil, meilingErrors.New(meilingErrors.ErrInvalidToken, err.Error())
	}

	claims := jwt.Claims{}
	for _, destination := range append([]any{&claims}, destinations...) {
		if err := stdjson.Unmarshal(payload, destination); err != nil {
			return nil, err
		}
	}

	if !m.validateIssuer(claims) {
		return nil, errors.New("invalid issuer")
	}

	return &claims, nil
}

func (m *JWTManager) ParseTokenClaims(token string) (*jwt.Claims, error) {
	claims, err := m.parseAndValidateClaims(token)
	if err != nil {
		return nil, err
	}

	return claims, nil
}

func (m *JWTManager) ParseTokenPrivateClaims(token string) (*JWTGlobalPrivateClaims, error) {
	tokenTypeClaims := JWTGlobalPrivateClaims{}
	_, err := m.parseAndValidateClaims(token, &tokenTypeClaims)
	if err != nil {
		return nil, err
	}

	return &tokenTypeClaims, nil
}

func (m *JWTManager) ParseTokenCustomClaims(token string, claims any) error {
	_, err := m.parseAndValidateClaims(token, claims)
	return err
}

func (m *JWTManager) addVerificationKey(key jwtVerificationKey) {
	for _, verificationKey := range m.verificationKeys {
		if verificationKey.KeyID == key.KeyID {
			return
		}
	}

	m.verificationKeys = append(m.verificationKeys, key)
}

// verificationKeysForToken returns the keys that may have signed object: those
// fitting its algorithm, the one its kid names first.
func (m *JWTManager) verificationKeysForToken(object *jwt.JSONWebToken) []jwtVerificationKey {
	if len(object.Headers) == 0 {
		return nil
	}
	header := object.Headers[0]

	keys := make([]jwtVerificationKey, 0, len(m.verificationKeys))
	for _, verificationKey := range m.verificationKeys {
		if verificationKey.Algorithm == "" || string(verificationKey.Algorithm) == header.Algorithm {
			keys = append(keys, verificationKey)
		}
	}

	if header.KeyID != "" {
		slices.SortStableFunc(keys, func(a, b jwtVerificationKey) int {
			switch {
			case a.KeyID == header.KeyID && b.KeyID != header.KeyID:
				return -1
			case b.KeyID == header.KeyID && a.KeyID != header.KeyID:
				return 1
			}
			return 0
		})
	}

	return keys
}

func (m *JWTManager) verify(object *jwt.JSONWebToken, claims ...any) error {
	keys := m.verificationKeysForToken(object)
	if len(keys) == 0 {
		return errors.New("no public key loaded")
	}

	var lastErr error
	for _, verificationKey := range keys {
		if err := object.Claims(verificationKey.Key, claims...); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}

	return lastErr
}
