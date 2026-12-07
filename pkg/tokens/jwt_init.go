package tokens

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/meili-NG/meiliNG/v2/pkg/config"
)

// jwtAlgorithms are the JWS algorithms Meiling signs and verifies with.
var jwtAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.MLDSA44, jose.MLDSA65, jose.MLDSA87,
}

// parseJWTAlgorithm returns the supported algorithm named name, ignoring case.
func parseJWTAlgorithm(name string) (jose.SignatureAlgorithm, error) {
	for _, alg := range jwtAlgorithms {
		if strings.EqualFold(string(alg), strings.TrimSpace(name)) {
			return alg, nil
		}
	}
	return "", fmt.Errorf("unsupported JWT algorithm %q", name)
}

// NewJWTManager loads the configured signing and verification keys. It panics
// on a configuration it cannot serve, as it always has.
func NewJWTManager(cfg *config.MeilingConfig) *JWTManager {
	if cfg == nil {
		panic("configuration was not provided")
	}

	manager, err := newJWTManager(cfg.TokenConfig.JWT)
	if err != nil {
		panic(err)
	}
	return manager
}

func newJWTManager(cfg config.JwtConfig) (*JWTManager, error) {
	manager := &JWTManager{
		issuer:           cfg.Issuer,
		acceptingIssuers: cfg.AcceptingIssuers,
		claims:           newClaimsNamespaces(cfg.ClaimsNamespace, cfg.AcceptingClaimsNamespaces),
	}

	primary := config.JwtSigningKeyConfig{
		Algorithm:      cfg.Algorithm,
		PrivateKeyPath: cfg.PrivateKeyPath,
		PublicKeyPath:  cfg.PublicKeyPath,
		KeyID:          cfg.KeyID,
	}
	if err := manager.addSigningKey(primary); err != nil {
		return nil, fmt.Errorf("JWT signing key: %w", err)
	}
	for i, keyConfig := range cfg.SigningKeys {
		if keyConfig.IsSigning() {
			if err := manager.addSigningKey(keyConfig); err != nil {
				return nil, fmt.Errorf("JWT signing key %d: %w", i, err)
			}
		}
	}

	// Verification-only keys go after the signing keys, whose algorithms they
	// may take.
	for i, keyConfig := range cfg.SigningKeys {
		if !keyConfig.IsSigning() {
			if err := manager.addPublicKey(keyConfig); err != nil {
				return nil, fmt.Errorf("JWT signing key %d: %w", i, err)
			}
		}
	}

	for _, alg := range cfg.AcceptingAlgorithms {
		parsed, err := parseJWTAlgorithm(alg)
		if err != nil {
			return nil, fmt.Errorf("JWT accepting algorithms: %w", err)
		}
		manager.acceptingAlgorithms = append(manager.acceptingAlgorithms, parsed)
	}

	if manager.primary().Algorithm != jose.RS256 && !manager.CanSignWith(string(jose.RS256)) {
		log.Printf("warning: JWT signing algorithm is %s and no RS256 key is configured. OpenID Connect requires providers to support RS256, so relying parties that only verify RS256 cannot use this instance; add an RS256 key to token.jwt.signingKeys to offer both", manager.primary().Algorithm)
	}

	return manager, nil
}

func (m *JWTManager) addSigningKey(keyConfig config.JwtSigningKeyConfig) error {
	key, err := loadSigningKey(keyConfig)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(m.signingKeys, func(k jwtSigningKey) bool { return k.Algorithm == key.Algorithm }) {
		return fmt.Errorf("more than one JWT signing key for algorithm %s", key.Algorithm)
	}
	m.signingKeys = append(m.signingKeys, key)
	m.addVerificationKey(jwtVerificationKey{
		Algorithm: key.Algorithm,
		KeyID:     key.KeyID,
		Key:       key.Key.Public(),
	})
	return nil
}

// addPublicKey adds a key that verifies tokens but signs none.
func (m *JWTManager) addPublicKey(keyConfig config.JwtSigningKeyConfig) error {
	key, err := loadPublicKey(strings.TrimSpace(keyConfig.PublicKeyPath))
	if err != nil {
		return err
	}

	alg := m.algorithmForPublicKey(key)
	if keyConfig.Algorithm != "" {
		if alg, err = parseJWTAlgorithm(keyConfig.Algorithm); err != nil {
			return err
		}
	}

	keyID := keyConfig.KeyID
	if keyID == "" {
		if keyID, err = generateKeyID(key); err != nil {
			return fmt.Errorf("%s: %w", keyConfig.PublicKeyPath, err)
		}
	}

	m.addVerificationKey(jwtVerificationKey{Algorithm: alg, KeyID: keyID, Key: key})
	return nil
}

// algorithmForPublicKey returns the algorithm an additional public key is
// published with: the one its curve or ML-DSA parameter set pins down, or for
// RSA, that of an RSA signing key, since rotation keeps the algorithm. An RSA
// key without one is published without alg.
func (m *JWTManager) algorithmForPublicKey(key crypto.PublicKey) jose.SignatureAlgorithm {
	switch pub := key.(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return jose.ES256
		case elliptic.P384():
			return jose.ES384
		case elliptic.P521():
			return jose.ES512
		}
	case *mldsa.PublicKey:
		return jose.SignatureAlgorithm(pub.Parameters().String())
	case *rsa.PublicKey:
		for _, signingKey := range m.signingKeys {
			if _, ok := signingKey.Key.Public().(*rsa.PublicKey); ok {
				return signingKey.Algorithm
			}
		}
	}
	return ""
}

// loadSigningKey loads the private key keyConfig names, generating it when
// the file is missing, and checks it against its public key file if any.
func loadSigningKey(keyConfig config.JwtSigningKeyConfig) (jwtSigningKey, error) {
	alg, err := parseJWTAlgorithm(keyConfig.Algorithm)
	if err != nil {
		return jwtSigningKey{}, err
	}

	privateKey, err := loadOrGeneratePrivateKey(keyConfig.PrivateKeyPath, alg)
	if err != nil {
		return jwtSigningKey{}, err
	}
	if err := ensurePublicKey(keyConfig.PublicKeyPath, privateKey.Public()); err != nil {
		return jwtSigningKey{}, err
	}

	keyID := keyConfig.KeyID
	if keyID == "" {
		if keyID, err = generateKeyID(privateKey.Public()); err != nil {
			return jwtSigningKey{}, err
		}
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: privateKey},
		(&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), keyID))
	if err != nil {
		return jwtSigningKey{}, fmt.Errorf("%s: %w", keyConfig.PrivateKeyPath, err)
	}
	// go-jose checks some key and algorithm mismatches (an ECDSA curve) only
	// when signing, so sign once now rather than on the first token.
	if _, err := signer.Sign([]byte("{}")); err != nil {
		return jwtSigningKey{}, fmt.Errorf("%s: key cannot sign %s: %w", keyConfig.PrivateKeyPath, alg, err)
	}

	return jwtSigningKey{Algorithm: alg, KeyID: keyID, Key: privateKey, signer: signer}, nil
}

// generateKeyID derives a key ID from the public key: the hex SHA-256 of the
// RSA modulus, the ECDSA point, or the ML-DSA public key.
func generateKeyID(key crypto.PublicKey) (string, error) {
	hasher := sha256.New()

	switch key := key.(type) {
	case *rsa.PublicKey:
		hasher.Write(key.N.Bytes())
	case *ecdsa.PublicKey:
		hasher.Write(key.X.Bytes())
		hasher.Write(key.Y.Bytes())
	case *mldsa.PublicKey:
		hasher.Write(key.Bytes())
	default:
		return "", fmt.Errorf("unsupported public key type %T", key)
	}

	return fmt.Sprintf("%x", hasher.Sum(nil)), nil
}
