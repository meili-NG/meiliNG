package tokens

import (
	"crypto/mldsa"
	"crypto/rsa"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/meili-NG/meiliNG/v2/pkg/config"
)

func TestJWTManagerRejectsTwoKeysForOneAlgorithm(t *testing.T) {
	dir := t.TempDir()
	_, err := newJWTManager(config.JwtConfig{
		Algorithm:      "ML-DSA-44",
		PrivateKeyPath: filepath.Join(dir, "a.key"),
		SigningKeys: []config.JwtSigningKeyConfig{{
			Algorithm: "ML-DSA-44", PrivateKeyPath: filepath.Join(dir, "b.key"),
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("newJWTManager error = %v, want a duplicate algorithm error", err)
	}
}

func TestJWTManagerRejectsKeyOfWrongType(t *testing.T) {
	dir := t.TempDir()
	privateKeyPath, _ := generateKeyPairForTest(t, dir, "ec", "ES256")
	_, err := newJWTManager(config.JwtConfig{Algorithm: "ML-DSA-65", PrivateKeyPath: privateKeyPath})
	if err == nil {
		t.Fatal("newJWTManager accepted an ECDSA key for ML-DSA-65")
	}
}

// Rotating from RSA to ML-DSA keeps old RSA tokens verifiable, and the JWKS
// does not label the old RSA key with the new algorithm.
func TestJWTManagerRotationFromRSAToMLDSA(t *testing.T) {
	dir := t.TempDir()
	oldPrivateKeyPath, oldPublicKeyPath := generateKeyPairForTest(t, dir, "old", "RS256")

	oldManager, err := newJWTManager(config.JwtConfig{Algorithm: "RS256", Issuer: "iss", PrivateKeyPath: oldPrivateKeyPath})
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := oldManager.GenerateToken(oldManager.GetClaims(), TokenTypeAccessToken)
	if err != nil {
		t.Fatal(err)
	}

	manager, err := newJWTManager(config.JwtConfig{
		Algorithm:           "ML-DSA-65",
		Issuer:              "iss",
		PrivateKeyPath:      filepath.Join(dir, "new.key"),
		SigningKeys:         []config.JwtSigningKeyConfig{{PublicKeyPath: oldPublicKeyPath}},
		AcceptingAlgorithms: []string{"RS256"},
	})
	if err != nil {
		t.Fatal(err)
	}

	keys := manager.GetJWKs()
	_, firstIsMLDSA := keys[0].Key.(*mldsa.PublicKey)
	_, secondIsRSA := keys[1].Key.(*rsa.PublicKey)
	if len(keys) != 2 || !firstIsMLDSA || keys[0].Algorithm != string(jose.MLDSA65) || !secondIsRSA || keys[1].Algorithm != "" {
		t.Fatalf("JWKS = %+v, want the AKP key, then the RSA key without alg", keys)
	}
	if _, err := manager.ParseTokenClaims(oldToken); err != nil {
		t.Fatalf("old RS256 token: %v", err)
	}

	newToken, err := manager.GenerateToken(manager.GetClaims(), TokenTypeAccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldManager.ParseTokenClaims(newToken); err == nil {
		t.Fatal("an RS256-only manager accepted an ML-DSA token")
	}
}

func TestClientAlgorithmFallsBackToPrimary(t *testing.T) {
	dir := t.TempDir()
	manager, err := newJWTManager(config.JwtConfig{Algorithm: "RS256", PrivateKeyPath: filepath.Join(dir, "k.key")})
	if err != nil {
		t.Fatal(err)
	}
	if alg := manager.ClientAlgorithm("client", "ML-DSA-44"); alg != "" {
		t.Fatalf("ClientAlgorithm = %q, want the primary algorithm", alg)
	}
	if alg := manager.ClientAlgorithm("client", "RS256"); alg != "RS256" {
		t.Fatalf("ClientAlgorithm = %q, want RS256", alg)
	}
	if _, err := manager.GenerateTokenFromCustomClaimsWithAlgorithm("ML-DSA-44", manager.GetClaims(), TokenTypeIDToken); err == nil {
		t.Fatal("signed with an algorithm that has no key")
	}
}
