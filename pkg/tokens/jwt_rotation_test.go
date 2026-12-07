package tokens

import (
	"crypto/rsa"
	"path/filepath"
	"testing"

	"github.com/go-jose/go-jose/v4"
	gojwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/meili-NG/meiliNG/v2/pkg/config"
)

func TestJWTManagerGetJWKsAndHeadersSupportKeyRotation(t *testing.T) {
	dir := t.TempDir()
	_, oldPublicKeyPath := generateKeyPairForTest(t, dir, "old", "RS256")
	newPrivateKeyPath, newPublicKeyPath := generateKeyPairForTest(t, dir, "new", "RS256")

	manager := NewJWTManager(&config.MeilingConfig{
		TokenConfig: config.TokenConfig{JWT: config.JwtConfig{
			Algorithm:      "RS256",
			Issuer:         "https://issuer.example.com",
			PrivateKeyPath: newPrivateKeyPath,
			PublicKeyPath:  newPublicKeyPath,
			SigningKeys:    []config.JwtSigningKeyConfig{{PublicKeyPath: oldPublicKeyPath}},
		}},
	})

	keys := manager.GetJWKs()
	if len(keys) != 2 {
		t.Fatalf("GetJWKs() returned %d keys, want 2", len(keys))
	}

	if keys[0].KeyID != manager.KeyID() {
		t.Fatalf("active key id = %q, want %q", keys[0].KeyID, manager.KeyID())
	}

	for _, key := range keys {
		if _, isRSA := key.Key.(*rsa.PublicKey); key.Use != "sig" || key.Algorithm != string(jose.RS256) || !isRSA {
			t.Fatalf("unexpected JWK: %#v", key)
		}
	}

	token, err := manager.GenerateToken(manager.GetClaims(), "access")
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}

	// go-jose stands in for a relying party's JWT library.
	parsed, err := gojwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}

	if len(parsed.Headers) == 0 || parsed.Headers[0].KeyID != manager.KeyID() {
		t.Fatalf("token header kid = %#v, want %q", parsed.Headers, manager.KeyID())
	}

	var claims gojwt.Claims
	if err := parsed.Claims(manager.primary().Key.Public(), &claims); err != nil {
		t.Fatalf("go-jose rejected the signature: %v", err)
	}
}

func TestJWTManagerParseTokenClaimsAcceptsOldKeyTokensAfterRotation(t *testing.T) {
	dir := t.TempDir()
	oldPrivateKeyPath, oldPublicKeyPath := generateKeyPairForTest(t, dir, "old", "RS256")
	newPrivateKeyPath, newPublicKeyPath := generateKeyPairForTest(t, dir, "new", "RS256")

	oldManager := NewJWTManager(&config.MeilingConfig{
		TokenConfig: config.TokenConfig{JWT: config.JwtConfig{
			Algorithm:      "RS256",
			Issuer:         "https://issuer.example.com",
			PrivateKeyPath: oldPrivateKeyPath,
			PublicKeyPath:  oldPublicKeyPath,
		}},
	})

	rotatedManager := NewJWTManager(&config.MeilingConfig{
		TokenConfig: config.TokenConfig{JWT: config.JwtConfig{
			Algorithm:      "RS256",
			Issuer:         "https://issuer.example.com",
			PrivateKeyPath: newPrivateKeyPath,
			PublicKeyPath:  newPublicKeyPath,
			SigningKeys:    []config.JwtSigningKeyConfig{{PublicKeyPath: oldPublicKeyPath}},
		}},
	})

	claims := oldManager.GetClaims()
	claims.Subject = "old-key-subject"

	// Sign with go-jose, as an older Meiling did.
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       oldManager.primary().Key,
	}, nil)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	oldKeyToken, err := gojwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	parsedClaims, err := rotatedManager.ParseTokenClaims(oldKeyToken)
	if err != nil {
		t.Fatalf("ParseTokenClaims: %v", err)
	}

	if parsedClaims.Subject != claims.Subject {
		t.Fatalf("parsed subject = %q, want %q", parsedClaims.Subject, claims.Subject)
	}
}

// generateKeyPairForTest creates a private key for alg and its public key
// file in dir, returning both paths.
func generateKeyPairForTest(t *testing.T, dir string, prefix string, alg string) (string, string) {
	t.Helper()

	privateKeyPath := filepath.Join(dir, prefix+".key")
	publicKeyPath := filepath.Join(dir, prefix+".pub")

	if _, err := loadSigningKey(config.JwtSigningKeyConfig{
		Algorithm:      alg,
		PrivateKeyPath: privateKeyPath,
		PublicKeyPath:  publicKeyPath,
	}); err != nil {
		t.Fatalf("loadSigningKey(%s, %q): %v", alg, privateKeyPath, err)
	}

	return privateKeyPath, publicKeyPath
}
