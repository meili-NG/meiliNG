package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type TokenConfig struct {
	Session            SessionConfig      `json:"session,omitempty"`
	AccessToken        ManagedTokenConfig `json:"accessToken,omitempty"`
	RefreshToken       ManagedTokenConfig `json:"refreshToken,omitempty"`
	OwnershipToken     ManagedTokenConfig `json:"ownershipToken,omitempty"`
	OwnershipChallenge ManagedTokenConfig `json:"ownershipChallenge,omitempty"`
	AuthorizationCode  ManagedTokenConfig `json:"authorizationCode,omitempty"`
	DeviceCode         ManagedTokenConfig `json:"deviceCode,omitempty"`
	ResourceRegister   ManagedTokenConfig `json:"resourceRegister,omitempty"`
	IDToken            ManagedTokenConfig `json:"idToken,omitempty"`
	JWT                JwtConfig          `json:"jwt,omitempty"`
}

func (c *TokenConfig) PostProcess() error {
	if err := c.Session.PostProcess(); err != nil {
		return err
	}
	if err := c.AccessToken.PostProcess("1h", "access token"); err != nil {
		return err
	}
	if err := c.RefreshToken.PostProcess("168h", "refresh token"); err != nil {
		return err
	}
	if err := c.OwnershipToken.PostProcess("1h", "ownership token"); err != nil {
		return err
	}
	if err := c.OwnershipChallenge.PostProcess("10m", "ownership challenge"); err != nil {
		return err
	}
	if err := c.AuthorizationCode.PostProcess("10m", "authorization code"); err != nil {
		return err
	}
	if err := c.DeviceCode.PostProcess("15m", "device code"); err != nil {
		return err
	}
	if err := c.ResourceRegister.PostProcess("10m", "resource register token"); err != nil {
		return err
	}
	if err := c.IDToken.PostProcess("24h", "id token"); err != nil {
		return err
	}
	return nil
}

type ManagedTokenConfig struct {
	DurationString string        `json:"duration,omitempty"`
	Duration       time.Duration `json:"-"`
}

func (c *ManagedTokenConfig) PostProcess(defaultDuration string, label string) error {
	if c.DurationString == "" {
		c.DurationString = defaultDuration
	}
	duration, err := time.ParseDuration(c.DurationString)
	if err != nil {
		return errors.New("invalid " + strings.TrimSpace(label) + " duration: " + err.Error())
	}
	c.Duration = duration
	return nil
}

type SessionConfig struct {
	DurationString         string        `json:"duration" default:"120h"`
	RenewalThresholdString string        `json:"renewalThreshold" default:"36h"`
	Duration               time.Duration `json:"-"`
	RenewalThreshold       time.Duration `json:"-"`
}

func (c *SessionConfig) PostProcess() error {
	if c.DurationString == "" {
		c.DurationString = "120h"
	}
	duration, err := time.ParseDuration(c.DurationString)
	if err != nil {
		return errors.New("invalid session duration: " + err.Error())
	}
	c.Duration = duration

	if c.RenewalThresholdString == "" {
		c.RenewalThresholdString = "36h"
	}
	renewalThreshold, err := time.ParseDuration(c.RenewalThresholdString)
	if err != nil {
		return errors.New("invalid session renewal threshold: " + err.Error())
	}
	c.RenewalThreshold = renewalThreshold

	return nil
}

type JwtConfig struct {
	KeyID string `json:"keyId"`
	// Algorithm is the primary signing algorithm: every token is signed with
	// it unless an OpenID Connect client asks for one of SigningKeys.
	// One of RS256/384/512, PS256/384/512, ES256/384/512 or the post-quantum
	// ML-DSA-44/65/87 (RFC 9964). A missing key file is generated.
	Algorithm           string   `json:"algorithm" default:"RS256"`
	AcceptingAlgorithms []string `json:"acceptingAlgorithms"`
	Issuer              string   `json:"issuer"`
	AcceptingIssuers    []string `json:"acceptingIssuers"`
	PrivateKeyPath      string   `json:"privateKeyPath" default:"./jwt.key"`
	PublicKeyPath       string   `json:"publicKeyPath"`
	// SigningKeys are keys besides the primary one, all published in the JWKS.
	//
	// An entry with a privateKeyPath is a signing key, at most one per
	// algorithm, offered in discovery. An OpenID Connect client opts into one
	// through its id_token_signed_response_alg; its ID and logout tokens are
	// then signed with that key. OpenID Connect requires RS256, so keep an
	// RS256 key here when the primary algorithm is not RS256.
	//
	// An entry with only a publicKeyPath verifies tokens but signs none, such
	// as a key retired by a rotation.
	SigningKeys []JwtSigningKeyConfig `json:"signingKeys"`

	// ClaimsNamespace prefixes Meiling's private claims (token_type,
	// grant_type, ...) in issued tokens. Empty uses the build's default.
	ClaimsNamespace string `json:"claimsNamespace"`
	// AcceptingClaimsNamespaces are extra namespaces honored when reading
	// tokens, so tokens issued before a namespace change stay valid.
	AcceptingClaimsNamespaces []string `json:"acceptingClaimsNamespaces"`

	JwtDeprecatedConfig `json:",squash"`
}

// JwtDeprecatedConfig holds JWT settings kept only so older configuration
// files still load. Each is tagged deprecated, so setting it logs a warning
// (see MeilingConfig.WarnDeprecated). MigrateLegacy moves them to their replacements and clears
// them, so nothing else reads them.
type JwtDeprecatedConfig struct {
	// Deprecated: use SigningKeys entries with only a publicKeyPath.
	AdditionalPublicKeyPaths []string `json:"additionalPublicKeyPaths,omitempty" deprecated:"list the keys under token.jwt.signingKeys with only a publicKeyPath"`
}

// JwtSigningKeyConfig is one key besides the primary JWT signing key.
type JwtSigningKeyConfig struct {
	// Algorithm is required for a signing key. For a verification-only key it
	// is optional: ECDSA and ML-DSA keys determine it.
	Algorithm string `json:"algorithm,omitempty"`
	// PrivateKeyPath makes the entry a signing key. A missing file is generated.
	PrivateKeyPath string `json:"privateKeyPath,omitempty"`
	PublicKeyPath  string `json:"publicKeyPath,omitempty"`
	KeyID          string `json:"keyId,omitempty"`
}

// IsSigning reports whether the entry signs tokens, not only verifies them.
func (k JwtSigningKeyConfig) IsSigning() bool {
	return k.PrivateKeyPath != ""
}

func (c *JwtConfig) PostProcess() error {
	c.MigrateLegacy()

	if c.Algorithm != "" {
		c.Algorithm = strings.ToUpper(c.Algorithm)
	}
	for i := range c.AcceptingAlgorithms {
		c.AcceptingAlgorithms[i] = strings.ToUpper(c.AcceptingAlgorithms[i])
	}
	for i := range c.SigningKeys {
		key := &c.SigningKeys[i]
		key.Algorithm = strings.ToUpper(key.Algorithm)
		if key.IsSigning() && key.Algorithm == "" {
			return fmt.Errorf("token.jwt.signingKeys[%d]: algorithm is required with privateKeyPath", i)
		}
		if !key.IsSigning() && key.PublicKeyPath == "" {
			return fmt.Errorf("token.jwt.signingKeys[%d]: privateKeyPath or publicKeyPath is required", i)
		}
	}

	return nil
}

// MigrateLegacy moves deprecated settings (JwtDeprecatedConfig) to their
// replacements and clears them. PostProcess calls it; running it again does
// nothing.
func (c *JwtConfig) MigrateLegacy() {
	if paths := c.AdditionalPublicKeyPaths; len(paths) > 0 {
		for _, path := range paths {
			path = strings.TrimSpace(path)
			if path == "" || slices.ContainsFunc(c.SigningKeys, func(k JwtSigningKeyConfig) bool { return k.PublicKeyPath == path }) {
				continue
			}
			c.SigningKeys = append(c.SigningKeys, JwtSigningKeyConfig{PublicKeyPath: path})
		}
		c.AdditionalPublicKeyPaths = nil
	}
}
