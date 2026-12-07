package test

import (
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"testing"

	"github.com/go-jose/go-jose/v4"
	gojwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/meili-NG/meiliNG/v2/pkg/config"
	"github.com/meili-NG/meiliNG/v2/pkg/tokens"
)

// newPQCEnv runs an instance signing with RS256 by default and offering an
// ML-DSA-65 key to clients that ask for it.
func newPQCEnv(t *testing.T) *featureEnv {
	t.Helper()
	dir := t.TempDir()
	return newFeatureEnvWithConfig(t, func(cfg *config.MeilingConfig) {
		cfg.TokenConfig.JWT.SigningKeys = []config.JwtSigningKeyConfig{{
			Algorithm:      "ml-dsa-65",
			PrivateKeyPath: filepath.Join(dir, "jwt-mldsa65.key"),
			PublicKeyPath:  filepath.Join(dir, "jwt-mldsa65.pub"),
		}}
	})
}

func fetchJWKS(t *testing.T, env *featureEnv) jose.JSONWebKeySet {
	t.Helper()
	resp := mustJSONRequest(t, env.server, http.MethodGet, "/v2/jwks", nil, nil)
	var set jose.JSONWebKeySet
	decodeJSONBody(t, resp, &set)
	return set
}

var allJWTAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87,
}

// verifyWithJWKS checks token against the published JWKS the way a relying
// party would: find the key by kid and verify with it. It returns the alg.
func verifyWithJWKS(t *testing.T, set jose.JSONWebKeySet, token string) jose.SignatureAlgorithm {
	t.Helper()
	parsed, err := gojwt.ParseSigned(token, allJWTAlgorithms)
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}
	header := parsed.Headers[0]
	keys := set.Key(header.KeyID)
	if len(keys) != 1 {
		t.Fatalf("%d JWKS keys with kid %q", len(keys), header.KeyID)
	}
	if keys[0].Algorithm != header.Algorithm {
		t.Fatalf("JWKS key alg %q, token alg %q", keys[0].Algorithm, header.Algorithm)
	}
	var claims map[string]any
	if err := parsed.Claims(keys[0].Key, &claims); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	return jose.SignatureAlgorithm(header.Algorithm)
}

func TestDiscoveryAndJWKSOfferEverySigningAlgorithm(t *testing.T) {
	env := newPQCEnv(t)

	resp := mustJSONRequest(t, env.server, http.MethodGet, "/.well-known/openid-configuration", nil, nil)
	var discovery struct {
		Algs []string `json:"id_token_signing_alg_values_supported"`
	}
	decodeJSONBody(t, resp, &discovery)
	if !slices.Equal(discovery.Algs, []string{"RS256", "ML-DSA-65"}) {
		t.Fatalf("id_token_signing_alg_values_supported = %v, want [RS256 ML-DSA-65]", discovery.Algs)
	}

	resp = mustJSONRequest(t, env.server, http.MethodGet, "/v2/jwks", nil, nil)
	var raw struct {
		Keys []map[string]any `json:"keys"`
	}
	decodeJSONBody(t, resp, &raw)
	types := map[string]any{}
	for _, key := range raw.Keys {
		types[key["kty"].(string)] = key["alg"]
	}
	if len(raw.Keys) != 2 || types["RSA"] != "RS256" || types["AKP"] != "ML-DSA-65" {
		t.Fatalf("JWKS = %+v, want an RS256 RSA key and an ML-DSA-65 AKP key", raw.Keys)
	}
}

func TestClientChoosesMLDSASignedIDTokens(t *testing.T) {
	env := newPQCEnv(t)
	f := newSignedInFixture(t, env)
	settings := "/v2/apps/" + f.client.clientID.String() + "/oauth2/token-signing/"

	resp := mustJSONRequest(t, env.server, http.MethodPut, settings, map[string]any{"idTokenSignedResponseAlg": "ML-DSA-87"}, adminHeaders())
	if raw, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT an algorithm without a key = %d %s, want 400", resp.StatusCode, raw)
	}
	resp.Body.Close()

	resp = mustJSONRequest(t, env.server, http.MethodPut, settings, map[string]any{"idTokenSignedResponseAlg": "ml-dsa-65"}, adminHeaders())
	var saved struct {
		Alg       string   `json:"idTokenSignedResponseAlg"`
		Available []string `json:"availableAlgorithms"`
	}
	decodeJSONBody(t, resp, &saved)
	if saved.Alg != "ML-DSA-65" || !slices.Equal(saved.Available, []string{"RS256", "ML-DSA-65"}) {
		t.Fatalf("PUT token signing = %+v", saved)
	}

	resp = mustJSONRequest(t, env.server, http.MethodPost, f.query("&approve=true"), nil, bearerHeaders(f.session))
	var authorized struct {
		Code string `json:"code"`
	}
	decodeJSONBody(t, resp, &authorized)
	resp = mustFormRequest(t, env.server, http.MethodPost, "/v2/oauth2/token", url.Values{
		"client_id": {f.client.clientID.String()}, "client_secret": {f.client.secret},
		"code": {authorized.Code}, "grant_type": {"authorization_code"},
	}, nil)
	var issued issuedTokens
	decodeJSONBody(t, resp, &issued)
	if issued.IDToken == "" {
		t.Fatal("no ID token issued")
	}

	if alg := verifyWithJWKS(t, fetchJWKS(t, env), issued.IDToken); alg != jose.MLDSA65 {
		t.Fatalf("ID token alg = %s, want ML-DSA-65", alg)
	}

	// Meiling itself accepts the token back, as it does an id_token_hint.
	if _, err := env.app.TokenServices().JWT().ParseTokenClaims(issued.IDToken); err != nil {
		t.Fatalf("ParseTokenClaims(ID token): %v", err)
	}

	// Other tokens keep the primary algorithm.
	if alg := verifyWithJWKS(t, fetchJWKS(t, env), issued.AccessToken); alg != jose.RS256 {
		t.Fatalf("access token alg = %s, want RS256", alg)
	}

	logoutToken, err := tokens.GenerateLogoutToken(env.app.TokenServices(), f.client.clientID.String(), saved.Alg, f.userID, "sid")
	if err != nil {
		t.Fatal(err)
	}
	if alg := verifyWithJWKS(t, fetchJWKS(t, env), logoutToken); alg != jose.MLDSA65 {
		t.Fatalf("logout token alg = %s, want ML-DSA-65", alg)
	}
}

// An instance can sign everything with ML-DSA, for deployments whose relying
// parties all verify it.
func TestMLDSAPrimaryAlgorithm(t *testing.T) {
	env := newFeatureEnvWithConfig(t, func(cfg *config.MeilingConfig) {
		cfg.TokenConfig.JWT.Algorithm = "ML-DSA-44"
	})
	f := newSignedInFixture(t, env)

	resp := mustJSONRequest(t, env.server, http.MethodPost, f.query("&approve=true&access_type=offline"), nil, bearerHeaders(f.session))
	var authorized struct {
		Code string `json:"code"`
	}
	decodeJSONBody(t, resp, &authorized)
	resp = mustFormRequest(t, env.server, http.MethodPost, "/v2/oauth2/token", url.Values{
		"client_id": {f.client.clientID.String()}, "client_secret": {f.client.secret},
		"code": {authorized.Code}, "grant_type": {"authorization_code"},
	}, nil)
	var issued issuedTokens
	decodeJSONBody(t, resp, &issued)
	if issued.RefreshToken == "" || issued.IDToken == "" {
		t.Fatalf("tokens = %+v, want refresh and ID tokens", issued)
	}

	keys := fetchJWKS(t, env)
	for _, token := range []string{f.session, issued.AccessToken, issued.RefreshToken, issued.IDToken} {
		if alg := verifyWithJWKS(t, keys, token); alg != jose.MLDSA44 {
			t.Fatalf("token alg = %s, want ML-DSA-44", alg)
		}
	}

	// The access token works against the API.
	resp = mustJSONRequest(t, env.server, http.MethodGet, "/v2/oauth2/userinfo", nil, bearerHeaders(issued.AccessToken))
	if raw, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo = %d %s", resp.StatusCode, raw)
	}
	resp.Body.Close()
}
