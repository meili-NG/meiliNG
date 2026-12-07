package v2

import (
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	serverHelpers "github.com/meili-NG/meiliNG/v2/pkg/server/helpers"
	"github.com/meili-NG/meiliNG/v2/pkg/server/middlewares"
)

// registerOAuth2ClientLogoutRoutes registers an application's OpenID Connect
// logout settings: post-logout redirect URIs and back- and front-channel
// logout URIs.
func (r *V2Router) registerOAuth2ClientLogoutRoutes(oauth2API huma.API) {
	logoutAPI := huma.NewGroup(oauth2API, "/logout")
	logoutAPI.UseMiddleware(middleware.HumaValidateApplicationOwnership("query"))
	ctrl := r.registry.GetOAuth2().GetRedirectURIsController()

	huma.Register(logoutAPI, huma.Operation{
		OperationID: "getOAuth2ClientLogout",
		Method:      http.MethodGet,
		Path:        "/",
		Summary:     "Get an application's logout settings",
		Description: "Post-logout redirect URIs and back- and front-channel logout URIs",
		Tags:        []string{"oauth2_clients"},
		Security:    serverHelpers.SessionSecurity(),
	}, ctrl.HandleGetLogoutSettings)

	huma.Register(logoutAPI, huma.Operation{
		OperationID: "setOAuth2ClientLogout",
		Method:      http.MethodPut,
		Path:        "/",
		Summary:     "Replace an application's logout settings",
		Description: "Replaces the post-logout redirect URIs and the back- and front-channel logout URIs. An empty URI turns that logout off",
		Tags:        []string{"oauth2_clients"},
		Security:    serverHelpers.SessionSecurity(),
	}, ctrl.HandleSetLogoutSettings)
}

// registerOAuth2ClientTokenSigningRoutes registers how an application's
// OpenID Connect ID tokens are signed (id_token_signed_response_alg).
func (r *V2Router) registerOAuth2ClientTokenSigningRoutes(oauth2API huma.API) {
	signingAPI := huma.NewGroup(oauth2API, "/token-signing")
	signingAPI.UseMiddleware(middleware.HumaValidateApplicationOwnership("query"))
	ctrl := r.registry.GetOAuth2().GetRedirectURIsController()

	huma.Register(signingAPI, huma.Operation{
		OperationID: "getOAuth2ClientTokenSigning",
		Method:      http.MethodGet,
		Path:        "/",
		Summary:     "Get an application's token signing settings",
		Description: "The algorithm the application's ID and logout tokens are signed with, and the algorithms the instance can sign with",
		Tags:        []string{"oauth2_clients"},
		Security:    serverHelpers.SessionSecurity(),
	}, ctrl.HandleGetTokenSigning)

	huma.Register(signingAPI, huma.Operation{
		OperationID: "setOAuth2ClientTokenSigning",
		Method:      http.MethodPut,
		Path:        "/",
		Summary:     "Set an application's token signing algorithm",
		Description: "Sets the algorithm (id_token_signed_response_alg) the application's ID and logout tokens are signed with, such as ML-DSA-44 for post-quantum signatures. It must be one the instance has a signing key for; empty uses the primary algorithm",
		Tags:        []string{"oauth2_clients"},
		Security:    serverHelpers.SessionSecurity(),
	}, ctrl.HandleSetTokenSigning)
}
