package test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/meili-NG/meiliNG/v2/pkg/config"
)

// The admin probe names the calling credential without revealing it, and a
// user session is never an admin.
func TestAdminProbeNamesTheCredential(t *testing.T) {
	env := newFeatureEnv(t)

	resp := mustJSONRequest(t, env.server, http.MethodGet, "/v2/admin/", nil, adminHeaders())
	var probe struct {
		Admin bool   `json:"admin"`
		Kind  string `json:"kind"`
		Actor string `json:"actor"`
	}
	decodeJSONBody(t, resp, &probe)
	if resp.StatusCode != http.StatusOK || !probe.Admin || probe.Kind != "admin_token" ||
		!strings.HasPrefix(probe.Actor, "admin_token:") || len(probe.Actor) != len("admin_token:")+8 {
		t.Fatalf("admin probe = %d %+v", resp.StatusCode, probe)
	}
	if strings.Contains(probe.Actor, "test-admin-token") {
		t.Fatalf("the actor reveals the token: %q", probe.Actor)
	}

	session := mustCreateSessionToken(t, env)
	resp = mustJSONRequest(t, env.server, http.MethodGet, "/v2/admin/", nil, bearerHeaders(session))
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("a user session passed the admin probe")
	}
}

// admin.accept decides which admin credentials count; a listed token of a
// kind left out is no admin.
func TestAdminAcceptList(t *testing.T) {
	env := newFeatureEnvWithConfig(t, func(cfg *config.MeilingConfig) {
		cfg.AdminConfig.Accept = []string{config.AdminAcceptBootstrap}
	})
	resp := mustJSONRequest(t, env.server, http.MethodGet, "/v2/admin/", nil, adminHeaders())
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("an admin.adminTokens token was admin without token in admin.accept")
	}

	cfg := &config.MeilingConfig{}
	cfg.AdminConfig.Accept = []string{"tokens"}
	if err := cfg.AdminConfig.Validate(); err == nil {
		t.Fatal("an unknown admin.accept kind was accepted")
	}
}

// A user an admin marked as one is an admin when their session is sent as an
// admin credential, and only then.
func TestAdminUserSession(t *testing.T) {
	env := newFeatureEnvWithConfig(t, func(cfg *config.MeilingConfig) {
		cfg.AdminConfig.Accept = append(cfg.AdminConfig.Accept, config.AdminAcceptUser)
	})
	username := "admin" + uniqueSuffix()
	userID := mustCreateUser(t, env, username, "admin-password-123", username+"@example.com")
	session := mustCreateSessionToken(t, env)
	mustCompletePasswordSignIn(t, env, session, username, "admin-password-123", nil)
	asAdmin := map[string]string{"Authorization": "Meiling-Admin-Token " + session}

	probe := func(headers map[string]string) int {
		t.Helper()
		resp := mustJSONRequest(t, env.server, http.MethodGet, "/v2/admin/", nil, headers)
		resp.Body.Close()
		return resp.StatusCode
	}
	setAdmin := func(headers map[string]string, admin bool) int {
		t.Helper()
		resp := mustJSONRequest(t, env.server, http.MethodPut, "/v2/users/"+userID+"/", map[string]any{"isAdmin": admin}, headers)
		resp.Body.Close()
		return resp.StatusCode
	}

	if status := probe(asAdmin); status == http.StatusOK {
		t.Fatal("a user not marked as an admin passed the admin probe")
	}
	if status := setAdmin(bearerHeaders(session), true); status == http.StatusOK {
		t.Fatal("a user made themselves an admin")
	}
	if status := setAdmin(adminHeaders(), true); status != http.StatusOK {
		t.Fatalf("admin PUT isAdmin = %d", status)
	}

	resp := mustJSONRequest(t, env.server, http.MethodGet, "/v2/users/"+userID+"/", nil, adminHeaders())
	var user struct {
		IsAdmin bool `json:"isAdmin"`
	}
	decodeJSONBody(t, resp, &user)
	if !user.IsAdmin {
		t.Fatal("the user is not serialized as an admin")
	}

	resp = mustJSONRequest(t, env.server, http.MethodGet, "/v2/admin/", nil, asAdmin)
	var got struct {
		Kind  string `json:"kind"`
		Actor string `json:"actor"`
	}
	decodeJSONBody(t, resp, &got)
	if resp.StatusCode != http.StatusOK || got.Kind != "user" || got.Actor != "user:"+userID {
		t.Fatalf("admin probe as the admin user = %d %+v", resp.StatusCode, got)
	}
	if status := probe(bearerHeaders(session)); status == http.StatusOK {
		t.Fatal("the admin user's session passed the admin probe sent as a session")
	}

	if status := setAdmin(asAdmin, false); status != http.StatusOK {
		t.Fatalf("admin user PUT isAdmin=false = %d", status)
	}
	if status := probe(asAdmin); status == http.StatusOK {
		t.Fatal("a user no longer an admin passed the admin probe")
	}
}

// Without user in admin.accept, an admin user's session is no admin.
func TestAdminUserNotAccepted(t *testing.T) {
	env := newFeatureEnvWithConfig(t, func(cfg *config.MeilingConfig) {
		cfg.AdminConfig.Accept = []string{config.AdminAcceptToken}
	})
	username := "admin" + uniqueSuffix()
	userID := mustCreateUser(t, env, username, "admin-password-123", username+"@example.com")
	session := mustCreateSessionToken(t, env)
	mustCompletePasswordSignIn(t, env, session, username, "admin-password-123", nil)

	resp := mustJSONRequest(t, env.server, http.MethodPut, "/v2/users/"+userID+"/", map[string]any{"isAdmin": true}, adminHeaders())
	resp.Body.Close()
	resp = mustJSONRequest(t, env.server, http.MethodGet, "/v2/admin/", nil, map[string]string{"Authorization": "Meiling-Admin-Token " + session})
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("an admin user's session was admin without user in admin.accept")
	}
}
