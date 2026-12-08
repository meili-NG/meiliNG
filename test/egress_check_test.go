package test

import (
	"io"
	"net/http"
	"testing"

	"github.com/meili-NG/meiliNG/v2/internal/database"
	"github.com/meili-NG/meiliNG/v2/pkg/config"
)

func putBackchannelURI(t *testing.T, env *featureEnv, client oauthClientSeed, uri string) (int, string) {
	t.Helper()
	resp := mustJSONRequest(t, env.server, http.MethodPut, "/v2/apps/"+client.clientID.String()+"/oauth2/logout/",
		map[string]any{"postLogoutRedirectUris": []string{}, "backchannelLogoutUri": uri}, adminHeaders())
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(raw)
}

func TestEgressCheckOnBackchannelLogoutURI(t *testing.T) {
	for _, adminOverride := range []bool{false, true} {
		env := newFeatureEnvWithConfig(t, func(cfg *config.MeilingConfig) {
			cfg.EgressConfig.Check = config.EgressCheckConfig{
				Enable:        true,
				BlockPrivate:  true,
				Allow:         []string{"10.20.0.0/16"},
				Deny:          []string{"10.20.9.0/24"},
				AdminOverride: adminOverride,
			}
		})

		// seedOAuthClient makes an application without a user owner, as an
		// admin does; giving it one makes it a user's.
		userApp := seedOAuthClient(t, env, true, true)
		userID := mustCreateUser(t, env, "egress"+uniqueSuffix(), "egress-password-123", "egress"+uniqueSuffix()+"@example.com")
		if err := env.db.Model(&database.Application{}).Where("id = ?", userApp.clientID).Update("owner_id", userID).Error; err != nil {
			t.Fatal(err)
		}
		adminApp := seedOAuthClient(t, env, true, true)

		for _, c := range []struct {
			uri  string
			want int
		}{
			{"http://127.0.0.1:8080/admin", http.StatusBadRequest},
			{"http://169.254.169.254/latest/meta-data", http.StatusBadRequest},
			{"http://10.20.1.5/logout", http.StatusOK},
			{"http://10.20.9.5/logout", http.StatusBadRequest},
			{"https://203.0.113.10/logout", http.StatusOK},
		} {
			if status, raw := putBackchannelURI(t, env, userApp, c.uri); status != c.want {
				t.Errorf("adminOverride=%v: user app PUT %s = %d %s, want %d", adminOverride, c.uri, status, raw, c.want)
			}
		}

		want := http.StatusBadRequest
		if adminOverride {
			want = http.StatusOK
		}
		if status, raw := putBackchannelURI(t, env, adminApp, "http://127.0.0.1:8080/admin"); status != want {
			t.Errorf("adminOverride=%v: admin app PUT loopback = %d %s, want %d", adminOverride, status, raw, want)
		}
	}
}

func TestEgressCheckDisabledByDefault(t *testing.T) {
	env := newFeatureEnv(t)
	if status, raw := putBackchannelURI(t, env, seedOAuthClient(t, env, true, true), "http://127.0.0.1:8080/admin"); status != http.StatusOK {
		t.Fatalf("PUT loopback with the check off = %d %s, want 200", status, raw)
	}
}
