package config

import (
	"testing"
	"time"
)

func TestTokenConfigPostProcessDefaults(t *testing.T) {
	t.Parallel()

	cfg := TokenConfig{}
	if err := cfg.PostProcess(); err != nil {
		t.Fatalf("PostProcess: %v", err)
	}
	if cfg.Session.Duration != 120*time.Hour {
		t.Fatalf("Duration = %v, want 120h", cfg.Session.Duration)
	}
	if cfg.Session.RenewalThreshold != 36*time.Hour {
		t.Fatalf("RenewalThreshold = %v, want 36h", cfg.Session.RenewalThreshold)
	}
	if cfg.AccessToken.Duration != time.Hour {
		t.Fatalf("AccessToken.Duration = %v, want 1h", cfg.AccessToken.Duration)
	}
	if cfg.RefreshToken.Duration != 168*time.Hour {
		t.Fatalf("RefreshToken.Duration = %v, want 168h", cfg.RefreshToken.Duration)
	}
	if cfg.OwnershipToken.Duration != time.Hour {
		t.Fatalf("OwnershipToken.Duration = %v, want 1h", cfg.OwnershipToken.Duration)
	}
	if cfg.OwnershipChallenge.Duration != 10*time.Minute {
		t.Fatalf("OwnershipChallenge.Duration = %v, want 10m", cfg.OwnershipChallenge.Duration)
	}
	if cfg.AuthorizationCode.Duration != 10*time.Minute {
		t.Fatalf("AuthorizationCode.Duration = %v, want 10m", cfg.AuthorizationCode.Duration)
	}
	if cfg.DeviceCode.Duration != 15*time.Minute {
		t.Fatalf("DeviceCode.Duration = %v, want 15m", cfg.DeviceCode.Duration)
	}
	if cfg.ResourceRegister.Duration != 10*time.Minute {
		t.Fatalf("ResourceRegister.Duration = %v, want 10m", cfg.ResourceRegister.Duration)
	}
	if cfg.IDToken.Duration != 24*time.Hour {
		t.Fatalf("IDToken.Duration = %v, want 24h", cfg.IDToken.Duration)
	}
}

func TestTokenConfigPostProcessConfiguredValues(t *testing.T) {
	t.Parallel()

	cfg := TokenConfig{
		Session: SessionConfig{
			DurationString:         "12h",
			RenewalThresholdString: "36h",
		},
		AccessToken: ManagedTokenConfig{
			DurationString: "30m",
		},
		RefreshToken: ManagedTokenConfig{
			DurationString: "48h",
		},
		OwnershipToken: ManagedTokenConfig{
			DurationString: "2h",
		},
		OwnershipChallenge: ManagedTokenConfig{
			DurationString: "15m",
		},
		AuthorizationCode: ManagedTokenConfig{
			DurationString: "7m",
		},
		DeviceCode: ManagedTokenConfig{
			DurationString: "9m",
		},
		ResourceRegister: ManagedTokenConfig{
			DurationString: "12m",
		},
		IDToken: ManagedTokenConfig{
			DurationString: "6h",
		},
	}
	if err := cfg.PostProcess(); err != nil {
		t.Fatalf("PostProcess: %v", err)
	}
	if cfg.Session.Duration != 12*time.Hour {
		t.Fatalf("Duration = %v, want 12h", cfg.Session.Duration)
	}
	if cfg.Session.RenewalThreshold != 36*time.Hour {
		t.Fatalf("RenewalThreshold = %v, want 36h", cfg.Session.RenewalThreshold)
	}
	if cfg.AccessToken.Duration != 30*time.Minute {
		t.Fatalf("AccessToken.Duration = %v, want 30m", cfg.AccessToken.Duration)
	}
	if cfg.RefreshToken.Duration != 48*time.Hour {
		t.Fatalf("RefreshToken.Duration = %v, want 48h", cfg.RefreshToken.Duration)
	}
	if cfg.OwnershipToken.Duration != 2*time.Hour {
		t.Fatalf("OwnershipToken.Duration = %v, want 2h", cfg.OwnershipToken.Duration)
	}
	if cfg.OwnershipChallenge.Duration != 15*time.Minute {
		t.Fatalf("OwnershipChallenge.Duration = %v, want 15m", cfg.OwnershipChallenge.Duration)
	}
	if cfg.AuthorizationCode.Duration != 7*time.Minute {
		t.Fatalf("AuthorizationCode.Duration = %v, want 7m", cfg.AuthorizationCode.Duration)
	}
	if cfg.DeviceCode.Duration != 9*time.Minute {
		t.Fatalf("DeviceCode.Duration = %v, want 9m", cfg.DeviceCode.Duration)
	}
	if cfg.ResourceRegister.Duration != 12*time.Minute {
		t.Fatalf("ResourceRegister.Duration = %v, want 12m", cfg.ResourceRegister.Duration)
	}
	if cfg.IDToken.Duration != 6*time.Hour {
		t.Fatalf("IDToken.Duration = %v, want 6h", cfg.IDToken.Duration)
	}
}

func TestJwtConfigMigrateLegacyAdditionalPublicKeyPaths(t *testing.T) {
	t.Parallel()

	cfg := JwtConfig{
		SigningKeys:         []JwtSigningKeyConfig{{PublicKeyPath: "kept.pub"}},
		JwtDeprecatedConfig: JwtDeprecatedConfig{AdditionalPublicKeyPaths: []string{"old.pub", " ", "kept.pub"}},
	}
	if err := cfg.PostProcess(); err != nil {
		t.Fatalf("PostProcess: %v", err)
	}

	want := []JwtSigningKeyConfig{{PublicKeyPath: "kept.pub"}, {PublicKeyPath: "old.pub"}}
	if len(cfg.SigningKeys) != len(want) || cfg.SigningKeys[0] != want[0] || cfg.SigningKeys[1] != want[1] {
		t.Fatalf("SigningKeys = %+v, want %+v", cfg.SigningKeys, want)
	}
	if cfg.AdditionalPublicKeyPaths != nil {
		t.Fatalf("AdditionalPublicKeyPaths = %v, want it cleared", cfg.AdditionalPublicKeyPaths)
	}

	cfg.MigrateLegacy()
	if len(cfg.SigningKeys) != len(want) {
		t.Fatalf("a second MigrateLegacy changed SigningKeys: %+v", cfg.SigningKeys)
	}
}

func TestJwtConfigPostProcessValidatesSigningKeys(t *testing.T) {
	t.Parallel()

	for _, key := range []JwtSigningKeyConfig{
		{PrivateKeyPath: "k.key"},
		{Algorithm: "RS256"},
	} {
		cfg := JwtConfig{SigningKeys: []JwtSigningKeyConfig{key}}
		if err := cfg.PostProcess(); err == nil {
			t.Errorf("PostProcess accepted %+v", key)
		}
	}
}

func TestDeprecatedSettingsFindsSetDeprecatedFields(t *testing.T) {
	t.Parallel()

	cfg := MeilingConfig{}
	if found := cfg.DeprecatedSettings(); len(found) != 0 {
		t.Fatalf("DeprecatedSettings of an empty config = %+v", found)
	}

	cfg.TokenConfig.JWT.AdditionalPublicKeyPaths = []string{"old.pub"}
	found := cfg.DeprecatedSettings()
	if len(found) != 1 || found[0].Path != "token.jwt.additionalPublicKeyPaths" || found[0].Replacement == "" {
		t.Fatalf("DeprecatedSettings = %+v, want token.jwt.additionalPublicKeyPaths", found)
	}
}

type deprecatedSectionForTest struct {
	Old string `json:"old" deprecated:"use new"`
	New string `json:"new"`
}

func TestDeprecatedSettingsScansSections(t *testing.T) {
	t.Parallel()

	cfg := MeilingConfig{Sections: map[string]any{"vendor.thing": deprecatedSectionForTest{Old: "x"}}}
	found := cfg.DeprecatedSettings()
	if len(found) != 1 || found[0].Path != "vendor.thing.old" || found[0].Replacement != "use new" {
		t.Fatalf("DeprecatedSettings = %+v, want vendor.thing.old", found)
	}
}
