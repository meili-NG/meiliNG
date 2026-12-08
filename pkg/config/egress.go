package config

import (
	"fmt"

	"github.com/meili-NG/meiliNG/v2/pkg/egress"
)

// EgressConfig governs the destinations users may register for Meiling to
// call, such as back-channel logout URIs.
type EgressConfig struct {
	Check EgressCheckConfig `json:"check"`
}

// EgressCheckConfig is checked when a user registers a destination.
type EgressCheckConfig struct {
	// Enable turns the check on. Off, any http(s) destination is accepted.
	Enable bool `json:"enable"`
	// BlockPrivate rejects destinations resolving to loopback, private,
	// link-local, CGNAT or unspecified addresses unless Allow lists them.
	BlockPrivate bool `json:"blockPrivate" default:"true"`
	// Allow lists CIDRs, IP addresses and host names (*.example.com for any
	// subdomain) that pass even when private.
	Allow []string `json:"allow"`
	// Deny lists CIDRs, IP addresses and host names that never pass, Allow
	// notwithstanding.
	Deny []string `json:"deny"`
	// AdminOverride skips the check for applications an admin owns, that is
	// applications without a user owner.
	AdminOverride bool `json:"adminOverride"`
}

// Checker returns the checker the configuration describes.
func (c EgressCheckConfig) Checker() (*egress.Checker, error) {
	allow, err := egress.ParseRules(c.Allow)
	if err != nil {
		return nil, fmt.Errorf("egress.check.allow: %w", err)
	}
	deny, err := egress.ParseRules(c.Deny)
	if err != nil {
		return nil, fmt.Errorf("egress.check.deny: %w", err)
	}
	return &egress.Checker{BlockPrivate: c.BlockPrivate, Allow: allow, Deny: deny}, nil
}

// PostProcess rejects allow and deny entries that do not parse.
func (c EgressConfig) PostProcess() error {
	_, err := c.Check.Checker()
	return err
}
