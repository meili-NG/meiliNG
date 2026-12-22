package api

import (
	"context"
	"errors"
	"time"

	"github.com/meili-NG/meiliNG/v2/pkg/config"
	"github.com/meili-NG/meiliNG/v2/pkg/egress"
	meilingErrors "github.com/meili-NG/meiliNG/v2/pkg/errors"
)

// egressCheckTimeout bounds resolving a destination's host.
const egressCheckTimeout = 5 * time.Second

// checkEgress rejects rawURL, a destination the application registers for
// Meiling to call, if egress.check does not allow it.
func checkEgress(cfg *config.MeilingConfig, applicationID string, rawURL string) error {
	if cfg == nil || !cfg.EgressConfig.Check.Enable {
		return nil
	}

	if cfg.EgressConfig.Check.AdminOverride {
		application, err := findApplicationByID(applicationID)
		if err != nil {
			return err
		}
		if application.OwnerID == nil {
			return nil
		}
	}

	checker, err := cfg.EgressConfig.Check.Checker()
	if err != nil {
		return meilingErrors.NewInternalServerError("invalid egress configuration", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), egressCheckTimeout)
	defer cancel()
	if err := checker.Check(ctx, rawURL); err != nil {
		if errors.Is(err, egress.ErrDenied) {
			return meilingErrors.NewMeilingError(meilingErrors.ErrInvalidRequest, err.Error())
		}
		return meilingErrors.NewInternalServerError("failed to check destination", err)
	}
	return nil
}
