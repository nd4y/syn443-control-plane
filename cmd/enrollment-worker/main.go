// Separate publication role. Only owner-authored grants and independently verified receipts are signed.
package main

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func activePublicationGrants(configured []enrollment.Grant, c enrollment.Config, now time.Time) (map[string]enrollment.Grant, error) {
	if err := c.ValidatePreviousDevice(); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(configured))
	active := make(map[string]enrollment.Grant, len(configured))
	for _, grant := range configured {
		if !c.MatchesDeviceGrant(grant) || grant.Subject == "" || grant.Until <= 0 {
			return nil, identity.ErrInvalid
		}
		owner := enrollment.Owner(grant.Issuer, grant.Subject)
		if _, exists := seen[owner]; exists {
			return nil, identity.ErrInvalid
		}
		seen[owner] = struct{}{}
		// Below the minimum policy lifetime this entry cannot publish.
		if grant.Until < (now.UnixMilli()+30_000+999)/1000 {
			continue
		}
		if err := c.ValidatePublicationGrant(grant, now); err != nil {
			return nil, err
		}
		active[owner] = grant
	}
	return active, nil
}

func run() error {
	configuration, e := readConfigurationStartup(os.Getenv, deviceprovisioning.ReadConfigurationRuntime)
	if e != nil {
		return e
	}
	supportStatus, e := readSupportStatusPolicyStartup(os.Getenv, configuration, supportstatusauthority.FileEpochHead)
	if e != nil {
		return e
	}
	c, e := enrollment.ReadConfig(os.Getenv("SYN443_ENROLLMENT_CONFIG"))
	if e != nil {
		return e
	}
	store, e := enrollment.OpenStore(c)
	if e != nil {
		return e
	}
	defer store.DB.Close()
	store.PreviousDevice = c.PreviousDevice
	raw, e := enrollment.PrivateFile(os.Getenv("SYN443_ENROLLMENT_GRANTS"), 524288)
	if e != nil {
		return e
	}
	var grants []enrollment.Grant
	if identity.DecodeOperatorDocument(raw, &grants) != nil || len(grants) < 1 || len(grants) > 128 {
		return identity.ErrInvalid
	}
	activeGrants, e := activePublicationGrants(grants, c, time.Now())
	if e != nil {
		return e
	}
	if len(activeGrants) < len(grants) {
		fmt.Fprintln(os.Stderr, "enrollment_worker_expired_grants_skipped")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reconnectHead, e := readSupportReconnectPolicyStartup(ctx, os.Getenv(deviceprovisioning.SupportReconnectEpochEnvironment), configuration)
	if e != nil {
		return e
	}
	archiveHead, e := readSupportArchivePolicyStartup(ctx, os.Getenv(deviceprovisioning.SupportArchiveEpochEnvironment), configuration)
	if e != nil {
		return e
	}
	routeRuntime, e := readRouteDiagnosticPolicyStartup(ctx,
		os.Getenv(deviceprovisioning.SupportRouteDiagnosticEpochEnvironment), os.Getenv(deviceprovisioning.SupportRouteDiagnosticClientEnvironment), configuration)
	if e != nil {
		return e
	}
	check, cancelRole := context.WithTimeout(ctx, 5*time.Second)
	e = store.RuntimeRole(check, true)
	cancelRole()
	if e != nil {
		return e
	}
	provider, e := identity.NewProvider(ctx, c.Issuer, c.Audience, c.ClientID, nil, c.FixtureHTTP)
	if e != nil {
		return e
	}
	key, e := enrollment.PrivateKey(os.Getenv("SYN443_POLICY_SIGNING_KEY_FILE"))
	if e != nil {
		return e
	}
	deviceVerifier, e := c.DeviceVerifier(ctx, nil, provider)
	if e != nil {
		return e
	}
	p := enrollment.Publisher{Store: store, Verifier: deviceVerifier, Grants: activeGrants, Key: key, KeyID: os.Getenv("SYN443_POLICY_KEY_ID"), Origin: c.Origin}
	var brokerRoots map[string]*ecdsa.PublicKey
	if c.OverlayBrokerEnabled {
		resources, err := enrollment.ReadBrokerPolicyResources(os.Getenv("SYN443_OVERLAY_POLICY_RESOURCES"))
		if err != nil {
			return err
		}
		p.Brokers, err = enrollment.NewBrokerPolicies(store, c.OverlayServiceID, resources)
		if err != nil {
			return err
		}
		brokerRoots, err = enrollment.PublicRoots(c)
		if err != nil {
			return err
		}
	}
	var invites *deviceprovisioning.Invitations
	if path := os.Getenv("SYN443_INVITATION_CONFIG"); path != "" {
		ic, err := invitation.ReadConfig(path, time.Now())
		if err != nil || ic.IdentityOrigin != c.Origin || ic.Issuer != c.Issuer {
			return identity.ErrInvalid
		}
		is, err := invitation.NewStore(store.DB, ic.Key())
		if err != nil {
			return err
		}
		check, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = is.RuntimeRole(check, "syn443_identity_publisher")
		cancel()
		if err != nil {
			return err
		}
		verification, err := ic.Verification(ctx)
		if err != nil {
			return err
		}
		invites = &deviceprovisioning.Invitations{Identity: store, Invitations: is, Verification: verification, Grants: p.Grants}
		p.InvitationApproval = invites
	}
	configurationPublisher, e := configuration.install(ctx, &p, os.Getenv, defaultConfigurationStartupDependencies())
	if e != nil {
		return e
	}
	supportStatusIssuer, e := supportStatus.install(ctx, &p, configuration, c)
	if e != nil {
		return e
	}
	supportReconnectIssuer, e := installSupportReconnectPolicy(ctx, reconnectHead, &p, configuration, c)
	if e != nil {
		return e
	}
	supportArchiveIssuer, e := installSupportArchivePolicy(ctx, archiveHead, &p, configuration, c)
	if e != nil {
		return e
	}
	routeDiagnosticIssuer, e := installRouteDiagnosticPolicy(ctx, routeRuntime, &p, configuration, c)
	if e != nil {
		return e
	}
	var diagnostics *enrollment.DiagnosticPermitPublisher
	if configuration != nil {
		roots, err := configuration.config.PublicRoots()
		if err != nil {
			return err
		}
		diagnostics = &enrollment.DiagnosticPermitPublisher{Store: store, ConfigRoots: roots, Key: p.Key, KeyID: p.KeyID}
	}
	for {
		step, cancel := context.WithTimeout(ctx, 10*time.Second)
		now, e := store.Now(step, time.Now())
		if e == nil && p.Brokers != nil {
			e = p.Brokers.Schedule(step, now)
		}
		if e == nil {
			if invites != nil {
				e = invites.Prepare(step, now)
			}
			if e == nil {
				e = p.RunOnce(step, now)
			}
			if e == nil && p.Brokers != nil {
				e = p.Brokers.DeliverReady(step, &p, brokerRoots, now)
			}
		}
		cancel()
		if configurationPublisher != nil && ctx.Err() == nil {
			// Use a separate deadline AFTER ordinary device publication. Slow or
			// denied admin work cannot consume the device-renewal transaction's
			// budget. Parent cancellation still stops both bounded paths.
			configurationStep, stop := context.WithTimeout(ctx, 10*time.Second)
			configurationNow, err := store.Now(configurationStep, time.Now())
			if err == nil {
				err = configurationPublisher.RunOnce(configurationStep, configurationNow)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "configuration_step_unavailable")
			}
			stop()
			diagnosticStep, stopDiagnostics := context.WithTimeout(ctx, 4*time.Second)
			diagnosticNow, diagnosticErr := store.Now(diagnosticStep, time.Now())
			if diagnosticErr == nil {
				diagnosticErr = configurationPublisher.RunDiagnosticApprovalOnce(diagnosticStep, diagnosticNow)
			}
			if diagnosticErr != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "diagnostic_approval_step_unavailable")
			}
			stopDiagnostics()
		}
		if diagnostics != nil && ctx.Err() == nil {
			diagnosticStep, stopDiagnostics := context.WithTimeout(ctx, 4*time.Second)
			diagnosticNow, diagnosticErr := store.Now(diagnosticStep, time.Now())
			if diagnosticErr == nil {
				diagnosticErr = diagnostics.RunOnce(diagnosticStep, diagnosticNow)
			}
			if diagnosticErr != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "diagnostic_permit_step_unavailable")
			}
			stopDiagnostics()
		}
		if ctx.Err() == nil {
			retentionStep, stopRetention := context.WithTimeout(ctx, 2*time.Second)
			if err := store.PruneDiagnosticResults(retentionStep); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "diagnostic_result_prune_unavailable")
			}
			stopRetention()
		}
		if supportStatusIssuer != nil && ctx.Err() == nil {
			if err := runSupportPolicyStep(ctx, supportStatusIssuer, store.Now); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "support_status_policy_step_unavailable")
			}
		}
		if supportReconnectIssuer != nil && ctx.Err() == nil {
			if err := runSupportPolicyStep(ctx, supportReconnectIssuer, store.Now); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "support_reconnect_policy_step_unavailable")
			}
		}
		if supportArchiveIssuer != nil && ctx.Err() == nil {
			if err := runSupportPolicyStep(ctx, supportArchiveIssuer, store.Now); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "support_archive_policy_step_unavailable")
			}
		}
		if routeDiagnosticIssuer != nil && ctx.Err() == nil {
			if err := runSupportPolicyStep(ctx, routeDiagnosticIssuer, store.Now); err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "support_route_diagnostic_policy_step_unavailable")
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if e != nil {
			fmt.Fprintln(os.Stderr, "publication_step_unavailable")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "enrollment_worker_failed")
		os.Exit(1)
	}
}
