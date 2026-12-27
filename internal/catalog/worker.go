package catalog

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/resources"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// Worker has source read credentials, never signing or enrollment authority.
// FixtureLoopback is an owner process setting, never an API/source field.
type Worker struct {
	Store           *Store
	FixtureLoopback bool
	Clock           func() time.Time
}

func (w *Worker) clock(ctx context.Context) (time.Time, error) {
	now := time.Now()
	if w.Clock != nil {
		now = w.Clock()
	}
	return w.Store.Now(ctx, now)
}
func (w *Worker) ProcessOne(ctx context.Context) (Job, error) {
	if w.Store == nil {
		return Job{}, ErrInvalid
	}
	now, e := w.clock(ctx)
	if e != nil {
		return Job{}, e
	}
	job, e := w.Store.Claim(ctx, now)
	if e != nil || job.ID == "" {
		return job, e
	}
	defer func() {
		if ctx.Err() == nil {
			return
		}
		// The caller has stopped. Return a still-owned claim without turning
		// shutdown into a provider failure. A lost database uses lease expiry.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if at, err := w.clock(cleanup); err == nil {
			_ = w.Store.releaseInterrupted(cleanup, job, at)
		}
	}()
	work, stop := context.WithTimeout(ctx, 40*time.Second)
	defer stop()
	source, salt, secret, payload, e := w.Store.JobInput(work, job, now)
	var profiles []subscriptions.Profile
	var quota subscriptions.Quota
	var cache subscriptions.Cache
	var revalidated *subscriptions.Cache
	if e == nil {
		switch source.Mode {
		case "manual":
			profiles, e = subscriptions.Import(source.ID, salt, source.Format, payload)
		case "device":
			var result deviceProviderMetadata
			var raw []byte
			result, raw, e = readDeviceProviderResult(payload)
			if e != nil {
				break
			}
			switch result.Status {
			case http.StatusUnauthorized, http.StatusForbidden:
				e = subscriptions.ErrAccess
			case http.StatusGone:
				e = subscriptions.ErrRevoked
			}
			if e == nil && providerErrorStatus(result.Status) {
				e = subscriptions.ErrFetch
			}
			if e != nil {
				break
			}
			cache = result.cache()
			quota, e = subscriptions.ParseQuota(result.Quota, now)
			if e == nil {
				e = quota.Restriction(now)
			}
			// A confirmed restriction takes precedence over a rejected body.
			// Keep the quota for the final clock check, never import profiles.
			if e == nil && result.HTML {
				e = subscriptions.ErrInvalid
			}
			if e == nil && result.Empty {
				e = subscriptions.ErrEmpty
			}
			if e != nil {
				break
			}
			if result.Status == http.StatusNotModified {
				var previous Snapshot
				var oldCache subscriptions.Cache
				oldCache, previous, profiles, e = w.Store.SyncCache(work, job, now)
				if e == nil && (previous.ID == "" || previous.SourceRevision != source.Revision ||
					oldCache.ETag == "" && oldCache.LastModified == "") {
					e = subscriptions.ErrInvalid
				}
				if cache.ETag == "" {
					cache.ETag = oldCache.ETag
				}
				if cache.LastModified == "" {
					cache.LastModified = oldCache.LastModified
				}
			} else {
				profiles, e = subscriptions.Import(source.ID, salt, source.Format, raw)
			}
		case "server":
			// A full response never needs the old profile bytes before the
			// request. Resolve a 304 against the locked head at commit time.
			cache, _, _, e = w.Store.syncCache(work, job, now, false)
			if e == nil {
				var c FetchCredential
				c, e = ReadFetchCredential(secret)
				if e == nil {
					var config subscriptions.FetchConfig
					config, e = c.Config(w.FixtureLoopback)
					if e == nil {
						var result subscriptions.Fetched
						result, e = subscriptions.Fetch(work, config, cache, now)
						quota = result.Quota
						if e == nil {
							if result.NotModified {
								sent := cache
								revalidated = &sent
							} else {
								profiles, e = subscriptions.Import(source.ID, salt, source.Format, result.Raw)
							}
							cache = result.Cache
						}
					}
				}
			}
		case "resource":
			client, binding, err := w.Store.ResourceClient(work, job, w.FixtureLoopback, now)
			e = err
			if e == nil {
				profiles, quota, e = readResourceAssignment(work, job, source, salt, binding, client)
			}
		default:
			e = ErrInvalid
		}
	}
	finished, clockErr := w.clock(ctx)
	if clockErr != nil {
		return job, clockErr
	}
	// A live provider denial still applies to this source revision if an
	// administrator promoted another head while the request was in flight.
	if restriction := quota.Restriction(finished); restriction != nil {
		e = restriction
	}
	if e == nil {
		_, e = w.Store.complete(ctx, job, profiles, quota, cache, revalidated, finished)
	}
	if e == nil {
		job.Phase = "succeeded"
		return job, nil
	}
	if !errors.Is(e, ErrStale) {
		if errors.Is(e, ErrUnavailable) || ctx.Err() != nil {
			return job, ErrUnavailable
		}
		reason, permanent := sourceFailure(e)
		switch err := w.Store.Fail(ctx, job, reason, permanent, finished); {
		case err == nil:
			job.Reason, job.Phase = reason, "queued"
			if permanent {
				job.Phase = "failed"
			}
			return job, nil
		case !errors.Is(err, ErrStale):
			return job, err
		}
	}
	job.Phase, job.Reason = "cancelled", "stale_inputs"
	return job, w.Store.Abandon(ctx, job, finished)
}

func readResourceAssignment(ctx context.Context, job Job, source Source, salt []byte, binding resources.Binding, client resources.Adapter) ([]subscriptions.Profile, subscriptions.Quota, error) {
	var none subscriptions.Quota
	if client == nil {
		return nil, none, subscriptions.ErrUnsupported
	}
	defer client.Close()
	// JobInput supplied the source and its salt. ResourceClient separately
	// rechecked the job and read the binding when opening its credentials.
	expected := resources.Binding{ResourceID: source.ResourceID, ExternalUserID: source.ExternalUserID}
	if source.Mode != "resource" || !source.Enabled || !sourceIdentifier.MatchString(source.ID) ||
		source.ID != job.SourceID || source.Revision <= 0 || source.Revision != job.SourceRevision ||
		job.ResourceRevision <= 0 || source.ActiveSnapshot != job.BaseSnapshot ||
		!sourceIdentifier.MatchString(source.ResourceID) || source.ExternalUserID == "" || binding != expected {
		return nil, none, ErrStale
	}
	if !client.Capabilities().SupportsAssignmentRead() {
		return nil, none, subscriptions.ErrUnsupported
	}
	snapshot, err := client.ReadAssignment(ctx, expected)
	if err = snapshot.ValidateRead(expected, err); err != nil {
		return nil, none, err
	}
	// Only a verified assignment can restrict the source. Its quota remains
	// authoritative even if the profile parser rejects the payload.
	quota := subscriptions.Quota{
		Known: true, Used: snapshot.TrafficUsedBytes, Limit: snapshot.TrafficLimitBytes,
		ExpiresAt: snapshot.ExpiresAt.Unix(), ObservedAt: snapshot.ObservedAt.Unix(),
	}
	profiles, err := subscriptions.Import(source.ID, salt, "uri", []byte(strings.Join(snapshot.Links, "\n")))
	return profiles, quota, err
}

func sourceFailure(e error) (string, bool) {
	// Match specific import failures before their shared ErrUnsupported parent.
	// Only the known code can leave the worker, never the input or wrapper text.
	for _, known := range []error{
		subscriptions.ErrInvalid, subscriptions.ErrProtocol, subscriptions.ErrField, subscriptions.ErrXrayUserMetadata,
		subscriptions.ErrUnsupported, subscriptions.ErrAmbiguous, subscriptions.ErrTLS, subscriptions.ErrAccess,
		subscriptions.ErrRevoked, subscriptions.ErrExpired, subscriptions.ErrExhausted, subscriptions.ErrEmpty, subscriptions.ErrSize,
	} {
		if errors.Is(e, known) {
			return known.Error(), true
		}
	}
	var provider *resources.Error
	if errors.As(e, &provider) {
		switch provider.Code {
		case "assignment_revoked":
			return "resource_denied", true
		case "assignment_expired":
			return subscriptions.ErrExpired.Error(), true
		case "access_denied":
			return subscriptions.ErrAccess.Error(), true
		case "tls_validation_failed":
			return subscriptions.ErrTLS.Error(), true
		case "empty_snapshot":
			return subscriptions.ErrEmpty.Error(), true
		case "invalid_response", "identity_mismatch", "invalid_binding", "unsupported_api_version":
			return subscriptions.ErrInvalid.Error(), true
		case "address_not_allowed":
			return subscriptions.ErrAccess.Error(), true
		}
		return "resource_unavailable", !provider.Retryable
	}
	if errors.Is(e, ErrInvalid) {
		return subscriptions.ErrInvalid.Error(), true
	}
	return subscriptions.ErrFetch.Error(), false
}
