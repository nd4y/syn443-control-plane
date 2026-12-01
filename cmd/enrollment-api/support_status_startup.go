package main

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func loadEnrollmentSupportStatusEpoch(ctx context.Context, epochPath string) (supportstatusauthority.EpochHead, error) {
	if epochPath == "" {
		return nil, nil
	}
	head, err := supportstatusauthority.FileEpochHead(epochPath)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := head(check); err != nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return head, nil
}

func installEnrollmentSupportStatus(ctx context.Context, api *enrollment.API, head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if api == nil || api.Store == nil || api.Store.DB == nil || len(api.Roots) == 0 {
		return identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var allowed bool
	// Verify the restricted function privileges without reading command or epoch rows.
	err := api.Store.DB.QueryRowContext(check, `SELECT current_user='syn443_identity_api' AND session_user='syn443_identity_api' AND NOT EXISTS (
 SELECT 1 FROM pg_catalog.unnest($1::text[]) AS need(signature)
 WHERE NOT COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(need.signature), 'EXECUTE'), false)
)`, []string{
		"public.managed_support_status_device_candidate(text,text,text,text,bigint,bigint)",
		"public.managed_support_status_device_lock(text,text,text,text,text,bigint,bigint,boolean)",
		"public.managed_support_status_device_deliver(text,text,text,text,text,bigint,bigint,text)",
		"public.managed_support_status_device_record(text,text,text,text,text,bigint,bigint,text,text,text,bytea)",
	}).Scan(&allowed)
	if err != nil || !allowed || check.Err() != nil {
		return identity.ErrInvalid
	}
	if err := api.InstallSupportStatus(head); err != nil {
		return identity.ErrInvalid
	}
	return nil
}
