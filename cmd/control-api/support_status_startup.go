package main

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func loadControlSupportStatusEpoch(ctx context.Context, configurationPath, epochPath string) (supportstatusauthority.EpochHead, error) {
	if epochPath == "" {
		return nil, nil
	}
	if configurationPath == "" {
		return nil, identity.ErrInvalid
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

func installControlSupportStatus(ctx context.Context, control *deviceprovisioning.ConfigurationControl, head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if control == nil || control.Store == nil || control.Store.DB == nil || control.SupportStatus != nil {
		return identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var allowed bool
	// Verify the restricted function privileges without reading command or epoch rows.
	err := control.Store.DB.QueryRowContext(check, `SELECT current_user='syn443_control_api' AND session_user='syn443_control_api' AND NOT EXISTS (
 SELECT 1 FROM pg_catalog.unnest($1::text[]) AS need(signature)
 WHERE NOT COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(need.signature), 'EXECUTE'), false)
)`, []string{
		"public.managed_support_status_admit(text,text,text,text,integer,bigint,bigint,bytea,bigint,bigint)",
		"public.managed_support_status_admission_revalidate(text,text,text,text,integer,bigint,bigint)",
		"public.managed_support_status_get(text,text,text,bigint,bigint)",
		"public.managed_support_status_cancel(text,text,text,bigint,bigint)",
		"public.managed_support_status_result_read(text,text,text,bigint,bigint)",
		"public.managed_support_status_operator_until(text,text,text,text,bigint,bigint)",
		"public.managed_support_status_operator_revalidate(text,text,text,text,bigint,bigint)",
	}).Scan(&allowed)
	if err != nil || !allowed || check.Err() != nil {
		return identity.ErrInvalid
	}
	backend, err := deviceprovisioning.NewSupportStatusOperator(control.Store, head)
	if err != nil {
		return identity.ErrInvalid
	}
	control.SupportStatus = backend
	return nil
}
