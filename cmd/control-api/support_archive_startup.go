package main

import (
	"context"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const controlSupportArchiveEpochEnvironment = "SYN443_SUPPORT_ARCHIVE_EPOCH_FILE"

func installControlSupportArchive(ctx context.Context, control *deviceprovisioning.ConfigurationControl,
	head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || control == nil || control.Store == nil ||
		control.Store.DB == nil || control.SupportArchive != nil {
		return identity.ErrInvalid
	}
	if !controlSupportSchemaAvailable(ctx, control.Store.DB, []string{
		"public.managed_support_archive_control_admit(text,text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint)",
		"public.managed_support_archive_control_revalidate(text,text,text,text,text,integer,bigint,bigint,bigint,bigint)",
	}, []string{
		"public.managed_support_archive_commands",
		"public.managed_support_archive_admissions",
		"public.managed_support_archive_admission_proofs",
		"public.managed_support_archive_approvals",
		"public.managed_support_archive_permits",
		"public.managed_support_archive_receipts",
		"public.managed_support_archive_ciphertexts",
		"public.managed_support_archive_upload_receipts",
	}) {
		return identity.ErrInvalid
	}
	backend, err := deviceprovisioning.NewSupportArchiveOperator(control.Store, head)
	if err != nil {
		return identity.ErrInvalid
	}
	control.SupportArchive = backend
	return nil
}
