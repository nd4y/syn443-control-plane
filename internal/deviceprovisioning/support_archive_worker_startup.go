package deviceprovisioning

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const SupportArchiveEpochEnvironment = "SYN443_SUPPORT_ARCHIVE_EPOCH_FILE"

func LoadSupportArchiveWorkerEpoch(ctx context.Context, path string) (supportstatusauthority.EpochHead, error) {
	return loadSupportWorkerEpoch(ctx, path)
}

func (w *ConfigurationWorker) InstallSupportArchiveApproval(ctx context.Context, head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if w == nil || w.publisher == nil || w.publisher.Store == nil || w.publisher.Verifier == nil ||
		w.publisher.Key == nil || w.supportArchiveEpoch != nil {
		return enrollment.ErrDenied
	}
	if err := preflightSupportWorker(ctx, w.publisher.Store.DB, head, []string{
		"public.managed_support_archive_config_candidates(bigint,bigint)",
		"public.managed_support_archive_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint)",
		"public.managed_support_archive_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bigint,bytea)",
	}, []string{"public.managed_support_archive_control_authority(text,text,bigint,bigint)"}, []string{
		"public.managed_support_archive_commands",
		"public.managed_support_archive_admissions",
		"public.managed_support_archive_admission_proofs",
		"public.managed_support_archive_approvals",
		"public.managed_support_archive_permits",
	}); err != nil {
		return err
	}
	w.supportArchiveEpoch = head
	return nil
}

func (w *ConfigurationWorker) SupportArchiveApprovalEnabled() bool {
	return w != nil && w.supportArchiveEpoch != nil
}

func (w *ConfigurationWorker) RunSupportArchiveApprovalOnce(ctx context.Context, now time.Time) error {
	if !w.SupportArchiveApprovalEnabled() {
		return enrollment.ErrDenied
	}
	return w.publisher.runSupportArchiveApproval(ctx, now, w.supportArchiveEpoch)
}

// CheckRuntime verifies the restricted POLICY entry points before scheduling.
func (p *SupportArchivePolicyIssuer) CheckRuntime(ctx context.Context) error {
	if p == nil || p.store == nil || p.key == nil || len(p.configRoots) == 0 || len(p.policyRoots) == 0 {
		return enrollment.ErrDenied
	}
	return preflightSupportWorker(ctx, p.store.DB, p.head, []string{
		"public.managed_support_archive_policy_candidate(bigint,bigint)",
		"public.managed_support_archive_policy_fence(text,bigint,bigint)",
		"public.managed_support_archive_policy_record(text,bigint,bigint,text,text,bytea,bigint,bigint)",
	}, []string{"public.managed_support_archive_control_authority(text,text,bigint,bigint)"}, []string{
		"public.managed_support_archive_commands",
		"public.managed_support_archive_admissions",
		"public.managed_support_archive_admission_proofs",
		"public.managed_support_archive_approvals",
		"public.managed_support_archive_permits",
	})
}
