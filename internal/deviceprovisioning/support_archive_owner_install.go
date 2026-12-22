package deviceprovisioning

import "github.com/nd4y/syn443-control-plane/internal/supportarchive"

// SupportArchiveOwnerDefinitions returns the opt-in archive upgrade in
// dependency order. The caller runs every definition in one owner transaction.
func SupportArchiveOwnerDefinitions() []string {
	return []string{
		ArchiveAdmissionSchema,
		ArchiveConfigurationSchema,
		ArchivePolicySchema,
		supportarchive.OwnerStorageSchema,
		ArchiveControlSchema,
		archiveConfigWorkerSchema,
		archivePolicyWorkerSchema,
		SupportArchiveDeviceStorageSchema,
		SupportArchiveDeviceSchema,
		SupportArchiveDeviceRoles,
		SupportArchiveDeviceStoreSchema,
		SupportArchiveDownloadSchema,
		ArchiveGetSchema,
	}
}
