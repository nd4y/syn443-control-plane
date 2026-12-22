-- Only exact authenticated-session projections. No store or table privileges.
REVOKE ALL ON FUNCTION public.managed_support_archive_device_scope(text,text,text,text,bigint,bigint,bigint),
 public.managed_support_archive_device_authority(text,text,text,text,bigint,bigint,bigint),
 public.managed_support_archive_device_lock(text,text,text,text,text,bigint,bigint,bigint),
 public.managed_support_archive_device_load(text,text,text,text,text,bigint,bigint,bigint),
 public.managed_support_archive_device_offer(text,text,text,text,bigint,bigint,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_support_archive_device_load(text,text,text,text,text,bigint,bigint,bigint),
 public.managed_support_archive_device_authority(text,text,text,text,bigint,bigint,bigint),
 public.managed_support_archive_device_offer(text,text,text,text,bigint,bigint,bigint) TO syn443_identity_api;
