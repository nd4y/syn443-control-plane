REVOKE ALL ON public.managed_support_status_admissions FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,payload_hash,admitted_at_ms,admission_until_ms,receipt,recorded_xid)
 ON public.managed_support_status_admissions FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_status_admission_immutable(),
 public.managed_support_status_admission_authority(text,text,bigint,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_status_admit(text,text,text,text,integer,bigint,bigint,bytea,bigint,bigint),
 public.managed_support_status_admission_revalidate(text,text,text,text,integer,bigint,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_support_status_admit(text,text,text,text,integer,bigint,bigint,bytea,bigint,bigint),
 public.managed_support_status_admission_revalidate(text,text,text,text,integer,bigint,bigint)
 TO syn443_control_api;
