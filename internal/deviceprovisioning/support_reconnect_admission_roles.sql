REVOKE ALL ON public.managed_support_reconnect_admissions,public.managed_support_reconnect_admission_proofs
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,input_hash,admitted_at_ms,admission_until_ms,receipt_hash,recorded_xid)
 ON public.managed_support_reconnect_admissions
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,receipt) ON public.managed_support_reconnect_admission_proofs
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_admission_immutable(),
 public.managed_support_reconnect_admission_authority(text,text,bigint,bigint),
 public.managed_support_reconnect_admit(text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint),
 public.managed_support_reconnect_admission_revalidate(text,text,text,text,integer,bigint,bigint),
 public.managed_support_reconnect_config_candidates(bigint,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION
 public.managed_support_reconnect_admit(text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint),
 public.managed_support_reconnect_admission_revalidate(text,text,text,text,integer,bigint,bigint)
 TO syn443_control_api;
GRANT EXECUTE ON FUNCTION public.managed_support_reconnect_config_candidates(bigint,bigint) TO syn443_identity_publisher;
