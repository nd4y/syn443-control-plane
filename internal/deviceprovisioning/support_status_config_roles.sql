REVOKE ALL ON public.managed_support_status_approvals
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,approval,expires_at_ms) ON public.managed_support_status_approvals
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_status_approval_immutable()
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_status_config_candidates(bigint,bigint),
 public.managed_support_status_config_fence(text,text,text,text,text,bigint,bigint,bigint),
 public.managed_support_status_config_record(text,text,text,text,text,bigint,bigint,bigint,bigint,bytea),
 public.managed_support_status_prune_proofs(bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_support_status_config_candidates(bigint,bigint),
 public.managed_support_status_config_fence(text,text,text,text,text,bigint,bigint,bigint),
 public.managed_support_status_config_record(text,text,text,text,text,bigint,bigint,bigint,bigint,bytea),
 public.managed_support_status_prune_proofs(bigint) TO syn443_identity_publisher;
