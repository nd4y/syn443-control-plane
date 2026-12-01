REVOKE ALL ON public.managed_support_reconnect_approvals
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,approval,expires_at_ms) ON public.managed_support_reconnect_approvals
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_approval_immutable(),
 public.managed_support_reconnect_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint),
 public.managed_support_reconnect_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bytea),
 public.managed_support_reconnect_config_prune(bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION
 public.managed_support_reconnect_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint),
 public.managed_support_reconnect_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bytea),
 public.managed_support_reconnect_config_prune(bigint)
 TO syn443_identity_publisher;
