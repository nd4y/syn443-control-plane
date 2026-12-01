-- Only closed projections; the shared admission-authority helper remains private.
REVOKE ALL ON FUNCTION public.managed_support_status_policy_scope(text,bigint,bigint),
 public.managed_support_status_policy_candidate(bigint,bigint),
 public.managed_support_status_policy_finish(text,bigint,bigint,text,text,bytea,bigint,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_support_status_policy_candidate(bigint,bigint),
 public.managed_support_status_policy_finish(text,bigint,bigint,text,text,bytea,bigint,bigint)
 TO syn443_identity_publisher;
