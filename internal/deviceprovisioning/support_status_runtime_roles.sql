-- No table/column privilege is introduced. Helpers remain owner-private.
REVOKE ALL ON public.managed_support_status_cancellations FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,recorded_xid) ON public.managed_support_status_cancellations
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_status_cancellation_immutable(),
 public.managed_support_status_operator_lock(text,text,text,text,bigint,bigint),
 public.managed_support_status_operator_result(public.managed_support_status_commands,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_support_status_get(text,text,text,bigint,bigint),
 public.managed_support_status_cancel(text,text,text,bigint,bigint),
 public.managed_support_status_result_read(text,text,text,bigint,bigint),
 public.managed_support_status_operator_until(text,text,text,text,bigint,bigint),
 public.managed_support_status_operator_revalidate(text,text,text,text,bigint,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_support_status_get(text,text,text,bigint,bigint),
 public.managed_support_status_cancel(text,text,text,bigint,bigint),
 public.managed_support_status_result_read(text,text,text,bigint,bigint),
 public.managed_support_status_operator_until(text,text,text,text,bigint,bigint),
 public.managed_support_status_operator_revalidate(text,text,text,text,bigint,bigint)
 TO syn443_control_api;
