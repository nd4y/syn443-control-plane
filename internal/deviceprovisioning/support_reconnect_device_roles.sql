REVOKE ALL ON FUNCTION public.managed_support_reconnect_device_scope(text,text,text,text,bigint,bigint),
 public.managed_support_reconnect_device_candidate(text,text,text,text,bigint,bigint),
 public.managed_support_reconnect_device_lock(text,text,text,text,text,bigint,bigint,boolean),
 public.managed_support_reconnect_device_deliver(text,text,text,text,text,bigint,bigint,text),
 public.managed_support_reconnect_device_record(text,text,text,text,text,bigint,bigint,text,text,text,bytea)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_support_reconnect_device_candidate(text,text,text,text,bigint,bigint),
 public.managed_support_reconnect_device_lock(text,text,text,text,text,bigint,bigint,boolean),
 public.managed_support_reconnect_device_deliver(text,text,text,text,text,bigint,bigint,text),
 public.managed_support_reconnect_device_record(text,text,text,text,text,bigint,bigint,text,text,text,bytea)
 TO syn443_identity_api;
