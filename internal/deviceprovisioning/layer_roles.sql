GRANT SELECT,INSERT ON managed_configuration_previews,managed_configuration_versions TO syn443_identity_publisher;
GRANT SELECT,INSERT,UPDATE(revision,body_hash,guard) ON managed_configuration_heads TO syn443_identity_publisher;
-- Control reads still require live actor/object ACL in the service. No API or
-- fetch worker can turn a saved draft into an approved head or artifact.
GRANT SELECT ON managed_configuration_previews,managed_configuration_versions,managed_configuration_heads TO syn443_control_api;
GRANT SELECT ON managed_configuration_requests TO syn443_control_api,syn443_identity_publisher;
GRANT INSERT(id,actor,request_id,action,target_kind,target_id,created_ms,deadline_ms,body_hash,receipt) ON managed_configuration_requests TO syn443_control_api;
GRANT UPDATE(state,lease,lease_until_ms,next_ms,attempts,error_code,result,unsupported_chain) ON managed_configuration_requests TO syn443_identity_publisher;
REVOKE ALL ON FUNCTION managed_configuration_immutable() FROM PUBLIC;
REVOKE ALL ON FUNCTION managed_configuration_head_invariants() FROM PUBLIC;
REVOKE ALL ON FUNCTION managed_configuration_request_invariants() FROM PUBLIC;
GRANT SELECT,INSERT ON managed_configuration_layer_versions TO syn443_identity_publisher;
GRANT SELECT,INSERT,UPDATE(revision,body_hash) ON managed_configuration_layer_heads TO syn443_identity_publisher;
GRANT SELECT,INSERT,UPDATE,DELETE ON managed_configuration_assignments TO syn443_identity_publisher;
GRANT SELECT ON managed_configuration_layer_versions,managed_configuration_layer_heads,managed_configuration_assignments TO syn443_control_api;
GRANT SELECT,UPDATE(lock_guard) ON identity_accounts TO syn443_control_api;
GRANT SELECT,UPDATE(configuration_guard) ON identity_devices TO syn443_control_api;
REVOKE ALL ON FUNCTION public.managed_device_revocation_peer(bigint)
 FROM PUBLIC,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_device_revocation_peer(bigint) TO syn443_control_api;
GRANT SELECT(device,policy_revision,outcome,active_policy_revision,received_at_ms) ON identity_policy_activation TO syn443_control_api;
GRANT SELECT(device,key_thumbprint,sequence,build,phase,policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms,selected_route)
 ON identity_runtime_observations TO syn443_control_api;
GRANT SELECT,INSERT,UPDATE,DELETE ON managed_configuration_drafts TO syn443_control_api;
GRANT SELECT,INSERT,DELETE ON managed_configuration_draft_ops TO syn443_control_api;
REVOKE ALL ON FUNCTION managed_configuration_draft_invariants() FROM PUBLIC;
REVOKE ALL ON FUNCTION managed_configuration_layer_head_invariants() FROM PUBLIC;
GRANT SELECT ON managed_configuration_operations TO syn443_control_api;
REVOKE INSERT ON managed_configuration_operations FROM syn443_control_api;
REVOKE INSERT(recorded_xid) ON managed_configuration_operations FROM syn443_control_api;
GRANT INSERT(actor,family,request_id,action,body_hash,protocol_version,target_kind,target_id,disposition,effect_id,effect_revision,recorded_ms,backfill) ON managed_configuration_operations TO syn443_control_api;
REVOKE UPDATE,DELETE ON managed_configuration_operations FROM syn443_control_api;
REVOKE ALL ON managed_configuration_operation_counters FROM syn443_control_api,syn443_identity_publisher;

GRANT SELECT,INSERT,DELETE ON managed_configuration_profile_refs,managed_configuration_layer_profile_refs TO syn443_identity_publisher;
GRANT UPDATE(indexed_profile_revision,indexed_layer_revision,profile_retry_after_ms) ON managed_configuration_heads TO syn443_identity_publisher;

REVOKE ALL ON managed_diagnostic_windows FROM PUBLIC;
GRANT SELECT,DELETE ON managed_diagnostic_windows TO syn443_control_api;
GRANT INSERT(id,device,binding_hash,requested_by,ttl_seconds,requested_at_ms,expires_at_ms,request_order) ON managed_diagnostic_windows TO syn443_control_api;
GRANT UPDATE(canceled_at_ms,cancel_request) ON managed_diagnostic_windows TO syn443_control_api;

REVOKE ALL ON managed_diagnostic_window_admissions,managed_diagnostic_window_approvals FROM PUBLIC;
REVOKE ALL ON FUNCTION diagnostic_window_approval_candidates(bigint,text) FROM PUBLIC;
GRANT INSERT(window_id,expires_at_ms,receipt) ON managed_diagnostic_window_admissions TO syn443_control_api;
GRANT SELECT(window_id,expires_at_ms),DELETE ON managed_diagnostic_window_admissions TO syn443_identity_publisher;
GRANT INSERT(window_id,approval) ON managed_diagnostic_window_approvals TO syn443_identity_publisher;
GRANT EXECUTE ON FUNCTION diagnostic_window_approval_candidates(bigint,text) TO syn443_identity_publisher;

REVOKE ALL ON managed_diagnostic_window_permits FROM PUBLIC;
GRANT INSERT(window_id,expires_at_ms,signed_permit) ON managed_diagnostic_window_permits TO syn443_identity_publisher;
GRANT EXECUTE ON FUNCTION diagnostic_window_issue_candidates(bigint,text) TO syn443_identity_publisher;
GRANT EXECUTE ON FUNCTION diagnostic_window_device_permit(bigint,text,text) TO syn443_identity_api;
GRANT EXECUTE ON FUNCTION diagnostic_window_result_authority(bigint,text,text,text) TO syn443_identity_api;
GRANT EXECUTE ON FUNCTION diagnostic_window_record_result(bigint,text,text,text,text,text,integer[]) TO syn443_identity_api;
GRANT EXECUTE ON FUNCTION diagnostic_window_prune_results() TO syn443_identity_publisher;
GRANT EXECUTE ON FUNCTION diagnostic_window_support_result(bigint,text,text,text) TO syn443_control_api;

-- Owner-only status storage stage. Runtime routing and guarded role projections
-- are deliberately not enabled by this schema addition.
REVOKE ALL ON managed_support_status_commands,managed_support_status_permits,managed_support_status_results
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(id,device,requested_by,request_id,input_hash,request_hash,command,requested_at_ms,expires_at_ms,state,request_grant_incarnation)
 ON managed_support_status_commands FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,result_hash,permit_hash,result,accepted_at_ms)
 ON managed_support_status_results FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL(command_id,approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms)
 ON managed_support_status_permits FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION managed_support_status_immutable(),managed_support_status_consistent()
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;

-- The control API may call the bounded operation but cannot read its
-- private receipts or directly alter session, device or broker state.
REVOKE ALL ON public.managed_device_revocation_receipts FROM PUBLIC;
REVOKE ALL(actor,request_id,device,body_hash,recorded_at_ms) ON public.managed_device_revocation_receipts FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_device_revocation_apply(bigint,text,bigint) FROM PUBLIC;
-- CREATE OR REPLACE preserves prior grants. Remove every non-owner ACL,
-- including column grants and optional roles absent on a fresh install.
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE oid IN (
  SELECT a.grantee FROM pg_catalog.pg_class t CROSS JOIN LATERAL pg_catalog.aclexplode(t.relacl) a
   WHERE t.oid='public.managed_device_revocation_receipts'::regclass AND a.grantee<>t.relowner
  UNION
  SELECT a.grantee FROM pg_catalog.pg_class t JOIN pg_catalog.pg_attribute c ON c.attrelid=t.oid
   CROSS JOIN LATERAL pg_catalog.aclexplode(c.attacl) a
   WHERE t.oid='public.managed_device_revocation_receipts'::regclass AND a.grantee<>t.relowner
  UNION
  SELECT a.grantee FROM pg_catalog.pg_proc p CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
   WHERE p.oid='public.managed_device_revocation_apply(bigint,text,bigint)'::regprocedure AND a.grantee<>p.proowner
 ) LOOP
  EXECUTE format('REVOKE ALL ON public.managed_device_revocation_receipts FROM %I',role_name);
  EXECUTE format('REVOKE ALL(actor,request_id,device,body_hash,recorded_at_ms) ON public.managed_device_revocation_receipts FROM %I',role_name);
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_device_revocation_apply(bigint,text,bigint) FROM %I',role_name);
 END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION public.managed_device_revocation_apply(bigint,text,bigint) TO syn443_control_api;
