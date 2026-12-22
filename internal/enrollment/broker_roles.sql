-- Remove the previous table-wide INSERT before granting reservation fields.
-- State, provider observations and peer evidence must start at their defaults.
REVOKE INSERT ON identity_overlay_broker FROM syn443_identity_publisher;
GRANT SELECT,INSERT(device,reference,version,owner,jkt,namespace,resource,resource_revision,
 scope_hash,scope,operation,deadline_ms,created_ms,next_ms,security_epoch,grant_hash),
 UPDATE(retire,withdraw_key) ON identity_overlay_broker TO syn443_identity_publisher;
GRANT SELECT,INSERT,UPDATE(reference,version,permit_until_ms,obsolete,retired) ON identity_overlay_reference_heads TO syn443_identity_publisher;
REVOKE ALL ON FUNCTION identity_overlay_head_invariants() FROM PUBLIC;
GRANT SELECT(device,reference,version,owner,jkt,namespace,security_epoch,grant_hash,deadline_ms,state,retire,withdraw_key)
 ON identity_overlay_broker TO syn443_identity_api;
REVOKE ALL ON FUNCTION identity_overlay_broker_invariants() FROM PUBLIC;
-- Optional worker role is installed separately. Existing API/publisher deployments
-- need not enable the broker; migration never creates privileged runtime roles.
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='syn443_overlay_worker') THEN
  GRANT USAGE ON SCHEMA public TO syn443_overlay_worker;
  GRANT SELECT,UPDATE(second) ON identity_overlay_broker_clock TO syn443_overlay_worker;
  GRANT SELECT,UPDATE(state,lease,lease_until_ms,next_ms,attempts,dispatched_ms,provider_id,provider_expires_ms,provider_used,secret,peer_evidence,error_code)
   ON identity_overlay_broker TO syn443_overlay_worker;
 END IF;
END $$;
