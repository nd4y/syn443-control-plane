-- Run as the migration owner after creating NOINHERIT/NOBYPASSRLS non-owner LOGIN roles
-- syn443_identity_api and syn443_identity_publisher. Passwords are operator-managed, not in SQL.
-- These roles must have no membership in each other, the owner or any privileged role.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON identity_restore_session_retirements FROM syn443_identity_api,syn443_identity_publisher;
REVOKE ALL ON identity_telemetry_erasures FROM syn443_identity_api,syn443_identity_publisher;
GRANT USAGE ON SCHEMA public TO syn443_identity_api,syn443_identity_publisher;
GRANT SELECT,UPDATE(second) ON identity_clock TO syn443_identity_api,syn443_identity_publisher;
-- PostgreSQL row locks require UPDATE on a column; the harmless guard grants no assignment authority.
GRANT SELECT,UPDATE(lock_guard) ON identity_accounts TO syn443_identity_api,syn443_identity_publisher;
GRANT SELECT ON identity_devices TO syn443_identity_api,syn443_identity_publisher;
GRANT INSERT(id,owner,jkt,request_body,receipt),UPDATE(active,request_body,receipt,retry_after)
 ON identity_devices TO syn443_identity_api;
GRANT UPDATE(approved,publication,revision,refresh_after,offline_until,retry_after,publication_error,publication_grant_hash,
 publication_source_policy_revision,publication_source_revision,publication_source_hash,publication_view,publication_measurement_scope,publication_subscription_expiry)
 ON identity_devices TO syn443_identity_publisher;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity_challenges,identity_sessions,identity_refresh_history,
 identity_replays,identity_requests,identity_revocations,identity_owner_revocations TO syn443_identity_api;
-- Publisher cannot mint or inspect device session hashes, challenges or idempotent replies.
REVOKE ALL ON FUNCTION identity_device_invariants() FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE(policy_revision,envelope_hash,activation_generation,outcome,active_policy_revision,received_at_ms)
 ON identity_policy_activation TO syn443_identity_api;
REVOKE ALL ON FUNCTION identity_activation_invariants() FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE(key_thumbprint,sequence,report_hash,build,phase,policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms,selected_route)
 ON identity_runtime_observations TO syn443_identity_api;
-- Ingestion cannot read or modify collected event rows.
GRANT INSERT ON identity_telemetry_events TO syn443_identity_api;
GRANT SELECT,INSERT,UPDATE(used) ON identity_telemetry_windows TO syn443_identity_api;
