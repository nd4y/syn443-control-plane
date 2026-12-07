-- Installed explicitly by the database owner after provisioning the inspection login.
CREATE OR REPLACE FUNCTION public.telemetry_retention_status(expected_database text)
RETURNS TABLE(observed_at timestamptz, detail_expired boolean, quota_expired boolean, aggregates_expired boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path TO pg_catalog, pg_temp AS $$
DECLARE
 sampled_at timestamptz := statement_timestamp();
BEGIN
 IF current_database()::text IS DISTINCT FROM expected_database
    OR sampled_at < timestamptz '2020-01-01 00:00:00+00'
    OR sampled_at >= timestamptz '3000-01-01 00:00:00+00'
    OR session_user <> 'syn443_telemetry_retention_status'
    OR NOT EXISTS (SELECT 1 FROM pg_database d WHERE d.datname=current_database()
                   AND pg_get_userbyid(d.datdba)=current_user)
    OR NOT EXISTS (
      SELECT 1 FROM pg_roles r
      WHERE r.rolname=session_user AND r.rolcanlogin
        AND NOT (r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
        AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
    )
    OR has_schema_privilege(session_user, 'public', 'CREATE')
    -- PUBLIC uses grantee OID zero. Inspect grants without enumerating privilege names.
    OR EXISTS (
      SELECT 1 FROM pg_class c
      WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p','v','m','f')
        AND (c.relowner=session_user::text::regrole::oid
          OR has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
          OR EXISTS (SELECT 1 FROM aclexplode(c.relacl) a
                     WHERE a.grantee IN (0::oid,session_user::text::regrole::oid)))
    ) THEN
   RAISE EXCEPTION 'telemetry retention status denied' USING ERRCODE='42501';
 END IF;
 -- Match the pruner's strict cutoffs and elapsed hours, even across time zones.
 RETURN QUERY SELECT sampled_at,
   EXISTS (SELECT 1 FROM public.identity_telemetry_events
           WHERE received_at_ms<floor(extract(epoch FROM sampled_at-interval '336 hours')*1000)::bigint),
   EXISTS (SELECT 1 FROM public.identity_telemetry_windows
           WHERE period<floor(extract(epoch FROM sampled_at-interval '48 hours'))::bigint),
   EXISTS (SELECT 1 FROM public.identity_telemetry_hourly
           WHERE hour_start_ms<floor(extract(epoch FROM sampled_at-interval '4320 hours')*1000)::bigint);
END;
$$;
ALTER FUNCTION public.telemetry_retention_status(text) OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.telemetry_retention_status(text) FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO syn443_telemetry_retention_status;
GRANT EXECUTE ON FUNCTION public.telemetry_retention_status(text) TO syn443_telemetry_retention_status;
