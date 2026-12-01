-- Seventh explicit owner definition. No ordinary startup installation.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database()
  AND current_user=pg_get_userbyid(datdba) AND session_user=current_user) THEN
  RAISE EXCEPTION 'route activation owner required' USING ERRCODE='42501'; END IF;
END$$;

-- A fresh MVCC snapshot, never FOR UPDATE/SHARE or advisory locks. The caller's
-- CONFIG/POLICY transaction already owns the original authority/activation rows.
-- Only the enrollment key owner can execute this fixed exact-holder read.
CREATE OR REPLACE FUNCTION public.managed_support_route_activation_read(
 p_device text,p_key text,p_revision bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(device text,key_thumbprint text,revision bigint,ciphertext bytea,grant_hash text,publication_grant_hash text,
 account_enabled boolean,device_active boolean,device_approved boolean,account_until_ms bigint,
 security_epoch bigint,revocation_floor bigint,envelope_hash text,outcome text,activation_revision bigint,active_revision bigint,
 generation bigint,activated_at_ms bigint,offline_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v record; now_ms bigint;
BEGIN
 IF session_user<>'syn443_identity_api' OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user
  AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
  AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() AND current_user=pg_get_userbyid(datdba))
  OR p_device IS NULL OR p_device !~ '^[A-Za-z0-9_-]{8,64}$'
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_revision IS NULL OR p_revision NOT BETWEEN 1 AND 9007199254740991
  OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199253840991 THEN
  RAISE EXCEPTION 'route activation read denied' USING ERRCODE='42501'; END IF;
 SELECT d.id,d.jkt,d.revision,
  CASE WHEN octet_length(d.publication) BETWEEN 29 AND 524316 THEN d.publication ELSE NULL END AS encrypted,
  a.grant_hash,d.publication_grant_hash,a.enabled,d.active,d.approved,a.valid_until,
  e.security_epoch,GREATEST(af.floor,df.floor) AS floor,r.envelope_hash,r.outcome,r.policy_revision,r.active_policy_revision,
  r.activation_generation,r.received_at_ms,d.offline_until,c.second AS clock_floor INTO v
 FROM public.identity_devices d JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.identity_policy_activation r ON r.device=d.id
 JOIN public.managed_support_status_account_floors af ON af.owner=d.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 JOIN public.managed_support_status_epoch e ON e.singleton
 JOIN public.identity_clock c ON c.id
 WHERE d.id=p_device AND d.jkt=p_key AND d.revision=p_revision AND af.floor BETWEEN 1 AND 9007199254740991
  AND df.floor BETWEEN 1 AND 9007199254740991;
 IF NOT FOUND THEN RAISE EXCEPTION 'route activation read denied' USING ERRCODE='42501'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF v.encrypted IS NULL OR NOT(v.enabled AND v.active AND v.approved)
  OR v.grant_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR v.publication_grant_hash IS DISTINCT FROM v.grant_hash
  OR v.security_epoch IS DISTINCT FROM p_epoch OR v.floor NOT BETWEEN 1 AND 9007199254740991
  OR v.valid_until NOT BETWEEN 1 AND 9007199254740 OR v.offline_until NOT BETWEEN 1 AND 9007199254740
  OR v.valid_until<=now_ms/1000 OR v.offline_until<=now_ms/1000
  OR v.clock_floor IS NULL OR v.clock_floor<0 OR v.clock_floor>p_at/1000
  OR v.envelope_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR v.outcome NOT IN('committed','degraded')
  OR v.policy_revision IS DISTINCT FROM p_revision OR v.active_policy_revision IS DISTINCT FROM p_revision
  OR v.activation_generation NOT BETWEEN 1 AND 9007199254740991 OR v.received_at_ms NOT BETWEEN 1 AND 9007199254740991
  OR v.received_at_ms>now_ms THEN RAISE EXCEPTION 'route activation read denied' USING ERRCODE='42501'; END IF;
 device:=v.id;key_thumbprint:=v.jkt;revision:=v.revision;ciphertext:=v.encrypted;grant_hash:=v.grant_hash;publication_grant_hash:=v.publication_grant_hash;
 account_enabled:=v.enabled;device_active:=v.active;device_approved:=v.approved;account_until_ms:=v.valid_until*1000;
 security_epoch:=v.security_epoch;revocation_floor:=v.floor;envelope_hash:=v.envelope_hash;outcome:=v.outcome;
 activation_revision:=v.policy_revision;active_revision:=v.active_policy_revision;generation:=v.activation_generation;
 activated_at_ms:=v.received_at_ms;offline_until_ms:=v.offline_until*1000;RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_route_activation_read(text,text,bigint,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_roles WHERE rolname IN('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
  'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_activation_read(text,text,bigint,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_route_activation_read(text,text,bigint,bigint,bigint) TO syn443_identity_api;
