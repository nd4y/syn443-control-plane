-- Optional owner upgrade after the installed-bootstrap witness definitions.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=current_user) THEN
  RAISE EXCEPTION 'local trial owner required' USING ERRCODE='42501'; END IF;
 -- Resolve both prerequisites now, before exposing the restricted function.
 PERFORM 1 FROM public.managed_local_trial_expected_bootstraps LIMIT 0;
 PERFORM 1 FROM public.managed_local_trial_bootstrap_witnesses LIMIT 0;
 IF to_regprocedure('public.managed_local_trial_admission_metadata(text,bigint,bigint)') IS NULL THEN
  RAISE EXCEPTION 'local trial admission metadata required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_config_bootstrap_fence(
 p_id text,p_actor text,p_trial text,p_device text,p_key text,p_authority text,
 p_epoch bigint,p_cutoff bigint,p_trial_until bigint,p_anchor bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE m record; at_ms bigint;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_publisher');
 -- First hold the exact admission, active holder, current baseline, ACL epoch
 -- and original proof locks. Do not access the registry before these locks.
 SELECT * INTO m FROM public.managed_local_trial_admission_metadata(p_id,p_epoch,p_anchor);
 IF NOT FOUND OR (m.actor_hash,m.trial_id,m.device_id,m.key_hash,m.current_until_ms)
  IS DISTINCT FROM (p_actor,p_trial,p_device,p_key,p_cutoff) THEN
  RAISE EXCEPTION 'local trial bootstrap denied' USING ERRCODE='42501'; END IF;

 -- Only the immutable v2 attachment can bind this DPoP witness to a profile.
 -- The owner registry stays locked through the caller's commit or rollback.
 PERFORM 1 FROM public.managed_local_trial_witnesses w
 JOIN public.managed_local_trial_bootstrap_witnesses b ON b.witness_id=w.id AND b.body_hash=w.body_hash
 JOIN public.managed_local_trial_expected_bootstraps r ON r.device=m.device_id AND r.owner=m.owner_hash
  AND r.key_thumbprint=m.key_hash AND r.registry_revision=b.registry_revision AND r.profile_hash=b.profile_hash
 WHERE w.id=m.witness_id AND r.service_authority=p_authority FOR SHARE OF r,b;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial bootstrap denied' USING ERRCODE='42501'; END IF;

 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 IF p_trial_until IS NULL OR p_trial_until<=at_ms OR p_trial_until>=m.current_until_ms THEN
  RAISE EXCEPTION 'local trial bootstrap denied' USING ERRCODE='42501'; END IF;
 RETURN true;
END$$;

REVOKE ALL ON FUNCTION public.managed_local_trial_config_bootstrap_fence(text,text,text,text,text,text,bigint,bigint,bigint,bigint)
 FROM PUBLIC,syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_config_bootstrap_fence(text,text,text,text,text,text,bigint,bigint,bigint,bigint)
 TO syn443_identity_publisher;
