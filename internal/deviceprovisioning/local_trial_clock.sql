-- Optional explicit trial owner upgrade. No startup or raw publisher grants.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'local trial owner required' USING ERRCODE='42501'; END IF;
END$$;
CREATE TABLE IF NOT EXISTS public.managed_local_trial_clocks(
 admission_id text PRIMARY KEY REFERENCES public.managed_local_trial_admissions(id) ON DELETE CASCADE,
 snapshot bytea NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 8192),
 policy bytea NOT NULL CHECK(octet_length(policy) BETWEEN 1 AND 256),
 policy_hash text NOT NULL, snapshot_hash text NOT NULL,
 created_ms bigint NOT NULL, trial_until_ms bigint NOT NULL, restore_until_ms bigint NOT NULL,
 trial_authority_ms bigint NOT NULL, account_until_ms bigint NOT NULL, offline_until_ms bigint NOT NULL,
 CHECK(created_ms>0 AND trial_until_ms-created_ms BETWEEN 30000 AND 120000
 AND restore_until_ms-trial_until_ms BETWEEN 10000 AND 120000
 AND trial_until_ms<trial_authority_ms AND restore_until_ms<account_until_ms
 AND restore_until_ms<offline_until_ms AND account_until_ms<=9007199254740991)
);
DROP TRIGGER IF EXISTS managed_local_trial_clock_immutable ON public.managed_local_trial_clocks;
CREATE TRIGGER managed_local_trial_clock_immutable BEFORE UPDATE ON public.managed_local_trial_clocks
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_admission_immutable();

CREATE OR REPLACE FUNCTION public.managed_local_trial_clock_first(p_snapshot bytea,p_policy bytea,p_hash text,p_epoch bigint,p_anchor bigint)
RETURNS TABLE(created_ms bigint,trial_until_ms bigint,restore_until_ms bigint,trial_authority_ms bigint,account_until_ms bigint,offline_until_ms bigint,policy_hash text,snapshot_hash text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q jsonb; policy_value jsonb; m record; actual jsonb; expected_id text; at_ms bigint;
 created bigint; trial_end bigint; restore_end bigint; account_end bigint; first public.managed_local_trial_clocks%ROWTYPE;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_publisher');
 IF p_snapshot IS NULL OR octet_length(p_snapshot) NOT BETWEEN 1 AND 8192 OR p_policy IS NULL OR octet_length(p_policy) NOT BETWEEN 1 AND 256
 OR COALESCE(p_hash,'') !~ '^[A-Za-z0-9_-]{43}$' THEN RAISE EXCEPTION 'local trial clock denied' USING ERRCODE='42501'; END IF;
 q:=convert_from(p_snapshot,'UTF8')::jsonb; policy_value:=convert_from(p_policy,'UTF8')::jsonb;
 IF jsonb_typeof(q)<>'array' OR jsonb_array_length(q)<>33 OR jsonb_typeof(policy_value)<>'object'
 OR NOT(policy_value ?& ARRAY['version','trialMs','reserveMs']) OR (SELECT count(*) FROM jsonb_object_keys(policy_value))<>3
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['version','trialMs','reserveMs']) k WHERE COALESCE(policy_value->>k,'') !~ '^[1-9][0-9]{0,15}$')
 THEN RAISE EXCEPTION 'local trial clock denied' USING ERRCODE='42501'; END IF;
 IF (policy_value->>'version')::bigint NOT BETWEEN 1 AND 9007199254740991
 OR (policy_value->>'trialMs')::bigint NOT BETWEEN 30000 AND 120000 OR (policy_value->>'trialMs')::bigint%1000<>0
 OR (policy_value->>'reserveMs')::bigint NOT BETWEEN 10000 AND 120000 OR (policy_value->>'reserveMs')::bigint%1000<>0
 OR convert_from(p_policy,'UTF8')<>format('{"reserveMs":%s,"trialMs":%s,"version":%s}',policy_value->>'reserveMs',policy_value->>'trialMs',policy_value->>'version')
 OR translate(encode(sha256(p_policy),'base64'),'+/=','-_')<>p_hash THEN RAISE EXCEPTION 'local trial clock denied' USING ERRCODE='42501'; END IF;
 expected_id:=q->>0;
 SELECT * INTO STRICT m FROM public.managed_local_trial_admission_metadata(expected_id,p_epoch,p_anchor);
 actual:=jsonb_build_array(m.admission_id,m.actor_hash,m.request_id,m.body_hash,m.intent_hash,m.witness_id,m.trial_id,m.preview_id,m.preview_hash,m.receipt_hash,m.lineage_hash,
 m.owner_hash,m.device_id,m.key_hash,m.grant_hash,m.envelope_hash,m.content_hash,m.incarnation,m.current_until_ms,m.admitted_until_ms,m.requested_at_ms,m.accepted_at_ms,m.principal_until_ms,
 m.session_generation,m.baseline_revision,m.activation_generation,m.security_epoch,m.policy_epoch,m.policy_floor,m.account_floor,m.device_floor,m.baseline_not_before_ms,m.baseline_offline_until_ms);
 IF q IS DISTINCT FROM actual THEN RAISE EXCEPTION 'local trial clock changed' USING ERRCODE='42501'; END IF;
 created:=m.requested_at_ms;
 IF created>9007199254740991-240000 THEN RAISE EXCEPTION 'local trial clock denied' USING ERRCODE='42501'; END IF;
 trial_end:=created+(policy_value->>'trialMs')::bigint; restore_end:=trial_end+(policy_value->>'reserveMs')::bigint;
 -- Metadata already holds account SHARE. No new row lock or lock upgrade.
 SELECT least(a.valid_until,9007199254740)*1000 INTO account_end FROM public.identity_accounts a WHERE a.owner=m.owner_hash;
 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 IF account_end IS NULL OR created>at_ms OR at_ms>=trial_end OR trial_end>=m.current_until_ms
 OR restore_end>=account_end OR restore_end>=m.baseline_offline_until_ms THEN RAISE EXCEPTION 'local trial clock expired' USING ERRCODE='42501'; END IF;
 INSERT INTO public.managed_local_trial_clocks VALUES(expected_id,p_snapshot,p_policy,p_hash,translate(encode(sha256(p_snapshot),'base64'),'+/=','-_'),
 created,trial_end,restore_end,m.current_until_ms,account_end,m.baseline_offline_until_ms) ON CONFLICT(admission_id) DO NOTHING;
 -- A competing first insert can wait. Keep the original transaction anchor and
 -- reject time elapsed while waiting; never refresh or UPDATE the first plan.
 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 SELECT * INTO STRICT first FROM public.managed_local_trial_clocks c WHERE c.admission_id=expected_id;
 IF first.snapshot IS DISTINCT FROM p_snapshot OR first.policy IS DISTINCT FROM p_policy OR first.policy_hash IS DISTINCT FROM p_hash
 OR first.created_ms<>created OR first.trial_until_ms<>trial_end OR first.restore_until_ms<>restore_end
 OR first.trial_authority_ms<>m.current_until_ms OR first.offline_until_ms<>m.baseline_offline_until_ms
 OR first.account_until_ms>account_end OR first.account_until_ms<=restore_end
 OR at_ms>=least(first.trial_until_ms,m.current_until_ms,account_end,m.baseline_offline_until_ms)
 THEN RAISE EXCEPTION 'local trial clock changed or expired' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT first.created_ms,first.trial_until_ms,first.restore_until_ms,first.trial_authority_ms,first.account_until_ms,first.offline_until_ms,first.policy_hash,first.snapshot_hash;
END$$;
REVOKE ALL ON public.managed_local_trial_clocks FROM PUBLIC,syn443_identity_api,syn443_identity_publisher,syn443_control_api,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint) FROM PUBLIC,syn443_identity_api,syn443_control_api,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint) TO syn443_identity_publisher;
