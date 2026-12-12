-- Optional owner step after the CONFIG clock. POLICY can only confirm an
-- existing plan. A lost or purged plan cannot be recovered by this function.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba))
  OR to_regprocedure('public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint)') IS NULL
  OR to_regprocedure('public.managed_local_trial_admission_metadata(text,bigint,bigint)') IS NULL THEN
  RAISE EXCEPTION 'local trial clock owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_policy_clock(
 p_id text,p_epoch bigint,p_anchor bigint,p_snapshot_hash text,p_policy_hash text,p_account_until bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE m record; first public.managed_local_trial_clocks%ROWTYPE; actual jsonb; policy_value jsonb;
 account_end bigint; at_ms bigint; version_no bigint; trial_ms bigint; reserve_ms bigint;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_publisher');
 IF has_schema_privilege(session_user,'public','CREATE')
 OR has_table_privilege(session_user,'public.managed_local_trial_clocks','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(session_user,'public.managed_local_trial_clocks','SELECT,INSERT,UPDATE,REFERENCES')
 OR COALESCE(p_snapshot_hash,'') !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
 OR COALESCE(p_policy_hash,'') !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
 OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
 OR p_account_until IS NULL OR p_account_until NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'local trial clock denied' USING ERRCODE='42501'; END IF;

 -- Keep the original holder -> admission -> proof lock order. The account
 -- row is already locked by metadata. Only then lock the existing child.
 SELECT * INTO STRICT m FROM public.managed_local_trial_admission_metadata(p_id,p_epoch,p_anchor);
 SELECT least(a.valid_until,9007199254740)*1000 INTO account_end FROM public.identity_accounts a WHERE a.owner=m.owner_hash;
 SELECT * INTO first FROM public.managed_local_trial_clocks c WHERE c.admission_id=p_id FOR SHARE;
 IF NOT FOUND OR account_end IS NULL OR first.account_until_ms IS DISTINCT FROM p_account_until
 OR first.account_until_ms>account_end OR first.snapshot_hash IS DISTINCT FROM p_snapshot_hash
 OR first.policy_hash IS DISTINCT FROM p_policy_hash
 OR translate(encode(sha256(first.snapshot),'base64'),'+/=','-_') IS DISTINCT FROM p_snapshot_hash
 OR translate(encode(sha256(first.policy),'base64'),'+/=','-_') IS DISTINCT FROM p_policy_hash THEN
  RAISE EXCEPTION 'local trial clock unavailable' USING ERRCODE='42501'; END IF;

 actual:=jsonb_build_array(m.admission_id,m.actor_hash,m.request_id,m.body_hash,m.intent_hash,m.witness_id,m.trial_id,
  m.preview_id,m.preview_hash,m.receipt_hash,m.lineage_hash,m.owner_hash,m.device_id,m.key_hash,m.grant_hash,
  m.envelope_hash,m.content_hash,m.incarnation,m.current_until_ms,m.admitted_until_ms,m.requested_at_ms,
  m.accepted_at_ms,m.principal_until_ms,m.session_generation,m.baseline_revision,m.activation_generation,
  m.security_epoch,m.policy_epoch,m.policy_floor,m.account_floor,m.device_floor,m.baseline_not_before_ms,m.baseline_offline_until_ms);
 IF convert_from(first.snapshot,'UTF8')::jsonb IS DISTINCT FROM actual THEN
  RAISE EXCEPTION 'local trial holder changed' USING ERRCODE='42501'; END IF;

 -- Verify the exact canonical duration policy and its derived timestamps.
 -- A different policy with the same durations cannot renew this admission.
 policy_value:=convert_from(first.policy,'UTF8')::jsonb;
 version_no:=(policy_value->>'version')::bigint;
 trial_ms:=first.trial_until_ms-first.created_ms;
 reserve_ms:=first.restore_until_ms-first.trial_until_ms;
 IF version_no IS NULL OR version_no NOT BETWEEN 1 AND 9007199254740991
 OR trial_ms NOT BETWEEN 30000 AND 120000 OR trial_ms%1000<>0
 OR reserve_ms NOT BETWEEN 10000 AND 120000 OR reserve_ms%1000<>0
 OR convert_from(first.policy,'UTF8') IS DISTINCT FROM format('{"reserveMs":%s,"trialMs":%s,"version":%s}',reserve_ms,trial_ms,version_no)
 OR first.created_ms<>m.requested_at_ms OR first.trial_authority_ms<>m.current_until_ms
 OR first.offline_until_ms<>m.baseline_offline_until_ms OR first.trial_until_ms>=m.current_until_ms
 OR first.restore_until_ms>=least(first.account_until_ms,first.offline_until_ms) THEN
  RAISE EXCEPTION 'local trial clock changed' USING ERRCODE='42501'; END IF;

 -- Include every lock wait exactly once. A successful comparison cannot
 -- extend either the exclusive trial deadline or POLICY's transaction budget.
 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 IF at_ms-p_anchor>=5000 OR p_anchor<first.created_ms OR at_ms>=first.trial_until_ms THEN
  RAISE EXCEPTION 'local trial clock expired' USING ERRCODE='42501'; END IF;
 RETURN true;
END$$;

REVOKE ALL ON FUNCTION public.managed_local_trial_policy_clock(text,bigint,bigint,text,text,bigint)
 FROM PUBLIC,syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_policy_clock(text,bigint,bigint,text,text,bigint)
 TO syn443_identity_publisher;
