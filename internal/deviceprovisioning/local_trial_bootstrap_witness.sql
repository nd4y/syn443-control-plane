-- Optional owner upgrade. Keep raw registry and witness records private.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=current_user) THEN
  RAISE EXCEPTION 'local trial owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE TABLE IF NOT EXISTS public.managed_local_trial_bootstrap_witnesses(
 witness_id text PRIMARY KEY REFERENCES public.managed_local_trial_witnesses(id) ON DELETE CASCADE,
 registry_revision bigint NOT NULL CHECK(registry_revision BETWEEN 1 AND 9007199254740991),
 profile_hash text NOT NULL CHECK(profile_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 body_hash text NOT NULL CHECK(body_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$')
);
DROP TRIGGER IF EXISTS managed_local_trial_bootstrap_witness_immutable ON public.managed_local_trial_bootstrap_witnesses;
CREATE TRIGGER managed_local_trial_bootstrap_witness_immutable BEFORE UPDATE ON public.managed_local_trial_bootstrap_witnesses
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_admission_immutable();

-- Enrollment verifies the owner-approved manifest with the registry anchor.
-- Only the exact active enrolled holder is eligible.
CREATE OR REPLACE FUNCTION public.managed_local_trial_bootstrap_read(p_device text,p_session text,p_epoch bigint,p_anchor bigint)
RETURNS TABLE(registry_revision bigint,profile_hash text,service_id text,descriptor_revision bigint,descriptor_hash text,
 anchor_hash text,service_authority text,descriptor text,anchor bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE holder record;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_api');
 SELECT * INTO holder FROM public.managed_local_trial_admission_holder(p_device,p_session,NULL,p_epoch,p_anchor);
 RETURN QUERY SELECT r.registry_revision,r.profile_hash,r.service_id,r.descriptor_revision,r.descriptor_hash,
  r.anchor_hash,r.service_authority,r.descriptor,r.anchor
 FROM public.managed_local_trial_expected_bootstraps r
 WHERE r.device=p_device AND r.owner=holder.owner_id AND r.key_thumbprint=holder.key_hash FOR SHARE;
 IF NOT FOUND OR holder.until_ms<=public.managed_local_trial_admission_clock(p_anchor) THEN
  RAISE EXCEPTION 'local trial bootstrap unavailable' USING ERRCODE='42501';
 END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_bootstrap_witness(
 p_id text,p_registry bigint,p_profile_hash text,p_epoch bigint,p_anchor bigint,p_retain boolean)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v record; w public.managed_local_trial_witnesses%ROWTYPE;
 expected public.managed_local_trial_expected_bootstraps%ROWTYPE;
 previous public.managed_local_trial_bootstrap_witnesses%ROWTYPE;
 body text; witness_hash text;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_api');
 IF COALESCE(p_id,'') !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_registry IS NULL OR p_registry NOT BETWEEN 1 AND 9007199254740991
  OR COALESCE(p_profile_hash,'') !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR p_retain IS NULL THEN
  RAISE EXCEPTION 'local trial bootstrap denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO v FROM public.managed_local_trial_witness_current(p_id,NULL,p_epoch,p_anchor);
 w:=v.w;
 SELECT * INTO expected FROM public.managed_local_trial_expected_bootstraps r
 WHERE r.device=w.device AND r.owner=w.owner AND r.key_thumbprint=w.key_thumbprint
  AND r.registry_revision=p_registry AND r.profile_hash=p_profile_hash FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial bootstrap changed' USING ERRCODE='42501'; END IF;

 -- Every substitution is an identifier, canonical digest or bounded integer
 -- accepted by the underlying witness or registry. Reconstruct the exact DPoP
 -- body. A v1 record cannot be attached to the installed bootstrap registry.
 body:=format('{"adminIntentHash":"%s","baselineActivationGeneration":%s,"baselineEnvelopeHash":"%s",' ||
  '"baselinePolicyRevision":%s,"installedBootstrap":{"anchorHash":"%s","descriptorHash":"%s","descriptorRevision":%s,' ||
  '"serviceAuthority":"%s","serviceId":"%s"},"schemaVersion":2,"targetDevice":"%s","trialId":"%s"}',
  w.intent_hash,w.activation_generation,w.envelope_hash,w.revision,expected.anchor_hash,expected.descriptor_hash,
  expected.descriptor_revision,expected.service_authority,expected.service_id,w.device,w.trial_id);
 witness_hash:=translate(encode(sha256(convert_to('syn443.local-trial-witness/v2','UTF8')||decode('00','hex')||
  convert_to(w.body_hash,'UTF8')||decode('00','hex')||convert_to(w.session,'UTF8')),'base64'),'+/=','-_');
 IF w.body_hash IS DISTINCT FROM translate(encode(sha256(convert_to(body,'UTF8')),'base64'),'+/=','-_')
  OR w.id IS DISTINCT FROM witness_hash THEN
  RAISE EXCEPTION 'local trial bootstrap proof mismatch' USING ERRCODE='42501';
 END IF;
 SELECT * INTO previous FROM public.managed_local_trial_bootstrap_witnesses b WHERE b.witness_id=p_id FOR SHARE;
 IF FOUND THEN
  IF (previous.registry_revision,previous.profile_hash,previous.body_hash) IS DISTINCT FROM (p_registry,p_profile_hash,w.body_hash) THEN
   RAISE EXCEPTION 'local trial bootstrap changed' USING ERRCODE='42501';
  END IF;
 ELSE
  -- First attachment must occur in the transaction that used the fresh DPoP
  -- witness recorder. Never backfill a committed witness after profile changes.
  IF NOT p_retain OR NOT EXISTS(SELECT 1 FROM public.managed_local_trial_witnesses x WHERE x.id=p_id
   AND x.xmin::text::bigint=mod(txid_current(),4294967296)) THEN
   RAISE EXCEPTION 'local trial bootstrap proof unavailable' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.managed_local_trial_bootstrap_witnesses VALUES(p_id,p_registry,p_profile_hash,w.body_hash);
 END IF;
 IF v.until_ms<=public.managed_local_trial_admission_clock(p_anchor) THEN
  RAISE EXCEPTION 'local trial bootstrap expired' USING ERRCODE='42501';
 END IF;
 RETURN true;
END$$;

REVOKE ALL ON TABLE public.managed_local_trial_bootstrap_witnesses FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_local_trial_bootstrap_read(text,text,bigint,bigint),
 public.managed_local_trial_bootstrap_witness(text,bigint,text,bigint,bigint,boolean) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE left(rolname,7)='syn443_' LOOP
  IF role_name <> current_user THEN
   EXECUTE format('REVOKE ALL ON TABLE public.managed_local_trial_bootstrap_witnesses FROM %I',role_name);
   EXECUTE format('REVOKE ALL ON FUNCTION public.managed_local_trial_bootstrap_read(text,text,bigint,bigint),
    public.managed_local_trial_bootstrap_witness(text,bigint,text,bigint,bigint,boolean) FROM %I',role_name);
  END IF;
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_bootstrap_read(text,text,bigint,bigint),
 public.managed_local_trial_bootstrap_witness(text,bigint,text,bigint,bigint,boolean) TO syn443_identity_api;
