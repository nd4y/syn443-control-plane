-- Explicit owner installation; no default migration or runtime table grants.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=current_database()
  AND current_user=pg_get_userbyid(datdba) AND session_user=pg_get_userbyid(datdba)) THEN
  RAISE EXCEPTION 'local trial owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE TABLE IF NOT EXISTS public.managed_local_trial_witnesses(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),
 trial_id text NOT NULL UNIQUE, device text NOT NULL REFERENCES public.identity_devices(id),
 owner text NOT NULL REFERENCES public.identity_accounts(owner), session text NOT NULL REFERENCES public.identity_sessions(id),
 session_generation bigint NOT NULL, key_thumbprint text NOT NULL, grant_hash text NOT NULL,
 body_hash text NOT NULL, intent_hash text NOT NULL, revision bigint NOT NULL,
 envelope_hash text NOT NULL, activation_generation bigint NOT NULL, content_hash text NOT NULL,
 baseline_not_before_ms bigint NOT NULL, baseline_offline_until_ms bigint NOT NULL,
 security_epoch bigint NOT NULL, policy_epoch bigint NOT NULL CHECK(policy_epoch BETWEEN 0 AND 9007199254740991),
 policy_floor bigint NOT NULL, account_floor bigint NOT NULL, device_floor bigint NOT NULL,
 requested_at_ms bigint NOT NULL, until_ms bigint NOT NULL,
 audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id),
 CHECK(session_generation BETWEEN 0 AND 9007199254740991 AND revision>0 AND activation_generation>0 AND security_epoch>0
  AND account_floor>0 AND device_floor>0 AND policy_floor BETWEEN 0 AND revision
  AND requested_at_ms>=baseline_not_before_ms AND until_ms<=baseline_offline_until_ms
  AND requested_at_ms>0 AND until_ms-requested_at_ms BETWEEN 1 AND 180000 AND until_ms<=9007199254740991)
);
CREATE INDEX IF NOT EXISTS managed_local_trial_witness_device_deadline ON public.managed_local_trial_witnesses(device,until_ms);
CREATE INDEX IF NOT EXISTS managed_local_trial_witness_retention_deadline ON public.managed_local_trial_witnesses(until_ms,id);
CREATE TABLE IF NOT EXISTS public.managed_local_trial_admissions(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),actor text NOT NULL,request_id text NOT NULL,
 body_hash text NOT NULL,intent_hash text NOT NULL,witness_id text NOT NULL UNIQUE REFERENCES public.managed_local_trial_witnesses(id),
 preview_id text NOT NULL REFERENCES public.managed_configuration_previews(id),preview_hash text NOT NULL,
 incarnation bigint NOT NULL CHECK(incarnation>0),requested_at_ms bigint NOT NULL,until_ms bigint NOT NULL,
 audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id),UNIQUE(actor,request_id),
 CHECK(requested_at_ms>0 AND until_ms-requested_at_ms BETWEEN 1 AND 180000 AND until_ms<=9007199254740991)
);
-- Forward-only authenticated lineage. Historical rows stay wholly unbound;
-- installation never guesses original proof/time or adopts a later request.
ALTER TABLE public.managed_local_trial_admissions
 ADD COLUMN IF NOT EXISTS original_accepted_at_ms bigint,
 ADD COLUMN IF NOT EXISTS original_principal_until_ms bigint,
 ADD COLUMN IF NOT EXISTS original_receipt_hash text,
 ADD COLUMN IF NOT EXISTS admission_lineage_hash text,
 ADD COLUMN IF NOT EXISTS lineage_audit_id bigint REFERENCES public.catalog_audit(id);
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='public.managed_local_trial_admissions'::regclass
  AND conname='managed_local_trial_admission_lineage_bounds') THEN
  ALTER TABLE public.managed_local_trial_admissions ADD CONSTRAINT managed_local_trial_admission_lineage_bounds CHECK(
   (original_accepted_at_ms IS NULL AND original_principal_until_ms IS NULL AND original_receipt_hash IS NULL
    AND admission_lineage_hash IS NULL AND lineage_audit_id IS NULL) OR
   (original_accepted_at_ms IS NOT NULL AND original_principal_until_ms IS NOT NULL AND original_receipt_hash IS NOT NULL
    AND admission_lineage_hash IS NOT NULL AND lineage_audit_id IS NOT NULL
    AND original_accepted_at_ms BETWEEN 1 AND 9007199254560991 AND original_accepted_at_ms%1000=0
    AND original_accepted_at_ms<=requested_at_ms AND until_ms<=original_principal_until_ms
    AND original_principal_until_ms<=original_accepted_at_ms+180000
    AND original_receipt_hash ~ '^[A-Za-z0-9_-]{43}$' AND admission_lineage_hash ~ '^[A-Za-z0-9_-]{43}$'));
 END IF;
END$$;

-- Preserve the exact duplicate-audit guard without scanning unrelated history
-- while authority locks are held. Non-unique: duplicate events still fail closed.
CREATE INDEX IF NOT EXISTS managed_local_trial_lineage_audit_lookup
 ON public.catalog_audit(actor,request_id) WHERE action='configuration.local-trial.lineage';

-- Short-lived sealed original proof, with separate storage and purpose.
CREATE TABLE IF NOT EXISTS public.managed_local_trial_admission_proofs(
 admission_id text PRIMARY KEY REFERENCES public.managed_local_trial_admissions(id) ON DELETE CASCADE,
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 sealed bytea NOT NULL CHECK(octet_length(sealed) BETWEEN 29 AND 32796)
);
CREATE INDEX IF NOT EXISTS managed_local_trial_admission_proof_expiry
 ON public.managed_local_trial_admission_proofs(expires_at_ms,admission_id);

-- Private storage commitment, not a wire canonicalization or signature. The
-- complete original row binding and audit are preserved without JWT/DPoP bytes.
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_lineage_hash(a public.managed_local_trial_admissions)
RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
 SELECT translate(encode(sha256(convert_to(jsonb_build_object(
  'domain','syn443.local-trial-admission-lineage/v1','id',(a).id,'actor',(a).actor,'requestId',(a).request_id,
  'bodyHash',(a).body_hash,'intentHash',(a).intent_hash,'witnessId',(a).witness_id,'previewId',(a).preview_id,'previewHash',(a).preview_hash,
  'incarnation',(a).incarnation,'requestedAtMs',(a).requested_at_ms,'untilMs',(a).until_ms,'admissionAudit',(a).audit_id,
  'acceptedAtMs',(a).original_accepted_at_ms,'principalUntilMs',(a).original_principal_until_ms,'receiptHash',(a).original_receipt_hash
 )::text,'UTF8')),'base64'),'+/=','-_')
$$;
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_lineage_valid(p_id text,p_device text)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
 SELECT COALESCE((SELECT a.original_receipt_hash IS NOT NULL
  AND a.admission_lineage_hash=public.managed_local_trial_admission_lineage_hash(a)
  AND (SELECT count(*)=1 AND bool_and(x.id=a.lineage_audit_id AND x.target=p_device AND x.before_hash=a.body_hash
   AND x.after_hash=a.admission_lineage_hash AND x.outcome='accepted' AND x.service_actor=current_user)
   FROM public.catalog_audit x WHERE x.actor=a.actor AND x.action='configuration.local-trial.lineage' AND x.request_id=a.request_id)
  FROM public.managed_local_trial_admissions a WHERE a.id=p_id),false)
$$;
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$ BEGIN
 RAISE EXCEPTION 'immutable local trial admission' USING ERRCODE='23505'; END$$;
DROP TRIGGER IF EXISTS managed_local_trial_witness_immutable ON public.managed_local_trial_witnesses;
CREATE TRIGGER managed_local_trial_witness_immutable BEFORE UPDATE ON public.managed_local_trial_witnesses
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_admission_immutable();
DROP TRIGGER IF EXISTS managed_local_trial_admission_immutable ON public.managed_local_trial_admissions;
CREATE TRIGGER managed_local_trial_admission_immutable BEFORE UPDATE ON public.managed_local_trial_admissions
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_admission_immutable();
DROP TRIGGER IF EXISTS managed_local_trial_admission_proof_immutable ON public.managed_local_trial_admission_proofs;
CREATE TRIGGER managed_local_trial_admission_proof_immutable BEFORE UPDATE ON public.managed_local_trial_admission_proofs
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_admission_immutable();

-- Permanent compact identity barriers, not renewed authority or replay receipts.
-- No ciphertext, compact JWT, source body or reusable authorization is retained.
CREATE TABLE IF NOT EXISTS public.managed_local_trial_witness_tombstones(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),trial_id text NOT NULL UNIQUE CHECK(trial_id ~ '^[A-Za-z0-9_-]{43}$'),
 body_hash text NOT NULL CHECK(body_hash ~ '^[A-Za-z0-9_-]{43}$'),intent_hash text NOT NULL CHECK(intent_hash ~ '^[A-Za-z0-9_-]{43}$'),
 until_ms bigint NOT NULL CHECK(until_ms BETWEEN 1 AND 9007199254740991),
 source_audit_id bigint NOT NULL REFERENCES public.catalog_audit(id),
 lineage_hash text NOT NULL CHECK(lineage_hash ~ '^[A-Za-z0-9_-]{43}$'),
 compaction_audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id)
);
CREATE TABLE IF NOT EXISTS public.managed_local_trial_admission_tombstones(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),actor text NOT NULL CHECK(actor ~ '^[A-Za-z0-9_-]{43}$'),
 request_id text NOT NULL CHECK(request_id ~ '^[A-Za-z0-9_-]{24,128}$'),
 witness_id text NOT NULL UNIQUE CHECK(witness_id ~ '^[A-Za-z0-9_-]{43}$'),
 body_hash text NOT NULL CHECK(body_hash ~ '^[A-Za-z0-9_-]{43}$'),
 until_ms bigint NOT NULL CHECK(until_ms BETWEEN 1 AND 9007199254740991),source_audit_id bigint NOT NULL REFERENCES public.catalog_audit(id),
 lineage_hash text NOT NULL CHECK(lineage_hash ~ '^[A-Za-z0-9_-]{43}$'),compaction_audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id),
 UNIQUE(actor,request_id)
);
DROP TRIGGER IF EXISTS managed_local_trial_witness_tombstone_guard ON public.managed_local_trial_witness_tombstones;
CREATE TRIGGER managed_local_trial_witness_tombstone_guard BEFORE UPDATE OR DELETE ON public.managed_local_trial_witness_tombstones
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_admission_immutable();
DROP TRIGGER IF EXISTS managed_local_trial_admission_tombstone_guard ON public.managed_local_trial_admission_tombstones;
CREATE TRIGGER managed_local_trial_admission_tombstone_guard BEFORE UPDATE OR DELETE ON public.managed_local_trial_admission_tombstones
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_admission_immutable();

-- Private helpers run only through the four closed wrappers. They do not
-- authenticate DPoP/OIDC themselves; that remains the verified Go boundary.
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_clock(p_anchor bigint) RETURNS bigint
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE elapsed bigint; BEGIN
 IF p_anchor IS NULL OR p_anchor NOT BETWEEN 1 AND 9007199254725990 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 elapsed:=greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
 IF elapsed>=15000 THEN RAISE EXCEPTION 'local trial unavailable' USING ERRCODE='57014'; END IF;
 RETURN p_anchor+elapsed;
END$$;
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_role(p_role text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$ BEGIN
 IF session_user IS DISTINCT FROM p_role OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r
  WHERE r.rolname=session_user AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND current_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
END$$;

-- Current holder/activation is checked before any witness/admission lock.
-- p_actor=NULL is the device leg; otherwise lock the exact independent trial ACL.
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_holder(p_device text,p_session text,p_actor text,p_epoch bigint,p_anchor bigint)
RETURNS TABLE(owner_id text,key_hash text,grant_hash text,generation bigint,revision bigint,envelope_hash text,
 activation_generation bigint,account_floor bigint,device_floor bigint,incarnation bigint,until_ms bigint)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE a public.identity_accounts%ROWTYPE; d public.identity_devices%ROWTYPE; s public.identity_sessions%ROWTYPE;
 act public.identity_policy_activation%ROWTYPE; g public.catalog_acl%ROWTYPE; actual_epoch bigint; at_ms bigint;
BEGIN
 SELECT owner INTO owner_id FROM public.identity_devices WHERE id=p_device;
 SELECT * INTO a FROM public.identity_accounts WHERE owner=owner_id FOR SHARE;
 IF NOT FOUND OR NOT a.enabled THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO d FROM public.identity_devices WHERE id=p_device FOR SHARE;
 IF NOT FOUND OR d.owner IS DISTINCT FROM owner_id OR NOT d.active OR NOT d.approved OR d.publication IS NULL
  OR d.publication_grant_hash IS DISTINCT FROM a.grant_hash THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO s FROM public.identity_sessions WHERE id=p_session FOR SHARE;
 IF NOT FOUND OR s.device IS DISTINCT FROM d.id OR NOT s.active THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 incarnation:=0;
 IF p_actor IS NOT NULL THEN
  SELECT * INTO g FROM public.catalog_acl WHERE actor=p_actor AND action='configuration.local-trial.v1'
   AND target_kind='device' AND target_id=d.id FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
  SELECT i.incarnation INTO incarnation FROM public.managed_local_trial_config_incarnations i
   WHERE (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id) FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 END IF;
 SELECT e.security_epoch INTO actual_epoch FROM public.managed_support_status_epoch e WHERE singleton FOR SHARE;
 IF NOT FOUND OR actual_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT f.floor INTO account_floor FROM public.managed_support_status_account_floors f WHERE f.owner=a.owner FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT f.floor INTO device_floor FROM public.managed_support_status_device_floors f WHERE f.device=d.id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO act FROM public.identity_policy_activation WHERE device=d.id FOR SHARE;
 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 IF NOT FOUND OR act.policy_revision IS DISTINCT FROM d.revision OR act.active_policy_revision IS DISTINCT FROM d.revision
  OR act.outcome NOT IN ('committed','degraded') OR act.received_at_ms>at_ms THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 until_ms:=least(a.valid_until,s.access_until,s.refresh_until,d.offline_until,9007199254740)*1000;
 IF p_actor IS NOT NULL THEN until_ms:=least(until_ms,least(g.expires,9007199254740)*1000); END IF;
 IF until_ms<=at_ms THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 key_hash:=d.jkt; grant_hash:=a.grant_hash; generation:=s.generation; revision:=d.revision;
 envelope_hash:=act.envelope_hash; activation_generation:=act.activation_generation;
 RETURN NEXT;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_witness_record(p_scope bytea,p_jti text,p_anchor bigint)
RETURNS TABLE(witness_id text,expires_at_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q jsonb; h record; old public.managed_local_trial_witnesses%ROWTYPE; at_ms bigint; cutoff bigint; audit bigint;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_api');
 IF p_scope IS NULL OR octet_length(p_scope) NOT BETWEEN 1 AND 4096 THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 q:=convert_from(p_scope,'UTF8')::jsonb;
 IF jsonb_typeof(q) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(q))<>21
  OR NOT(q ?& ARRAY['id','trialId','device','owner','key','grant','session','generation','bodyHash','intentHash','revision','envelopeHash',
   'activationGeneration','contentHash','baselineNotBeforeMs','baselineOfflineUntilMs','securityEpoch','policyEpoch','revocationFloor','requestedAtMs','untilMs'])
  OR EXISTS(SELECT 1 FROM unnest(ARRAY['generation','revision','activationGeneration','baselineNotBeforeMs','baselineOfflineUntilMs',
   'securityEpoch','policyEpoch','revocationFloor','requestedAtMs','untilMs']) k WHERE COALESCE(q->>k,'') !~ '^(0|[1-9][0-9]{0,15})$')
  OR EXISTS(SELECT 1 FROM unnest(ARRAY['id','trialId','owner','key','grant','bodyHash','intentHash','envelopeHash']) k WHERE COALESCE(q->>k,'') !~ '^[A-Za-z0-9_-]{43}$')
  OR COALESCE(q->>'contentHash','') !~ '^[0-9a-f]{64}$'
  OR COALESCE(q->>'device','') !~ '^[A-Za-z0-9_-]{8,64}$' OR COALESCE(q->>'session','') !~ '^[A-Za-z0-9_-]{8,128}$' THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO h FROM public.managed_local_trial_admission_holder(q->>'device',q->>'session',NULL,(q->>'securityEpoch')::bigint,p_anchor);
 IF (h.owner_id,h.key_hash,h.grant_hash,h.generation,h.revision,h.envelope_hash,h.activation_generation) IS DISTINCT FROM
  (q->>'owner',q->>'key',q->>'grant',(q->>'generation')::bigint,(q->>'revision')::bigint,q->>'envelopeHash',(q->>'activationGeneration')::bigint)
  OR NOT EXISTS(SELECT 1 FROM public.identity_replays r WHERE r.jkt=h.key_hash AND r.jti=p_jti
   AND r.xmin::text::bigint=mod(txid_current(),4294967296)) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('local-trial-admission-device/'||(q->>'device'),0));
 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 SELECT * INTO old FROM public.managed_local_trial_witnesses w WHERE w.trial_id=q->>'trialId' FOR SHARE;
 IF FOUND THEN
  IF (old.id,old.body_hash,old.intent_hash,old.owner,old.session,old.session_generation,old.security_epoch,old.account_floor,old.device_floor) IS DISTINCT FROM
   (q->>'id',q->>'bodyHash',q->>'intentHash',h.owner_id,q->>'session',h.generation,(q->>'securityEpoch')::bigint,h.account_floor,h.device_floor)
   OR old.until_ms<=at_ms THEN RAISE EXCEPTION 'local trial conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.catalog_audit x WHERE x.id=old.audit_id AND x.actor=old.owner
   AND x.action='configuration.local-trial.witness' AND x.target=old.device AND x.request_id=old.id
   AND x.before_hash=old.envelope_hash AND x.after_hash=old.body_hash AND x.outcome='accepted'
   AND x.service_actor=current_user) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
  RETURN QUERY SELECT old.id,old.until_ms; RETURN;
 END IF;
 -- This statement must follow the first-row lock/lookup: an owner compaction
 -- may commit while SELECT FOR SHARE waits. READ COMMITTED then sees its tombstone.
 IF EXISTS(SELECT 1 FROM public.managed_local_trial_witness_tombstones t WHERE t.trial_id=q->>'trialId' OR t.id=q->>'id') THEN
  RAISE EXCEPTION 'local trial conflict' USING ERRCODE='23505'; END IF;
 cutoff:=least((q->>'untilMs')::bigint,h.until_ms);
 IF (q->>'requestedAtMs')::bigint IS NULL OR (q->>'requestedAtMs')::bigint<p_anchor OR (q->>'requestedAtMs')::bigint>at_ms
  OR cutoff<=at_ms OR cutoff-(q->>'requestedAtMs')::bigint NOT BETWEEN 1 AND 180000 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM public.managed_local_trial_witnesses w JOIN public.identity_sessions live ON live.id=w.session
  WHERE w.device=q->>'device' AND w.until_ms>at_ms
  AND w.security_epoch=(q->>'securityEpoch')::bigint AND w.account_floor=h.account_floor AND w.device_floor=h.device_floor
  AND live.device=w.device AND live.active AND live.generation=w.session_generation
  AND least(live.access_until,live.refresh_until,9007199254740)*1000>at_ms AND w.revision=h.revision
  AND w.envelope_hash=h.envelope_hash AND w.activation_generation=h.activation_generation) THEN
  RAISE EXCEPTION 'local trial capacity' USING ERRCODE='23505'; END IF;
 -- The shared audit trigger records the actual SECURITY DEFINER execution
 -- principal. The closed outer wrapper separately authenticates session_user.
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES(h.owner_id,'configuration.local-trial.witness',q->>'device',q->>'id',at_ms/1000,q->>'envelopeHash',q->>'bodyHash','accepted') RETURNING id INTO audit;
 INSERT INTO public.managed_local_trial_witnesses VALUES(q->>'id',q->>'trialId',q->>'device',h.owner_id,q->>'session',h.generation,h.key_hash,h.grant_hash,
  q->>'bodyHash',q->>'intentHash',h.revision,h.envelope_hash,h.activation_generation,q->>'contentHash',
  (q->>'baselineNotBeforeMs')::bigint,(q->>'baselineOfflineUntilMs')::bigint,(q->>'securityEpoch')::bigint,
  (q->>'policyEpoch')::bigint,(q->>'revocationFloor')::bigint,h.account_floor,h.device_floor,(q->>'requestedAtMs')::bigint,cutoff,audit);
 IF cutoff<=public.managed_local_trial_admission_clock(p_anchor) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT q->>'id',cutoff;
END$$;

-- Read-only private current witness check; no authorization from a locator.
CREATE OR REPLACE FUNCTION public.managed_local_trial_witness_current(p_id text,p_actor text,p_epoch bigint,p_anchor bigint)
RETURNS TABLE(w public.managed_local_trial_witnesses,incarnation bigint,until_ms bigint)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE locator public.managed_local_trial_witnesses%ROWTYPE; h record; BEGIN
 SELECT * INTO locator FROM public.managed_local_trial_witnesses WHERE id=p_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO h FROM public.managed_local_trial_admission_holder(locator.device,locator.session,p_actor,p_epoch,p_anchor);
 SELECT * INTO w FROM public.managed_local_trial_witnesses WHERE id=p_id FOR SHARE;
 IF (w.owner,w.key_thumbprint,w.grant_hash,w.session_generation,w.revision,w.envelope_hash,w.activation_generation,w.account_floor,w.device_floor,w.security_epoch) IS DISTINCT FROM
  (h.owner_id,h.key_hash,h.grant_hash,h.generation,h.revision,h.envelope_hash,h.activation_generation,h.account_floor,h.device_floor,p_epoch)
  OR NOT EXISTS(SELECT 1 FROM public.catalog_audit x WHERE x.id=w.audit_id AND x.actor=w.owner AND x.action='configuration.local-trial.witness'
   AND x.target=w.device AND x.request_id=w.id AND x.before_hash=w.envelope_hash AND x.after_hash=w.body_hash
   AND x.outcome='accepted' AND x.service_actor=current_user) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 until_ms:=least(w.until_ms,h.until_ms); incarnation:=h.incarnation;
 IF until_ms<=public.managed_local_trial_admission_clock(p_anchor) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 RETURN NEXT;
END$$;
CREATE OR REPLACE FUNCTION public.managed_local_trial_witness_fence(p_id text,p_device text,p_session text,p_epoch bigint,p_anchor bigint)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v record; BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_api');
 SELECT * INTO v FROM public.managed_local_trial_witness_current(p_id,NULL,p_epoch,p_anchor);
 IF (v.w).device IS DISTINCT FROM p_device OR (v.w).session IS DISTINCT FROM p_session THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 RETURN v.until_ms;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_record_inner(p_scope bytea,p_anchor bigint,p_sealed bytea)
RETURNS TABLE(admission_id text,expires_at_ms bigint)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE q jsonb; v record; w public.managed_local_trial_witnesses%ROWTYPE;
 preview public.managed_configuration_previews%ROWTYPE; old public.managed_local_trial_admissions%ROWTYPE;
 at_ms bigint; cutoff bigint; audit bigint;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_control_api');
 IF p_scope IS NULL OR octet_length(p_scope) NOT BETWEEN 1 AND 4096 THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 q:=convert_from(p_scope,'UTF8')::jsonb;
 IF jsonb_typeof(q) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(q))<>21
  OR NOT(q ?& ARRAY['id','actor','requestId','bodyHash','intentHash','witnessId','previewId','previewHash','trialId','jkt','jti','epoch',
   'authorityUntilMs','requestedAtMs','previewDevice','previewOwner','previewKey','previewGrant','previewUntilMs','acceptedAtMs','receiptHash'])
  OR EXISTS(SELECT 1 FROM unnest(ARRAY['epoch','authorityUntilMs','requestedAtMs','previewUntilMs','acceptedAtMs']) k WHERE COALESCE(q->>k,'') !~ '^[1-9][0-9]{0,15}$')
  OR EXISTS(SELECT 1 FROM unnest(ARRAY['id','actor','bodyHash','intentHash','witnessId','previewHash','trialId','jkt','receiptHash']) k WHERE COALESCE(q->>k,'') !~ '^[A-Za-z0-9_-]{43}$')
  OR COALESCE(q->>'requestId','') !~ '^[A-Za-z0-9_-]{24,128}$' OR COALESCE(q->>'previewId','') !~ '^[A-Za-z0-9_-]{24,128}$'
  OR COALESCE(q->>'jti','') !~ '^[A-Za-z0-9_-]{16,128}$' THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO v FROM public.managed_local_trial_witness_current(q->>'witnessId',q->>'actor',(q->>'epoch')::bigint,p_anchor); w:=v.w;
 IF w.intent_hash IS DISTINCT FROM q->>'intentHash' OR w.trial_id IS DISTINCT FROM q->>'trialId'
  OR (w.device,w.owner,w.key_thumbprint,w.grant_hash) IS DISTINCT FROM
   (q->>'previewDevice',q->>'previewOwner',q->>'previewKey',q->>'previewGrant') THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO preview FROM public.managed_configuration_previews p WHERE p.id=q->>'previewId' AND p.actor=q->>'actor' FOR SHARE;
 IF NOT FOUND OR translate(encode(sha256(convert_to(preview.ticket,'UTF8')),'base64'),'+/=','-_') IS DISTINCT FROM q->>'previewHash' THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('local-trial-admission-device/'||w.device,0));
 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 cutoff:=least(v.until_ms,preview.expires_at_ms,(q->>'authorityUntilMs')::bigint,(q->>'previewUntilMs')::bigint);
 IF cutoff IS NULL OR cutoff<=at_ms OR preview.issued_at_ms>at_ms OR (q->>'requestedAtMs')::bigint<p_anchor OR (q->>'requestedAtMs')::bigint>at_ms
  OR (q->>'acceptedAtMs')::bigint NOT BETWEEN 1 AND 9007199254560991 OR (q->>'acceptedAtMs')::bigint%1000<>0
  OR (q->>'acceptedAtMs')::bigint>(q->>'requestedAtMs')::bigint
  OR (q->>'authorityUntilMs')::bigint>(q->>'acceptedAtMs')::bigint+180000 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 INSERT INTO public.catalog_proofs(actor,jkt,jti,expires) VALUES(q->>'actor',q->>'jkt',q->>'jti',cutoff/1000);
 SELECT * INTO old FROM public.managed_local_trial_admissions a WHERE a.actor=q->>'actor' AND a.request_id=q->>'requestId' FOR SHARE;
 IF FOUND THEN
  IF (old.id,old.body_hash,old.intent_hash,old.witness_id,old.preview_id,old.preview_hash,old.incarnation) IS DISTINCT FROM
   (q->>'id',q->>'bodyHash',q->>'intentHash',w.id,preview.id,q->>'previewHash',v.incarnation) THEN
   RAISE EXCEPTION 'local trial conflict' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.catalog_audit x WHERE x.id=old.audit_id AND x.actor=old.actor AND x.action='configuration.local-trial.v1'
   AND x.target=w.device AND x.request_id=old.request_id AND x.before_hash=w.id AND x.after_hash=old.body_hash
   AND x.outcome='accepted' AND x.service_actor=current_user) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
  IF old.until_ms<=at_ms OR public.managed_local_trial_admission_lineage_valid(old.id,w.device) IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
  IF p_sealed IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.managed_local_trial_admission_proofs p
   WHERE p.admission_id=old.id AND p.expires_at_ms=old.until_ms) THEN
   RAISE EXCEPTION 'local trial proof unavailable' USING ERRCODE='42501'; END IF;
  RETURN QUERY SELECT old.id,old.until_ms; RETURN;
 END IF;
 IF EXISTS(SELECT 1 FROM public.managed_local_trial_admission_tombstones t
  WHERE t.id=q->>'id' OR (t.actor=q->>'actor' AND t.request_id=q->>'requestId') OR t.witness_id=w.id) THEN
  RAISE EXCEPTION 'local trial conflict' USING ERRCODE='23505'; END IF;
 IF EXISTS(SELECT 1 FROM public.managed_local_trial_admissions a WHERE a.witness_id=w.id) THEN
  RAISE EXCEPTION 'local trial conflict' USING ERRCODE='23505'; END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES(q->>'actor','configuration.local-trial.v1',w.device,q->>'requestId',at_ms/1000,w.id,q->>'bodyHash','accepted') RETURNING id INTO audit;
 old.id:=q->>'id'; old.actor:=q->>'actor'; old.request_id:=q->>'requestId'; old.body_hash:=q->>'bodyHash'; old.intent_hash:=q->>'intentHash';
 old.witness_id:=w.id; old.preview_id:=preview.id; old.preview_hash:=q->>'previewHash'; old.incarnation:=v.incarnation;
 old.requested_at_ms:=(q->>'requestedAtMs')::bigint; old.until_ms:=cutoff; old.audit_id:=audit;
 old.original_accepted_at_ms:=(q->>'acceptedAtMs')::bigint; old.original_principal_until_ms:=(q->>'authorityUntilMs')::bigint;
 old.original_receipt_hash:=q->>'receiptHash'; old.admission_lineage_hash:=public.managed_local_trial_admission_lineage_hash(old);
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES(old.actor,'configuration.local-trial.lineage',w.device,old.request_id,at_ms/1000,old.body_hash,old.admission_lineage_hash,'accepted') RETURNING id INTO old.lineage_audit_id;
 INSERT INTO public.managed_local_trial_admissions SELECT (old).*;
 IF p_sealed IS NOT NULL THEN
  INSERT INTO public.managed_local_trial_admission_proofs(admission_id,expires_at_ms,sealed)
  VALUES(old.id,old.until_ms,p_sealed);
 END IF;
 IF cutoff<=public.managed_local_trial_admission_clock(p_anchor) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT q->>'id',cutoff;
END$$;
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_record(p_scope bytea,p_anchor bigint)
RETURNS TABLE(admission_id text,expires_at_ms bigint)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT * FROM public.managed_local_trial_admission_record_inner(p_scope,p_anchor,NULL)
$$;
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_record_custodied(p_scope bytea,p_anchor bigint,p_sealed bytea)
RETURNS TABLE(admission_id text,expires_at_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF p_sealed IS NULL OR octet_length(p_sealed) NOT BETWEEN 29 AND 32796 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT * FROM public.managed_local_trial_admission_record_inner(p_scope,p_anchor,p_sealed);
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_fence_inner(p_id text,p_actor text,p_epoch bigint,p_anchor bigint)
RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE locator public.managed_local_trial_admissions%ROWTYPE; a public.managed_local_trial_admissions%ROWTYPE; v record; cutoff bigint;
BEGIN
 SELECT * INTO locator FROM public.managed_local_trial_admissions WHERE id=p_id AND actor=p_actor;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO v FROM public.managed_local_trial_witness_current(locator.witness_id,p_actor,p_epoch,p_anchor);
 SELECT least(p.expires_at_ms,v.until_ms) INTO cutoff FROM public.managed_configuration_previews p
  WHERE p.id=locator.preview_id AND p.actor=p_actor FOR SHARE;
 SELECT * INTO a FROM public.managed_local_trial_admissions WHERE id=p_id FOR SHARE;
 IF a.incarnation IS DISTINCT FROM v.incarnation OR cutoff IS NULL OR least(cutoff,a.until_ms)<=public.managed_local_trial_admission_clock(p_anchor)
  OR public.managed_local_trial_admission_lineage_valid(a.id,(v.w).device) IS DISTINCT FROM true
  OR NOT EXISTS(SELECT 1 FROM public.catalog_audit x WHERE x.id=a.audit_id AND x.actor=a.actor AND x.action='configuration.local-trial.v1'
   AND x.target=(v.w).device AND x.request_id=a.request_id AND x.before_hash=a.witness_id AND x.after_hash=a.body_hash
   AND x.outcome='accepted' AND x.service_actor=current_user) THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 RETURN least(cutoff,a.until_ms);
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_fence(p_id text,p_actor text,p_epoch bigint,p_anchor bigint)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_control_api');
 RETURN public.managed_local_trial_admission_fence_inner(p_id,p_actor,p_epoch,p_anchor);
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_proof(p_id text,p_epoch bigint,p_anchor bigint)
RETURNS TABLE(receipt_hash text,accepted_ms bigint,principal_until_ms bigint,current_until_ms bigint,sealed bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE holder text; cutoff bigint;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_publisher');
 IF COALESCE(p_id,'') !~ '^[A-Za-z0-9_-]{43}$' THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT a.actor INTO holder FROM public.managed_local_trial_admissions a WHERE a.id=p_id;
 cutoff:=public.managed_local_trial_admission_fence_inner(p_id,holder,p_epoch,p_anchor);
 SELECT a.original_receipt_hash,a.original_accepted_at_ms,a.original_principal_until_ms,p.sealed
 INTO receipt_hash,accepted_ms,principal_until_ms,sealed
  FROM public.managed_local_trial_admissions a JOIN public.managed_local_trial_admission_proofs p ON p.admission_id=a.id
  WHERE a.id=p_id AND p.expires_at_ms=a.until_ms
  FOR SHARE OF p;
 IF NOT FOUND OR cutoff<=public.managed_local_trial_admission_clock(p_anchor) THEN
  RAISE EXCEPTION 'local trial proof unavailable' USING ERRCODE='42501'; END IF;
 current_until_ms:=cutoff;
 RETURN NEXT;
END$$;

-- Current metadata only. This is neither an original-proof verifier nor a
-- signed-baseline verifier. No receipt, preview payload or publication escapes.
CREATE OR REPLACE FUNCTION public.managed_local_trial_admission_metadata(p_id text,p_epoch bigint,p_anchor bigint)
RETURNS TABLE(admission_id text,actor_hash text,request_id text,body_hash text,intent_hash text,
 witness_id text,trial_id text,preview_id text,preview_hash text,receipt_hash text,lineage_hash text,
 owner_hash text,device_id text,key_hash text,grant_hash text,envelope_hash text,content_hash text,
 incarnation bigint,current_until_ms bigint,admitted_until_ms bigint,requested_at_ms bigint,accepted_at_ms bigint,principal_until_ms bigint,
 session_generation bigint,baseline_revision bigint,activation_generation bigint,security_epoch bigint,policy_epoch bigint,
 policy_floor bigint,account_floor bigint,device_floor bigint,baseline_not_before_ms bigint,baseline_offline_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE holder text; cutoff bigint; a public.managed_local_trial_admissions%ROWTYPE;
 w public.managed_local_trial_witnesses%ROWTYPE; preview_actor text; actual_preview_hash text;
 proof_id text; at_ms bigint;
BEGIN
 PERFORM public.managed_local_trial_admission_role('syn443_identity_publisher');
 IF COALESCE(p_id,'') !~ '^[A-Za-z0-9_-]{43}$' THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT x.actor INTO holder FROM public.managed_local_trial_admissions x WHERE x.id=p_id;
 -- The existing helper locks account, device, session, exact ACL/incarnation,
 -- epoch/floors, activation, witness, preview and admission, in that order.
 cutoff:=public.managed_local_trial_admission_fence_inner(p_id,holder,p_epoch,p_anchor);
 SELECT * INTO a FROM public.managed_local_trial_admissions x WHERE x.id=p_id;
 SELECT * INTO w FROM public.managed_local_trial_witnesses x WHERE x.id=a.witness_id;
 SELECT x.actor,translate(encode(sha256(convert_to(x.ticket,'UTF8')),'base64'),'+/=','-_')
 INTO preview_actor,actual_preview_hash FROM public.managed_configuration_previews x WHERE x.id=a.preview_id;
 IF a.intent_hash IS DISTINCT FROM w.intent_hash OR a.actor IS DISTINCT FROM holder
  OR preview_actor IS DISTINCT FROM a.actor OR a.preview_hash IS DISTINCT FROM actual_preview_hash
  OR a.original_receipt_hash IS NULL OR a.admission_lineage_hash IS NULL THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 -- Historical/proofless/purged rows cannot acquire authority by a metadata read.
 -- This final child lock is compatible with the proof-only owner purge.
 SELECT x.admission_id INTO proof_id FROM public.managed_local_trial_admission_proofs x
  WHERE x.admission_id=a.id AND x.expires_at_ms=a.until_ms FOR SHARE OF x;
 at_ms:=public.managed_local_trial_admission_clock(p_anchor);
 IF NOT FOUND OR a.requested_at_ms>at_ms OR cutoff<=at_ms OR w.baseline_not_before_ms>at_ms OR w.baseline_offline_until_ms<=at_ms THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT a.id,a.actor,a.request_id,a.body_hash,a.intent_hash,w.id,w.trial_id,a.preview_id,a.preview_hash,
  a.original_receipt_hash,a.admission_lineage_hash,w.owner,w.device,w.key_thumbprint,w.grant_hash,w.envelope_hash,w.content_hash,
  a.incarnation,least(cutoff,w.baseline_offline_until_ms),a.until_ms,a.requested_at_ms,a.original_accepted_at_ms,a.original_principal_until_ms,
  w.session_generation,w.revision,w.activation_generation,w.security_epoch,w.policy_epoch,w.policy_floor,w.account_floor,w.device_floor,
  w.baseline_not_before_ms,w.baseline_offline_until_ms;
END$$;

REVOKE ALL ON public.managed_local_trial_witnesses,public.managed_local_trial_admissions,
 public.managed_local_trial_witness_tombstones,public.managed_local_trial_admission_tombstones,
 public.managed_local_trial_admission_proofs FROM PUBLIC,
 syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_local_trial_admission_immutable(),public.managed_local_trial_admission_clock(bigint),
 public.managed_local_trial_admission_lineage_hash(public.managed_local_trial_admissions),public.managed_local_trial_admission_lineage_valid(text,text),
 public.managed_local_trial_admission_role(text),public.managed_local_trial_admission_holder(text,text,text,bigint,bigint),
 public.managed_local_trial_witness_current(text,text,bigint,bigint),public.managed_local_trial_witness_record(bytea,text,bigint),
 public.managed_local_trial_witness_fence(text,text,text,bigint,bigint),public.managed_local_trial_admission_record(bytea,bigint),
 public.managed_local_trial_admission_record_inner(bytea,bigint,bytea),public.managed_local_trial_admission_record_custodied(bytea,bigint,bytea),
 public.managed_local_trial_admission_fence_inner(text,text,bigint,bigint),public.managed_local_trial_admission_fence(text,text,bigint,bigint),
 public.managed_local_trial_admission_proof(text,bigint,bigint),public.managed_local_trial_admission_metadata(text,bigint,bigint) FROM PUBLIC,
 syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_witness_record(bytea,text,bigint),
 public.managed_local_trial_witness_fence(text,text,text,bigint,bigint) TO syn443_identity_api;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_admission_record(bytea,bigint),
 public.managed_local_trial_admission_record_custodied(bytea,bigint,bytea),
 public.managed_local_trial_admission_fence(text,text,bigint,bigint) TO syn443_control_api;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_admission_proof(text,bigint,bigint) TO syn443_identity_publisher;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_admission_metadata(text,bigint,bigint) TO syn443_identity_publisher;
