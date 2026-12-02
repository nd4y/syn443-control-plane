-- Explicit owner installation only. No startup, authority provider or POLICY grant.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'local trial owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE SEQUENCE IF NOT EXISTS public.managed_local_trial_config_incarnation_sequence
 AS bigint MINVALUE 1 MAXVALUE 9007199254740991 NO CYCLE;
CREATE TABLE IF NOT EXISTS public.managed_local_trial_config_incarnations(
 actor text NOT NULL,action text NOT NULL CHECK(action='configuration.local-trial.v1'),
 target_kind text NOT NULL CHECK(target_kind='device'),target_id text NOT NULL,
 incarnation bigint NOT NULL CHECK(incarnation BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(actor,action,target_kind,target_id),
 FOREIGN KEY(actor,action,target_kind,target_id) REFERENCES public.catalog_acl(actor,action,target_kind,target_id)
 ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
CREATE OR REPLACE FUNCTION public.managed_local_trial_config_incarnation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,NEW.expires) IS NOT DISTINCT FROM
   (OLD.actor,OLD.action,OLD.target_kind,OLD.target_id,OLD.expires) THEN RETURN NEW; END IF;
  IF OLD.action='configuration.local-trial.v1' AND OLD.target_kind='device' THEN
   DELETE FROM public.managed_local_trial_config_incarnations
    WHERE (actor,action,target_kind,target_id)=(OLD.actor,OLD.action,OLD.target_kind,OLD.target_id);
  END IF;
 END IF;
 IF NEW.action='configuration.local-trial.v1' AND NEW.target_kind='device' THEN
  INSERT INTO public.managed_local_trial_config_incarnations VALUES
   (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,nextval('public.managed_local_trial_config_incarnation_sequence'::regclass));
 END IF;
 RETURN NEW;
END$$;
DROP TRIGGER IF EXISTS managed_local_trial_config_incarnation_change ON public.catalog_acl;
CREATE TRIGGER managed_local_trial_config_incarnation_change AFTER INSERT OR UPDATE OF actor,action,target_kind,target_id,expires
 ON public.catalog_acl FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_config_incarnation();
INSERT INTO public.managed_local_trial_config_incarnations
 SELECT g.actor,g.action,g.target_kind,g.target_id,nextval('public.managed_local_trial_config_incarnation_sequence'::regclass)
 FROM public.catalog_acl g WHERE g.action='configuration.local-trial.v1' AND g.target_kind='device' AND NOT EXISTS
 (SELECT 1 FROM public.managed_local_trial_config_incarnations i
  WHERE (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id));

CREATE TABLE IF NOT EXISTS public.managed_local_trial_config_retentions(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),trial_id text NOT NULL UNIQUE,
 actor text NOT NULL,owner text NOT NULL REFERENCES public.identity_accounts(owner),
 device text NOT NULL REFERENCES public.identity_devices(id),incarnation bigint NOT NULL CHECK(incarnation>0),
 scope bytea NOT NULL CHECK(octet_length(scope) BETWEEN 1 AND 8192),scope_hash text NOT NULL,
 ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 29 AND 360476),ciphertext_hash text NOT NULL,
 created_at_ms bigint NOT NULL,trial_until_ms bigint NOT NULL,restore_until_ms bigint NOT NULL,
 authority_until_ms bigint NOT NULL,retained_at_ms bigint NOT NULL,
 audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id),
 CHECK(created_at_ms>0 AND trial_until_ms-created_at_ms BETWEEN 30000 AND 120000
  AND restore_until_ms-trial_until_ms BETWEEN 10000 AND 120000 AND restore_until_ms<=9007199254740991
  AND authority_until_ms<=trial_until_ms AND authority_until_ms>retained_at_ms AND retained_at_ms>=created_at_ms)
);
CREATE INDEX IF NOT EXISTS managed_local_trial_config_restore_deadline ON public.managed_local_trial_config_retentions(restore_until_ms,id);
CREATE TABLE IF NOT EXISTS public.managed_local_trial_config_approvals(
 id text PRIMARY KEY REFERENCES public.managed_local_trial_config_retentions(id) ON DELETE CASCADE,
 compact text NOT NULL CHECK(octet_length(compact) BETWEEN 1 AND 4096),compact_hash text NOT NULL,
 artifact_hash text NOT NULL CHECK(artifact_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id)
);
CREATE OR REPLACE FUNCTION public.managed_local_trial_config_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RAISE EXCEPTION 'immutable local trial first record' USING ERRCODE='23505';
END$$;
DROP TRIGGER IF EXISTS managed_local_trial_config_retention_guard ON public.managed_local_trial_config_retentions;
CREATE TRIGGER managed_local_trial_config_retention_guard BEFORE UPDATE ON public.managed_local_trial_config_retentions
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_config_immutable();
DROP TRIGGER IF EXISTS managed_local_trial_config_approval_guard ON public.managed_local_trial_config_approvals;
CREATE TRIGGER managed_local_trial_config_approval_guard BEFORE UPDATE ON public.managed_local_trial_config_approvals
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_config_immutable();

-- Private common fence. Caller already holds compiler/current-authority locks.
-- Account -> device -> exact ACL/incarnation -> immutable preview -> admission.
-- This reuses those locks and never opens another connection. Epoch, signed
-- acknowledged baseline and original cross-realm MFA/DPoP remain LockExact's
-- mandatory responsibility; these fixed SQL calls do not authenticate them.
CREATE OR REPLACE FUNCTION public.managed_local_trial_config_lock(p_scope bytea,p_anchor bigint)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s jsonb; b jsonb; account public.identity_accounts%ROWTYPE; device public.identity_devices%ROWTYPE;
 grant_row public.catalog_acl%ROWTYPE; incarnation bigint; preview public.managed_configuration_previews%ROWTYPE;
 elapsed bigint; now_ms bigint; cutoff bigint; old public.managed_local_trial_config_retentions%ROWTYPE;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r
  WHERE r.rolname=session_user AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND current_user=pg_get_userbyid(d.datdba))
  OR p_anchor IS NULL OR p_anchor NOT BETWEEN 1 AND 9007199254725990
  OR p_scope IS NULL OR octet_length(p_scope) NOT BETWEEN 1 AND 8192 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 s:=convert_from(p_scope,'UTF8')::jsonb; b:=s->'binding';
 IF jsonb_typeof(s) IS DISTINCT FROM 'object' OR jsonb_typeof(b) IS DISTINCT FROM 'object'
  OR (SELECT count(*) FROM jsonb_object_keys(s))<>13 OR (SELECT count(*) FROM jsonb_object_keys(b))<>16
  OR s->>'action' IS DISTINCT FROM 'configuration.local-trial.v1'
  OR COALESCE(s->>'id','') !~ '^[A-Za-z0-9_-]{43}$' OR COALESCE(s->>'actor','') !~ '^[A-Za-z0-9_-]{43}$'
  OR COALESCE(s->>'preview','') !~ '^[A-Za-z0-9_-]{24,128}$'
  OR COALESCE(b->>'trialId','') !~ '^[A-Za-z0-9_-]{24,128}$'
  OR COALESCE(b->>'device','') !~ '^[A-Za-z0-9_-]{1,128}$'
  OR (s->>'createdAtMs')::bigint IS NULL OR (s->>'trialUntilMs')::bigint IS NULL OR (s->>'restoreUntilMs')::bigint IS NULL
  OR (s->>'createdAtMs')::bigint NOT BETWEEN 1 AND 9007199254500991
  OR (s->>'trialUntilMs')::bigint-(s->>'createdAtMs')::bigint NOT BETWEEN 30000 AND 120000
  OR (s->>'restoreUntilMs')::bigint-(s->>'trialUntilMs')::bigint NOT BETWEEN 10000 AND 120000
  OR ((s->>'trialUntilMs')::bigint-(s->>'createdAtMs')::bigint)%1000<>0
  OR ((s->>'restoreUntilMs')::bigint-(s->>'trialUntilMs')::bigint)%1000<>0 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO account FROM public.identity_accounts a WHERE a.owner=s->>'owner' FOR SHARE;
 IF NOT FOUND OR NOT account.enabled OR account.grant_hash IS DISTINCT FROM s->>'grantHash' THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO device FROM public.identity_devices d WHERE d.id=b->>'device' FOR SHARE;
 IF NOT FOUND OR NOT device.active OR NOT device.approved OR device.owner IS DISTINCT FROM account.owner
  OR device.jkt IS DISTINCT FROM b->>'key' OR device.revision::text IS DISTINCT FROM b->>'revision' THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO grant_row FROM public.catalog_acl g WHERE g.actor=s->>'actor' AND g.action='configuration.local-trial.v1'
  AND g.target_kind='device' AND g.target_id=device.id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT i.incarnation INTO incarnation FROM public.managed_local_trial_config_incarnations i
 WHERE (i.actor,i.action,i.target_kind,i.target_id)=(grant_row.actor,grant_row.action,grant_row.target_kind,grant_row.target_id) FOR SHARE;
 IF NOT FOUND OR incarnation::text IS DISTINCT FROM s->>'incarnation' THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO preview FROM public.managed_configuration_previews p WHERE p.id=s->>'preview' AND p.actor=s->>'actor' FOR SHARE;
 IF NOT FOUND OR translate(encode(sha256(convert_to(preview.ticket,'UTF8')),'base64'),'+/=','-_') IS DISTINCT FROM s->>'previewHash' THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('local-trial-config/'||(s->>'id'),0));
 elapsed:=greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
 IF elapsed>=15000 THEN RAISE EXCEPTION 'local trial unavailable' USING ERRCODE='57014'; END IF;
 now_ms:=p_anchor+elapsed;
 cutoff:=least((s->>'trialUntilMs')::bigint,(s->>'restoreUntilMs')::bigint,preview.expires_at_ms,
  least(account.valid_until,9007199254740)*1000,least(grant_row.expires,9007199254740)*1000);
 IF now_ms<(s->>'createdAtMs')::bigint OR now_ms<preview.issued_at_ms OR now_ms>=cutoff THEN
  RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
 SELECT * INTO old FROM public.managed_local_trial_config_retentions r WHERE r.id=s->>'id' FOR SHARE;
 IF FOUND THEN
  IF old.scope IS DISTINCT FROM p_scope OR old.scope_hash IS DISTINCT FROM translate(encode(sha256(p_scope),'base64'),'+/=','-_') THEN
   RAISE EXCEPTION 'local trial identity conflict' USING ERRCODE='23505'; END IF;
  cutoff:=least(cutoff,old.authority_until_ms,old.restore_until_ms);
  IF now_ms>=cutoff THEN RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
  IF old.ciphertext_hash IS DISTINCT FROM translate(encode(sha256(old.ciphertext),'base64'),'+/=','-_')
   OR (SELECT count(*) FROM public.catalog_audit q WHERE q.request_id=old.id AND q.action='configuration.local-trial.retain')<>1
   OR NOT EXISTS(SELECT 1 FROM public.catalog_audit q WHERE q.id=old.audit_id AND q.actor=old.actor AND q.target=old.device
    AND q.request_id=old.id AND q.action='configuration.local-trial.retain' AND q.before_hash=old.scope_hash
    AND q.after_hash=old.ciphertext_hash AND q.outcome='retained' AND q.service_actor=current_user) THEN
   RAISE EXCEPTION 'local trial custody unavailable' USING ERRCODE='42501'; END IF;
 END IF;
 RETURN cutoff;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_config_retain(p_scope bytea,p_ciphertext bytea,p_anchor bigint)
RETURNS bytea LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE cutoff bigint; s jsonb; old public.managed_local_trial_config_retentions%ROWTYPE;
 audit bigint; at_ms bigint; scope_hash text; body_hash text;
BEGIN
 cutoff:=public.managed_local_trial_config_lock(p_scope,p_anchor); s:=convert_from(p_scope,'UTF8')::jsonb;
 IF p_ciphertext IS NULL OR octet_length(p_ciphertext) NOT BETWEEN 29 AND 360476 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO old FROM public.managed_local_trial_config_retentions r WHERE r.id=s->>'id';
 IF FOUND THEN RETURN old.ciphertext; END IF;
 at_ms:=p_anchor+greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
 IF at_ms>=cutoff THEN RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
 scope_hash:=translate(encode(sha256(p_scope),'base64'),'+/=','-_');
 body_hash:=translate(encode(sha256(p_ciphertext),'base64'),'+/=','-_');
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES(s->>'actor','configuration.local-trial.retain',s->'binding'->>'device',s->>'id',at_ms/1000,scope_hash,body_hash,'retained') RETURNING id INTO audit;
 INSERT INTO public.managed_local_trial_config_retentions VALUES(s->>'id',s->'binding'->>'trialId',s->>'actor',s->>'owner',
  s->'binding'->>'device',(s->>'incarnation')::bigint,p_scope,scope_hash,p_ciphertext,body_hash,
  (s->>'createdAtMs')::bigint,(s->>'trialUntilMs')::bigint,(s->>'restoreUntilMs')::bigint,cutoff,at_ms,audit);
 PERFORM public.managed_local_trial_config_lock(p_scope,p_anchor);
 RETURN p_ciphertext;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_config_load(p_scope bytea,p_anchor bigint)
RETURNS TABLE(compact text,hash text,audit_before text,audit_after text,audit_count integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s jsonb; first public.managed_local_trial_config_approvals%ROWTYPE; audits bigint;
BEGIN
 PERFORM public.managed_local_trial_config_lock(p_scope,p_anchor); s:=convert_from(p_scope,'UTF8')::jsonb;
 IF NOT EXISTS(SELECT 1 FROM public.managed_local_trial_config_retentions r WHERE r.id=s->>'id') THEN
  RAISE EXCEPTION 'local trial custody unavailable' USING ERRCODE='42501'; END IF;
 SELECT * INTO first FROM public.managed_local_trial_config_approvals p WHERE p.id=s->>'id' FOR SHARE;
 SELECT count(*) INTO audits FROM public.catalog_audit q WHERE q.request_id=s->>'id' AND q.action='configuration.local-trial.approve';
 IF first.id IS NULL THEN
  IF audits<>0 THEN RAISE EXCEPTION 'local trial custody unavailable' USING ERRCODE='42501'; END IF;
  RETURN QUERY SELECT ''::text,''::text,''::text,''::text,0; RETURN;
 END IF;
 IF audits<>1 OR first.compact_hash IS DISTINCT FROM translate(encode(sha256(convert_to(first.compact,'UTF8')),'base64'),'+/=','-_')
  OR NOT EXISTS(SELECT 1 FROM public.catalog_audit q WHERE q.id=first.audit_id AND q.actor=s->>'actor'
   AND q.target=s->'binding'->>'device' AND q.request_id=first.id AND q.action='configuration.local-trial.approve'
   AND q.before_hash=first.artifact_hash AND q.after_hash=first.compact_hash AND q.outcome='approved' AND q.service_actor=current_user) THEN
  RAISE EXCEPTION 'local trial custody unavailable' USING ERRCODE='42501'; END IF;
 PERFORM public.managed_local_trial_config_lock(p_scope,p_anchor);
 RETURN QUERY SELECT first.compact,first.compact_hash,first.artifact_hash,first.compact_hash,1;
END$$;

CREATE OR REPLACE FUNCTION public.managed_local_trial_config_record(p_scope bytea,p_compact text,p_artifact text,p_anchor bigint)
RETURNS TABLE(compact text,hash text,audit_before text,audit_after text,audit_count integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s jsonb; prior record; digest text; audit bigint; at_ms bigint; cutoff bigint;
BEGIN
 cutoff:=public.managed_local_trial_config_lock(p_scope,p_anchor); s:=convert_from(p_scope,'UTF8')::jsonb;
 IF p_compact IS NULL OR octet_length(p_compact) NOT BETWEEN 1 AND 4096
  OR p_artifact IS NULL OR p_artifact !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO prior FROM public.managed_local_trial_config_load(p_scope,p_anchor);
 IF prior.compact<>'' THEN
  IF prior.compact IS DISTINCT FROM p_compact OR prior.audit_before IS DISTINCT FROM p_artifact THEN
   RAISE EXCEPTION 'local trial first approval conflict' USING ERRCODE='23505'; END IF;
  RETURN QUERY SELECT * FROM public.managed_local_trial_config_load(p_scope,p_anchor); RETURN;
 END IF;
 digest:=translate(encode(sha256(convert_to(p_compact,'UTF8')),'base64'),'+/=','-_');
 at_ms:=p_anchor+greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
 IF at_ms>=cutoff THEN RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES(s->>'actor','configuration.local-trial.approve',s->'binding'->>'device',s->>'id',at_ms/1000,p_artifact,digest,'approved') RETURNING id INTO audit;
 INSERT INTO public.managed_local_trial_config_approvals VALUES(s->>'id',p_compact,digest,p_artifact,audit);
 RETURN QUERY SELECT * FROM public.managed_local_trial_config_load(p_scope,p_anchor);
END$$;

REVOKE ALL ON public.managed_local_trial_config_retentions,public.managed_local_trial_config_approvals,
 public.managed_local_trial_config_incarnations FROM PUBLIC,syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON SEQUENCE public.managed_local_trial_config_incarnation_sequence FROM PUBLIC,
 syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_local_trial_config_incarnation(),public.managed_local_trial_config_immutable(),
 public.managed_local_trial_config_lock(bytea,bigint),public.managed_local_trial_config_retain(bytea,bytea,bigint),
 public.managed_local_trial_config_load(bytea,bigint),public.managed_local_trial_config_record(bytea,text,text,bigint)
 FROM PUBLIC,syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_config_retain(bytea,bytea,bigint),
 public.managed_local_trial_config_load(bytea,bigint),public.managed_local_trial_config_record(bytea,text,text,bigint)
 TO syn443_identity_publisher;
