-- Explicit owner step after CONFIG projection. No data migration, login or
-- runtime installation. CONFIG and POLICY share the restricted publisher
-- login but have separate keys, verification roots and authority checks.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba))
  OR to_regprocedure('public.managed_local_trial_config_lock(bytea,bigint)') IS NULL
  OR to_regprocedure('public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)') IS NULL THEN
  RAISE EXCEPTION 'local trial projection owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE TABLE IF NOT EXISTS public.managed_local_trial_policy_permits(
 id text PRIMARY KEY REFERENCES public.managed_local_trial_approval_projections(id) ON DELETE CASCADE,
 approval_hash text NOT NULL CHECK(approval_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 compact text NOT NULL CHECK(octet_length(compact) BETWEEN 1 AND 4096),
 compact_hash text NOT NULL CHECK(compact_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id)
);
DROP TRIGGER IF EXISTS managed_local_trial_policy_guard ON public.managed_local_trial_policy_permits;
CREATE TRIGGER managed_local_trial_policy_guard BEFORE UPDATE ON public.managed_local_trial_policy_permits
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_config_immutable();

-- The existing CONFIG fence checks session_user and the actual database
-- owner, enrollment, original grant, preview, exact retained scope and
-- ciphertext digest. Its per-admission transaction lock serializes even an
-- empty permit slot. Never export the encrypted artifact or the preview.
CREATE OR REPLACE FUNCTION public.managed_local_trial_policy_projection(p_scope bytea,p_anchor bigint)
RETURNS TABLE(admission text,scope_hash text,ciphertext_hash text,retained_ms bigint,authority_ms bigint,
 candidate_hash text,trial_hash text,artifact_hash text,approval text,approval_hash text,preview_ms bigint,until_ms bigint,
 retain_id bigint,retain_actor text,retain_action text,retain_target text,retain_request text,retain_outcome text,retain_before text,retain_after text,
 approve_id bigint,approve_actor text,approve_action text,approve_target text,approve_request text,approve_outcome text,approve_before text,approve_after text,
 project_id bigint,project_actor text,project_action text,project_target text,project_request text,project_outcome text,project_before text,project_after text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s jsonb; cutoff bigint; elapsed bigint;
BEGIN
 cutoff:=public.managed_local_trial_config_lock(p_scope,p_anchor);
 s:=convert_from(p_scope,'UTF8')::jsonb;
 IF has_schema_privilege(session_user,'public','CREATE') OR EXISTS(
  SELECT 1 FROM (VALUES('managed_local_trial_policy_permits'),('managed_local_trial_approval_projections'),
   ('managed_local_trial_config_retentions'),('managed_local_trial_config_approvals'),('managed_local_trial_config_incarnations')) t(name)
  WHERE has_table_privilege(session_user,'public.'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(session_user,'public.'||t.name,'SELECT,INSERT,UPDATE,REFERENCES')) THEN
  RAISE EXCEPTION 'restricted trial publisher required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT r.id,r.scope_hash,r.ciphertext_hash,r.retained_at_ms,r.authority_until_ms,
  j.candidate_hash,j.trial_hash,j.artifact_hash,c.compact,c.compact_hash,v.expires_at_ms,j.approval_until_ms,
  x.id,x.actor,x.action,x.target,x.request_id,x.outcome,x.before_hash,x.after_hash,
  y.id,y.actor,y.action,y.target,y.request_id,y.outcome,y.before_hash,y.after_hash,
  z.id,z.actor,z.action,z.target,z.request_id,z.outcome,z.before_hash,z.after_hash
 FROM public.managed_local_trial_config_retentions r
 JOIN public.managed_local_trial_config_approvals c ON c.id=r.id
 JOIN public.managed_local_trial_approval_projections j ON j.id=c.id AND j.compact_hash=c.compact_hash AND j.artifact_hash=c.artifact_hash
 JOIN public.managed_configuration_previews v ON v.id=s->>'preview' AND v.actor=r.actor
 JOIN public.catalog_audit x ON x.id=r.audit_id AND x.service_actor=current_user
  AND (x.actor,x.target,x.request_id,x.action,x.outcome,x.before_hash,x.after_hash)
   =(r.actor,r.device,r.id,'configuration.local-trial.retain','retained',r.scope_hash,r.ciphertext_hash)
 JOIN public.catalog_audit y ON y.id=c.audit_id AND y.service_actor=current_user
  AND (y.actor,y.target,y.request_id,y.action,y.outcome,y.before_hash,y.after_hash)
   =(r.actor,r.device,r.id,'configuration.local-trial.approve','approved',c.artifact_hash,c.compact_hash)
 JOIN public.catalog_audit z ON z.id=j.audit_id AND z.service_actor=current_user
  AND (z.actor,z.target,z.request_id,z.action,z.outcome,z.before_hash,z.after_hash)
   =(r.actor,r.device,r.id,'configuration.local-trial.project','projected',j.compact_hash,j.trial_hash)
 WHERE r.id=s->>'id' AND r.actor=s->>'actor' AND r.owner=s->>'owner' AND r.device=s->'binding'->>'device'
  AND r.trial_id=s->'binding'->>'trialId' AND r.incarnation=(s->>'incarnation')::bigint
  AND r.created_at_ms=(s->>'createdAtMs')::bigint AND r.trial_until_ms=(s->>'trialUntilMs')::bigint
  AND r.restore_until_ms=(s->>'restoreUntilMs')::bigint AND r.retained_at_ms<=p_anchor
  AND j.approval_until_ms=least(v.expires_at_ms,r.trial_until_ms) AND r.authority_until_ms<=j.approval_until_ms
  AND c.compact_hash=translate(encode(sha256(convert_to(c.compact,'UTF8')),'base64'),'+/=','-_')
  AND (SELECT count(*) FROM public.catalog_audit q WHERE q.request_id=r.id AND q.action=y.action)=1
  AND (SELECT count(*) FROM public.catalog_audit q WHERE q.request_id=r.id AND q.action=z.action AND q.service_actor=current_user)=1
 FOR SHARE OF r,c,j,v,x,y,z;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial projection unavailable' USING ERRCODE='42501'; END IF;
 elapsed:=greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
 IF elapsed>=5000 OR p_anchor+elapsed>=cutoff THEN
  RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
END$$;

-- NULL proposal is read-only. A missing permit is returned explicitly and
-- only when no owner issue audit exists. A malformed pair is never repaired.
-- The POLICY owner independently checks signatures before and after custody.
CREATE OR REPLACE FUNCTION public.managed_local_trial_policy_permit(p_scope bytea,p_anchor bigint,p_approval text,p_proposal text)
RETURNS TABLE(compact text,compact_hash text,audit_id bigint,actor text,action text,target text,request_id text,
 outcome text,before_hash text,after_hash text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE p record; first public.managed_local_trial_policy_permits%ROWTYPE; audits bigint; digest text;
 issued bigint; at_ms bigint; cutoff bigint;
BEGIN
 SELECT * INTO STRICT p FROM public.managed_local_trial_policy_projection(p_scope,p_anchor);
 IF p_approval IS DISTINCT FROM p.approval_hash OR (p_proposal IS NOT NULL AND octet_length(p_proposal) NOT BETWEEN 1 AND 4096) THEN
  RAISE EXCEPTION 'local trial permit denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO first FROM public.managed_local_trial_policy_permits f WHERE f.id=p.admission FOR SHARE;
 SELECT count(*) INTO audits FROM public.catalog_audit q WHERE q.request_id=p.admission
  AND q.action='configuration.local-trial.issue' AND q.service_actor=current_user;
 IF first.id IS NULL THEN
  IF audits<>0 THEN RAISE EXCEPTION 'local trial issue audit conflict' USING ERRCODE='42501'; END IF;
  IF p_proposal IS NULL THEN
   RETURN QUERY SELECT ''::text,''::text,0::bigint,''::text,''::text,''::text,''::text,''::text,''::text,''::text;
   RETURN;
  END IF;
  digest:=translate(encode(sha256(convert_to(p_proposal,'UTF8')),'base64'),'+/=','-_');
  at_ms:=p_anchor+greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
  IF at_ms>=p.authority_ms OR at_ms-p_anchor>=5000 THEN
   RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
  INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p.approve_actor,'configuration.local-trial.issue',p.approve_target,p.admission,at_ms/1000,p.approval_hash,digest,'issued')
  RETURNING id INTO STRICT issued;
  INSERT INTO public.managed_local_trial_policy_permits(id,approval_hash,compact,compact_hash,audit_id)
   VALUES(p.admission,p.approval_hash,p_proposal,digest,issued);
  SELECT count(*) INTO audits FROM public.catalog_audit q WHERE q.request_id=p.admission
   AND q.action='configuration.local-trial.issue' AND q.service_actor=current_user;
 END IF;
 RETURN QUERY SELECT f.compact,f.compact_hash,q.id,q.actor,q.action,q.target,q.request_id,q.outcome,q.before_hash,q.after_hash
 FROM public.managed_local_trial_policy_permits f JOIN public.catalog_audit q ON q.id=f.audit_id
 WHERE f.id=p.admission AND audits=1 AND f.approval_hash=p.approval_hash AND q.service_actor=current_user
  AND (q.actor,q.target,q.request_id,q.action,q.outcome,q.before_hash,q.after_hash)
   =(p.approve_actor,p.approve_target,p.admission,'configuration.local-trial.issue','issued',p.approval_hash,f.compact_hash)
  AND f.compact_hash=translate(encode(sha256(convert_to(f.compact,'UTF8')),'base64'),'+/=','-_') FOR SHARE OF f,q;
 IF NOT FOUND THEN RAISE EXCEPTION 'local trial permit unavailable' USING ERRCODE='42501'; END IF;
 cutoff:=public.managed_local_trial_config_lock(p_scope,p_anchor);
 at_ms:=p_anchor+greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
 IF at_ms>=cutoff OR at_ms-p_anchor>=5000 THEN
  RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
END$$;

REVOKE ALL ON public.managed_local_trial_policy_permits FROM PUBLIC,
 syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_local_trial_policy_projection(bytea,bigint),
 public.managed_local_trial_policy_permit(bytea,bigint,text,text)
 FROM PUBLIC,syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_policy_projection(bytea,bigint),
 public.managed_local_trial_policy_permit(bytea,bigint,text,text)
 TO syn443_identity_publisher;
