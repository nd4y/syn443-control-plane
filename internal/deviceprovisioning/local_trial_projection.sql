-- Optional owner upgrade after CONFIG custody. No backfill, data access or POLICY role.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba))
  OR to_regprocedure('public.managed_local_trial_config_record(bytea,text,text,bigint)') IS NULL
  OR to_regprocedure('public.managed_local_trial_config_load(bytea,bigint)') IS NULL
  OR to_regprocedure('public.managed_local_trial_config_lock(bytea,bigint)') IS NULL THEN
  RAISE EXCEPTION 'local trial custody owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE TABLE IF NOT EXISTS public.managed_local_trial_approval_projections(
 id text PRIMARY KEY REFERENCES public.managed_local_trial_config_approvals(id) ON DELETE CASCADE,
 candidate_hash text NOT NULL CHECK(candidate_hash ~ '^[0-9a-f]{64}$'),
 trial_hash text NOT NULL CHECK(trial_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 compact_hash text NOT NULL CHECK(compact_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 artifact_hash text NOT NULL CHECK(artifact_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 approval_until_ms bigint NOT NULL CHECK(approval_until_ms BETWEEN 1 AND 9007199254740991),
 audit_id bigint NOT NULL UNIQUE REFERENCES public.catalog_audit(id)
);
DROP TRIGGER IF EXISTS managed_local_trial_projection_guard ON public.managed_local_trial_approval_projections;
CREATE TRIGGER managed_local_trial_projection_guard BEFORE UPDATE ON public.managed_local_trial_approval_projections
 FOR EACH ROW EXECUTE FUNCTION public.managed_local_trial_config_immutable();

-- CONFIG verifies the exact signed bytes and TrialHash before entering this call.
-- Custody by itself does not authenticate a signature. A future independent
-- reader must verify the compact against its own current authority and roots.
CREATE OR REPLACE FUNCTION public.managed_local_trial_project(p_scope bytea,p_compact text,p_artifact text,
 p_candidate text,p_trial text,p_until bigint,p_create boolean,p_anchor bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s jsonb; prior record; saved public.managed_local_trial_approval_projections%ROWTYPE;
 cutoff bigint; expires bigint; at_ms bigint; audit bigint;
BEGIN
 cutoff:=public.managed_local_trial_config_lock(p_scope,p_anchor);
 s:=convert_from(p_scope,'UTF8')::jsonb;
 SELECT p.expires_at_ms INTO expires FROM public.managed_configuration_previews p WHERE p.id=s->>'preview' AND p.actor=s->>'actor';
 IF expires IS NULL OR p_until IS DISTINCT FROM least(expires,(s->>'trialUntilMs')::bigint)
  OR p_create IS NULL OR p_compact IS NULL OR octet_length(p_compact) NOT BETWEEN 1 AND 4096
  OR p_candidate IS NULL OR p_candidate !~ '^[0-9a-f]{64}$'
  OR p_trial IS NULL OR p_trial !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'local trial projection denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO prior FROM public.managed_local_trial_config_load(p_scope,p_anchor);
 IF prior.compact='' THEN
  IF NOT p_create THEN RAISE EXCEPTION 'local trial approval missing' USING ERRCODE='42501'; END IF;
  SELECT * INTO prior FROM public.managed_local_trial_config_record(p_scope,p_compact,p_artifact,p_anchor);
  at_ms:=p_anchor+greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint;
  IF at_ms>=cutoff THEN RAISE EXCEPTION 'local trial expired' USING ERRCODE='42501'; END IF;
  INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(s->>'actor','configuration.local-trial.project',s->'binding'->>'device',s->>'id',at_ms/1000,prior.hash,p_trial,'projected') RETURNING id INTO audit;
  INSERT INTO public.managed_local_trial_approval_projections(id,candidate_hash,trial_hash,compact_hash,artifact_hash,approval_until_ms,audit_id)
  VALUES(s->>'id',p_candidate,p_trial,prior.hash,p_artifact,p_until,audit);
 END IF;
 SELECT * INTO saved FROM public.managed_local_trial_approval_projections p WHERE p.id=s->>'id' FOR SHARE;
 IF NOT FOUND OR prior.compact IS DISTINCT FROM p_compact OR prior.audit_before IS DISTINCT FROM p_artifact
  OR (saved.candidate_hash,saved.trial_hash,saved.compact_hash,saved.artifact_hash,saved.approval_until_ms)
  IS DISTINCT FROM (p_candidate,p_trial,prior.hash,p_artifact,p_until)
  OR (SELECT count(*) FROM public.catalog_audit q WHERE q.request_id=saved.id AND q.action='configuration.local-trial.project' AND q.service_actor=current_user)<>1
  OR NOT EXISTS(SELECT 1 FROM public.catalog_audit q WHERE q.id=saved.audit_id AND q.actor=s->>'actor'
   AND q.target=s->'binding'->>'device' AND q.request_id=saved.id AND q.action='configuration.local-trial.project'
   AND q.before_hash=saved.compact_hash AND q.after_hash=saved.trial_hash AND q.outcome='projected' AND q.service_actor=current_user) THEN
  RAISE EXCEPTION 'local trial projection unavailable' USING ERRCODE='42501'; END IF;
 PERFORM public.managed_local_trial_config_lock(p_scope,p_anchor);
 RETURN true;
END$$;

REVOKE ALL ON public.managed_local_trial_approval_projections FROM PUBLIC,
 syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
REVOKE ALL ON FUNCTION public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)
 FROM PUBLIC,syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)
 TO syn443_identity_publisher;
