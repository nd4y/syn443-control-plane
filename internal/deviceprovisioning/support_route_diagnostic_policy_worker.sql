-- Explicit fifth owner definition only. No original receipt is read. The
-- shared private authority helper keeps publication bytes inside SQL; these
-- POLICY entry points never return them to the process.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'route diagnostic owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_policy_candidate(p_epoch bigint,p_at bigint)
RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE chosen text;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199253840991
  OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_database db WHERE db.datname=current_database() AND pg_get_userbyid(db.datdba)=current_user)
  OR NOT EXISTS(SELECT 1 FROM public.managed_support_status_epoch e WHERE e.singleton AND e.security_epoch=p_epoch) THEN
  RAISE EXCEPTION 'route diagnostic POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT c.id INTO chosen FROM public.managed_support_route_diagnostic_admissions a
 JOIN public.managed_support_route_diagnostic_commands c ON c.id=a.command_id
 JOIN public.managed_support_route_diagnostic_approvals s ON s.command_id=c.id
 JOIN public.identity_devices d ON d.id=c.device JOIN public.identity_accounts account ON account.owner=d.owner
 JOIN public.catalog_acl g ON g.actor=c.requested_by AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=c.device
 JOIN public.managed_support_route_diagnostic_incarnations i ON (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id)
 JOIN public.managed_support_status_account_floors af ON af.owner=account.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 JOIN public.identity_policy_activation active ON active.device=d.id AND active.policy_revision=d.revision AND active.active_policy_revision=d.revision
 WHERE c.state='requested' AND c.requested_at_ms<=p_at AND c.expires_at_ms>p_at AND a.admission_until_ms>p_at
  AND s.approved_at_ms<=p_at AND s.expires_at_ms>p_at AND p_at-s.approved_at_ms<=180000
  AND i.incarnation=c.request_grant_incarnation AND c.admission_until_ms=a.admission_until_ms
  AND d.active AND d.approved AND account.enabled AND account.valid_until>p_at/1000 AND g.expires>p_at/1000
  AND d.offline_until>p_at/1000 AND d.publication_grant_hash=account.grant_hash AND active.outcome IN('committed','degraded') AND active.received_at_ms<=p_at
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=p_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=d.jkt
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=translate(encode(sha256(convert_to(d.jkt,'UTF8')||decode('00','hex')||convert_to(account.grant_hash,'UTF8')),'base64'),'+/=','-_')
  AND convert_from(c.route_ref,'UTF8')::jsonb->>'policyRevision'=d.revision::text
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_proofs proof WHERE proof.command_id=c.id)
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_permits p WHERE p.command_id=c.id)
 ORDER BY a.admission_until_ms,c.id LIMIT 1;
 RETURN chosen;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_policy_fence(p_id text,p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,input bytea,actor text,request_id text,request_hash text,grant_incarnation bigint,admission_until_ms bigint,
 approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,permit_approval_hash text,issued_at_ms bigint,permit_until_ms bigint,
 authority_until_ms bigint,offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint,check_count integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE loc record; a record; s public.managed_support_route_diagnostic_approvals%ROWTYPE;
 p public.managed_support_route_diagnostic_permits%ROWTYPE; audited bigint; now_ms bigint;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'route diagnostic POLICY denied' USING ERRCODE='42501'; END IF;
 -- This immutable locator grants nothing. The existing private scope locks
 -- authority before device/command and checks these exact original fields.
 SELECT c.requested_by,c.request_id,c.device,c.input,c.request_hash,c.request_grant_incarnation,
  admission.body_hash,admission.admitted_at_ms,admission.admission_until_ms INTO loc
 FROM public.managed_support_route_diagnostic_commands c
 JOIN public.managed_support_route_diagnostic_admissions admission ON admission.command_id=c.id WHERE c.id=p_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'route diagnostic POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_route_control_scope(loc.requested_by,loc.request_id,loc.device,loc.input,loc.body_hash,
  loc.admitted_at_ms,loc.admission_until_ms,p_epoch,p_at);
 IF a.command IS NULL OR a.state<>'requested' OR a.request_hash IS DISTINCT FROM loc.request_hash
  OR a.grant_incarnation IS DISTINCT FROM loc.request_grant_incarnation OR a.admission_until_ms IS DISTINCT FROM loc.admission_until_ms
  OR convert_from(a.command,'UTF8')::jsonb->>'commandId' IS DISTINCT FROM p_id THEN
  RAISE EXCEPTION 'route diagnostic POLICY original denied' USING ERRCODE='42501'; END IF;
 -- POLICY must never reopen or return the consumed encrypted original.
 IF EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_proofs proof WHERE proof.command_id=p_id) THEN
  RAISE EXCEPTION 'route diagnostic CONFIG pending' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO s FROM public.managed_support_route_diagnostic_approvals q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR s.approval_hash IS DISTINCT FROM translate(encode(sha256(s.approval),'base64'),'+/=','-_')
  OR s.approved_at_ms<a.created_at_ms OR s.expires_at_ms>a.admission_until_ms THEN
  RAISE EXCEPTION 'route diagnostic CONFIG denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO audited FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=loc.requested_by AND q.action='support.route-diagnostic.approve'
  AND q.target=loc.device AND q.request_id=loc.request_id AND q.observed_at=s.approved_at_ms/1000
  AND q.before_hash=a.request_hash AND q.after_hash=s.approval_hash AND q.outcome='allowed' FOR SHARE) checked;
 IF audited<>1 THEN RAISE EXCEPTION 'route diagnostic CONFIG audit unavailable' USING ERRCODE='55000'; END IF;
 SELECT q.* INTO p FROM public.managed_support_route_diagnostic_permits q WHERE q.command_id=p_id FOR SHARE;
 IF FOUND THEN
  IF p.approval_hash IS DISTINCT FROM s.approval_hash OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_')
   OR p.issued_at_ms<s.approved_at_ms OR p.issued_at_ms-s.approved_at_ms>180000 OR p.expires_at_ms>s.expires_at_ms THEN
   RAISE EXCEPTION 'route diagnostic POLICY first denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO audited FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=loc.requested_by AND q.action='support.route-diagnostic.issue'
   AND q.target=loc.device AND q.request_id=loc.request_id AND q.observed_at=p.issued_at_ms/1000
   AND q.before_hash=s.approval_hash AND q.after_hash=p.permit_hash AND q.outcome='allowed' FOR SHARE) checked;
  IF audited<>1 THEN RAISE EXCEPTION 'route diagnostic POLICY audit unavailable' USING ERRCODE='55000'; END IF;
 END IF;
 authority_until_ms:=LEAST(a.authority_until_ms,a.admission_until_ms,s.expires_at_ms,COALESCE(p.expires_at_ms,s.expires_at_ms));
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF s.approved_at_ms>now_ms OR COALESCE(p.issued_at_ms,0)>now_ms OR authority_until_ms<=now_ms
  OR(p.command_id IS NULL AND now_ms-s.approved_at_ms>180000) THEN
  RAISE EXCEPTION 'route diagnostic POLICY expired' USING ERRCODE='42501'; END IF;
 command:=a.command;input:=loc.input;actor:=loc.requested_by;request_id:=loc.request_id;request_hash:=a.request_hash;
 grant_incarnation:=a.grant_incarnation;admission_until_ms:=a.admission_until_ms;
 approval:=s.approval;approval_hash:=s.approval_hash;approved_at_ms:=s.approved_at_ms;approval_until_ms:=s.expires_at_ms;
 permit:=COALESCE(p.permit,''::bytea);permit_hash:=COALESCE(p.permit_hash,'');permit_approval_hash:=COALESCE(p.approval_hash,'');
 issued_at_ms:=COALESCE(p.issued_at_ms,0);permit_until_ms:=COALESCE(p.expires_at_ms,0);
 offline_until_ms:=a.offline_until_ms;activation_hash:=a.activation_hash;activation_generation:=a.activation_generation;
 activation_at_ms:=a.activation_at_ms;check_count:=a.check_count;RETURN NEXT;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_policy_record(p_id text,p_epoch bigint,p_at bigint,
 p_request_hash text,p_approval_hash text,p_activation_hash text,p_generation bigint,p_policy_until bigint,p_signed bytea,p_issued bigint,p_until bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f record; final record; hash text; now_ms bigint; audited boolean;
BEGIN
 IF session_user<>'syn443_identity_publisher' THEN RAISE EXCEPTION 'route diagnostic POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO f FROM public.managed_support_route_policy_fence(p_id,p_epoch,p_at);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF p_request_hash IS DISTINCT FROM f.request_hash OR p_approval_hash IS DISTINCT FROM f.approval_hash
  OR p_activation_hash IS DISTINCT FROM f.activation_hash OR p_generation IS DISTINCT FROM f.activation_generation
  OR p_policy_until IS NULL OR p_policy_until>f.authority_until_ms OR p_policy_until<=now_ms
  OR p_signed IS NULL OR octet_length(p_signed) NOT BETWEEN 1 AND 2048
  OR p_issued IS NULL OR p_issued<f.approved_at_ms OR p_issued>now_ms OR p_issued-f.approved_at_ms>180000
  OR p_until IS NULL OR p_until<=now_ms OR p_until>p_policy_until OR p_until-p_issued>900000 THEN
  RAISE EXCEPTION 'route diagnostic POLICY binding denied' USING ERRCODE='42501'; END IF;
 IF octet_length(f.permit)>0 THEN
  IF p_signed IS DISTINCT FROM f.permit OR p_issued IS DISTINCT FROM f.issued_at_ms OR p_until IS DISTINCT FROM f.permit_until_ms THEN
   RAISE EXCEPTION 'route diagnostic POLICY conflict' USING ERRCODE='23505'; END IF;
  RETURN true;
 END IF;
 hash:=translate(encode(sha256(p_signed),'base64'),'+/=','-_');
 INSERT INTO public.managed_support_route_diagnostic_permits(command_id,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms)
  VALUES(p_id,p_approval_hash,p_signed,hash,p_issued,p_until);
 WITH audit AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(f.actor,'support.route-diagnostic.issue',convert_from(f.command,'UTF8')::jsonb->>'targetDevice',f.request_id,p_issued/1000,p_approval_hash,hash,'allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(q.actor=f.actor AND q.action='support.route-diagnostic.issue' AND q.target=convert_from(f.command,'UTF8')::jsonb->>'targetDevice'
  AND q.request_id=f.request_id AND q.observed_at=p_issued/1000 AND q.before_hash=p_approval_hash AND q.after_hash=hash AND q.outcome='allowed'),false) INTO audited FROM audit q;
 IF NOT audited THEN RAISE EXCEPTION 'route diagnostic POLICY audit unavailable' USING ERRCODE='55000'; END IF;
 SELECT * INTO final FROM public.managed_support_route_policy_fence(p_id,p_epoch,p_at);
 IF final.permit IS DISTINCT FROM p_signed OR final.permit_hash IS DISTINCT FROM hash THEN
  RAISE EXCEPTION 'route diagnostic POLICY first denied' USING ERRCODE='42501'; END IF;
 RETURN true;
END$$;

REVOKE ALL ON FUNCTION public.managed_support_route_policy_candidate(bigint,bigint),public.managed_support_route_policy_fence(text,bigint,bigint),
 public.managed_support_route_policy_record(text,bigint,bigint,text,text,text,bigint,bigint,bytea,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_roles WHERE rolname IN('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
 'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_policy_candidate(bigint,bigint),public.managed_support_route_policy_fence(text,bigint,bigint),public.managed_support_route_policy_record(text,bigint,bigint,text,text,text,bigint,bigint,bytea,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_route_policy_candidate(bigint,bigint),public.managed_support_route_policy_fence(text,bigint,bigint),
 public.managed_support_route_policy_record(text,bigint,bigint,text,text,text,bigint,bigint,bytea,bigint,bigint) TO syn443_identity_publisher;
