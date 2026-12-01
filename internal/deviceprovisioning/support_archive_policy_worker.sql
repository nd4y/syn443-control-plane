-- Explicit owner prerequisite only; existing first CONFIG and permit tables.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_archive_policy_candidate(p_epoch bigint,p_at bigint)
RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE chosen text;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199253840991
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user
   AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
   AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=current_user)
  OR NOT EXISTS(SELECT 1 FROM public.managed_support_status_epoch e WHERE e.singleton AND e.security_epoch=p_epoch) THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT c.id INTO chosen FROM public.managed_support_archive_commands c
 JOIN public.managed_support_archive_admissions a ON a.command_id=c.id
 JOIN public.managed_support_archive_approvals s ON s.command_id=c.id
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.identity_accounts account ON account.owner=d.owner
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.archive.request'
  AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_archive_incarnations i ON i.actor=acl.actor AND i.action=acl.action
  AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id AND i.incarnation=c.request_grant_incarnation
 JOIN public.managed_support_status_account_floors af ON af.owner=account.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 WHERE c.requested_at_ms<=p_at AND c.expires_at_ms>p_at AND a.admission_until_ms>p_at AND s.expires_at_ms>p_at
  AND d.active AND d.approved AND account.enabled AND account.valid_until>p_at/1000 AND acl.expires>p_at/1000
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs p WHERE p.command_id=c.id)
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_archive_permits p WHERE p.command_id=c.id)
  AND convert_from(c.command,'UTF8')::jsonb->>'action'='diagnostic.archive.upload.v1'
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=p_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=d.jkt
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=
   translate(encode(sha256(convert_to(d.jkt,'UTF8')||decode('00','hex')||convert_to(account.grant_hash,'UTF8')),'base64'),'+/=','-_')
 ORDER BY a.admission_until_ms,c.id LIMIT 1;
 RETURN chosen;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_policy_candidate(bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_policy_fence(p_id text,p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,input bytea,device text,actor text,request_id text,input_hash text,request_hash text,
 request_grant_incarnation bigint,requested_at_ms bigint,expires_at_ms bigint,body_hash text,receipt_hash text,
 admitted_at_ms bigint,admission_until_ms bigint,approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,permit_approval_hash text,issued_at_ms bigint,permit_until_ms bigint,authority_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE loc record; auth record; c public.managed_support_archive_commands%ROWTYPE; a public.managed_support_archive_admissions%ROWTYPE;
 s public.managed_support_archive_approvals%ROWTYPE; p public.managed_support_archive_permits%ROWTYPE;
 canonical_command bytea; canonical_input bytea; audited bigint; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT q.requested_by,q.device INTO loc FROM public.managed_support_archive_commands q WHERE q.id=p_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO auth FROM public.managed_support_archive_control_authority(loc.requested_by,loc.device,p_epoch,p_at);
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/'||p_id,0));
 SELECT q.* INTO c FROM public.managed_support_archive_commands q WHERE q.id=p_id FOR UPDATE;
 IF NOT FOUND OR c.requested_by IS DISTINCT FROM loc.requested_by OR c.device IS DISTINCT FROM loc.device
  OR c.request_grant_incarnation IS DISTINCT FROM auth.grant_incarnation THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO a FROM public.managed_support_archive_admissions q WHERE q.command_id=p_id;
 IF NOT FOUND OR a.admitted_at_ms>c.requested_at_ms OR a.admission_until_ms>c.expires_at_ms THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 -- Do not load protected bytes. An unconsumed original is never POLICY-ready.
 IF EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs proof WHERE proof.command_id=p_id) THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO s FROM public.managed_support_archive_approvals q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR s.approval_hash IS DISTINCT FROM translate(encode(sha256(s.approval),'base64'),'+/=','-_')
  OR s.approved_at_ms<c.requested_at_ms OR s.expires_at_ms>LEAST(c.expires_at_ms,a.admission_until_ms) THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 canonical_command:=convert_to(format('{"action":"diagnostic.archive.upload.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
  auth.binding_hash,p_id,c.expires_at_ms,auth.key_thumbprint,c.requested_at_ms,auth.revocation_floor,auth.security_epoch,c.device),'UTF8');
 canonical_input:=convert_to(format('{"action":"diagnostic.archive.upload.v1","schemaVersion":1,"targetDevice":"%s","ttlSeconds":%s}',c.device,(c.expires_at_ms-c.requested_at_ms)/1000),'UTF8');
 IF c.command IS DISTINCT FROM canonical_command OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_')
  OR c.input IS DISTINCT FROM canonical_input OR c.input_hash IS DISTINCT FROM translate(encode(sha256(c.input),'base64'),'+/=','-_')
  OR a.body_hash IS DISTINCT FROM translate(encode(sha256(convert_to('{"action":"support.archive.request","payload":','UTF8')||canonical_input||
   convert_to(format(',"requestId":"%s","version":1}',c.request_id),'UTF8')),'base64'),'+/=','-_')
  OR p_id IS DISTINCT FROM translate(encode(sha256(convert_to('support.archive.request','UTF8')||decode('00','hex')||convert_to(c.requested_by,'UTF8')||decode('00','hex')||convert_to(c.request_id,'UTF8')),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO audited FROM (SELECT q.id FROM public.catalog_audit q WHERE q.actor=c.requested_by AND q.action='support.archive.approve'
  AND q.target=c.device AND q.request_id=c.request_id AND q.observed_at=s.approved_at_ms/1000
  AND q.before_hash=a.receipt_hash AND q.after_hash=s.approval_hash AND q.outcome='allowed' FOR SHARE) checked;
 IF audited<>1 THEN RAISE EXCEPTION 'support archive POLICY audit unavailable' USING ERRCODE='55000'; END IF;
 SELECT q.* INTO p FROM public.managed_support_archive_permits q WHERE q.command_id=p_id FOR SHARE;
 IF FOUND THEN
  IF p.approval_hash IS DISTINCT FROM s.approval_hash OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_')
   OR p.issued_at_ms<s.approved_at_ms OR p.expires_at_ms>s.expires_at_ms THEN
   RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO audited FROM (SELECT q.id FROM public.catalog_audit q WHERE q.actor=c.requested_by AND q.action='support.archive.issue'
   AND q.target=c.device AND q.request_id=c.request_id AND q.observed_at=p.issued_at_ms/1000
   AND q.before_hash=s.approval_hash AND q.after_hash=p.permit_hash AND q.outcome='allowed' FOR SHARE) checked;
  IF audited<>1 THEN RAISE EXCEPTION 'support archive POLICY audit unavailable' USING ERRCODE='55000'; END IF;
 END IF;
 authority_until_ms:=LEAST(auth.authority_until_ms,c.expires_at_ms,a.admission_until_ms,s.expires_at_ms);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 IF c.requested_at_ms>now_ms OR s.approved_at_ms>now_ms OR COALESCE(p.issued_at_ms,0)>now_ms OR authority_until_ms<=now_ms
  OR (p.command_id IS NOT NULL AND p.expires_at_ms<=now_ms) THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 command:=c.command;input:=c.input;device:=c.device;actor:=c.requested_by;request_id:=c.request_id;input_hash:=c.input_hash;request_hash:=c.request_hash;
 request_grant_incarnation:=c.request_grant_incarnation;requested_at_ms:=c.requested_at_ms;expires_at_ms:=c.expires_at_ms;
 body_hash:=a.body_hash;receipt_hash:=a.receipt_hash;admitted_at_ms:=a.admitted_at_ms;admission_until_ms:=a.admission_until_ms;
 approval:=s.approval;approval_hash:=s.approval_hash;approved_at_ms:=s.approved_at_ms;approval_until_ms:=s.expires_at_ms;
 permit:=COALESCE(p.permit,''::bytea);permit_hash:=COALESCE(p.permit_hash,'');permit_approval_hash:=COALESCE(p.approval_hash,'');
 issued_at_ms:=COALESCE(p.issued_at_ms,0);permit_until_ms:=COALESCE(p.expires_at_ms,0);RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_policy_fence(text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_policy_record(p_id text,p_epoch bigint,p_at bigint,
 p_request_hash text,p_approval_hash text,p_signed bytea,p_issued bigint,p_until bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f record; final record; hash text; audited boolean; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_identity_publisher' THEN RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO f FROM public.managed_support_archive_policy_fence(p_id,p_epoch,p_at);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 IF p_request_hash IS DISTINCT FROM f.request_hash OR p_approval_hash IS DISTINCT FROM f.approval_hash
  OR p_signed IS NULL OR octet_length(p_signed) NOT BETWEEN 1 AND 2048 OR p_issued IS NULL OR p_issued NOT BETWEEN 1 AND 9007199254740991
  OR p_issued<f.approved_at_ms OR p_issued>now_ms OR p_until IS NULL OR p_until NOT BETWEEN 1 AND 9007199254740991
  OR p_until<=now_ms OR p_until>f.authority_until_ms OR p_until-p_issued>900000 THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 IF octet_length(f.permit)>0 THEN
  IF p_signed IS DISTINCT FROM f.permit OR p_issued IS DISTINCT FROM f.issued_at_ms OR p_until IS DISTINCT FROM f.permit_until_ms THEN
   RAISE EXCEPTION 'support archive POLICY conflict' USING ERRCODE='23505'; END IF;
  RETURN true;
 END IF;
 hash:=translate(encode(sha256(p_signed),'base64'),'+/=','-_');
 INSERT INTO public.managed_support_archive_permits(command_id,permit,permit_hash,approval_hash,issued_at_ms,expires_at_ms)
  VALUES(p_id,p_signed,hash,p_approval_hash,p_issued,p_until);
 WITH audit AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(f.actor,'support.archive.issue',f.device,f.request_id,p_issued/1000,p_approval_hash,hash,'allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(q.actor=f.actor AND q.action='support.archive.issue' AND q.target=f.device AND q.request_id=f.request_id
  AND q.observed_at=p_issued/1000 AND q.before_hash=p_approval_hash AND q.after_hash=hash AND q.outcome='allowed'),false) INTO audited FROM audit q;
 IF NOT audited THEN RAISE EXCEPTION 'support archive POLICY audit unavailable' USING ERRCODE='55000'; END IF;
 SELECT * INTO final FROM public.managed_support_archive_policy_fence(p_id,p_epoch,p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint));
 IF final.permit IS DISTINCT FROM p_signed OR final.permit_hash IS DISTINCT FROM hash THEN
  RAISE EXCEPTION 'support archive POLICY denied' USING ERRCODE='42501'; END IF;
 RETURN true;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_policy_record(text,bigint,bigint,text,text,bytea,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_policy_candidate(bigint,bigint),public.managed_support_archive_policy_fence(text,bigint,bigint),public.managed_support_archive_policy_record(text,bigint,bigint,text,text,bytea,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_archive_policy_candidate(bigint,bigint),public.managed_support_archive_policy_fence(text,bigint,bigint),
 public.managed_support_archive_policy_record(text,bigint,bigint,text,text,bytea,bigint,bigint) TO syn443_identity_publisher;
