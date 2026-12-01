-- Explicit owner prerequisite after archive Control and approval schemas.
-- No table grants, automatic installation or pending-proof retention action.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_archive_config_candidates(p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,input bytea,device text,actor text,request_id text,input_hash text,request_hash text,
 request_grant_incarnation bigint,requested_at_ms bigint,expires_at_ms bigint,body_hash text,receipt_hash text,
 admitted_at_ms bigint,admission_until_ms bigint,receipt bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT c.command,c.input,c.device,c.requested_by,c.request_id,c.input_hash,c.request_hash,c.request_grant_incarnation,
  c.requested_at_ms,c.expires_at_ms,a.body_hash,a.receipt_hash,a.admitted_at_ms,a.admission_until_ms,p.receipt
 FROM public.managed_support_archive_admissions a
 JOIN public.managed_support_archive_commands c ON c.id=a.command_id
 JOIN public.managed_support_archive_admission_proofs p ON p.command_id=c.id
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.identity_accounts account ON account.owner=d.owner
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.archive.request'
  AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_archive_incarnations i ON i.actor=acl.actor AND i.action=acl.action
  AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id AND i.incarnation=c.request_grant_incarnation
 JOIN public.managed_support_status_account_floors af ON af.owner=account.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 JOIN public.managed_support_status_epoch e ON e.singleton
 WHERE session_user='syn443_identity_publisher'
  AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user
   AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
   AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  AND EXISTS(SELECT 1 FROM pg_catalog.pg_database db WHERE db.datname=current_database() AND pg_get_userbyid(db.datdba)=current_user)
  AND p_epoch BETWEEN 1 AND 9007199254740991 AND p_epoch=e.security_epoch AND p_at BETWEEN 1 AND 9007199253840991
  AND d.active AND d.approved AND account.enabled AND account.valid_until>p_at/1000 AND acl.expires>p_at/1000
  AND c.requested_at_ms<=p_at AND c.expires_at_ms>p_at AND a.admission_until_ms>p_at
  AND a.receipt_hash=translate(encode(sha256(p.receipt),'base64'),'+/=','-_')
  AND convert_from(c.command,'UTF8')::jsonb->>'action'='diagnostic.archive.upload.v1'
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=d.jkt
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=
   translate(encode(sha256(convert_to(d.jkt,'UTF8')||decode('00','hex')||convert_to(account.grant_hash,'UTF8')),'base64'),'+/=','-_')
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=p_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_archive_approvals prior WHERE prior.command_id=c.id)
 ORDER BY a.admission_until_ms,c.id LIMIT 4
$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_config_candidates(bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_config_fence(
 p_actor text,p_device text,p_request text,p_input_hash text,p_request_hash text,p_body_hash text,p_receipt_hash text,
 p_incarnation bigint,p_accepted bigint,p_until bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(authority_until_ms bigint,approval bytea,approval_hash text,approved_at_ms bigint,expires_at_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; c public.managed_support_archive_commands%ROWTYPE; original public.managed_support_archive_admissions%ROWTYPE;
 first public.managed_support_archive_approvals%ROWTYPE; proof bytea; exact_id text; canonical_command bytea; canonical_input bytea;
 audited bigint; now_ms bigint; started timestamptz:=transaction_timestamp();
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_request IS NULL OR p_request !~ '^[A-Za-z0-9_-]{24,128}$'
  OR p_input_hash IS NULL OR p_input_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_request_hash IS NULL OR p_request_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_body_hash IS NULL OR p_body_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_incarnation IS NULL OR p_incarnation NOT BETWEEN 1 AND 9007199254740991
  OR p_accepted IS NULL OR p_accepted NOT BETWEEN 1 AND 9007199254560991 OR p_accepted%1000<>0
  OR p_until IS NULL OR p_until NOT BETWEEN 1 AND 9007199254740991 OR p_until<=p_accepted OR p_until-p_accepted>180000 THEN
  RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_archive_control_authority(p_actor,p_device,p_epoch,p_at);
 IF a.grant_incarnation IS DISTINCT FROM p_incarnation THEN RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 exact_id:=translate(encode(sha256(convert_to('support.archive.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(p_request,'UTF8')),'base64'),'+/=','-_');
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_archive_commands q WHERE q.id=exact_id FOR UPDATE;
 IF NOT FOUND OR c.device IS DISTINCT FROM p_device OR c.requested_by IS DISTINCT FROM p_actor OR c.request_id IS DISTINCT FROM p_request
  OR c.input_hash IS DISTINCT FROM p_input_hash OR c.request_hash IS DISTINCT FROM p_request_hash OR c.request_grant_incarnation IS DISTINCT FROM p_incarnation THEN
  RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO original FROM public.managed_support_archive_admissions q WHERE q.command_id=exact_id;
 IF NOT FOUND OR original.body_hash IS DISTINCT FROM p_body_hash OR original.receipt_hash IS DISTINCT FROM p_receipt_hash
  OR original.admitted_at_ms IS DISTINCT FROM p_accepted OR original.admission_until_ms IS DISTINCT FROM p_until THEN
  RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 canonical_command:=convert_to(format('{"action":"diagnostic.archive.upload.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
  a.binding_hash,exact_id,c.expires_at_ms,a.key_thumbprint,c.requested_at_ms,a.revocation_floor,a.security_epoch,p_device),'UTF8');
 canonical_input:=convert_to(format('{"action":"diagnostic.archive.upload.v1","schemaVersion":1,"targetDevice":"%s","ttlSeconds":%s}',p_device,(c.expires_at_ms-c.requested_at_ms)/1000),'UTF8');
 IF c.command IS DISTINCT FROM canonical_command OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_')
  OR c.input IS DISTINCT FROM canonical_input OR c.input_hash IS DISTINCT FROM translate(encode(sha256(c.input),'base64'),'+/=','-_')
  OR p_body_hash IS DISTINCT FROM translate(encode(sha256(convert_to('{"action":"support.archive.request","payload":','UTF8')||canonical_input||
   convert_to(format(',"requestId":"%s","version":1}',p_request),'UTF8')),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 SELECT p.receipt INTO proof FROM public.managed_support_archive_admission_proofs p WHERE p.command_id=exact_id FOR UPDATE;
 SELECT q.* INTO first FROM public.managed_support_archive_approvals q WHERE q.command_id=exact_id FOR SHARE;
 IF FOUND THEN
  IF proof IS NOT NULL OR first.approval_hash IS DISTINCT FROM translate(encode(sha256(first.approval),'base64'),'+/=','-_')
   OR first.approved_at_ms<c.requested_at_ms OR first.expires_at_ms>LEAST(c.expires_at_ms,p_until) THEN
   RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO audited FROM (SELECT q.id FROM public.catalog_audit q WHERE q.actor=p_actor AND q.action='support.archive.approve'
   AND q.target=p_device AND q.request_id=p_request AND q.observed_at=first.approved_at_ms/1000
   AND q.before_hash=p_receipt_hash AND q.after_hash=first.approval_hash AND q.outcome='allowed' FOR SHARE) checked;
  IF audited<>1 THEN RAISE EXCEPTION 'support archive CONFIG audit unavailable' USING ERRCODE='55000'; END IF;
  approval:=first.approval;approval_hash:=first.approval_hash;approved_at_ms:=first.approved_at_ms;expires_at_ms:=first.expires_at_ms;
 ELSE
  IF proof IS NULL OR translate(encode(sha256(proof),'base64'),'+/=','-_') IS DISTINCT FROM p_receipt_hash THEN
   RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
  approval:=''::bytea;approval_hash:='';approved_at_ms:=0;expires_at_ms:=0;
 END IF;
 authority_until_ms:=LEAST(a.authority_until_ms,p_until,c.expires_at_ms,COALESCE(first.expires_at_ms,c.expires_at_ms));
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF c.requested_at_ms>now_ms OR COALESCE(first.approved_at_ms,0)>now_ms OR authority_until_ms<=now_ms THEN
  RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_config_record(
 p_actor text,p_device text,p_request text,p_input_hash text,p_request_hash text,p_body_hash text,p_receipt_hash text,
 p_incarnation bigint,p_accepted bigint,p_until bigint,p_epoch bigint,p_at bigint,p_approved bigint,p_expiry bigint,p_signed bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f record; exact_id text; hash text; removed bigint; audited boolean; final record; now_ms bigint; started timestamptz:=transaction_timestamp();
BEGIN
 IF session_user<>'syn443_identity_publisher' THEN RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO f FROM public.managed_support_archive_config_fence(p_actor,p_device,p_request,p_input_hash,p_request_hash,p_body_hash,p_receipt_hash,
  p_incarnation,p_accepted,p_until,p_epoch,p_at);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF p_signed IS NULL OR octet_length(p_signed) NOT BETWEEN 1 AND 2048 OR p_approved IS NULL OR p_approved NOT BETWEEN 1 AND 9007199254740991 OR p_approved<p_accepted OR p_approved>now_ms
  OR p_expiry IS NULL OR p_expiry NOT BETWEEN 1 AND 9007199254740991 OR p_expiry<=now_ms OR p_expiry>f.authority_until_ms OR p_expiry-p_approved>900000 THEN
  RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 IF octet_length(f.approval)>0 THEN
  IF p_signed IS DISTINCT FROM f.approval OR p_approved IS DISTINCT FROM f.approved_at_ms OR p_expiry IS DISTINCT FROM f.expires_at_ms THEN
   RAISE EXCEPTION 'support archive CONFIG conflict' USING ERRCODE='23505'; END IF;
  RETURN true;
 END IF;
 exact_id:=translate(encode(sha256(convert_to('support.archive.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(p_request,'UTF8')),'base64'),'+/=','-_');
 hash:=translate(encode(sha256(p_signed),'base64'),'+/=','-_');
 INSERT INTO public.managed_support_archive_approvals(command_id,approval,approval_hash,approved_at_ms,expires_at_ms)
  VALUES(exact_id,p_signed,hash,p_approved,p_expiry);
 DELETE FROM public.managed_support_archive_admission_proofs p WHERE p.command_id=exact_id
  AND translate(encode(sha256(p.receipt),'base64'),'+/=','-_')=p_receipt_hash;
 GET DIAGNOSTICS removed=ROW_COUNT;
 IF removed<>1 THEN RAISE EXCEPTION 'support archive CONFIG proof unavailable' USING ERRCODE='55000'; END IF;
 WITH audit AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p_actor,'support.archive.approve',p_device,p_request,p_approved/1000,p_receipt_hash,hash,'allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(q.actor=p_actor AND q.action='support.archive.approve' AND q.target=p_device AND q.request_id=p_request
  AND q.observed_at=p_approved/1000 AND q.before_hash=p_receipt_hash AND q.after_hash=hash AND q.outcome='allowed'),false) INTO audited FROM audit q;
 IF NOT audited THEN RAISE EXCEPTION 'support archive CONFIG audit unavailable' USING ERRCODE='55000'; END IF;
 SELECT * INTO final FROM public.managed_support_archive_config_fence(p_actor,p_device,p_request,p_input_hash,p_request_hash,p_body_hash,p_receipt_hash,
  p_incarnation,p_accepted,p_until,p_epoch,p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint));
 IF final.approval IS DISTINCT FROM p_signed OR final.approval_hash IS DISTINCT FROM hash THEN
  RAISE EXCEPTION 'support archive CONFIG denied' USING ERRCODE='42501'; END IF;
 RETURN true;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bigint,bytea) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_config_candidates(bigint,bigint),public.managed_support_archive_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint),public.managed_support_archive_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bigint,bytea) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_archive_config_candidates(bigint,bigint),
 public.managed_support_archive_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint),
 public.managed_support_archive_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bigint,bytea) TO syn443_identity_publisher;
