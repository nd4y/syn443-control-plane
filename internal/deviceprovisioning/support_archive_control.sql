-- Explicit owner installation after the immutable archive admission schema.
-- Exactly two runtime entry points, no table grant or ordinary startup caller.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_archive_control_authority(
 p_actor text,p_device text,p_epoch bigint,p_at bigint)
RETURNS TABLE(key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,grant_incarnation bigint,authority_until_ms bigint)
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE account_id text; actual_account text; enabled boolean; active boolean; approved boolean;
 account_until bigint; acl_until bigint; grant_hash text; af bigint; df bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF session_user NOT IN ('syn443_control_api','syn443_identity_publisher') OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user
   AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
   AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=current_user)
  OR p_actor IS NULL OR p_actor !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_device IS NULL OR p_device !~ '^[A-Za-z0-9_-]{8,64}$'
  OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199253840991 THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT d.owner INTO account_id FROM public.identity_devices d WHERE d.id=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT a.enabled,a.valid_until,a.grant_hash INTO enabled,account_until,grant_hash
  FROM public.identity_accounts a WHERE a.owner=account_id FOR SHARE;
 IF NOT FOUND OR NOT enabled OR grant_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT d.owner,d.jkt,d.active,d.approved INTO actual_account,key_thumbprint,active,approved
  FROM public.identity_devices d WHERE d.id=p_device FOR SHARE;
 IF NOT FOUND OR actual_account IS DISTINCT FROM account_id OR NOT active OR NOT approved
  OR key_thumbprint !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT acl.expires INTO acl_until FROM public.catalog_acl acl WHERE acl.actor=p_actor AND acl.action='support.archive.request'
  AND acl.target_kind='device' AND acl.target_id=p_device FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT e.security_epoch INTO security_epoch FROM public.managed_support_status_epoch e WHERE e.singleton FOR SHARE;
 IF NOT FOUND OR security_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT a.floor,d.floor,i.incarnation INTO af,df,grant_incarnation FROM public.managed_support_status_account_floors a,
  public.managed_support_status_device_floors d,public.managed_support_archive_incarnations i
  WHERE a.owner=account_id AND d.device=p_device AND i.actor=p_actor AND i.action='support.archive.request'
   AND i.target_kind='device' AND i.target_id=p_device FOR SHARE OF a,d,i;
 IF NOT FOUND OR af NOT BETWEEN 1 AND 9007199254740991 OR df NOT BETWEEN 1 AND 9007199254740991
  OR grant_incarnation NOT BETWEEN 1 AND 9007199254740991 OR account_until NOT BETWEEN 1 AND 9007199254740
  OR acl_until NOT BETWEEN 1 AND 9007199254740 THEN RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 authority_until_ms:=LEAST(account_until,acl_until)*1000;
 IF authority_until_ms<=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 binding_hash:=translate(encode(sha256(convert_to(key_thumbprint,'UTF8')||decode('00','hex')||convert_to(grant_hash,'UTF8')),'base64'),'+/=','-_');
 revocation_floor:=GREATEST(af,df);RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_control_authority(text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_control_admit(
 p_actor text,p_request text,p_device text,p_input_hash text,p_body_hash text,p_ttl integer,
 p_accepted bigint,p_principal_until bigint,p_sealed bytea,p_input bytea,p_epoch bigint,p_at bigint)
RETURNS TABLE(schema_version integer,action text,target_device text,command_id text,state text,requested_at_ms bigint,expires_at_ms bigint,response_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; c public.managed_support_archive_commands%ROWTYPE; original public.managed_support_archive_admissions%ROWTYPE;
 exact_id text; canonical_input bytea; canonical_body bytea; canonical_command bytea; now_ms bigint; created_ms bigint; proof_until bigint; existed boolean; audited boolean;
 started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_control_api' OR p_request IS NULL OR p_request !~ '^[A-Za-z0-9_-]{24,128}$'
  OR p_input_hash IS NULL OR p_input_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_body_hash IS NULL OR p_body_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_ttl IS NULL OR p_ttl NOT BETWEEN 60 AND 900
  OR p_accepted IS NULL OR p_accepted NOT BETWEEN 1 AND 9007199253840991 OR p_accepted%1000<>0
  OR p_principal_until IS NULL OR p_principal_until NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at<p_accepted OR p_at>=p_principal_until OR p_principal_until>p_accepted+180000
  OR p_sealed IS NULL OR octet_length(p_sealed) NOT BETWEEN 29 AND 65564
  OR p_input IS NULL OR octet_length(p_input) NOT BETWEEN 1 AND 1024 THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_archive_control_authority(p_actor,p_device,p_epoch,p_at);
 canonical_input:=convert_to(format('{"action":"diagnostic.archive.upload.v1","schemaVersion":1,"targetDevice":"%s","ttlSeconds":%s}',p_device,p_ttl),'UTF8');
 canonical_body:=convert_to('{"action":"support.archive.request","payload":','UTF8')||canonical_input||
  convert_to(format(',"requestId":"%s","version":1}',p_request),'UTF8');
 IF p_input IS DISTINCT FROM canonical_input OR p_input_hash IS DISTINCT FROM translate(encode(sha256(p_input),'base64'),'+/=','-_')
  OR p_body_hash IS DISTINCT FROM translate(encode(sha256(canonical_body),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/device/'||p_device,0));
 exact_id:=translate(encode(sha256(convert_to('support.archive.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(p_request,'UTF8')),'base64'),'+/=','-_');
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_archive_commands q WHERE q.id=exact_id FOR UPDATE;
 existed:=FOUND;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF LEAST(a.authority_until_ms,p_principal_until)<=now_ms OR now_ms>9007199253840991 THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 IF existed THEN
  SELECT q.* INTO original FROM public.managed_support_archive_admissions q WHERE q.command_id=exact_id;
  IF NOT FOUND OR c.device IS DISTINCT FROM p_device OR c.requested_by IS DISTINCT FROM p_actor OR c.request_id IS DISTINCT FROM p_request
   OR c.request_grant_incarnation IS DISTINCT FROM a.grant_incarnation OR c.requested_at_ms>now_ms OR c.expires_at_ms<=now_ms THEN
   RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
  IF c.input IS DISTINCT FROM p_input OR c.input_hash IS DISTINCT FROM p_input_hash OR original.body_hash IS DISTINCT FROM p_body_hash
   OR c.expires_at_ms-c.requested_at_ms<>p_ttl::bigint*1000 THEN
   RAISE EXCEPTION 'support archive admission conflict' USING ERRCODE='23505'; END IF;
  canonical_command:=convert_to(format('{"action":"diagnostic.archive.upload.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
   a.binding_hash,exact_id,c.expires_at_ms,a.key_thumbprint,c.requested_at_ms,a.revocation_floor,a.security_epoch,p_device),'UTF8');
  IF c.command IS DISTINCT FROM canonical_command OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_') THEN
   RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
  response_until_ms:=LEAST(a.authority_until_ms,p_principal_until,c.expires_at_ms);
 ELSE
  IF current_setting('transaction_isolation')<>'read committed' OR LEAST(a.authority_until_ms,p_principal_until)-now_ms<60000 THEN
   RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
  -- Same single usable authority window and lock as owner admission. Exact
  -- established retry above never consumes a second device slot.
  IF EXISTS(SELECT 1 FROM public.managed_support_archive_commands pending
   JOIN public.managed_support_archive_admissions admitted ON admitted.command_id=pending.id
   JOIN public.catalog_acl acl ON acl.actor=pending.requested_by AND acl.action='support.archive.request'
    AND acl.target_kind='device' AND acl.target_id=pending.device
   JOIN public.managed_support_archive_incarnations i ON i.actor=acl.actor AND i.action=acl.action
    AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id AND i.incarnation=pending.request_grant_incarnation
   WHERE pending.device=p_device AND pending.expires_at_ms>now_ms AND admitted.admission_until_ms>now_ms AND acl.expires>now_ms/1000
    AND convert_from(pending.command,'UTF8')::jsonb->>'securityEpoch'=a.security_epoch::text
    AND convert_from(pending.command,'UTF8')::jsonb->>'revocationFloor'=a.revocation_floor::text
    AND convert_from(pending.command,'UTF8')::jsonb->>'authorizationBinding'=a.binding_hash) THEN
   RAISE EXCEPTION 'support archive pending slot full' USING ERRCODE='23505'; END IF;
  -- Record an already reached millisecond, like Go's UnixMilli. Deadline
  -- fences keep the conservative ceiling and are rechecked after audit.
  created_ms:=p_at+GREATEST(0,floor(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
  IF created_ms>9007199253840991 THEN RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
  canonical_command:=convert_to(format('{"action":"diagnostic.archive.upload.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
   a.binding_hash,exact_id,created_ms+p_ttl::bigint*1000,a.key_thumbprint,created_ms,a.revocation_floor,a.security_epoch,p_device),'UTF8');
  INSERT INTO public.managed_support_archive_commands(id,device,requested_by,request_id,input,input_hash,command,request_hash,request_grant_incarnation,requested_at_ms,expires_at_ms)
   VALUES(exact_id,p_device,p_actor,p_request,p_input,p_input_hash,canonical_command,translate(encode(sha256(canonical_command),'base64'),'+/=','-_'),
    a.grant_incarnation,created_ms,created_ms+p_ttl::bigint*1000) RETURNING * INTO c;
  proof_until:=LEAST(a.authority_until_ms,p_principal_until,p_accepted+180000,c.expires_at_ms);
  INSERT INTO public.managed_support_archive_admissions(command_id,body_hash,receipt_hash,admitted_at_ms,admission_until_ms)
   VALUES(exact_id,p_body_hash,translate(encode(sha256(p_sealed),'base64'),'+/=','-_'),p_accepted,proof_until);
  INSERT INTO public.managed_support_archive_admission_proofs VALUES(exact_id,p_sealed);
  response_until_ms:=proof_until;
 END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 WITH audit AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p_actor,'support.archive.request',p_device,p_request,now_ms/1000,'',exact_id,'allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(q.actor=p_actor AND q.action='support.archive.request' AND q.target=p_device AND q.request_id=p_request
  AND q.observed_at=now_ms/1000 AND q.before_hash='' AND q.after_hash=exact_id AND q.outcome='allowed'),false) INTO audited FROM audit q;
 IF NOT audited THEN RAISE EXCEPTION 'support archive audit unavailable' USING ERRCODE='55000'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF response_until_ms<=now_ms OR NOT existed AND LEAST(a.authority_until_ms,p_principal_until)-now_ms<60000 THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 schema_version:=1;action:='diagnostic.archive.upload.v1';target_device:=c.device;command_id:=c.id;state:='pending';
 requested_at_ms:=c.requested_at_ms;expires_at_ms:=c.expires_at_ms;RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_control_admit(text,text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_control_revalidate(
 p_actor text,p_request text,p_device text,p_input_hash text,p_body_hash text,p_ttl integer,
 p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; c public.managed_support_archive_commands%ROWTYPE; original public.managed_support_archive_admissions%ROWTYPE;
 exact_id text; canonical_input bytea; canonical_body bytea; canonical_command bytea; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_control_api' OR p_request IS NULL OR p_request !~ '^[A-Za-z0-9_-]{24,128}$'
  OR p_input_hash IS NULL OR p_input_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_body_hash IS NULL OR p_body_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_ttl IS NULL OR p_ttl NOT BETWEEN 60 AND 900 OR p_accepted IS NULL OR p_accepted NOT BETWEEN 1 AND 9007199253840991 OR p_accepted%1000<>0
  OR p_principal_until IS NULL OR p_principal_until NOT BETWEEN 1 AND 9007199254740991 OR p_principal_until>p_accepted+180000
  OR p_at IS NULL OR p_at<p_accepted OR p_at>=p_principal_until THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_archive_control_authority(p_actor,p_device,p_epoch,p_at);
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/device/'||p_device,0));
 exact_id:=translate(encode(sha256(convert_to('support.archive.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(p_request,'UTF8')),'base64'),'+/=','-_');
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_archive_commands q WHERE q.id=exact_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO original FROM public.managed_support_archive_admissions q WHERE q.command_id=exact_id;
 IF NOT FOUND OR c.device IS DISTINCT FROM p_device OR c.requested_by IS DISTINCT FROM p_actor OR c.request_id IS DISTINCT FROM p_request
  OR c.input_hash IS DISTINCT FROM p_input_hash OR original.body_hash IS DISTINCT FROM p_body_hash
  OR c.expires_at_ms-c.requested_at_ms<>p_ttl::bigint*1000 OR c.request_grant_incarnation IS DISTINCT FROM a.grant_incarnation THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 canonical_input:=convert_to(format('{"action":"diagnostic.archive.upload.v1","schemaVersion":1,"targetDevice":"%s","ttlSeconds":%s}',p_device,p_ttl),'UTF8');
 canonical_body:=convert_to('{"action":"support.archive.request","payload":','UTF8')||canonical_input||convert_to(format(',"requestId":"%s","version":1}',p_request),'UTF8');
 canonical_command:=convert_to(format('{"action":"diagnostic.archive.upload.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
  a.binding_hash,exact_id,c.expires_at_ms,a.key_thumbprint,c.requested_at_ms,a.revocation_floor,a.security_epoch,p_device),'UTF8');
 IF c.input IS DISTINCT FROM canonical_input OR c.input_hash IS DISTINCT FROM translate(encode(sha256(c.input),'base64'),'+/=','-_')
  OR original.body_hash IS DISTINCT FROM translate(encode(sha256(canonical_body),'base64'),'+/=','-_')
  OR c.command IS DISTINCT FROM canonical_command OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF LEAST(a.authority_until_ms,p_principal_until,c.expires_at_ms)<=now_ms OR c.requested_at_ms>now_ms
  OR original.recorded_xid=txid_current() AND (original.admission_until_ms<=now_ms OR LEAST(a.authority_until_ms,p_principal_until)-now_ms<60000) THEN
  RAISE EXCEPTION 'support archive admission denied' USING ERRCODE='42501'; END IF;
 RETURN true;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_control_revalidate(text,text,text,text,text,integer,bigint,bigint,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_control_authority(text,text,bigint,bigint),public.managed_support_archive_control_admit(text,text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint),public.managed_support_archive_control_revalidate(text,text,text,text,text,integer,bigint,bigint,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_archive_control_admit(text,text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint),
 public.managed_support_archive_control_revalidate(text,text,text,text,text,integer,bigint,bigint,bigint,bigint) TO syn443_control_api;
