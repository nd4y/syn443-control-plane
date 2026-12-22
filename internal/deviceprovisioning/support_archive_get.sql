-- Explicit owner upgrade after archive control and wire storage. Status
-- polling cannot request, approve, issue or download an archive.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_archive_control_get(
 p_actor text,p_request text,p_device text,p_id text,p_body_hash text,
 p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(state text,response_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE auth record; c public.managed_support_archive_commands%ROWTYPE; a public.managed_support_archive_admissions%ROWTYPE;
 s public.managed_support_archive_approvals%ROWTYPE; p public.managed_support_archive_permits%ROWTYPE; r record; w record;
 reader_until bigint; upload_until bigint; now_ms bigint; started timestamptz:=clock_timestamp();
 canonical_input bytea; canonical_command bytea; answer_hash text; audit_id bigint;
BEGIN
 IF session_user<>'syn443_control_api' OR current_setting('transaction_isolation')<>'read committed'
  OR p_request IS NULL OR p_request !~ '^[A-Za-z0-9_-]{24,128}$'
  OR p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_accepted IS NULL OR p_accepted NOT BETWEEN 1 AND 9007199253840991 OR p_accepted%1000<>0
  OR p_principal_until IS NULL OR p_principal_until NOT BETWEEN 1 AND 9007199254740991 OR p_principal_until>p_accepted+180000
  OR p_at IS NULL OR p_at<p_accepted OR p_at>=p_principal_until THEN
  RAISE EXCEPTION 'support archive read denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO auth FROM public.managed_support_archive_control_authority(p_actor,p_device,p_epoch,p_at);
 SELECT acl.expires INTO reader_until FROM public.catalog_acl acl WHERE acl.actor=p_actor
  AND acl.action='support.archive.get' AND acl.target_kind='device' AND acl.target_id=p_device FOR SHARE;
 IF NOT FOUND OR reader_until NOT BETWEEN 1 AND 9007199254740 OR reader_until*1000<=p_at
  OR p_body_hash IS DISTINCT FROM translate(encode(sha256(convert_to(format(
   '{"action":"support.archive.get","payload":{"commandId":"%s","targetDevice":"%s"},"requestId":"%s","version":1}',
   p_id,p_device,p_request),'UTF8')),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive read denied' USING ERRCODE='42501'; END IF;
 response_until_ms:=LEAST(auth.authority_until_ms,reader_until*1000,p_principal_until);

 -- The catalog has already consumed the DPoP proof. Never return a cached
 -- state for a reused operation ID, even with another valid proof.
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/get/'||p_actor||'/'||p_request,0));
 IF EXISTS(SELECT 1 FROM public.catalog_audit x WHERE x.actor=p_actor AND x.action='support.archive.get' AND x.request_id=p_request) THEN
  RAISE EXCEPTION 'support archive read denied' USING ERRCODE='42501'; END IF;
 -- Serialize with CONFIG, POLICY and the device upload before reading state.
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/'||p_id,0));
 SELECT q.* INTO c FROM public.managed_support_archive_commands q WHERE q.id=p_id AND q.device=p_device AND q.requested_by=p_actor FOR SHARE;
 IF NOT FOUND OR c.request_id=p_request OR c.request_grant_incarnation IS DISTINCT FROM auth.grant_incarnation
  OR p_id IS DISTINCT FROM translate(encode(sha256(convert_to('support.archive.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(c.request_id,'UTF8')),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive read denied' USING ERRCODE='42501'; END IF;
 canonical_input:=convert_to(format('{"action":"diagnostic.archive.upload.v1","schemaVersion":1,"targetDevice":"%s","ttlSeconds":%s}',p_device,(c.expires_at_ms-c.requested_at_ms)/1000),'UTF8');
 canonical_command:=convert_to(format('{"action":"diagnostic.archive.upload.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
  auth.binding_hash,p_id,c.expires_at_ms,auth.key_thumbprint,c.requested_at_ms,auth.revocation_floor,auth.security_epoch,p_device),'UTF8');
 SELECT q.* INTO a FROM public.managed_support_archive_admissions q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR a.admitted_at_ms>c.requested_at_ms OR a.admission_until_ms>c.expires_at_ms
  OR c.command IS DISTINCT FROM canonical_command OR c.input IS DISTINCT FROM canonical_input
  OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_')
  OR c.input_hash IS DISTINCT FROM translate(encode(sha256(c.input),'base64'),'+/=','-_')
  OR a.body_hash IS DISTINCT FROM translate(encode(sha256(convert_to('{"action":"support.archive.request","payload":','UTF8')||canonical_input||convert_to(format(',"requestId":"%s","version":1}',c.request_id),'UTF8')),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive read denied' USING ERRCODE='42501'; END IF;
 -- Exact retries of the original request may have more than one audit.
 PERFORM 1 FROM public.catalog_audit x WHERE x.actor=p_actor AND x.action='support.archive.request' AND x.target=p_device
  AND x.request_id=c.request_id AND x.before_hash='' AND x.after_hash=p_id AND x.outcome='allowed' LIMIT 1 FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive lineage unavailable' USING ERRCODE='55000'; END IF;

 SELECT q.* INTO s FROM public.managed_support_archive_approvals q WHERE q.command_id=p_id FOR SHARE;
 IF FOUND THEN
  IF s.approved_at_ms<c.requested_at_ms OR s.expires_at_ms>a.admission_until_ms
   OR s.approval_hash IS DISTINCT FROM translate(encode(sha256(s.approval),'base64'),'+/=','-_')
   OR EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs proof WHERE proof.command_id=p_id)
   OR (SELECT count(*) FROM (SELECT x.id FROM public.catalog_audit x WHERE x.actor=p_actor
    AND x.action='support.archive.approve' AND x.target=p_device AND x.request_id=c.request_id AND x.observed_at=s.approved_at_ms/1000
    AND x.before_hash=a.receipt_hash AND x.after_hash=s.approval_hash AND x.outcome='allowed' FOR SHARE) approved)<>1 THEN
   RAISE EXCEPTION 'support archive lineage unavailable' USING ERRCODE='55000'; END IF;
 END IF;
 SELECT q.* INTO p FROM public.managed_support_archive_permits q WHERE q.command_id=p_id FOR SHARE;
 IF FOUND THEN
  IF p.approval_hash IS DISTINCT FROM s.approval_hash OR p.issued_at_ms<s.approved_at_ms OR p.expires_at_ms>s.expires_at_ms
   OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_')
   OR (SELECT count(*) FROM (SELECT x.id FROM public.catalog_audit x WHERE x.actor=p_actor
    AND x.action='support.archive.issue' AND x.target=p_device AND x.request_id=c.request_id AND x.observed_at=p.issued_at_ms/1000
    AND x.before_hash=s.approval_hash AND x.after_hash=p.permit_hash AND x.outcome='allowed' FOR SHARE) issued)<>1 THEN
   RAISE EXCEPTION 'support archive lineage unavailable' USING ERRCODE='55000'; END IF;
 END IF;
 -- PostgreSQL LEAST ignores the optional approval and permit until issued.
 upload_until:=LEAST(c.expires_at_ms,a.admission_until_ms,s.expires_at_ms,p.expires_at_ms);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 IF GREATEST(c.requested_at_ms,s.approved_at_ms,p.issued_at_ms)>now_ms OR response_until_ms<=now_ms THEN
  RAISE EXCEPTION 'support archive read denied' USING ERRCODE='42501'; END IF;
 state:='expired';
 SELECT q.archive_id,q.device_id,q.key_thumbprint,q.accepted_at_ms,q.expires_at_ms INTO r
  FROM public.managed_support_archive_receipts q WHERE q.command_id=p_id FOR SHARE;
 IF FOUND THEN
  -- A durable acceptance outlives the upload window. Read only its lineage,
  -- never the wire receipt, confirmation, download material or archive bytes.
  SELECT q.request_hash,q.permit_hash,q.upload_hash INTO w FROM public.managed_support_archive_upload_receipts q
   WHERE q.archive_id=r.archive_id FOR SHARE;
  IF NOT FOUND OR r.device_id IS DISTINCT FROM p_device OR r.key_thumbprint IS DISTINCT FROM auth.key_thumbprint
   OR w.request_hash IS DISTINCT FROM c.request_hash OR w.permit_hash IS DISTINCT FROM p.permit_hash
   OR r.accepted_at_ms<p.issued_at_ms OR r.accepted_at_ms>=upload_until OR r.accepted_at_ms>now_ms OR r.expires_at_ms<c.expires_at_ms
   OR (SELECT count(*) FROM (SELECT x.id FROM public.catalog_audit x WHERE x.actor=p_device
    AND x.action='support.archive.upload.accept' AND x.target=r.archive_id AND x.request_id=p_id AND x.observed_at=r.accepted_at_ms/1000
    AND x.before_hash=w.permit_hash AND x.after_hash=w.upload_hash AND x.outcome='allowed' FOR SHARE) accepted)<>1 THEN
   RAISE EXCEPTION 'support archive lineage unavailable' USING ERRCODE='55000'; END IF;
  IF now_ms<r.expires_at_ms THEN
   PERFORM 1 FROM public.managed_support_archive_ciphertexts q WHERE q.archive_id=r.archive_id FOR SHARE;
   IF NOT FOUND THEN RAISE EXCEPTION 'support archive storage unavailable' USING ERRCODE='55000'; END IF;
   state:='stored'; response_until_ms:=LEAST(response_until_ms,r.expires_at_ms);
  END IF;
 ELSIF now_ms<upload_until THEN
  -- Losing the receipt cannot make an accepted upload pending again.
  IF EXISTS(SELECT 1 FROM public.catalog_audit x WHERE x.actor=p_device
   AND x.action='support.archive.upload.accept' AND x.request_id=p_id AND x.outcome='allowed') THEN
   RAISE EXCEPTION 'support archive lineage unavailable' USING ERRCODE='55000'; END IF;
  IF s.command_id IS NULL THEN
   PERFORM 1 FROM public.managed_support_archive_admission_proofs q WHERE q.command_id=p_id
    AND translate(encode(sha256(q.receipt),'base64'),'+/=','-_')=a.receipt_hash FOR SHARE;
   IF NOT FOUND THEN RAISE EXCEPTION 'support archive lineage unavailable' USING ERRCODE='55000'; END IF;
  END IF;
  state:='pending'; response_until_ms:=LEAST(response_until_ms,upload_until);
 END IF;

 answer_hash:=translate(encode(sha256(convert_to(format('{"commandId":"%s","state":"%s","targetDevice":"%s"}',p_id,state,p_device),'UTF8')),'base64'),'+/=','-_');
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p_actor,'support.archive.get',p_device,p_request,now_ms/1000,p_id,answer_hash,'allowed') RETURNING id INTO audit_id;
 PERFORM 1 FROM public.catalog_audit x WHERE x.id=audit_id AND x.actor=p_actor AND x.action='support.archive.get'
  AND x.target=p_device AND x.request_id=p_request AND x.observed_at=now_ms/1000
  AND x.before_hash=p_id AND x.after_hash=answer_hash AND x.outcome='allowed' FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive audit unavailable' USING ERRCODE='55000'; END IF;
 IF response_until_ms<=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support archive read denied' USING ERRCODE='42501'; END IF;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint) TO syn443_control_api;
