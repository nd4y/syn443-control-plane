-- Explicit owner prerequisite after the complete archive custody schemas.
-- Three fixed entry points for the existing identity API; no direct grants.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501';
 END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_archive_download_lock(
 p_actor text,p_device text,p_id text,p_epoch bigint,p_at bigint,p_until bigint)
RETURNS TABLE(command bytea,request_hash text,approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,requester_hash text,grant_incarnation bigint,
 wire_receipt bytea,confirmation bytea,archive_id text,accepted_at_ms bigint,retention_end_ms bigint,
 zip_sha256 text,manifest_sha256 text,ciphertext_sha256 text,archive_bytes integer,key_id text,ciphertext bytea,authority_until_ms bigint,reader_xid bigint)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE account_id text; device_account text; device_key text; account_grant text; account_until bigint;
 reader_until bigint; original_until bigint; actual_epoch bigint; actual_floor bigint; incarnation bigint; requester text;
 active boolean; approved boolean; enabled boolean; bound text; canonical_command bytea; canonical_input bytea;
 c public.managed_support_archive_commands%ROWTYPE; a public.managed_support_archive_admissions%ROWTYPE;
 s public.managed_support_archive_approvals%ROWTYPE; p public.managed_support_archive_permits%ROWTYPE;
 r public.managed_support_archive_receipts%ROWTYPE; w public.managed_support_archive_upload_receipts%ROWTYPE;
 sealed bytea; now_ms bigint; checked bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_identity_api' OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d
  WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=current_user)
  OR p_actor IS NULL OR p_actor !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_device IS NULL OR p_device !~ '^[A-Za-z0-9_-]{8,64}$'
  OR p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199254735991
  OR p_until IS NULL OR p_until<=p_at OR p_until>p_at+5000 THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501';
 END IF;
 -- Current reader authority is checked before a command/receipt lookup.
 SELECT d.owner INTO account_id FROM public.identity_devices d WHERE d.id=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT q.enabled,q.valid_until,q.grant_hash INTO enabled,account_until,account_grant
  FROM public.identity_accounts q WHERE q.owner=account_id FOR SHARE;
 IF NOT FOUND OR NOT enabled OR account_until NOT BETWEEN 1 AND 9007199254740
  OR account_grant !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT d.owner,d.jkt,d.active,d.approved INTO device_account,device_key,active,approved
  FROM public.identity_devices d WHERE d.id=p_device FOR SHARE;
 IF NOT FOUND OR device_account IS DISTINCT FROM account_id OR NOT active OR NOT approved
  OR device_key !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT acl.expires,acl.xmin::text::bigint INTO reader_until,reader_xid FROM public.catalog_acl acl
  WHERE acl.actor=p_actor AND acl.action='support.archive.download' AND acl.target_kind='device' AND acl.target_id=p_device FOR SHARE;
 IF NOT FOUND OR reader_until NOT BETWEEN 1 AND 9007199254740 THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 IF LEAST(account_until*1000,reader_until*1000,p_until)<=now_ms THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT q.requested_by INTO requester FROM public.managed_support_archive_commands q WHERE q.id=p_id AND q.device=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 -- Both ACL locks are shared. Fixed download-before-request order is retained.
 SELECT acl.expires INTO original_until FROM public.catalog_acl acl
  WHERE acl.actor=requester AND acl.action='support.archive.request' AND acl.target_kind='device' AND acl.target_id=p_device FOR SHARE;
 IF NOT FOUND OR original_until NOT BETWEEN 1 AND 9007199254740 THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT e.security_epoch INTO actual_epoch FROM public.managed_support_status_epoch e WHERE e.singleton FOR SHARE;
 IF NOT FOUND OR actual_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT i.incarnation,GREATEST(af.floor,df.floor) INTO incarnation,actual_floor
  FROM public.managed_support_archive_incarnations i,public.managed_support_status_account_floors af,public.managed_support_status_device_floors df
  WHERE i.actor=requester AND i.action='support.archive.request' AND i.target_kind='device' AND i.target_id=p_device
   AND af.owner=account_id AND df.device=p_device FOR SHARE OF i,af,df;
 IF NOT FOUND OR incarnation NOT BETWEEN 1 AND 9007199254740991 OR actual_floor NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/'||p_id,0));
 SELECT q.* INTO c FROM public.managed_support_archive_commands q WHERE q.id=p_id AND q.device=p_device FOR SHARE;
 IF NOT FOUND OR c.requested_by IS DISTINCT FROM requester OR c.request_grant_incarnation IS DISTINCT FROM incarnation THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 bound:=translate(encode(sha256(convert_to(device_key,'UTF8')||decode('00','hex')||convert_to(account_grant,'UTF8')),'base64'),'+/=','-_');
 canonical_command:=convert_to(format('{"action":"diagnostic.archive.upload.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
  bound,p_id,c.expires_at_ms,device_key,c.requested_at_ms,actual_floor,p_epoch,p_device),'UTF8');
 canonical_input:=convert_to(format('{"action":"diagnostic.archive.upload.v1","schemaVersion":1,"targetDevice":"%s","ttlSeconds":%s}',p_device,(c.expires_at_ms-c.requested_at_ms)/1000),'UTF8');
 IF c.command IS DISTINCT FROM canonical_command OR c.input IS DISTINCT FROM canonical_input
  OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_')
  OR c.input_hash IS DISTINCT FROM translate(encode(sha256(c.input),'base64'),'+/=','-_')
  OR p_id IS DISTINCT FROM translate(encode(sha256(convert_to('support.archive.request','UTF8')||decode('00','hex')||convert_to(requester,'UTF8')||decode('00','hex')||convert_to(c.request_id,'UTF8')),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO a FROM public.managed_support_archive_admissions q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR a.admitted_at_ms>c.requested_at_ms OR a.admission_until_ms>c.expires_at_ms
  OR a.body_hash IS DISTINCT FROM translate(encode(sha256(convert_to('{"action":"support.archive.request","payload":','UTF8')||canonical_input||convert_to(format(',"requestId":"%s","version":1}',c.request_id),'UTF8')),'base64'),'+/=','-_')
  OR EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs q WHERE q.command_id=p_id) THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO s FROM public.managed_support_archive_approvals q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR s.approved_at_ms<c.requested_at_ms OR s.expires_at_ms>LEAST(c.expires_at_ms,a.admission_until_ms)
  OR s.approval_hash IS DISTINCT FROM translate(encode(sha256(s.approval),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO p FROM public.managed_support_archive_permits q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR p.approval_hash IS DISTINCT FROM s.approval_hash OR p.issued_at_ms<s.approved_at_ms OR p.expires_at_ms>s.expires_at_ms
  OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO checked FROM (SELECT x.id FROM public.catalog_audit x WHERE x.actor=requester
  AND x.action='support.archive.approve' AND x.target=p_device AND x.request_id=c.request_id AND x.observed_at=s.approved_at_ms/1000
  AND x.before_hash=a.receipt_hash AND x.after_hash=s.approval_hash AND x.outcome='allowed' FOR SHARE) audit;
 IF checked<>1 THEN RAISE EXCEPTION 'support archive download lineage unavailable' USING ERRCODE='55000'; END IF;
 SELECT count(*) INTO checked FROM (SELECT x.id FROM public.catalog_audit x WHERE x.actor=requester
  AND x.action='support.archive.issue' AND x.target=p_device AND x.request_id=c.request_id AND x.observed_at=p.issued_at_ms/1000
  AND x.before_hash=s.approval_hash AND x.after_hash=p.permit_hash AND x.outcome='allowed' FOR SHARE) audit;
 IF checked<>1 THEN RAISE EXCEPTION 'support archive download lineage unavailable' USING ERRCODE='55000'; END IF;
 SELECT q.* INTO r FROM public.managed_support_archive_receipts q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR r.device_id IS DISTINCT FROM p_device OR r.key_thumbprint IS DISTINCT FROM device_key
  OR r.accepted_at_ms<p.issued_at_ms OR r.accepted_at_ms>=p.expires_at_ms OR r.expires_at_ms<c.expires_at_ms THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO w FROM public.managed_support_archive_upload_receipts q WHERE q.archive_id=r.archive_id FOR SHARE;
 IF NOT FOUND OR w.request_hash IS DISTINCT FROM c.request_hash OR w.permit_hash IS DISTINCT FROM p.permit_hash THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT q.ciphertext INTO sealed FROM public.managed_support_archive_ciphertexts q WHERE q.archive_id=r.archive_id FOR SHARE;
 IF NOT FOUND OR r.ciphertext_sha256 IS DISTINCT FROM encode(sha256(sealed),'hex') OR octet_length(sealed)<>r.archive_bytes+38+octet_length(r.key_id)
  OR substring(sealed FROM 1 FOR 10+octet_length(r.key_id)) IS DISTINCT FROM
   convert_to('SYN443AR','UTF8')||decode('01','hex')||set_byte(decode('00','hex'),0,octet_length(r.key_id))||convert_to(r.key_id,'UTF8') THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO checked FROM (SELECT x.id FROM public.catalog_audit x WHERE x.actor=p_device
  AND x.action='support.archive.upload.accept' AND x.target=r.archive_id AND x.request_id=p_id AND x.observed_at=r.accepted_at_ms/1000
  AND x.before_hash=w.permit_hash AND x.after_hash=w.upload_hash AND x.outcome='allowed' FOR SHARE) audit;
 IF checked<>1 THEN RAISE EXCEPTION 'support archive download lineage unavailable' USING ERRCODE='55000'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 -- Retained read is new current authority, not a renewed upload lease. The
 -- old command/CONFIG/POLICY deadlines are checked at first accepted_at above.
 authority_until_ms:=LEAST(p_until,account_until*1000,reader_until*1000,original_until*1000,r.expires_at_ms);
 IF now_ms>=authority_until_ms OR r.accepted_at_ms>now_ms THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 command:=c.command;request_hash:=c.request_hash;approval:=s.approval;approval_hash:=s.approval_hash;approved_at_ms:=s.approved_at_ms;approval_until_ms:=s.expires_at_ms;
 permit:=p.permit;permit_hash:=p.permit_hash;issued_at_ms:=p.issued_at_ms;permit_until_ms:=p.expires_at_ms;requester_hash:=requester;grant_incarnation:=incarnation;
 wire_receipt:=w.wire_receipt;confirmation:=w.confirmation;archive_id:=r.archive_id;accepted_at_ms:=r.accepted_at_ms;retention_end_ms:=r.expires_at_ms;
 zip_sha256:=r.approved_zip_sha256;manifest_sha256:=r.approved_manifest_sha256;ciphertext_sha256:=r.ciphertext_sha256;
 archive_bytes:=r.archive_bytes;key_id:=r.key_id;ciphertext:=sealed;RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_download_lock(text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_download_open(
 p_actor text,p_jkt text,p_jti text,p_device text,p_id text,p_epoch bigint,p_at bigint,p_until bigint)
RETURNS TABLE(command bytea,request_hash text,approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,requester_hash text,grant_incarnation bigint,
 wire_receipt bytea,confirmation bytea,archive_id text,accepted_at_ms bigint,retention_end_ms bigint,
 zip_sha256 text,manifest_sha256 text,ciphertext_sha256 text,archive_bytes integer,key_id text,ciphertext bytea,authority_until_ms bigint,reader_xid bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f record; proofs bigint; inserted bigint;
BEGIN
 SELECT * INTO f FROM public.managed_support_archive_download_lock(p_actor,p_device,p_id,p_epoch,p_at,p_until);
 IF p_jkt IS NULL OR p_jkt !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR p_jti IS NULL OR p_jti !~ '^[A-Za-z0-9_-]{16,128}$' THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('catalog/proofs/'||p_actor,0));
 DELETE FROM public.catalog_proofs WHERE actor=p_actor AND expires<=p_at/1000;
 SELECT count(*) INTO proofs FROM public.catalog_proofs WHERE actor=p_actor;
 IF proofs>=256 THEN RAISE EXCEPTION 'support archive download quota' USING ERRCODE='54000'; END IF;
 -- Replay storage outlives the accepted DPoP age, independently of the much
 -- shorter plaintext-release budget. A fresh download needs a fresh proof.
 INSERT INTO public.catalog_proofs(actor,jkt,jti,expires) VALUES(p_actor,p_jkt,p_jti,p_at/1000+180) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS inserted=ROW_COUNT;
 IF inserted<>1 THEN RAISE EXCEPTION 'support archive download replay' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT f.command,f.request_hash,f.approval,f.approval_hash,f.approved_at_ms,f.approval_until_ms,
  f.permit,f.permit_hash,f.issued_at_ms,f.permit_until_ms,f.requester_hash,f.grant_incarnation,
  f.wire_receipt,f.confirmation,f.archive_id,f.accepted_at_ms,f.retention_end_ms,
  f.zip_sha256,f.manifest_sha256,f.ciphertext_sha256,f.archive_bytes,f.key_id,f.ciphertext,f.authority_until_ms,f.reader_xid;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_download_open(text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_download_audit(
 p_actor text,p_jkt text,p_jti text,p_request text,p_device text,p_id text,p_epoch bigint,p_at bigint,p_until bigint,
 p_reader_xid bigint,p_cipher_hash text,p_wire_hash text)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f record; inserted record; audit_id bigint; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 SELECT * INTO f FROM public.managed_support_archive_download_lock(p_actor,p_device,p_id,p_epoch,p_at,p_until);
 IF p_reader_xid IS DISTINCT FROM f.reader_xid OR p_request IS NULL OR p_request !~ '^[A-Za-z0-9_-]{24,128}$' OR p_cipher_hash IS DISTINCT FROM f.ciphertext_sha256
  OR p_wire_hash IS DISTINCT FROM translate(encode(sha256(f.wire_receipt),'base64'),'+/=','-_')
  OR NOT EXISTS(SELECT 1 FROM public.catalog_proofs q WHERE q.actor=p_actor AND q.jkt=p_jkt AND q.jti=p_jti
   AND q.expires*1000>p_at AND q.xmin::text::bigint=txid_current()%4294967296) THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 IF now_ms>=f.authority_until_ms THEN RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES(p_actor,'support.archive.download',f.archive_id,p_request,now_ms/1000,p_cipher_hash,p_wire_hash,'allowed') RETURNING * INTO inserted;
 IF NOT FOUND OR inserted.actor IS DISTINCT FROM p_actor OR inserted.action IS DISTINCT FROM 'support.archive.download'
  OR inserted.target IS DISTINCT FROM f.archive_id OR inserted.request_id IS DISTINCT FROM p_request OR inserted.observed_at IS DISTINCT FROM now_ms/1000
  OR inserted.before_hash IS DISTINCT FROM p_cipher_hash OR inserted.after_hash IS DISTINCT FROM p_wire_hash OR inserted.outcome IS DISTINCT FROM 'allowed' THEN
  RAISE EXCEPTION 'support archive download audit unavailable' USING ERRCODE='55000'; END IF;
 audit_id:=inserted.id;
 PERFORM * FROM public.managed_support_archive_download_lock(p_actor,p_device,p_id,p_epoch,
  p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint),p_until);
 RETURN audit_id;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_download_audit(text,text,text,text,text,text,bigint,bigint,bigint,bigint,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_download_fence(
 p_actor text,p_request text,p_device text,p_id text,p_epoch bigint,p_at bigint,p_until bigint,p_audit bigint,p_reader_xid bigint,p_cipher_hash text,p_wire_hash text)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f record; checked bigint;
BEGIN
 SELECT * INTO f FROM public.managed_support_archive_download_lock(p_actor,p_device,p_id,p_epoch,p_at,p_until);
 IF p_reader_xid IS DISTINCT FROM f.reader_xid OR p_cipher_hash IS DISTINCT FROM f.ciphertext_sha256 OR p_wire_hash IS DISTINCT FROM translate(encode(sha256(f.wire_receipt),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive download denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO checked FROM (SELECT x.id FROM public.catalog_audit x WHERE x.id=p_audit AND x.actor=p_actor
  AND x.action='support.archive.download' AND x.target=f.archive_id AND x.request_id=p_request AND x.outcome='allowed'
  AND x.before_hash=p_cipher_hash AND x.after_hash=p_wire_hash AND x.observed_at<=p_at/1000 FOR SHARE) exact_audit;
 IF checked<>1 THEN RAISE EXCEPTION 'support archive download audit unavailable' USING ERRCODE='55000'; END IF;
 RETURN f.authority_until_ms;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_download_fence(text,text,text,text,bigint,bigint,bigint,bigint,bigint,text,text) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_download_lock(text,text,text,bigint,bigint,bigint),public.managed_support_archive_download_open(text,text,text,text,text,bigint,bigint,bigint),public.managed_support_archive_download_audit(text,text,text,text,text,text,bigint,bigint,bigint,bigint,text,text),public.managed_support_archive_download_fence(text,text,text,text,bigint,bigint,bigint,bigint,bigint,text,text) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_archive_download_open(text,text,text,text,text,bigint,bigint,bigint),
 public.managed_support_archive_download_audit(text,text,text,text,text,text,bigint,bigint,bigint,bigint,text,text),
 public.managed_support_archive_download_fence(text,text,text,text,bigint,bigint,bigint,bigint,bigint,text,text) TO syn443_identity_api;
