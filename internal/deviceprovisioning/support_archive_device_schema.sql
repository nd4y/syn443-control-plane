-- Explicit restricted read prerequisites; no installer, store or runtime API.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501';
 END IF;
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_archive_device_scope(
 p_device text,p_key text,p_grant text,p_session text,p_epoch bigint,p_at bigint,p_retention bigint)
RETURNS bigint LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=current_user)
  OR p_retention IS NULL OR p_retention NOT BETWEEN 900000 AND 2592000000
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007196662740991 THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501';
 END IF;
 RETURN public.managed_support_status_device_session(p_device,p_key,p_grant,p_session,p_epoch,p_at);
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_device_scope(text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

-- Independent device session projection. No command, operator ACL or offer
-- is consulted. The shared scope locks the account, device and session first.
CREATE OR REPLACE FUNCTION public.managed_support_archive_device_authority(
 p_device text,p_key text,p_grant text,p_session text,p_epoch bigint,p_at bigint,p_retention bigint)
RETURNS TABLE(revocation_floor bigint,session_generation bigint,until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE started timestamptz:=clock_timestamp();
BEGIN
 until_ms:=public.managed_support_archive_device_scope(p_device,p_key,p_grant,p_session,p_epoch,p_at,p_retention);
 PERFORM 1 FROM public.managed_support_status_epoch e WHERE e.singleton AND e.security_epoch=p_epoch FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT GREATEST(af.floor,df.floor),s.generation INTO revocation_floor,session_generation
 FROM public.identity_devices d
 JOIN public.identity_sessions s ON s.device=d.id
 JOIN public.managed_support_status_account_floors af ON af.owner=d.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 WHERE d.id=p_device AND s.id=p_session AND s.generation BETWEEN 0 AND 9007199254740991
  AND af.floor BETWEEN 1 AND 9007199254740991 AND df.floor BETWEEN 1 AND 9007199254740991
 FOR SHARE OF af,df;
 IF NOT FOUND OR until_ms<=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501';
 END IF;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_device_authority(text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_device_lock(
 p_device text,p_key text,p_grant text,p_session text,p_id text,p_epoch bigint,p_at bigint,p_retention bigint)
RETURNS TABLE(command bytea,request_hash text,approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,requester_hash text,grant_incarnation bigint,
 operator_until_ms bigint,authority_until_ms bigint,wire_receipt bytea,confirmation bytea,retention_end_ms bigint)
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE requester text; session_until bigint; acl_until bigint; account_until bigint; actual_incarnation bigint; actual_epoch bigint; actual_floor bigint;
 c public.managed_support_archive_commands%ROWTYPE; a public.managed_support_archive_admissions%ROWTYPE;
 s public.managed_support_archive_approvals%ROWTYPE; p public.managed_support_archive_permits%ROWTYPE;
 r public.managed_support_archive_receipts%ROWTYPE; w public.managed_support_archive_upload_receipts%ROWTYPE;
 body jsonb; binding text; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 session_until:=public.managed_support_archive_device_scope(p_device,p_key,p_grant,p_session,p_epoch,p_at,p_retention);
 IF p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT q.requested_by INTO requester FROM public.managed_support_archive_commands q WHERE q.id=p_id AND q.device=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 -- The session scope has locked account/device/session. Original exact ACL,
 -- epoch and explicit floor/incarnation locks precede the command.
 SELECT acl.expires INTO acl_until FROM public.catalog_acl acl WHERE acl.actor=requester AND acl.action='support.archive.request'
  AND acl.target_kind='device' AND acl.target_id=p_device FOR SHARE;
 IF NOT FOUND OR acl_until NOT BETWEEN 1 AND 9007199254740 THEN RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT e.security_epoch INTO actual_epoch FROM public.managed_support_status_epoch e WHERE e.singleton FOR SHARE;
 IF NOT FOUND OR actual_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT i.incarnation,GREATEST(af.floor,df.floor),account.valid_until INTO actual_incarnation,actual_floor,account_until
 FROM public.managed_support_archive_incarnations i,public.managed_support_status_account_floors af,
  public.managed_support_status_device_floors df,public.identity_devices d,public.identity_accounts account
 WHERE i.actor=requester AND i.action='support.archive.request' AND i.target_kind='device' AND i.target_id=p_device
  AND df.device=p_device AND d.id=p_device AND af.owner=d.owner AND account.owner=d.owner FOR SHARE OF i,af,df;
 IF NOT FOUND OR actual_incarnation NOT BETWEEN 1 AND 9007199254740991 OR actual_floor NOT BETWEEN 1 AND 9007199254740991
  OR account_until NOT BETWEEN 1 AND 9007199254740 THEN RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('support-archive/'||p_id,0));
 SELECT q.* INTO c FROM public.managed_support_archive_commands q WHERE q.id=p_id AND q.device=p_device FOR UPDATE;
 IF NOT FOUND OR c.requested_by IS DISTINCT FROM requester OR c.request_grant_incarnation IS DISTINCT FROM actual_incarnation THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 body:=convert_from(c.command,'UTF8')::jsonb;
 binding:=translate(encode(sha256(convert_to(p_key,'UTF8')||decode('00','hex')||convert_to(p_grant,'UTF8')),'base64'),'+/=','-_');
 IF body->>'schemaVersion' IS DISTINCT FROM '1' OR body->>'action' IS DISTINCT FROM 'diagnostic.archive.upload.v1'
  OR body->>'commandId' IS DISTINCT FROM p_id OR body->>'targetDevice' IS DISTINCT FROM p_device
  OR body->>'keyThumbprint' IS DISTINCT FROM p_key OR body->>'authorizationBinding' IS DISTINCT FROM binding
  OR body->>'securityEpoch' IS DISTINCT FROM actual_epoch::text OR body->>'revocationFloor' IS DISTINCT FROM actual_floor::text
  OR body->>'requestedAtMs' IS DISTINCT FROM c.requested_at_ms::text OR body->>'expiresAtMs' IS DISTINCT FROM c.expires_at_ms::text
  OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO a FROM public.managed_support_archive_admissions q WHERE q.command_id=p_id;
 IF NOT FOUND OR a.admission_until_ms>c.expires_at_ms OR a.admitted_at_ms>c.requested_at_ms
  OR EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs proof WHERE proof.command_id=p_id) THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO s FROM public.managed_support_archive_approvals q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR s.expires_at_ms>a.admission_until_ms OR s.approved_at_ms<c.requested_at_ms
  OR s.approval_hash IS DISTINCT FROM translate(encode(sha256(s.approval),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO p FROM public.managed_support_archive_permits q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR p.approval_hash IS DISTINCT FROM s.approval_hash OR p.issued_at_ms<s.approved_at_ms OR p.expires_at_ms>s.expires_at_ms
  OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 IF (SELECT count(*) FROM public.catalog_audit x WHERE x.actor=requester AND x.action='support.archive.approve' AND x.target=p_device
  AND x.request_id=c.request_id AND x.observed_at=s.approved_at_ms/1000 AND x.before_hash=a.receipt_hash AND x.after_hash=s.approval_hash AND x.outcome='allowed')<>1
  OR (SELECT count(*) FROM public.catalog_audit x WHERE x.actor=requester AND x.action='support.archive.issue' AND x.target=p_device
  AND x.request_id=c.request_id AND x.observed_at=p.issued_at_ms/1000 AND x.before_hash=s.approval_hash AND x.after_hash=p.permit_hash AND x.outcome='allowed')<>1 THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 operator_until_ms:=LEAST(account_until*1000,acl_until*1000,a.admission_until_ms,c.expires_at_ms);
 authority_until_ms:=LEAST(session_until,operator_until_ms,s.expires_at_ms,p.expires_at_ms);
 IF now_ms>=authority_until_ms OR c.requested_at_ms>now_ms OR p.issued_at_ms>now_ms OR now_ms>9007196662740991 THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 wire_receipt:=NULL;confirmation:=NULL;retention_end_ms:=now_ms+p_retention;
 SELECT q.* INTO r FROM public.managed_support_archive_receipts q WHERE q.command_id=p_id FOR SHARE;
 IF FOUND THEN
  SELECT q.* INTO w FROM public.managed_support_archive_upload_receipts q WHERE q.archive_id=r.archive_id FOR SHARE;
  IF NOT FOUND OR r.device_id IS DISTINCT FROM p_device OR r.key_thumbprint IS DISTINCT FROM p_key
   OR w.request_hash IS DISTINCT FROM c.request_hash OR w.permit_hash IS DISTINCT FROM p.permit_hash
   OR r.accepted_at_ms<p.issued_at_ms OR r.accepted_at_ms>=p.expires_at_ms OR r.accepted_at_ms>now_ms
   OR r.expires_at_ms<c.expires_at_ms OR r.expires_at_ms<=now_ms THEN
   RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
  -- A first wire reply is valid only with its original acceptance audit.
  -- Hold matching rows through the caller's transaction; never reconstruct
  -- missing lineage or write a new receipt when replay evidence is absent.
  IF (SELECT count(*) FROM (SELECT x.id FROM public.catalog_audit x
   WHERE x.actor=p_device AND x.action='support.archive.upload.accept' AND x.target=r.archive_id
    AND x.request_id=p_id AND x.observed_at=r.accepted_at_ms/1000
    AND x.before_hash=w.permit_hash AND x.after_hash=w.upload_hash AND x.outcome='allowed'
   FOR SHARE) accepted_audit)<>1 THEN
   RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
  wire_receipt:=w.wire_receipt;confirmation:=w.confirmation;retention_end_ms:=r.expires_at_ms;
 END IF;
 -- Receipt/sidecar row locks can wait too; never project using the earlier
 -- pre-custody timestamp even when the caller also has a commit deadline.
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF retention_end_ms<c.expires_at_ms OR retention_end_ms<=now_ms OR authority_until_ms<=now_ms THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 command:=c.command;request_hash:=c.request_hash;approval:=s.approval;approval_hash:=s.approval_hash;
 approved_at_ms:=s.approved_at_ms;approval_until_ms:=s.expires_at_ms;permit:=p.permit;permit_hash:=p.permit_hash;
 issued_at_ms:=p.issued_at_ms;permit_until_ms:=p.expires_at_ms;requester_hash:=requester;grant_incarnation:=actual_incarnation;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_device_lock(text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_device_load(
 p_device text,p_key text,p_grant text,p_session text,p_id text,p_epoch bigint,p_at bigint,p_retention bigint)
RETURNS TABLE(command bytea,request_hash text,approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,requester_hash text,grant_incarnation bigint,
 operator_until_ms bigint,authority_until_ms bigint,wire_receipt bytea,confirmation bytea,retention_end_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RETURN QUERY SELECT * FROM public.managed_support_archive_device_lock(p_device,p_key,p_grant,p_session,p_id,p_epoch,p_at,p_retention);
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_device_load(text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_archive_device_offer(
 p_device text,p_key text,p_grant text,p_session text,p_epoch bigint,p_at bigint,p_retention bigint)
RETURNS TABLE(command bytea,request_hash text,approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,requester_hash text,grant_incarnation bigint,
 operator_until_ms bigint,authority_until_ms bigint,wire_receipt bytea,confirmation bytea,retention_end_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE exact_id text; bound record; checked boolean; binding text; started timestamptz:=clock_timestamp(); now_ms bigint;
BEGIN
 PERFORM public.managed_support_archive_device_scope(p_device,p_key,p_grant,p_session,p_epoch,p_at,p_retention);
 binding:=translate(encode(sha256(convert_to(p_key,'UTF8')||decode('00','hex')||convert_to(p_grant,'UTF8')),'base64'),'+/=','-_');
 SELECT c.id INTO exact_id FROM public.managed_support_archive_commands c
 JOIN public.managed_support_archive_permits p ON p.command_id=c.id
 JOIN public.managed_support_archive_approvals s ON s.command_id=c.id AND s.approval_hash=p.approval_hash
 JOIN public.managed_support_archive_admissions a ON a.command_id=c.id
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.managed_support_status_account_floors af ON af.owner=d.owner
 JOIN public.managed_support_status_device_floors df ON df.device=c.device
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.archive.request' AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_archive_incarnations i USING(actor,action,target_kind,target_id)
 WHERE c.device=p_device AND c.requested_at_ms<=p_at AND c.expires_at_ms>p_at AND i.incarnation=c.request_grant_incarnation AND acl.expires>p_at/1000
  AND p.issued_at_ms<=p_at AND p.expires_at_ms>p_at AND p.expires_at_ms<=s.expires_at_ms AND s.expires_at_ms<=a.admission_until_ms
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs proof WHERE proof.command_id=c.id)
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_archive_receipts r WHERE r.command_id=c.id)
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=p_key AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=binding
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=p_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
 ORDER BY c.expires_at_ms,c.id LIMIT 1;
 IF NOT FOUND THEN RETURN; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 SELECT * INTO bound FROM public.managed_support_archive_device_lock(p_device,p_key,p_grant,p_session,exact_id,p_epoch,now_ms,p_retention);
 IF bound.wire_receipt IS NOT NULL THEN RETURN; END IF;
 WITH audit AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p_device,'support.archive.offer',p_device,exact_id,now_ms/1000,bound.permit_hash,'','allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(actor=p_device AND action='support.archive.offer' AND target=p_device AND request_id=exact_id
  AND observed_at=now_ms/1000 AND before_hash=bound.permit_hash AND after_hash='' AND outcome='allowed'),false) INTO checked FROM audit;
 IF NOT checked OR bound.authority_until_ms<=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 command:=bound.command;request_hash:=bound.request_hash;approval:=bound.approval;approval_hash:=bound.approval_hash;
 approved_at_ms:=bound.approved_at_ms;approval_until_ms:=bound.approval_until_ms;permit:=bound.permit;permit_hash:=bound.permit_hash;
 issued_at_ms:=bound.issued_at_ms;permit_until_ms:=bound.permit_until_ms;requester_hash:=bound.requester_hash;grant_incarnation:=bound.grant_incarnation;
 operator_until_ms:=bound.operator_until_ms;authority_until_ms:=bound.authority_until_ms;wire_receipt:=NULL;confirmation:=NULL;retention_end_ms:=bound.retention_end_ms;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_device_offer(text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;
