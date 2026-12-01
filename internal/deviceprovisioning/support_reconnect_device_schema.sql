-- Explicit opt-in schema; no startup hook or direct runtime table grants.
-- The existing status session helper stays private and unchanged.
CREATE OR REPLACE FUNCTION public.managed_support_reconnect_device_scope(
 device_id text,key_id text,grant_id text,session_id text,external_epoch bigint,at_ms bigint)
RETURNS bigint LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=current_user) THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 RETURN public.managed_support_status_device_session(device_id,key_id,grant_id,session_id,external_epoch,at_ms);
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_device_scope(text,text,text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_device_candidate(
 device_id text,key_id text,grant_id text,session_id text,external_epoch bigint,at_ms bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE exact_id text; binding text;
BEGIN
 PERFORM public.managed_support_reconnect_device_scope(device_id,key_id,grant_id,session_id,external_epoch,at_ms);
 binding:=translate(encode(sha256(convert_to(key_id,'UTF8')||decode('00','hex')||convert_to(grant_id,'UTF8')),'base64'),'+/=','-_');
 SELECT c.id INTO exact_id FROM public.managed_support_reconnect_commands c
 JOIN public.managed_support_reconnect_permits p ON p.command_id=c.id
 JOIN public.managed_support_reconnect_admissions admitted ON admitted.command_id=c.id AND admitted.input_hash=c.input_hash
 JOIN public.managed_support_reconnect_approvals approved ON approved.command_id=c.id AND approved.approval=p.approval
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.managed_support_status_account_floors af ON af.owner=d.owner
 JOIN public.managed_support_status_device_floors df ON df.device=c.device
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.reconnect.suggest'
  AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_reconnect_incarnations incarnation USING(actor,action,target_kind,target_id)
 WHERE c.device=device_id AND c.state='requested' AND c.requested_at_ms<=at_ms AND c.expires_at_ms>at_ms
  AND incarnation.incarnation=c.request_grant_incarnation AND acl.expires>at_ms/1000
  AND p.issued_at_ms<=at_ms AND p.expires_at_ms>at_ms AND p.expires_at_ms<=approved.expires_at_ms
  AND approved.expires_at_ms<=admitted.admission_until_ms
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_reconnect_admission_proofs proof WHERE proof.command_id=c.id)
  AND convert_from(c.command,'UTF8')::jsonb->>'action'='runtime.reconnect.suggest.v1'
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=external_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=key_id
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=binding
 ORDER BY c.expires_at_ms,c.id LIMIT 1;
 RETURN COALESCE(exact_id,'');
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_device_candidate(text,text,text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_device_lock(
 device_id text,key_id text,grant_id text,session_id text,exact_id text,external_epoch bigint,at_ms bigint,include_settled boolean)
RETURNS TABLE(command bytea,request_hash text,permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,
 state text,result_hash text,result bytea,receipt bytea,accepted_at_ms bigint,authority_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE requester text; device_until bigint; acl_until bigint; original_incarnation bigint; epoch bigint; floor bigint;
 c public.managed_support_reconnect_commands%ROWTYPE; p public.managed_support_reconnect_permits%ROWTYPE;
 a public.managed_support_reconnect_admissions%ROWTYPE; approved public.managed_support_reconnect_approvals%ROWTYPE;
 r public.managed_support_reconnect_results%ROWTYPE; body jsonb; binding text; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 device_until:=public.managed_support_reconnect_device_scope(device_id,key_id,grant_id,session_id,external_epoch,at_ms);
 IF exact_id IS NULL OR exact_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR include_settled IS NULL THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 SELECT q.requested_by INTO requester FROM public.managed_support_reconnect_commands q WHERE q.id=exact_id AND q.device=device_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
 -- Session scope holds account/device/session first; original ACL and epoch
 -- precede the common command advisory and row lock used by all other paths.
 SELECT acl.expires INTO acl_until FROM public.catalog_acl acl WHERE acl.actor=requester
  AND acl.action='support.reconnect.suggest' AND acl.target_kind='device' AND acl.target_id=device_id FOR SHARE;
 IF NOT FOUND OR acl_until NOT BETWEEN 1 AND 9007199254740 THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 SELECT e.security_epoch INTO epoch FROM public.managed_support_status_epoch e WHERE e.singleton FOR SHARE;
 IF NOT FOUND OR epoch IS DISTINCT FROM external_epoch THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
 SELECT i.incarnation,GREATEST(af.floor,df.floor) INTO original_incarnation,floor
 FROM public.managed_support_reconnect_incarnations i,public.managed_support_status_account_floors af,
  public.managed_support_status_device_floors df,public.identity_devices d
 WHERE i.actor=requester AND i.action='support.reconnect.suggest' AND i.target_kind='device' AND i.target_id=device_id
  AND df.device=device_id AND d.id=device_id AND af.owner=d.owner;
 IF NOT FOUND OR original_incarnation<1 OR floor<1 THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('support-reconnect/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_reconnect_commands q WHERE q.id=exact_id AND q.device=device_id FOR UPDATE;
 IF NOT FOUND OR c.requested_by IS DISTINCT FROM requester OR c.request_grant_incarnation IS DISTINCT FROM original_incarnation
  OR c.state NOT IN ('requested','completed') OR c.state='completed' AND NOT include_settled THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 binding:=translate(encode(sha256(convert_to(key_id,'UTF8')||decode('00','hex')||convert_to(grant_id,'UTF8')),'base64'),'+/=','-_');
 body:=convert_from(c.command,'UTF8')::jsonb;
 IF body->>'action' IS DISTINCT FROM 'runtime.reconnect.suggest.v1' OR body->>'commandId' IS DISTINCT FROM exact_id
  OR body->>'targetDevice' IS DISTINCT FROM device_id OR body->>'keyThumbprint' IS DISTINCT FROM key_id
  OR body->>'authorizationBinding' IS DISTINCT FROM binding OR body->>'securityEpoch' IS DISTINCT FROM epoch::text
  OR body->>'revocationFloor' IS DISTINCT FROM floor::text THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 SELECT q.* INTO a FROM public.managed_support_reconnect_admissions q WHERE q.command_id=exact_id;
 IF NOT FOUND OR a.input_hash IS DISTINCT FROM c.input_hash THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO approved FROM public.managed_support_reconnect_approvals q WHERE q.command_id=exact_id;
 IF NOT FOUND OR approved.expires_at_ms>a.admission_until_ms
  OR EXISTS(SELECT 1 FROM public.managed_support_reconnect_admission_proofs q WHERE q.command_id=exact_id) THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 SELECT q.* INTO p FROM public.managed_support_reconnect_permits q WHERE q.command_id=exact_id;
 IF NOT FOUND OR p.approval IS DISTINCT FROM approved.approval OR p.expires_at_ms>approved.expires_at_ms
  OR p.expires_at_ms>c.expires_at_ms OR p.issued_at_ms<c.requested_at_ms OR p.issued_at_ms>=p.expires_at_ms
  OR p.approval_hash IS DISTINCT FROM translate(encode(sha256(p.approval),'base64'),'+/=','-_')
  OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 authority_until_ms:=LEAST(device_until,acl_until*1000,c.expires_at_ms,p.expires_at_ms,approved.expires_at_ms);
 IF authority_until_ms<=now_ms OR c.requested_at_ms>now_ms OR p.issued_at_ms>now_ms THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 result_hash:=''; result:=NULL; receipt:=NULL; accepted_at_ms:=0;
 IF c.state='completed' THEN
  SELECT q.* INTO r FROM public.managed_support_reconnect_results q WHERE q.command_id=exact_id;
  IF NOT FOUND OR r.permit_hash IS DISTINCT FROM p.permit_hash OR r.accepted_at_ms<p.issued_at_ms OR r.accepted_at_ms>=p.expires_at_ms THEN
   RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
  END IF;
  result_hash:=r.result_hash; result:=r.result; receipt:=r.receipt; accepted_at_ms:=r.accepted_at_ms;
 END IF;
 command:=c.command; request_hash:=c.request_hash; permit:=p.permit; permit_hash:=p.permit_hash;
 issued_at_ms:=p.issued_at_ms; permit_until_ms:=p.expires_at_ms; state:=c.state;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_device_lock(text,text,text,text,text,bigint,bigint,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_device_deliver(
 device_id text,key_id text,grant_id text,session_id text,exact_id text,external_epoch bigint,at_ms bigint,exact_permit_hash text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE bound record; until_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 SELECT * INTO bound FROM public.managed_support_reconnect_device_lock(device_id,key_id,grant_id,session_id,exact_id,external_epoch,at_ms,false);
 IF NOT FOUND OR bound.permit_hash IS DISTINCT FROM exact_permit_hash THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(device_id,'support.reconnect.deliver',device_id,exact_id,at_ms/1000,exact_id,'','allowed');
 until_ms:=bound.authority_until_ms;
 IF until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 RETURN until_ms;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_device_deliver(text,text,text,text,text,bigint,bigint,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_device_record(
 device_id text,key_id text,grant_id text,session_id text,exact_id text,external_epoch bigint,at_ms bigint,
 exact_request_hash text,exact_permit_hash text,exact_result_hash text,raw_result bytea)
RETURNS TABLE(receipt bytea,authority_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior record; live record; body jsonb; disposition text; canonical_result text; canonical_receipt bytea;
 first_write boolean; decision text; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF exact_request_hash IS NULL OR exact_request_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR exact_permit_hash IS NULL OR exact_permit_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR exact_result_hash IS NULL OR exact_result_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR raw_result IS NULL OR octet_length(raw_result) NOT BETWEEN 1 AND 1024 THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO prior FROM public.managed_support_reconnect_device_lock(device_id,key_id,grant_id,session_id,exact_id,external_epoch,at_ms,true);
 IF NOT FOUND OR prior.request_hash IS DISTINCT FROM exact_request_hash OR prior.permit_hash IS DISTINCT FROM exact_permit_hash THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 body:=convert_from(raw_result,'UTF8')::jsonb;
 disposition:=body->>'disposition';
 IF disposition IS NULL OR disposition NOT IN ('acknowledged','dismissed') OR body->>'schemaVersion' IS DISTINCT FROM '1'
  OR (SELECT count(*) FROM json_object_keys(convert_from(raw_result,'UTF8')::json))<>6
  OR body IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'action','runtime.reconnect.suggest.v1','commandId',exact_id,
   'requestHash',exact_request_hash,'permitHash',exact_permit_hash,'disposition',disposition) THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 canonical_result:='{"action":"runtime.reconnect.suggest.v1","commandId":"'||exact_id||'","disposition":"'||disposition||
  '","permitHash":"'||exact_permit_hash||'","requestHash":"'||exact_request_hash||'","schemaVersion":1}';
 IF translate(encode(sha256(convert_to(canonical_result,'UTF8')),'base64'),'+/=','-_') IS DISTINCT FROM exact_result_hash THEN
  RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501';
 END IF;
 first_write:=prior.state='requested';
 IF first_write THEN
  now_ms:=at_ms+GREATEST(0,floor(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
  IF now_ms<prior.issued_at_ms OR now_ms>=prior.authority_until_ms THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
  canonical_receipt:=convert_to('{"acceptedAtMs":'||now_ms::text||',"action":"runtime.reconnect.suggest.v1","commandId":"'||exact_id||
   '","requestHash":"'||exact_request_hash||'","resultHash":"'||exact_result_hash||'","schemaVersion":1,"state":"'||disposition||'"}','UTF8');
  INSERT INTO public.managed_support_reconnect_results(command_id,result_hash,permit_hash,result,receipt,accepted_at_ms)
   VALUES(exact_id,exact_result_hash,exact_permit_hash,raw_result,canonical_receipt,now_ms);
  UPDATE public.managed_support_reconnect_commands c SET state='completed' WHERE c.id=exact_id AND c.state='requested';
  IF NOT FOUND THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
  decision:='support.reconnect.result.accept';
 ELSE
  IF prior.result_hash IS DISTINCT FROM exact_result_hash OR prior.result IS DISTINCT FROM raw_result THEN
   RAISE EXCEPTION 'support reconnect device conflict' USING ERRCODE='23505';
  END IF;
  decision:='support.reconnect.result.retry';
 END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(device_id,decision,device_id,exact_id,at_ms/1000,exact_id,exact_result_hash,'allowed');
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 SELECT * INTO live FROM public.managed_support_reconnect_device_lock(device_id,key_id,grant_id,session_id,exact_id,external_epoch,now_ms,true);
 IF NOT FOUND OR live.state<>'completed' OR live.result_hash IS DISTINCT FROM exact_result_hash OR live.result IS DISTINCT FROM raw_result
  OR live.authority_until_ms<=now_ms THEN RAISE EXCEPTION 'support reconnect device denied' USING ERRCODE='42501'; END IF;
 receipt:=live.receipt; authority_until_ms:=live.authority_until_ms;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_device_record(text,text,text,text,text,bigint,bigint,text,text,text,bytea) FROM PUBLIC;
