-- Fixed device projections. The caller is the authenticated enrollment API
-- transaction; the private helper adds the corresponding live SQL fences.
CREATE OR REPLACE FUNCTION public.managed_support_status_device_session(
 device_id text,key_id text,grant_id text,session_id text,external_epoch bigint,at_ms bigint)
 RETURNS bigint LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE owner_id text; actual_owner text; actual_key text; actual_grant text; session_device text;
 device_active boolean; approved boolean; enabled boolean; session_active boolean;
 account_until bigint; access_until bigint; refresh_until bigint; epoch bigint; until_ms bigint;
 started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_identity_api' OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user
   AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
   AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
   OR device_id IS NULL OR device_id !~ '^[A-Za-z0-9_-]{8,64}$'
   OR key_id IS NULL OR key_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
   OR grant_id IS NULL OR grant_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
   OR session_id IS NULL OR session_id !~ '^[A-Za-z0-9_-]{8,64}$'
   OR external_epoch IS NULL OR external_epoch NOT BETWEEN 1 AND 9007199254740991
   OR at_ms IS NULL OR at_ms NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 SELECT d.owner INTO owner_id FROM public.identity_devices d WHERE d.id=device_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501'; END IF;
 SELECT a.enabled,a.valid_until,a.grant_hash INTO enabled,account_until,actual_grant
  FROM public.identity_accounts a WHERE a.owner=owner_id FOR SHARE;
 IF NOT FOUND OR NOT enabled OR actual_grant IS DISTINCT FROM grant_id THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 SELECT d.owner,d.jkt,d.active,d.approved INTO actual_owner,actual_key,device_active,approved
  FROM public.identity_devices d WHERE d.id=device_id FOR SHARE;
 IF NOT FOUND OR NOT device_active OR NOT approved OR actual_owner IS DISTINCT FROM owner_id OR actual_key IS DISTINCT FROM key_id THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 SELECT s.device,s.active,s.access_until,s.refresh_until INTO session_device,session_active,access_until,refresh_until
  FROM public.identity_sessions s WHERE s.id=session_id FOR SHARE;
 IF NOT FOUND OR NOT session_active OR session_device IS DISTINCT FROM device_id
    OR account_until NOT BETWEEN 1 AND 9007199254740 OR access_until NOT BETWEEN 1 AND 9007199254740
    OR refresh_until NOT BETWEEN 1 AND 9007199254740 THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 SELECT e.security_epoch INTO epoch FROM public.managed_support_status_epoch e WHERE e.singleton;
 IF NOT FOUND OR epoch IS DISTINCT FROM external_epoch THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 until_ms:=LEAST(account_until,access_until,refresh_until)*1000;
 IF until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 RETURN until_ms;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_device_session(text,text,text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_device_candidate(
 device_id text,key_id text,grant_id text,session_id text,external_epoch bigint,at_ms bigint)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE exact_id text; binding text;
BEGIN
 PERFORM public.managed_support_status_device_session(device_id,key_id,grant_id,session_id,external_epoch,at_ms);
 binding:=translate(encode(sha256(convert_to(key_id,'UTF8')||decode('00','hex')||convert_to(grant_id,'UTF8')),'base64'),'+/=','-_');
 SELECT c.id INTO exact_id
 FROM public.managed_support_status_commands c
 JOIN public.managed_support_status_permits p ON p.command_id=c.id
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.managed_support_status_account_floors af ON af.owner=d.owner
 JOIN public.managed_support_status_device_floors df ON df.device=c.device
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.status.request'
  AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_status_grant_incarnations incarnation
  ON incarnation.actor=acl.actor AND incarnation.action=acl.action AND incarnation.target_kind=acl.target_kind
  AND incarnation.target_id=acl.target_id AND incarnation.incarnation=c.request_grant_incarnation
 WHERE c.device=device_id AND c.state='requested' AND c.requested_at_ms<=at_ms AND c.expires_at_ms>at_ms
  AND p.issued_at_ms<=at_ms AND p.expires_at_ms>at_ms AND acl.expires>at_ms/1000
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=external_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=key_id
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=binding
 ORDER BY c.expires_at_ms,c.id LIMIT 1;
 RETURN COALESCE(exact_id,'');
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_device_candidate(text,text,text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_device_lock(
 device_id text,key_id text,grant_id text,session_id text,exact_id text,external_epoch bigint,at_ms bigint,history boolean)
 RETURNS TABLE(command bytea,request_hash text,permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,
 state text,result_hash text,result bytea,accepted_at_ms bigint,authority_until_ms bigint)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE requester text; device_until bigint; auth record; c public.managed_support_status_commands%ROWTYPE;
 p public.managed_support_status_permits%ROWTYPE; r public.managed_support_status_results%ROWTYPE;
 body jsonb; current_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 device_until:=public.managed_support_status_device_session(device_id,key_id,grant_id,session_id,external_epoch,at_ms);
 IF exact_id IS NULL OR exact_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR history IS NULL THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 SELECT q.requested_by INTO requester FROM public.managed_support_status_commands q WHERE q.id=exact_id AND q.device=device_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO auth FROM public.managed_support_status_admission_authority(requester,device_id,external_epoch,at_ms);
 IF NOT FOUND THEN RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('support-status/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_status_commands q WHERE q.id=exact_id AND q.device=device_id FOR UPDATE;
 IF NOT FOUND OR c.requested_by IS DISTINCT FROM requester OR c.request_grant_incarnation IS DISTINCT FROM auth.grant_incarnation
    OR c.state NOT IN ('requested','completed') OR c.state='completed' AND NOT history THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 body:=convert_from(c.command,'UTF8')::jsonb;
 IF body->>'securityEpoch' IS DISTINCT FROM auth.security_epoch::text
    OR body->>'revocationFloor' IS DISTINCT FROM auth.revocation_floor::text
    OR body->>'keyThumbprint' IS DISTINCT FROM auth.key_thumbprint
    OR body->>'authorizationBinding' IS DISTINCT FROM auth.binding_hash THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 SELECT q.* INTO p FROM public.managed_support_status_permits q WHERE q.command_id=exact_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501'; END IF;
 current_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 authority_until_ms:=LEAST(device_until,auth.authority_until_ms);
 IF authority_until_ms<=current_ms OR p.issued_at_ms>current_ms
    OR c.state='requested' AND LEAST(c.expires_at_ms,p.expires_at_ms)<=current_ms THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 result_hash:=''; result:=NULL; accepted_at_ms:=0;
 IF c.state='completed' THEN
  SELECT q.* INTO r FROM public.managed_support_status_results q WHERE q.command_id=exact_id;
  IF NOT FOUND OR r.permit_hash IS DISTINCT FROM p.permit_hash THEN
   RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
  END IF;
  result_hash:=r.result_hash; result:=r.result; accepted_at_ms:=r.accepted_at_ms;
 END IF;
 command:=c.command; request_hash:=c.request_hash; permit:=p.permit; permit_hash:=p.permit_hash;
 issued_at_ms:=p.issued_at_ms; permit_until_ms:=p.expires_at_ms; state:=c.state;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_device_lock(text,text,text,text,text,bigint,bigint,boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_device_deliver(
 device_id text,key_id text,grant_id text,session_id text,exact_id text,external_epoch bigint,at_ms bigint,exact_permit_hash text)
 RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE bound record; until_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 SELECT * INTO bound FROM public.managed_support_status_device_lock(device_id,key_id,grant_id,session_id,exact_id,external_epoch,at_ms,false);
 IF NOT FOUND OR bound.permit_hash IS DISTINCT FROM exact_permit_hash THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(device_id,'support.status.deliver',device_id,exact_id,at_ms/1000,exact_id,'','allowed');
 until_ms:=LEAST(bound.authority_until_ms,bound.permit_until_ms);
 IF until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 RETURN until_ms;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_device_deliver(text,text,text,text,text,bigint,bigint,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_device_record(
 device_id text,key_id text,grant_id text,session_id text,exact_id text,external_epoch bigint,at_ms bigint,
 exact_request_hash text,exact_permit_hash text,exact_result_hash text,raw_result bytea)
 RETURNS TABLE(command_id text,request_hash text,result_hash text,accepted_at_ms bigint,authority_until_ms bigint)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior record; live record; body jsonb; first_write boolean; decision text; current_ms bigint;
 started timestamptz:=clock_timestamp();
BEGIN
 IF exact_request_hash IS NULL OR exact_request_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR exact_permit_hash IS NULL OR exact_permit_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR exact_result_hash IS NULL OR exact_result_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR raw_result IS NULL OR octet_length(raw_result) NOT BETWEEN 1 AND 1024 THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO prior FROM public.managed_support_status_device_lock(device_id,key_id,grant_id,session_id,exact_id,external_epoch,at_ms,true);
 IF NOT FOUND OR prior.request_hash IS DISTINCT FROM exact_request_hash OR prior.permit_hash IS DISTINCT FROM exact_permit_hash THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 first_write:=prior.state='requested';
 IF first_write THEN
  body:=convert_from(raw_result,'UTF8')::jsonb;
  current_ms:=at_ms+GREATEST(0,floor(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
  IF body->>'commandId' IS DISTINCT FROM exact_id OR body->>'requestHash' IS DISTINCT FROM exact_request_hash
     OR body->>'permitHash' IS DISTINCT FROM exact_permit_hash OR body->>'action' IS DISTINCT FROM 'runtime.status.v1'
     OR current_ms<prior.issued_at_ms OR current_ms>=LEAST(prior.authority_until_ms,prior.permit_until_ms) THEN
   RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.managed_support_status_results(command_id,result_hash,permit_hash,result,accepted_at_ms)
   VALUES(exact_id,exact_result_hash,exact_permit_hash,raw_result,current_ms);
  UPDATE public.managed_support_status_commands c SET state='completed' WHERE c.id=exact_id AND c.state='requested';
  IF NOT FOUND THEN RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501'; END IF;
  decision:='support.status.result.accept';
 ELSE
  IF prior.result_hash IS DISTINCT FROM exact_result_hash OR prior.result IS DISTINCT FROM raw_result THEN
   RAISE EXCEPTION 'support status device conflict' USING ERRCODE='23505';
  END IF;
  decision:='support.status.result.retry';
 END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(device_id,decision,device_id,exact_id,at_ms/1000,exact_id,exact_result_hash,'allowed');
 current_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 SELECT * INTO live FROM public.managed_support_status_device_lock(device_id,key_id,grant_id,session_id,exact_id,external_epoch,current_ms,true);
 IF NOT FOUND OR live.state<>'completed' OR live.result_hash IS DISTINCT FROM exact_result_hash
    OR live.result IS DISTINCT FROM raw_result OR live.authority_until_ms<=current_ms
    OR first_write AND live.permit_until_ms<=current_ms THEN
  RAISE EXCEPTION 'support status device denied' USING ERRCODE='42501';
 END IF;
 command_id:=exact_id; request_hash:=exact_request_hash; result_hash:=exact_result_hash;
 accepted_at_ms:=live.accepted_at_ms; authority_until_ms:=live.authority_until_ms;
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_device_record(text,text,text,text,text,bigint,bigint,text,text,text,bytea) FROM PUBLIC;
