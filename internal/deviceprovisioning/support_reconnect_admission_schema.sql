-- Separates restricted reconnect ingress from owner operations. The original
-- AEAD proof is used only by a later independently verifying CONFIG step.
CREATE TABLE IF NOT EXISTS public.managed_support_reconnect_admissions(
 command_id text PRIMARY KEY REFERENCES public.managed_support_reconnect_commands(id) ON DELETE CASCADE,
 input_hash text NOT NULL CHECK(input_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 admitted_at_ms bigint NOT NULL CHECK(admitted_at_ms BETWEEN 1 AND 9007199254740991),
 admission_until_ms bigint NOT NULL CHECK(admission_until_ms BETWEEN 1 AND 9007199254740991),
 receipt_hash text NOT NULL CHECK(receipt_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 recorded_xid bigint NOT NULL DEFAULT txid_current(),
 CHECK(admission_until_ms>admitted_at_ms AND admission_until_ms-admitted_at_ms<=180000)
);
REVOKE ALL ON public.managed_support_reconnect_admissions FROM PUBLIC;
CREATE INDEX IF NOT EXISTS managed_support_reconnect_admission_deadline
 ON public.managed_support_reconnect_admissions(admission_until_ms,command_id);
CREATE INDEX IF NOT EXISTS managed_support_reconnect_pending_device
 ON public.managed_support_reconnect_commands(device,expires_at_ms,id) WHERE state='requested';
CREATE TABLE IF NOT EXISTS public.managed_support_reconnect_admission_proofs(
 command_id text PRIMARY KEY REFERENCES public.managed_support_reconnect_admissions(command_id) ON DELETE CASCADE,
 receipt bytea NOT NULL CHECK(octet_length(receipt) BETWEEN 29 AND 65564)
);
REVOKE ALL ON public.managed_support_reconnect_admission_proofs FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_admission_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_reconnect_commands c WHERE c.id=OLD.command_id) THEN
  RETURN OLD;
 END IF;
 RAISE EXCEPTION 'immutable support reconnect admission';
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_admission_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_reconnect_admission_guard ON public.managed_support_reconnect_admissions;
CREATE TRIGGER managed_support_reconnect_admission_guard BEFORE UPDATE OR DELETE ON public.managed_support_reconnect_admissions
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_admission_immutable();
DROP TRIGGER IF EXISTS managed_support_reconnect_admission_proof_guard ON public.managed_support_reconnect_admission_proofs;
CREATE TRIGGER managed_support_reconnect_admission_proof_guard BEFORE UPDATE ON public.managed_support_reconnect_admission_proofs
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_admission_immutable();

-- Account, device, exact original reconnect ACL, then epoch locks. The
-- surrounding definer must already be the database owner. Never grant this
-- helper itself to a runtime role.
CREATE OR REPLACE FUNCTION public.managed_support_reconnect_admission_authority(
 actor_id text, device_id text, external_epoch bigint, at_ms bigint)
RETURNS TABLE(key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,
 grant_incarnation bigint,authority_until_ms bigint)
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE account_id text; actual_account text; enabled boolean; active boolean; approved boolean;
 account_until bigint; acl_until bigint; grant_hash text; account_floor bigint; device_floor bigint;
 started timestamptz:=clock_timestamp();
BEGIN
 IF SESSION_USER NOT IN ('syn443_control_api','syn443_identity_publisher')
    OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=SESSION_USER
       AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
       AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
    OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=CURRENT_USER)
    OR actor_id IS NULL OR actor_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR device_id IS NULL OR device_id !~ '^[A-Za-z0-9_-]{8,64}$'
    OR external_epoch IS NULL OR external_epoch NOT BETWEEN 1 AND 9007199254740991
    OR at_ms IS NULL OR at_ms NOT BETWEEN 1 AND 9007199253840991 THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 SELECT d.owner INTO account_id FROM public.identity_devices d WHERE d.id=device_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501'; END IF;
 SELECT a.enabled,a.valid_until,a.grant_hash INTO enabled,account_until,grant_hash
  FROM public.identity_accounts a WHERE a.owner=account_id FOR SHARE;
 IF NOT FOUND OR NOT enabled OR grant_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 SELECT d.owner,d.jkt,d.active,d.approved INTO actual_account,key_thumbprint,active,approved
  FROM public.identity_devices d WHERE d.id=device_id FOR SHARE;
 IF NOT FOUND OR actual_account<>account_id OR NOT active OR NOT approved
    OR key_thumbprint !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 SELECT acl.expires INTO acl_until FROM public.catalog_acl acl
  WHERE acl.actor=actor_id AND acl.action='support.reconnect.suggest' AND acl.target_kind='device' AND acl.target_id=device_id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501'; END IF;
 SELECT e.security_epoch INTO security_epoch FROM public.managed_support_status_epoch e WHERE e.singleton FOR SHARE;
 IF NOT FOUND OR security_epoch<>external_epoch THEN RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501'; END IF;
 SELECT a.floor,d.floor,g.incarnation INTO account_floor,device_floor,grant_incarnation
  FROM public.managed_support_status_account_floors a,public.managed_support_status_device_floors d,
       public.managed_support_reconnect_incarnations g
  WHERE a.owner=account_id AND d.device=device_id AND g.actor=actor_id AND g.action='support.reconnect.suggest'
    AND g.target_kind='device' AND g.target_id=device_id;
 IF NOT FOUND OR account_floor<1 OR device_floor<1 OR grant_incarnation<1
    OR account_until NOT BETWEEN 1 AND 9007199254740 OR acl_until NOT BETWEEN 1 AND 9007199254740 THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 authority_until_ms:=LEAST(account_until,acl_until)*1000;
 IF authority_until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 binding_hash:=translate(encode(sha256(convert_to(key_thumbprint,'UTF8')||decode('00','hex')||convert_to(grant_hash,'UTF8')),'base64'),'+/=','-_');
 revocation_floor:=GREATEST(account_floor,device_floor);
 RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_admission_authority(text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_admit(
 actor_id text, request_id text, device_id text, exact_input_hash text, ttl_seconds integer, accepted_ms bigint,
 caller_until_ms bigint, encrypted_receipt bytea, raw_input bytea, external_epoch bigint, at_ms bigint)
RETURNS TABLE(schema_version integer,target_device text,command_id text,state text,requested_at_ms bigint,expires_at_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; c public.managed_support_reconnect_commands%ROWTYPE; r public.managed_support_reconnect_admissions%ROWTYPE;
 exact_id text; body jsonb; command_text text; command_hash text; effective_until bigint; now_ms bigint;
 started timestamptz:=clock_timestamp();
BEGIN
 IF SESSION_USER<>'syn443_control_api' OR request_id IS NULL OR request_id !~ '^[A-Za-z0-9_-]{24,128}$'
    OR exact_input_hash IS NULL OR exact_input_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 60 AND 900
    OR accepted_ms IS NULL OR accepted_ms NOT BETWEEN 1 AND 9007199254560991 OR accepted_ms%1000<>0
    OR caller_until_ms IS NULL OR caller_until_ms NOT BETWEEN 1 AND 9007199254740991
    OR at_ms IS NULL OR accepted_ms>at_ms OR accepted_ms+180000<=at_ms OR caller_until_ms<=at_ms
    OR caller_until_ms>accepted_ms+180000
    OR encrypted_receipt IS NULL OR octet_length(encrypted_receipt) NOT BETWEEN 29 AND 65564
    OR raw_input IS NULL OR octet_length(raw_input) NOT BETWEEN 1 AND 1024
    OR translate(encode(sha256(raw_input),'base64'),'+/=','-_')<>exact_input_hash THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO a FROM public.managed_support_reconnect_admission_authority(actor_id,device_id,external_epoch,at_ms);
 body:=convert_from(raw_input,'UTF8')::jsonb;
 IF body IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'action','runtime.reconnect.suggest.v1','targetDevice',device_id,'ttlSeconds',ttl_seconds)
    OR body->>'ttlSeconds' IS DISTINCT FROM ttl_seconds::text OR body->>'schemaVersion' IS DISTINCT FROM '1' THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('support-reconnect/device/'||device_id,0));
 exact_id:=translate(encode(sha256(convert_to('support.reconnect.suggest','UTF8')||decode('00','hex')||convert_to(actor_id,'UTF8')||decode('00','hex')||convert_to(request_id,'UTF8')),'base64'),'+/=','-_');
 PERFORM pg_advisory_xact_lock(hashtextextended('support-reconnect/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_reconnect_commands q WHERE q.id=exact_id FOR UPDATE;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF LEAST(a.authority_until_ms,caller_until_ms,accepted_ms+180000)<=now_ms THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 IF FOUND THEN
  SELECT q.* INTO r FROM public.managed_support_reconnect_admissions q WHERE q.command_id=exact_id;
  IF NOT FOUND OR c.device<>device_id OR c.requested_by<>actor_id OR c.request_id<>request_id
     OR r.input_hash<>c.input_hash OR c.request_grant_incarnation<>a.grant_incarnation OR c.expires_at_ms<=now_ms
     OR (convert_from(c.command,'UTF8')::jsonb->>'action') IS DISTINCT FROM 'runtime.reconnect.suggest.v1'
     OR (convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint') IS DISTINCT FROM a.key_thumbprint
     OR (convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding') IS DISTINCT FROM a.binding_hash
     OR (convert_from(c.command,'UTF8')::jsonb->>'securityEpoch') IS DISTINCT FROM a.security_epoch::text
     OR (convert_from(c.command,'UTF8')::jsonb->>'revocationFloor') IS DISTINCT FROM a.revocation_floor::text THEN
   RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
  END IF;
  IF c.input_hash<>exact_input_hash OR c.input<>raw_input OR c.expires_at_ms-c.requested_at_ms<>ttl_seconds::bigint*1000 THEN
   RAISE EXCEPTION 'support reconnect admission conflict' USING ERRCODE='23505';
  END IF;
 ELSE
  IF current_setting('transaction_isolation')<>'read committed' THEN
   RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
  END IF;
  effective_until:=LEAST(a.authority_until_ms,caller_until_ms,accepted_ms+180000);
  IF effective_until-now_ms<60000 OR now_ms>9007199253840991 THEN
   RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
  END IF;
  -- Same fixed per-device slot and lock namespace as the owner store.
  IF EXISTS(SELECT 1 FROM public.managed_support_reconnect_commands pending
    JOIN public.catalog_acl acl ON acl.actor=pending.requested_by AND acl.action='support.reconnect.suggest'
     AND acl.target_kind='device' AND acl.target_id=pending.device
    JOIN public.managed_support_reconnect_incarnations i ON i.actor=acl.actor AND i.action=acl.action
     AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id AND i.incarnation=pending.request_grant_incarnation
    LEFT JOIN public.managed_support_reconnect_permits p ON p.command_id=pending.id
    WHERE pending.device=device_id AND pending.state='requested' AND pending.expires_at_ms>now_ms
     AND acl.expires>now_ms/1000 AND (p.command_id IS NULL OR p.expires_at_ms>now_ms)
     AND convert_from(pending.command,'UTF8')::jsonb->>'action'='runtime.reconnect.suggest.v1'
     AND convert_from(pending.command,'UTF8')::jsonb->>'keyThumbprint'=a.key_thumbprint
     AND convert_from(pending.command,'UTF8')::jsonb->>'authorizationBinding'=a.binding_hash
     AND convert_from(pending.command,'UTF8')::jsonb->>'securityEpoch'=a.security_epoch::text
     AND convert_from(pending.command,'UTF8')::jsonb->>'revocationFloor'=a.revocation_floor::text) THEN
   RAISE EXCEPTION 'support reconnect pending slot full' USING ERRCODE='23505';
  END IF;
  command_text:=format('{"action":"runtime.reconnect.suggest.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',
    a.binding_hash,exact_id,now_ms+ttl_seconds::bigint*1000,a.key_thumbprint,now_ms,a.revocation_floor,a.security_epoch,device_id);
  command_hash:=translate(encode(sha256(convert_to(command_text,'UTF8')),'base64'),'+/=','-_');
  INSERT INTO public.managed_support_reconnect_commands(id,device,requested_by,request_id,input,input_hash,request_hash,command,
   request_grant_incarnation,requested_at_ms,expires_at_ms,state)
   VALUES(exact_id,device_id,actor_id,request_id,raw_input,exact_input_hash,command_hash,convert_to(command_text,'UTF8'),
    a.grant_incarnation,now_ms,now_ms+ttl_seconds::bigint*1000,'requested') RETURNING * INTO c;
  INSERT INTO public.managed_support_reconnect_admissions(command_id,input_hash,admitted_at_ms,admission_until_ms,receipt_hash)
   VALUES(exact_id,exact_input_hash,accepted_ms,effective_until,translate(encode(sha256(encrypted_receipt),'base64'),'+/=','-_'));
  INSERT INTO public.managed_support_reconnect_admission_proofs(command_id,receipt) VALUES(exact_id,encrypted_receipt);
 END IF;
 RETURN QUERY SELECT 1,c.device,c.id,c.state,c.requested_at_ms,c.expires_at_ms;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_admit(text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_admission_revalidate(
 actor_id text, request_id text, device_id text, exact_input_hash text, ttl_seconds integer, external_epoch bigint, at_ms bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; c public.managed_support_reconnect_commands%ROWTYPE; r public.managed_support_reconnect_admissions%ROWTYPE;
 exact_id text; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF SESSION_USER<>'syn443_control_api' OR request_id IS NULL OR request_id !~ '^[A-Za-z0-9_-]{24,128}$'
    OR exact_input_hash IS NULL OR exact_input_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR ttl_seconds IS NULL OR ttl_seconds NOT BETWEEN 60 AND 900 THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO a FROM public.managed_support_reconnect_admission_authority(actor_id,device_id,external_epoch,at_ms);
 exact_id:=translate(encode(sha256(convert_to('support.reconnect.suggest','UTF8')||decode('00','hex')||convert_to(actor_id,'UTF8')||decode('00','hex')||convert_to(request_id,'UTF8')),'base64'),'+/=','-_');
 PERFORM pg_advisory_xact_lock(hashtextextended('support-reconnect/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_reconnect_commands q WHERE q.id=exact_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO r FROM public.managed_support_reconnect_admissions q WHERE q.command_id=exact_id;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF NOT FOUND OR c.device<>device_id OR c.requested_by<>actor_id OR c.request_id<>request_id
    OR c.input_hash<>exact_input_hash OR r.input_hash<>exact_input_hash
    OR c.expires_at_ms-c.requested_at_ms<>ttl_seconds::bigint*1000 OR c.request_grant_incarnation<>a.grant_incarnation
    OR (convert_from(c.command,'UTF8')::jsonb->>'action') IS DISTINCT FROM 'runtime.reconnect.suggest.v1'
    OR (convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint') IS DISTINCT FROM a.key_thumbprint
    OR (convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding') IS DISTINCT FROM a.binding_hash
    OR (convert_from(c.command,'UTF8')::jsonb->>'securityEpoch') IS DISTINCT FROM a.security_epoch::text
    OR (convert_from(c.command,'UTF8')::jsonb->>'revocationFloor') IS DISTINCT FROM a.revocation_floor::text
    OR a.authority_until_ms<=now_ms OR c.expires_at_ms<=now_ms
    OR r.recorded_xid=txid_current() AND LEAST(a.authority_until_ms,r.admission_until_ms)-now_ms<60000 THEN
  RAISE EXCEPTION 'support reconnect admission denied' USING ERRCODE='42501';
 END IF;
 RETURN true;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_admission_revalidate(text,text,text,text,integer,bigint,bigint) FROM PUBLIC;

-- This unlocked selection supplies only candidate evidence. The CONFIG worker
-- must subsequently verify the original proof and recheck the same scope
-- under authority and command locks before recording an approval.
CREATE OR REPLACE FUNCTION public.managed_support_reconnect_config_candidates(external_epoch bigint,at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,requested_by text,request_id text,input_hash text,receipt_hash text,
 request_grant_incarnation bigint,admitted_at_ms bigint,admission_until_ms bigint,receipt bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT c.command,c.request_hash,c.requested_by,c.request_id,a.input_hash,a.receipt_hash,
  c.request_grant_incarnation,a.admitted_at_ms,a.admission_until_ms,p.receipt
 FROM public.managed_support_reconnect_admissions a
 JOIN public.managed_support_reconnect_admission_proofs p ON p.command_id=a.command_id
 JOIN public.managed_support_reconnect_commands c ON c.id=a.command_id AND c.input_hash=a.input_hash
 JOIN public.managed_support_status_epoch e ON e.singleton
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.identity_accounts account ON account.owner=d.owner
 JOIN public.managed_support_status_account_floors af ON af.owner=account.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.reconnect.suggest'
  AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_reconnect_incarnations i ON i.actor=acl.actor AND i.action=acl.action
  AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id AND i.incarnation=c.request_grant_incarnation
 WHERE SESSION_USER='syn443_identity_publisher'
  AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=SESSION_USER
   AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
   AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  AND EXISTS(SELECT 1 FROM pg_catalog.pg_database db WHERE db.datname=current_database() AND pg_get_userbyid(db.datdba)=CURRENT_USER)
  AND external_epoch=e.security_epoch AND at_ms BETWEEN 1 AND 9007199254740991
  AND c.state='requested' AND d.active AND d.approved AND account.enabled
  AND account.valid_until>at_ms/1000 AND acl.expires>at_ms/1000
  AND c.requested_at_ms<=at_ms AND c.expires_at_ms>at_ms AND a.admission_until_ms>at_ms
  AND a.receipt_hash=translate(encode(sha256(p.receipt),'base64'),'+/=','-_')
  AND convert_from(c.command,'UTF8')::jsonb->>'action'='runtime.reconnect.suggest.v1'
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=d.jkt
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=
   translate(encode(sha256(convert_to(d.jkt,'UTF8')||decode('00','hex')||convert_to(account.grant_hash,'UTF8')),'base64'),'+/=','-_')
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=external_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
 ORDER BY a.admission_until_ms,c.id LIMIT 4
$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_config_candidates(bigint,bigint) FROM PUBLIC;
