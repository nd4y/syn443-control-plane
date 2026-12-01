-- Apply only after immutable CONFIG reconnect approvals. The existing
-- command and permit tables keep the same owner; runtime gets no table grants.
CREATE INDEX IF NOT EXISTS managed_support_reconnect_policy_queue
 ON public.managed_support_reconnect_commands(requested_at_ms,id) WHERE state='requested';

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_policy_scope(exact_id text,external_epoch bigint,at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,requested_by text,grant_incarnation bigint,approval bytea,
 approval_until_ms bigint,authority_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE loc record; auth record; c public.managed_support_reconnect_commands%ROWTYPE;
 a public.managed_support_reconnect_admissions%ROWTYPE; approved public.managed_support_reconnect_approvals%ROWTYPE;
 body jsonb; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF SESSION_USER<>'syn443_identity_publisher' OR exact_id IS NULL OR exact_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 SELECT q.requested_by,q.device INTO loc FROM public.managed_support_reconnect_commands q WHERE q.id=exact_id;
 IF NOT FOUND THEN RETURN; END IF;
 -- Match CONFIG and owner order. A busy command is retried by a later pass.
 SELECT * INTO auth FROM public.managed_support_reconnect_admission_authority(loc.requested_by,loc.device,external_epoch,at_ms);
 IF NOT FOUND OR NOT pg_try_advisory_xact_lock(hashtextextended('support-reconnect/'||exact_id,0)) THEN RETURN; END IF;
 SELECT q.* INTO c FROM public.managed_support_reconnect_commands q WHERE q.id=exact_id FOR UPDATE SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 IF c.requested_by IS DISTINCT FROM loc.requested_by OR c.device IS DISTINCT FROM loc.device
  OR c.state<>'requested' OR c.requested_at_ms>at_ms OR c.request_grant_incarnation IS DISTINCT FROM auth.grant_incarnation THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 body:=convert_from(c.command,'UTF8')::jsonb;
 IF body->>'action' IS DISTINCT FROM 'runtime.reconnect.suggest.v1' OR body->>'commandId' IS DISTINCT FROM c.id
  OR body->>'targetDevice' IS DISTINCT FROM c.device OR body->>'keyThumbprint' IS DISTINCT FROM auth.key_thumbprint
  OR body->>'authorizationBinding' IS DISTINCT FROM auth.binding_hash
  OR body->'securityEpoch' IS DISTINCT FROM to_jsonb(auth.security_epoch)
  OR body->'revocationFloor' IS DISTINCT FROM to_jsonb(auth.revocation_floor)
  OR body->'requestedAtMs' IS DISTINCT FROM to_jsonb(c.requested_at_ms)
  OR body->'expiresAtMs' IS DISTINCT FROM to_jsonb(c.expires_at_ms) THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 SELECT q.* INTO a FROM public.managed_support_reconnect_admissions q WHERE q.command_id=exact_id;
 IF NOT FOUND OR a.input_hash IS DISTINCT FROM c.input_hash THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 SELECT q.* INTO approved FROM public.managed_support_reconnect_approvals q WHERE q.command_id=exact_id FOR SHARE;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF NOT FOUND OR now_ms NOT BETWEEN 1 AND 9007199254740991
  OR approved.expires_at_ms<=now_ms OR approved.expires_at_ms>LEAST(a.admission_until_ms,c.expires_at_ms,auth.authority_until_ms) THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 RETURN QUERY SELECT c.command,c.request_hash,c.requested_by,c.request_grant_incarnation,approved.approval,
  approved.expires_at_ms,LEAST(c.expires_at_ms,a.admission_until_ms,auth.authority_until_ms);
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_policy_scope(text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_policy_candidate(external_epoch bigint,at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,requested_by text,grant_incarnation bigint,approval bytea,
 approval_until_ms bigint,authority_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE row_id text; scoped record;
BEGIN
 IF SESSION_USER<>'syn443_identity_publisher' OR external_epoch IS NULL OR external_epoch NOT BETWEEN 1 AND 9007199254740991
  OR at_ms IS NULL OR at_ms NOT BETWEEN 1 AND 9007199254740991
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=SESSION_USER
       AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
       AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=CURRENT_USER)
  OR NOT EXISTS(SELECT 1 FROM public.managed_support_status_epoch e WHERE e.singleton AND e.security_epoch=external_epoch) THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 FOR row_id IN SELECT c.id FROM public.managed_support_reconnect_commands c
  JOIN public.managed_support_reconnect_approvals a ON a.command_id=c.id
  WHERE c.state='requested' AND c.requested_at_ms<=at_ms AND c.expires_at_ms>at_ms AND a.expires_at_ms>at_ms
   AND NOT EXISTS(SELECT 1 FROM public.managed_support_reconnect_permits p WHERE p.command_id=c.id)
  ORDER BY c.requested_at_ms,c.id LIMIT 16
 LOOP
  BEGIN
   SELECT * INTO scoped FROM public.managed_support_reconnect_policy_scope(row_id,external_epoch,at_ms);
   IF FOUND AND NOT EXISTS(SELECT 1 FROM public.managed_support_reconnect_permits p WHERE p.command_id=row_id) THEN
    RETURN QUERY SELECT scoped.command,scoped.request_hash,scoped.requested_by,scoped.grant_incarnation,
     scoped.approval,scoped.approval_until_ms,scoped.authority_until_ms;
    RETURN;
   END IF;
  EXCEPTION WHEN insufficient_privilege THEN
   CONTINUE;
  END;
 END LOOP;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_policy_candidate(bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_policy_finish(exact_id text,external_epoch bigint,at_ms bigint,
 expected_request_hash text,expected_approval_hash text,permit_bytes bytea,issued_ms bigint,expires_ms bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scoped record; prior public.managed_support_reconnect_permits%ROWTYPE; digest_hash text;
 now_ms bigint; body jsonb; created boolean:=false; started timestamptz:=clock_timestamp();
BEGIN
 IF SESSION_USER<>'syn443_identity_publisher' OR expected_request_hash IS NULL OR expected_approval_hash IS NULL
  OR permit_bytes IS NULL OR octet_length(permit_bytes) NOT BETWEEN 1 AND 2048
  OR issued_ms IS NULL OR issued_ms NOT BETWEEN 1 AND 9007199254740991
  OR expires_ms IS NULL OR expires_ms NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO scoped FROM public.managed_support_reconnect_policy_scope(exact_id,external_epoch,at_ms);
 IF NOT FOUND THEN RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501'; END IF;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 body:=convert_from(scoped.command,'UTF8')::jsonb;
 IF scoped.request_hash IS DISTINCT FROM expected_request_hash
  OR translate(encode(sha256(scoped.approval),'base64'),'+/=','-_') IS DISTINCT FROM expected_approval_hash
  OR now_ms NOT BETWEEN 1 AND 9007199254740991 OR issued_ms<(body->>'requestedAtMs')::bigint
  OR issued_ms>now_ms OR expires_ms<=now_ms OR expires_ms>LEAST(scoped.approval_until_ms,scoped.authority_until_ms) THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 digest_hash:=translate(encode(sha256(permit_bytes),'base64'),'+/=','-_');
 SELECT p.* INTO prior FROM public.managed_support_reconnect_permits p WHERE p.command_id=exact_id;
 IF FOUND THEN
  IF prior.approval IS DISTINCT FROM scoped.approval OR prior.approval_hash IS DISTINCT FROM expected_approval_hash
   OR prior.permit IS DISTINCT FROM permit_bytes OR prior.permit_hash IS DISTINCT FROM digest_hash
   OR prior.issued_at_ms IS DISTINCT FROM issued_ms OR prior.expires_at_ms IS DISTINCT FROM expires_ms THEN
   RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
  END IF;
 ELSE
  INSERT INTO public.managed_support_reconnect_permits(command_id,approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms)
   VALUES(exact_id,scoped.approval,expected_approval_hash,permit_bytes,digest_hash,issued_ms,expires_ms);
  INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
   VALUES('','support.reconnect.permit.issue',body->>'targetDevice',exact_id,at_ms/1000,exact_id,digest_hash,'allowed');
  created:=true;
 END IF;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF expires_ms<=now_ms OR scoped.authority_until_ms<=now_ms OR now_ms>9007199254740991 THEN
  RAISE EXCEPTION 'support reconnect policy denied' USING ERRCODE='42501';
 END IF;
 RETURN created;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_policy_finish(text,bigint,bigint,text,text,bytea,bigint,bigint) FROM PUBLIC;
