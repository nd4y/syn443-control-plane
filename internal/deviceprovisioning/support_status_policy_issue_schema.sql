-- Optional owner migration, after immutable CONFIG approvals and the private
-- managed_support_status_admission_authority projection. No table grants.
CREATE INDEX IF NOT EXISTS managed_support_status_policy_queue
 ON public.managed_support_status_commands(requested_at_ms,id) WHERE state='requested';
CREATE OR REPLACE FUNCTION public.managed_support_status_policy_scope(p_id text,external_epoch bigint,at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,requested_by text,approval bytea,approval_until_ms bigint,authority_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE locator record; c record; a record; approved record; doc jsonb;
 started timestamptz:=clock_timestamp(); current_ms bigint;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_id IS NULL OR external_epoch IS NULL OR at_ms IS NULL
  OR p_id !~ '^[A-Za-z0-9_-]{43}$'
  OR external_epoch NOT BETWEEN 1 AND 9007199254740991 OR at_ms NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 SELECT c0.command,c0.device,c0.requested_by,c0.request_hash INTO locator
  FROM public.managed_support_status_commands c0 WHERE c0.id=p_id;
 IF NOT FOUND THEN RETURN; END IF;
 -- Authority always precedes the command lock. On a second call in the same
 -- transaction these are exactly the already held original authority rows.
 SELECT * INTO a FROM public.managed_support_status_admission_authority(locator.requested_by,locator.device,external_epoch,at_ms);
 IF NOT FOUND THEN RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501'; END IF;
 SELECT c1.id,c1.device,c1.requested_by,c1.request_hash,c1.command,c1.request_grant_incarnation,
  c1.state,c1.requested_at_ms,c1.expires_at_ms INTO c
  FROM public.managed_support_status_commands c1 WHERE c1.id=p_id FOR UPDATE SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 current_ms:=at_ms+greatest(0,(extract(epoch FROM clock_timestamp()-started)*1000)::bigint);
 IF current_ms NOT BETWEEN 1 AND 9007199254740991 OR c.state<>'requested' OR c.expires_at_ms<=current_ms
  OR c.command IS DISTINCT FROM locator.command OR c.device<>locator.device OR c.requested_by<>locator.requested_by
  OR c.request_hash<>locator.request_hash OR c.request_grant_incarnation IS DISTINCT FROM a.grant_incarnation
  OR a.authority_until_ms<=current_ms OR a.authority_until_ms>9007199254740991 THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 doc:=convert_from(c.command,'UTF8')::jsonb;
 IF doc->>'action' IS DISTINCT FROM 'runtime.status.v1' OR doc->>'commandId' IS DISTINCT FROM c.id
  OR doc->>'targetDevice' IS DISTINCT FROM c.device OR doc->>'keyThumbprint' IS DISTINCT FROM a.key_thumbprint
  OR doc->>'authorizationBinding' IS DISTINCT FROM a.binding_hash
  OR doc->'securityEpoch' IS DISTINCT FROM to_jsonb(a.security_epoch)
  OR doc->'revocationFloor' IS DISTINCT FROM to_jsonb(a.revocation_floor)
  OR doc->'requestedAtMs' IS DISTINCT FROM to_jsonb(c.requested_at_ms)
  OR doc->'expiresAtMs' IS DISTINCT FROM to_jsonb(c.expires_at_ms) THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 SELECT a0.approval,a0.expires_at_ms INTO approved
  FROM public.managed_support_status_approvals a0 WHERE a0.command_id=c.id FOR SHARE;
 IF NOT FOUND OR octet_length(approved.approval) NOT BETWEEN 1 AND 2048
  OR approved.expires_at_ms<=current_ms OR approved.expires_at_ms>c.expires_at_ms THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 RETURN QUERY SELECT c.command,c.request_hash,c.requested_by,approved.approval,approved.expires_at_ms,a.authority_until_ms;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_policy_scope(text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_policy_candidate(external_epoch bigint,at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,requested_by text,approval bytea,approval_until_ms bigint,authority_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c record; scoped record;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR external_epoch IS NULL OR at_ms IS NULL
  OR external_epoch NOT BETWEEN 1 AND 9007199254740991
  OR at_ms NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_status_epoch e WHERE e.singleton AND e.security_epoch=external_epoch) THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 FOR c IN SELECT c0.id FROM public.managed_support_status_commands c0
  JOIN public.managed_support_status_approvals a ON a.command_id=c0.id
  WHERE c0.state='requested' AND c0.expires_at_ms>at_ms AND a.expires_at_ms>at_ms
   AND c0.request_grant_incarnation IS NOT NULL
   AND NOT EXISTS(SELECT 1 FROM public.managed_support_status_permits p WHERE p.command_id=c0.id)
  ORDER BY c0.requested_at_ms,c0.id LIMIT 16
 LOOP
  BEGIN
   SELECT * INTO scoped FROM public.managed_support_status_policy_scope(c.id,external_epoch,at_ms);
   IF FOUND AND NOT EXISTS(SELECT 1 FROM public.managed_support_status_permits p WHERE p.command_id=c.id) THEN
    RETURN QUERY SELECT scoped.command,scoped.request_hash,scoped.requested_by,scoped.approval,scoped.approval_until_ms,scoped.authority_until_ms;
    RETURN;
   END IF;
  EXCEPTION WHEN insufficient_privilege THEN
   -- A revoked/changed original scope is not adopted or silently rebound.
   CONTINUE;
  END;
 END LOOP;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_policy_candidate(bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_policy_finish(p_id text,external_epoch bigint,at_ms bigint,
 expected_request_hash text,expected_approval_hash text,permit_bytes bytea,issued_ms bigint,expires_ms bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE scoped record; prior record; digest_hash text; current_ms bigint; created boolean:=false;
 started timestamptz:=clock_timestamp(); doc jsonb;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_id IS NULL OR external_epoch IS NULL OR at_ms IS NULL
  OR expected_request_hash IS NULL OR expected_approval_hash IS NULL OR permit_bytes IS NULL OR issued_ms IS NULL OR expires_ms IS NULL
  OR p_id !~ '^[A-Za-z0-9_-]{43}$'
  OR external_epoch NOT BETWEEN 1 AND 9007199254740991 OR at_ms NOT BETWEEN 1 AND 9007199254740991
  OR expected_request_hash !~ '^[A-Za-z0-9_-]{43}$' OR expected_approval_hash !~ '^[A-Za-z0-9_-]{43}$'
  OR octet_length(permit_bytes) NOT BETWEEN 1 AND 2048
  OR issued_ms NOT BETWEEN 1 AND 9007199254740991 OR expires_ms NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO scoped FROM public.managed_support_status_policy_scope(p_id,external_epoch,at_ms);
 IF NOT FOUND THEN RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501'; END IF;
 current_ms:=at_ms+greatest(0,(extract(epoch FROM clock_timestamp()-started)*1000)::bigint);
 doc:=convert_from(scoped.command,'UTF8')::jsonb;
 IF scoped.request_hash<>expected_request_hash
  OR rtrim(translate(encode(sha256(scoped.approval),'base64'),'+/','-_'),'=')<>expected_approval_hash
  OR issued_ms<(doc->>'requestedAtMs')::bigint OR issued_ms>current_ms OR expires_ms<=current_ms
  OR expires_ms>least((doc->>'expiresAtMs')::bigint,scoped.approval_until_ms,scoped.authority_until_ms)
  OR issued_ms>=expires_ms OR current_ms>9007199254740991 THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 digest_hash:=rtrim(translate(encode(sha256(permit_bytes),'base64'),'+/','-_'),'=');
 SELECT p.* INTO prior FROM public.managed_support_status_permits p WHERE p.command_id=p_id;
 IF FOUND THEN
  IF prior.approval IS DISTINCT FROM scoped.approval OR prior.approval_hash<>expected_approval_hash
   OR prior.permit IS DISTINCT FROM permit_bytes OR prior.permit_hash<>digest_hash
   OR prior.issued_at_ms<>issued_ms OR prior.expires_at_ms<>expires_ms THEN
   RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
  END IF;
 ELSE
  INSERT INTO public.managed_support_status_permits(command_id,approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms)
   VALUES(p_id,scoped.approval,expected_approval_hash,permit_bytes,digest_hash,issued_ms,expires_ms);
  INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
   VALUES('','support.status.permit.issue',doc->>'targetDevice',p_id,at_ms/1000,p_id,digest_hash,'allowed');
  created:=true;
 END IF;
 current_ms:=at_ms+greatest(0,(extract(epoch FROM clock_timestamp()-started)*1000)::bigint);
 IF expires_ms<=current_ms OR scoped.authority_until_ms<=current_ms OR current_ms>9007199254740991 THEN
  RAISE EXCEPTION 'support status policy denied' USING ERRCODE='42501';
 END IF;
 RETURN created;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_policy_finish(text,bigint,bigint,text,text,bytea,bigint,bigint) FROM PUBLIC;
