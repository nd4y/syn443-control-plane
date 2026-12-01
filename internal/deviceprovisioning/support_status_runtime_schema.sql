-- Private operator helpers. The existing control transaction owns audit and
-- commit. No function below accepts arbitrary SQL or grants direct table access.
-- Explicit top-level transaction identity survives the adapter's SAVEPOINT;
-- tuple xmin can instead identify a subtransaction and is not this fence.
CREATE TABLE IF NOT EXISTS public.managed_support_status_cancellations(
 command_id text PRIMARY KEY REFERENCES public.managed_support_status_commands(id) ON DELETE CASCADE,
 recorded_xid bigint NOT NULL DEFAULT txid_current()
);
REVOKE ALL ON public.managed_support_status_cancellations FROM PUBLIC;
CREATE OR REPLACE FUNCTION public.managed_support_status_cancellation_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_status_commands c WHERE c.id=OLD.command_id) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'immutable support status cancellation';
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_cancellation_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_cancellation_guard ON public.managed_support_status_cancellations;
CREATE TRIGGER managed_support_status_cancellation_guard BEFORE UPDATE OR DELETE ON public.managed_support_status_cancellations
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_status_cancellation_immutable();

CREATE OR REPLACE FUNCTION public.managed_support_status_operator_lock(
 actor_id text, action_id text, device_id text, command_id text, external_epoch bigint, at_ms bigint)
RETURNS public.managed_support_status_commands
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE original_actor text; account_id text; actual_owner text; caller_until bigint; a record;
 c public.managed_support_status_commands%ROWTYPE; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_control_api' OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles p WHERE p.rolname=session_user
    AND NOT(p.rolsuper OR p.rolinherit OR p.rolbypassrls OR p.rolcreatedb OR p.rolcreaterole)
    AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=p.oid))
    OR actor_id IS NULL OR actor_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR action_id IS NULL OR action_id NOT IN ('support.status.get','support.status.cancel','support.status.result.read')
    OR device_id IS NULL OR device_id !~ '^[A-Za-z0-9_-]{8,64}$'
    OR command_id IS NULL OR command_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR at_ms IS NULL OR at_ms NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501';
 END IF;
 -- Locator reads confer no authority. Recheck exact device and original actor
 -- after all authority locks and command serialization, before any effect.
 SELECT q.requested_by INTO original_actor FROM public.managed_support_status_commands q
  WHERE q.id=command_id AND q.device=device_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501'; END IF;
 SELECT d.owner INTO account_id FROM public.identity_devices d WHERE d.id=device_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM public.identity_accounts x WHERE x.owner=account_id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501'; END IF;
 SELECT d.owner INTO actual_owner FROM public.identity_devices d WHERE d.id=device_id FOR SHARE;
 IF NOT FOUND OR actual_owner IS DISTINCT FROM account_id THEN
  RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501';
 END IF;
 SELECT acl.expires INTO caller_until FROM public.catalog_acl acl
  WHERE acl.actor=actor_id AND acl.action=action_id AND acl.target_kind='device' AND acl.target_id=device_id FOR SHARE;
 IF NOT FOUND OR caller_until NOT BETWEEN 1 AND 9007199254740 THEN
  RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO a FROM public.managed_support_status_admission_authority(original_actor,device_id,external_epoch,at_ms);
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('support-status/'||command_id,0));
 SELECT q.* INTO c FROM public.managed_support_status_commands q WHERE q.id=command_id FOR UPDATE;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF NOT FOUND OR c.device IS DISTINCT FROM device_id OR c.requested_by IS DISTINCT FROM original_actor
    OR c.request_grant_incarnation IS DISTINCT FROM a.grant_incarnation
    OR (convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint') IS DISTINCT FROM a.key_thumbprint
    OR (convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding') IS DISTINCT FROM a.binding_hash
    OR (convert_from(c.command,'UTF8')::jsonb->>'securityEpoch')::bigint IS DISTINCT FROM a.security_epoch
    OR (convert_from(c.command,'UTF8')::jsonb->>'revocationFloor')::bigint IS DISTINCT FROM a.revocation_floor
    OR c.requested_at_ms>now_ms OR LEAST(caller_until*1000,a.authority_until_ms)<=now_ms
    OR NOT EXISTS(SELECT 1 FROM public.managed_support_status_admissions original
      WHERE original.command_id=c.id AND original.payload_hash=c.input_hash
       AND original.admitted_at_ms<=c.requested_at_ms AND original.admission_until_ms>c.requested_at_ms) THEN
  RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501';
 END IF;
 RETURN c;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_operator_lock(text,text,text,text,bigint,bigint) FROM PUBLIC;

-- Scalar receipt projection never selects result bytes or signed material.
CREATE OR REPLACE FUNCTION public.managed_support_status_get(
 actor_id text, device_id text, command_id text, external_epoch bigint, at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,state text,result_hash text,accepted_at_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c public.managed_support_status_commands%ROWTYPE;
BEGIN
 c:=public.managed_support_status_operator_lock(actor_id,'support.status.get',device_id,command_id,external_epoch,at_ms);
 RETURN QUERY SELECT c.command,c.request_hash,c.state,COALESCE(r.result_hash,''),COALESCE(r.accepted_at_ms,0::bigint)
  FROM (VALUES(1)) singleton(n) LEFT JOIN public.managed_support_status_results r ON r.command_id=c.id;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_get(text,text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_cancel(
 actor_id text, device_id text, command_id text, external_epoch bigint, at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,state text,result_hash text,accepted_at_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c public.managed_support_status_commands%ROWTYPE; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 c:=public.managed_support_status_operator_lock(actor_id,'support.status.cancel',device_id,command_id,external_epoch,at_ms);
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF c.state='requested' AND now_ms<c.expires_at_ms THEN
  UPDATE public.managed_support_status_commands q SET state='canceled' WHERE q.id=c.id;
  INSERT INTO public.managed_support_status_cancellations(command_id) VALUES(c.id);
  c.state:='canceled';
 ELSIF c.state<>'canceled' THEN
  RAISE EXCEPTION 'support status operator conflict' USING ERRCODE='23505';
 END IF;
 RETURN QUERY SELECT c.command,c.request_hash,c.state,''::text,0::bigint;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_cancel(text,text,text,bigint,bigint) FROM PUBLIC;

-- A separately scoped result read checks the persisted first permit digest.
-- Historical accepted results do not require a fresh signature or renewed TTL.
CREATE OR REPLACE FUNCTION public.managed_support_status_operator_result(
 c public.managed_support_status_commands, at_ms bigint)
RETURNS public.managed_support_status_results
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE r public.managed_support_status_results%ROWTYPE; snapshot jsonb;
BEGIN
 SELECT q.* INTO r FROM public.managed_support_status_results q WHERE q.command_id=c.id;
 IF NOT FOUND OR c.state<>'completed' OR r.accepted_at_ms>at_ms
    OR NOT EXISTS(SELECT 1 FROM public.managed_support_status_permits p WHERE p.command_id=c.id AND p.permit_hash=r.permit_hash) THEN
  RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501';
 END IF;
 snapshot:=convert_from(r.result,'UTF8')::jsonb->'snapshot';
 IF snapshot->>'engineActive'='true' AND NOT EXISTS(
    SELECT 1 FROM public.identity_devices d JOIN public.identity_accounts a ON a.owner=d.owner
     WHERE d.id=c.device AND d.publication IS NOT NULL AND d.revision=(snapshot->>'policyRevision')::bigint
      AND d.revision>0 AND d.offline_until>at_ms/1000 AND d.publication_grant_hash=a.grant_hash) THEN
  RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501';
 END IF;
 RETURN r;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_operator_result(public.managed_support_status_commands,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_result_read(
 actor_id text, device_id text, command_id text, external_epoch bigint, at_ms bigint)
RETURNS TABLE(command bytea,request_hash text,state text,result_hash text,accepted_at_ms bigint,result bytea,permit_hash text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c public.managed_support_status_commands%ROWTYPE; r public.managed_support_status_results%ROWTYPE;
 started timestamptz:=clock_timestamp();
BEGIN
 c:=public.managed_support_status_operator_lock(actor_id,'support.status.result.read',device_id,command_id,external_epoch,at_ms);
 r:=public.managed_support_status_operator_result(c,at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint));
 RETURN QUERY SELECT c.command,c.request_hash,c.state,r.result_hash,r.accepted_at_ms,r.result,r.permit_hash;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_result_read(text,text,text,bigint,bigint) FROM PUBLIC;

-- Retain the earlier original ACL/account/result lease deadline outside SQL so
-- a slow commit cannot disclose a read after that authority has expired.
CREATE OR REPLACE FUNCTION public.managed_support_status_operator_until(
 actor_id text, action_id text, device_id text, command_id text, external_epoch bigint, at_ms bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c public.managed_support_status_commands%ROWTYPE; r public.managed_support_status_results%ROWTYPE;
 cutoff bigint; policy_until bigint; now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 c:=public.managed_support_status_operator_lock(actor_id,action_id,device_id,command_id,external_epoch,at_ms);
 SELECT LEAST(a.valid_until,original.expires,caller.expires)*1000 INTO cutoff
  FROM public.identity_devices d JOIN public.identity_accounts a ON a.owner=d.owner
  JOIN public.catalog_acl original ON original.actor=c.requested_by AND original.action='support.status.request'
   AND original.target_kind='device' AND original.target_id=d.id
  JOIN public.catalog_acl caller ON caller.actor=actor_id AND caller.action=action_id
   AND caller.target_kind='device' AND caller.target_id=d.id WHERE d.id=c.device;
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF action_id='support.status.result.read' THEN
  r:=public.managed_support_status_operator_result(c,now_ms);
  IF (convert_from(r.result,'UTF8')::jsonb->'snapshot'->>'engineActive')='true' THEN
   SELECT d.offline_until*1000 INTO policy_until FROM public.identity_devices d WHERE d.id=c.device;
   cutoff:=LEAST(cutoff,policy_until);
  END IF;
 END IF;
 IF cutoff IS NULL OR cutoff<=now_ms THEN
  RAISE EXCEPTION 'support status operator denied' USING ERRCODE='42501';
 END IF;
 RETURN cutoff;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_operator_until(text,text,text,text,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_operator_revalidate(
 actor_id text, action_id text, device_id text, command_id text, external_epoch bigint, at_ms bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c public.managed_support_status_commands%ROWTYPE; modified_here boolean;
 now_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 c:=public.managed_support_status_operator_lock(actor_id,action_id,device_id,command_id,external_epoch,at_ms);
 now_ms:=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF action_id='support.status.cancel' THEN
  SELECT EXISTS(SELECT 1 FROM public.managed_support_status_cancellations q
   WHERE q.command_id=c.id AND q.recorded_xid=txid_current()) INTO modified_here;
  IF c.state<>'canceled' OR modified_here AND now_ms>=c.expires_at_ms THEN
   RAISE EXCEPTION 'support status operator conflict' USING ERRCODE='23505';
  END IF;
 ELSIF action_id='support.status.result.read' THEN
  PERFORM public.managed_support_status_operator_result(c,now_ms);
 END IF;
 RETURN true;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_operator_revalidate(text,text,text,text,bigint,bigint) FROM PUBLIC;
