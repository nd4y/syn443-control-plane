CREATE TABLE IF NOT EXISTS public.managed_support_reconnect_approvals(
 command_id text PRIMARY KEY REFERENCES public.managed_support_reconnect_admissions(command_id) ON DELETE CASCADE,
 approval bytea NOT NULL CHECK(octet_length(approval) BETWEEN 1 AND 2048),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991)
);
REVOKE ALL ON public.managed_support_reconnect_approvals FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_approval_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_reconnect_admissions a WHERE a.command_id=OLD.command_id) THEN
  RETURN OLD;
 END IF;
 RAISE EXCEPTION 'immutable support reconnect approval';
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_approval_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_reconnect_approval_guard ON public.managed_support_reconnect_approvals;
CREATE TRIGGER managed_support_reconnect_approval_guard BEFORE UPDATE OR DELETE ON public.managed_support_reconnect_approvals
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_approval_immutable();

-- Account, device, original ACL, epoch, command advisory/row, then proof.
-- The closed caller re-reads the external head before each fence and commit.
CREATE OR REPLACE FUNCTION public.managed_support_reconnect_config_fence(
 exact_id text,device_id text,actor_id text,exact_request_id text,exact_request_hash text,exact_input_hash text,exact_receipt_hash text,
 exact_incarnation bigint,exact_admitted_ms bigint,exact_admission_until_ms bigint,external_epoch bigint,at_ms bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE auth record; c public.managed_support_reconnect_commands%ROWTYPE; a public.managed_support_reconnect_admissions%ROWTYPE;
 body jsonb; actual_receipt_hash text; permitted bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF SESSION_USER<>'syn443_identity_publisher' OR exact_id IS NULL OR exact_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR exact_request_id IS NULL OR exact_request_hash IS NULL OR exact_input_hash IS NULL OR exact_receipt_hash IS NULL
  OR exact_incarnation IS NULL OR exact_incarnation<1 OR exact_admitted_ms IS NULL OR exact_admission_until_ms IS NULL THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO auth FROM public.managed_support_reconnect_admission_authority(actor_id,device_id,external_epoch,at_ms);
 IF NOT FOUND OR auth.grant_incarnation IS DISTINCT FROM exact_incarnation THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('support-reconnect/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_reconnect_commands q WHERE q.id=exact_id FOR SHARE;
 IF NOT FOUND OR c.device IS DISTINCT FROM device_id OR c.requested_by IS DISTINCT FROM actor_id
  OR c.request_id IS DISTINCT FROM exact_request_id OR c.request_hash IS DISTINCT FROM exact_request_hash
  OR c.input_hash IS DISTINCT FROM exact_input_hash OR c.request_grant_incarnation IS DISTINCT FROM exact_incarnation
  OR c.state<>'requested' OR c.requested_at_ms>at_ms THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 body:=convert_from(c.command,'UTF8')::jsonb;
 IF body->>'action' IS DISTINCT FROM 'runtime.reconnect.suggest.v1'
  OR body->>'keyThumbprint' IS DISTINCT FROM auth.key_thumbprint OR body->>'authorizationBinding' IS DISTINCT FROM auth.binding_hash
  OR body->>'securityEpoch' IS DISTINCT FROM auth.security_epoch::text OR body->>'revocationFloor' IS DISTINCT FROM auth.revocation_floor::text THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 SELECT q.* INTO a FROM public.managed_support_reconnect_admissions q WHERE q.command_id=exact_id;
 IF NOT FOUND OR a.input_hash IS DISTINCT FROM exact_input_hash OR a.receipt_hash IS DISTINCT FROM exact_receipt_hash
  OR a.admitted_at_ms IS DISTINCT FROM exact_admitted_ms OR a.admission_until_ms IS DISTINCT FROM exact_admission_until_ms THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 SELECT translate(encode(sha256(p.receipt),'base64'),'+/=','-_') INTO actual_receipt_hash
  FROM public.managed_support_reconnect_admission_proofs p WHERE p.command_id=exact_id FOR UPDATE;
 IF NOT FOUND OR actual_receipt_hash IS DISTINCT FROM exact_receipt_hash
  OR EXISTS(SELECT 1 FROM public.managed_support_reconnect_approvals prior WHERE prior.command_id=exact_id) THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 permitted:=LEAST(c.expires_at_ms,a.admission_until_ms,auth.authority_until_ms);
 IF permitted<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 RETURN permitted;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_config_record(
 exact_id text,device_id text,actor_id text,exact_request_id text,exact_request_hash text,exact_input_hash text,exact_receipt_hash text,
 exact_incarnation bigint,exact_admitted_ms bigint,exact_admission_until_ms bigint,external_epoch bigint,at_ms bigint,
 approval_until_ms bigint,signed bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE permitted bigint; started timestamptz:=clock_timestamp();
BEGIN
 permitted:=public.managed_support_reconnect_config_fence(exact_id,device_id,actor_id,exact_request_id,exact_request_hash,
  exact_input_hash,exact_receipt_hash,exact_incarnation,exact_admitted_ms,exact_admission_until_ms,external_epoch,at_ms);
 IF signed IS NULL OR octet_length(signed) NOT BETWEEN 1 AND 2048 OR approval_until_ms IS NULL OR approval_until_ms>permitted
  OR approval_until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 INSERT INTO public.managed_support_reconnect_approvals(command_id,approval,expires_at_ms)
  VALUES(exact_id,signed,approval_until_ms);
 DELETE FROM public.managed_support_reconnect_admission_proofs WHERE command_id=exact_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501'; END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(actor_id,'support.reconnect.config.approve',device_id,exact_id,at_ms/1000,'',exact_request_hash,'allowed');
 IF approval_until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 RETURN true;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_config_prune(at_ms bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE removed bigint;
BEGIN
 IF SESSION_USER<>'syn443_identity_publisher' OR at_ms IS NULL OR at_ms NOT BETWEEN 1 AND 9007199254740991
    OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=SESSION_USER
       AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
       AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
    OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=CURRENT_USER) THEN
  RAISE EXCEPTION 'support reconnect approval denied' USING ERRCODE='42501';
 END IF;
 WITH candidates AS (
  SELECT p.command_id FROM public.managed_support_reconnect_admission_proofs p
  JOIN public.managed_support_reconnect_admissions a ON a.command_id=p.command_id
  WHERE a.admission_until_ms<=at_ms ORDER BY a.admission_until_ms,a.command_id LIMIT 16 FOR UPDATE OF p SKIP LOCKED
 )
 DELETE FROM public.managed_support_reconnect_admission_proofs p USING candidates c WHERE p.command_id=c.command_id;
 GET DIAGNOSTICS removed=ROW_COUNT;
 RETURN removed;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_config_prune(bigint) FROM PUBLIC;
