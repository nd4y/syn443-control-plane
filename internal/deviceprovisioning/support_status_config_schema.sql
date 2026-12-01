CREATE TABLE IF NOT EXISTS public.managed_support_status_approvals(
 command_id text PRIMARY KEY REFERENCES public.managed_support_status_commands(id) ON DELETE CASCADE,
 approval bytea NOT NULL CHECK(octet_length(approval) BETWEEN 1 AND 2048),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991)
);
REVOKE ALL ON public.managed_support_status_approvals FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_approval_immutable() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_status_commands c WHERE c.id=OLD.command_id) THEN
  RETURN OLD;
 END IF;
 RAISE EXCEPTION 'immutable support status approval';
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_approval_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_approval_guard ON public.managed_support_status_approvals;
CREATE TRIGGER managed_support_status_approval_guard BEFORE UPDATE OR DELETE ON public.managed_support_status_approvals
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_status_approval_immutable();

CREATE OR REPLACE FUNCTION public.managed_support_status_config_candidates(external_epoch bigint,at_ms bigint)
 RETURNS TABLE(command bytea,request_hash text,requested_by text,request_id text,payload_hash text,receipt_hash text,
 request_grant_incarnation bigint,admitted_at_ms bigint,admission_until_ms bigint,receipt bytea)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT c.command,c.request_hash,c.requested_by,c.request_id,a.payload_hash,a.receipt_hash,
  c.request_grant_incarnation,a.admitted_at_ms,a.admission_until_ms,p.receipt
 FROM public.managed_support_status_admissions a
 JOIN public.managed_support_status_admission_proofs p ON p.command_id=a.command_id
 JOIN public.managed_support_status_commands c ON c.id=a.command_id
 JOIN public.managed_support_status_epoch e ON e.singleton
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.identity_accounts account ON account.owner=d.owner
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.status.request'
  AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_status_grant_incarnations i ON i.actor=acl.actor AND i.action=acl.action
  AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id AND i.incarnation=c.request_grant_incarnation
 WHERE session_user='syn443_identity_publisher' AND external_epoch=e.security_epoch
  AND at_ms BETWEEN 1 AND 9007199254740991 AND c.state='requested'
  AND d.active AND d.approved AND account.enabled AND account.valid_until>at_ms/1000 AND acl.expires>at_ms/1000
  AND c.requested_at_ms<=at_ms
  AND c.expires_at_ms>at_ms AND a.admission_until_ms>at_ms
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_status_approvals approval WHERE approval.command_id=c.id)
 ORDER BY a.admission_until_ms,c.id LIMIT 4
$$;
REVOKE ALL ON FUNCTION public.managed_support_status_config_candidates(bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_config_fence(
 exact_id text,device_id text,actor_id text,exact_request_hash text,exact_receipt_hash text,
 exact_incarnation bigint,external_epoch bigint,at_ms bigint)
 RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE auth record; c public.managed_support_status_commands%ROWTYPE; a public.managed_support_status_admissions%ROWTYPE;
 body jsonb; until_ms bigint; started timestamptz:=clock_timestamp();
BEGIN
 IF session_user<>'syn443_identity_publisher' OR exact_id IS NULL OR exact_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    OR exact_request_hash IS NULL OR exact_receipt_hash IS NULL OR exact_incarnation IS NULL OR exact_incarnation<1 THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 SELECT * INTO auth FROM public.managed_support_status_admission_authority(actor_id,device_id,external_epoch,at_ms);
 IF NOT FOUND OR auth.grant_incarnation IS DISTINCT FROM exact_incarnation THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('support-status/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_status_commands q WHERE q.id=exact_id FOR SHARE;
 IF NOT FOUND OR c.device IS DISTINCT FROM device_id OR c.requested_by IS DISTINCT FROM actor_id
    OR c.request_hash IS DISTINCT FROM exact_request_hash OR c.request_grant_incarnation IS DISTINCT FROM exact_incarnation
    OR c.state<>'requested' OR c.requested_at_ms>at_ms THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 body:=convert_from(c.command,'UTF8')::jsonb;
 IF body->>'securityEpoch' IS DISTINCT FROM auth.security_epoch::text
    OR body->>'revocationFloor' IS DISTINCT FROM auth.revocation_floor::text
    OR body->>'keyThumbprint' IS DISTINCT FROM auth.key_thumbprint
    OR body->>'authorizationBinding' IS DISTINCT FROM auth.binding_hash THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 SELECT q.* INTO a FROM public.managed_support_status_admissions q WHERE q.command_id=exact_id;
 IF NOT FOUND OR a.receipt_hash IS DISTINCT FROM exact_receipt_hash THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM public.managed_support_status_admission_proofs proof WHERE proof.command_id=exact_id FOR UPDATE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM public.managed_support_status_approvals approval WHERE approval.command_id=exact_id) THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 until_ms:=LEAST(c.expires_at_ms,a.admission_until_ms,auth.authority_until_ms);
 IF until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 RETURN until_ms;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_config_fence(text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_config_record(
 exact_id text,device_id text,actor_id text,exact_request_hash text,exact_receipt_hash text,
 exact_incarnation bigint,external_epoch bigint,at_ms bigint,approval_until_ms bigint,signed bytea)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE permitted bigint; started timestamptz:=clock_timestamp();
BEGIN
 permitted:=public.managed_support_status_config_fence(exact_id,device_id,actor_id,exact_request_hash,
  exact_receipt_hash,exact_incarnation,external_epoch,at_ms);
 IF signed IS NULL OR octet_length(signed) NOT BETWEEN 1 AND 2048 OR approval_until_ms IS NULL
    OR approval_until_ms>permitted
    OR approval_until_ms<=at_ms+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 INSERT INTO public.managed_support_status_approvals(command_id,approval,expires_at_ms)
  VALUES(exact_id,signed,approval_until_ms);
 DELETE FROM public.managed_support_status_admission_proofs WHERE command_id=exact_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501'; END IF;
 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome,service_actor)
  VALUES(actor_id,'support.status.config.approve',device_id,exact_id,at_ms/1000,'',exact_request_hash,'allowed',session_user);
 RETURN true;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_config_record(text,text,text,text,text,bigint,bigint,bigint,bigint,bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_prune_proofs(at_ms bigint)
 RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE removed bigint;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR at_ms IS NULL OR at_ms NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support status approval denied' USING ERRCODE='42501';
 END IF;
 WITH candidates AS (
  SELECT p.command_id FROM public.managed_support_status_admission_proofs p
  JOIN public.managed_support_status_admissions a ON a.command_id=p.command_id
  WHERE a.admission_until_ms<=at_ms ORDER BY a.admission_until_ms,a.command_id LIMIT 16 FOR UPDATE OF p SKIP LOCKED
 )
 DELETE FROM public.managed_support_status_admission_proofs p USING candidates c WHERE p.command_id=c.command_id;
 GET DIAGNOSTICS removed=ROW_COUNT;
 RETURN removed;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_status_prune_proofs(bigint) FROM PUBLIC;
