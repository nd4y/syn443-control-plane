-- Explicit owner upgrade only. CONFIG receives no enrollment publication bytes.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'route diagnostic owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_config_candidates(p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,input bytea,actor text,request_id text,body_hash text,receipt_hash text,
 admitted_at_ms bigint,admission_until_ms bigint,grant_incarnation bigint,receipt bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT c.command,c.input,c.requested_by,c.request_id,a.body_hash,a.receipt_hash,a.admitted_at_ms,a.admission_until_ms,c.request_grant_incarnation,p.receipt
 FROM public.managed_support_route_diagnostic_admissions a
 JOIN public.managed_support_route_diagnostic_commands c ON c.id=a.command_id
 JOIN public.managed_support_route_diagnostic_proofs p ON p.command_id=c.id
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.identity_accounts account ON account.owner=d.owner
 JOIN public.catalog_acl g ON g.actor=c.requested_by AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=c.device
 JOIN public.managed_support_route_diagnostic_incarnations i ON (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id)
 JOIN public.managed_support_status_epoch e ON e.singleton
 WHERE session_user='syn443_identity_publisher'
  AND EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid))
  AND EXISTS(SELECT 1 FROM pg_database db WHERE db.datname=current_database() AND pg_get_userbyid(db.datdba)=current_user)
  AND p_at BETWEEN 1 AND 9007199253840991 AND p_epoch BETWEEN 1 AND 9007199254740991 AND e.security_epoch=p_epoch
  AND c.state='requested' AND c.requested_at_ms<=p_at AND c.expires_at_ms>p_at AND a.admission_until_ms>p_at
  AND c.admission_until_ms=a.admission_until_ms AND i.incarnation=c.request_grant_incarnation
  AND d.active AND d.approved AND account.enabled AND account.valid_until>p_at/1000 AND g.expires>p_at/1000
  AND a.receipt_hash=translate(encode(sha256(p.receipt),'base64'),'+/=','-_')
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_approvals prior WHERE prior.command_id=c.id)
 ORDER BY a.admission_until_ms,c.id LIMIT 4
$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_config_fence(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint,
 p_request_hash text,p_receipt_hash text,p_incarnation bigint,p_until bigint)
RETURNS TABLE(authority_until_ms bigint,offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint,
 check_count integer,approval bytea,approval_hash text,approved_at_ms bigint,expires_at_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; original public.managed_support_route_diagnostic_admissions%ROWTYPE;
 first public.managed_support_route_diagnostic_approvals%ROWTYPE; proof bytea; exact_id text; audited bigint; now_ms bigint;
BEGIN
 IF session_user<>'syn443_identity_publisher' OR p_request_hash IS NULL OR p_request_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_receipt_hash IS NULL OR p_receipt_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_incarnation IS NULL OR p_incarnation NOT BETWEEN 1 AND 9007199254740991
  OR p_until IS NULL OR p_until NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'route diagnostic CONFIG denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_route_control_scope(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at);
 IF a.command IS NULL OR a.state<>'requested' OR a.request_hash IS DISTINCT FROM p_request_hash OR a.grant_incarnation IS DISTINCT FROM p_incarnation
  OR a.admission_until_ms IS DISTINCT FROM p_until THEN RAISE EXCEPTION 'route diagnostic CONFIG denied' USING ERRCODE='42501'; END IF;
 exact_id:=convert_from(a.command,'UTF8')::jsonb->>'commandId';
 SELECT q.* INTO original FROM public.managed_support_route_diagnostic_admissions q WHERE q.command_id=exact_id FOR SHARE;
 IF NOT FOUND OR original.receipt_hash IS DISTINCT FROM p_receipt_hash OR original.admitted_at_ms IS DISTINCT FROM p_accepted
  OR original.admission_until_ms IS DISTINCT FROM p_until THEN RAISE EXCEPTION 'route diagnostic original proof denied' USING ERRCODE='42501'; END IF;
 SELECT p.receipt INTO proof FROM public.managed_support_route_diagnostic_proofs p WHERE p.command_id=exact_id FOR UPDATE;
 SELECT q.* INTO first FROM public.managed_support_route_diagnostic_approvals q WHERE q.command_id=exact_id FOR SHARE;
 IF FOUND THEN
  IF proof IS NOT NULL OR first.approval_hash IS DISTINCT FROM translate(encode(sha256(first.approval),'base64'),'+/=','-_')
   OR first.approved_at_ms<a.created_at_ms OR first.expires_at_ms>p_until THEN
   RAISE EXCEPTION 'route diagnostic first approval denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO audited FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=p_actor AND q.action='support.route-diagnostic.approve'
   AND q.target=p_device AND q.request_id=p_request AND q.observed_at=first.approved_at_ms/1000
   AND q.before_hash=p_request_hash AND q.after_hash=first.approval_hash AND q.outcome='allowed' FOR SHARE) checked;
  IF audited<>1 THEN RAISE EXCEPTION 'route diagnostic CONFIG audit unavailable' USING ERRCODE='55000'; END IF;
  approval:=first.approval;approval_hash:=first.approval_hash;approved_at_ms:=first.approved_at_ms;expires_at_ms:=first.expires_at_ms;
 ELSE
  IF proof IS NULL OR translate(encode(sha256(proof),'base64'),'+/=','-_') IS DISTINCT FROM p_receipt_hash THEN
   RAISE EXCEPTION 'route diagnostic original proof denied' USING ERRCODE='42501'; END IF;
  approval:=''::bytea;approval_hash:='';approved_at_ms:=0;expires_at_ms:=0;
 END IF;
 authority_until_ms:=LEAST(a.authority_until_ms,p_until,COALESCE(first.expires_at_ms,a.authority_until_ms));
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF COALESCE(first.approved_at_ms,0)>now_ms OR authority_until_ms<=now_ms THEN
  RAISE EXCEPTION 'route diagnostic CONFIG expired' USING ERRCODE='42501'; END IF;
 offline_until_ms:=a.offline_until_ms;activation_hash:=a.activation_hash;activation_generation:=a.activation_generation;
 activation_at_ms:=a.activation_at_ms;check_count:=a.check_count;RETURN NEXT;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_config_record(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint,
 p_request_hash text,p_receipt_hash text,p_incarnation bigint,p_until bigint,
 p_activation_hash text,p_generation bigint,p_policy_until bigint,p_approved bigint,p_expiry bigint,p_signed bytea)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f record; final record; exact_id text; hash text; now_ms bigint; removed bigint; audited boolean;
BEGIN
 IF session_user<>'syn443_identity_publisher' THEN RAISE EXCEPTION 'route diagnostic CONFIG required' USING ERRCODE='42501'; END IF;
 SELECT * INTO f FROM public.managed_support_route_config_fence(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at,p_request_hash,p_receipt_hash,p_incarnation,p_until);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF p_activation_hash IS DISTINCT FROM f.activation_hash OR p_generation IS DISTINCT FROM f.activation_generation
  OR p_policy_until IS NULL OR p_policy_until>f.authority_until_ms OR p_policy_until<=now_ms
  OR p_signed IS NULL OR octet_length(p_signed) NOT BETWEEN 1 AND 2048
  OR p_approved IS NULL OR p_approved<p_accepted OR p_approved>now_ms
  OR p_expiry IS NULL OR p_expiry<=now_ms OR p_expiry>p_policy_until OR p_expiry-p_approved>900000 THEN
  RAISE EXCEPTION 'route diagnostic CONFIG binding denied' USING ERRCODE='42501'; END IF;
 IF octet_length(f.approval)>0 THEN
  IF p_signed IS DISTINCT FROM f.approval OR p_approved IS DISTINCT FROM f.approved_at_ms OR p_expiry IS DISTINCT FROM f.expires_at_ms THEN
   RAISE EXCEPTION 'route diagnostic CONFIG conflict' USING ERRCODE='23505'; END IF;
  RETURN true;
 END IF;
 exact_id:=translate(encode(sha256(convert_to('support.route-diagnostic.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(p_request,'UTF8')),'base64'),'+/=','-_');
 hash:=translate(encode(sha256(p_signed),'base64'),'+/=','-_');
 INSERT INTO public.managed_support_route_diagnostic_approvals(command_id,approval,approval_hash,approved_at_ms,expires_at_ms) VALUES(exact_id,p_signed,hash,p_approved,p_expiry);
 DELETE FROM public.managed_support_route_diagnostic_proofs p WHERE p.command_id=exact_id AND translate(encode(sha256(p.receipt),'base64'),'+/=','-_')=p_receipt_hash;
 GET DIAGNOSTICS removed=ROW_COUNT;
 IF removed<>1 THEN RAISE EXCEPTION 'route diagnostic CONFIG proof unavailable' USING ERRCODE='55000'; END IF;
 WITH audit AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p_actor,'support.route-diagnostic.approve',p_device,p_request,p_approved/1000,p_request_hash,hash,'allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(q.actor=p_actor AND q.action='support.route-diagnostic.approve' AND q.target=p_device AND q.request_id=p_request
  AND q.observed_at=p_approved/1000 AND q.before_hash=p_request_hash AND q.after_hash=hash AND q.outcome='allowed'),false) INTO audited FROM audit q;
 IF NOT audited THEN RAISE EXCEPTION 'route diagnostic CONFIG audit unavailable' USING ERRCODE='55000'; END IF;
 SELECT * INTO final FROM public.managed_support_route_config_fence(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at,p_request_hash,p_receipt_hash,p_incarnation,p_until);
 IF final.approval IS DISTINCT FROM p_signed OR final.approval_hash IS DISTINCT FROM hash THEN RAISE EXCEPTION 'route diagnostic CONFIG denied' USING ERRCODE='42501'; END IF;
 RETURN true;
END$$;

REVOKE ALL ON FUNCTION public.managed_support_route_config_candidates(bigint,bigint),
 public.managed_support_route_config_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint),
 public.managed_support_route_config_record(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint,text,bigint,bigint,bigint,bigint,bytea) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_roles WHERE rolname IN('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
 'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_config_candidates(bigint,bigint),public.managed_support_route_config_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint),public.managed_support_route_config_record(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint,text,bigint,bigint,bigint,bigint,bytea) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_route_config_candidates(bigint,bigint),
 public.managed_support_route_config_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint),
 public.managed_support_route_config_record(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint,text,bigint,bigint,bigint,bigint,bytea) TO syn443_identity_publisher;
