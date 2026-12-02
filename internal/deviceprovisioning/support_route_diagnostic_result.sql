-- Explicit owner-only installation. No startup or public action installs this.
DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=current_database()
 AND current_user=pg_get_userbyid(datdba) AND session_user=current_user) THEN RAISE EXCEPTION 'route result owner required' USING ERRCODE='42501'; END IF; END$$;
CREATE SEQUENCE IF NOT EXISTS public.managed_support_route_result_reader_sequence AS bigint MINVALUE 1 MAXVALUE 9007199254740991 NO CYCLE;
CREATE TABLE IF NOT EXISTS public.managed_support_route_result_readers(
 actor text NOT NULL,action text NOT NULL CHECK(action='support.route-diagnostic.result.read'),
 target_kind text NOT NULL CHECK(target_kind='device'),target_id text NOT NULL,
 incarnation bigint NOT NULL CHECK(incarnation BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(actor,action,target_kind,target_id),
 FOREIGN KEY(actor,action,target_kind,target_id) REFERENCES public.catalog_acl(actor,action,target_kind,target_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED);
CREATE OR REPLACE FUNCTION public.managed_support_route_result_reader_change() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,NEW.expires) IS NOT DISTINCT FROM
   (OLD.actor,OLD.action,OLD.target_kind,OLD.target_id,OLD.expires) THEN RETURN NEW; END IF;
  IF OLD.action='support.route-diagnostic.result.read' AND OLD.target_kind='device' THEN
   DELETE FROM public.managed_support_route_result_readers WHERE (actor,action,target_kind,target_id)=(OLD.actor,OLD.action,OLD.target_kind,OLD.target_id);
  END IF;
 END IF;
 IF NEW.action='support.route-diagnostic.result.read' AND NEW.target_kind='device' THEN
  INSERT INTO public.managed_support_route_result_readers VALUES(NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,nextval('public.managed_support_route_result_reader_sequence'::regclass));
 END IF;
 RETURN NEW;
END$$;
DROP TRIGGER IF EXISTS managed_support_route_result_reader_change ON public.catalog_acl;
CREATE TRIGGER managed_support_route_result_reader_change AFTER INSERT OR UPDATE OF actor,action,target_kind,target_id,expires
 ON public.catalog_acl FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_result_reader_change();
INSERT INTO public.managed_support_route_result_readers
 SELECT g.actor,g.action,g.target_kind,g.target_id,nextval('public.managed_support_route_result_reader_sequence'::regclass)
 FROM public.catalog_acl g WHERE g.action='support.route-diagnostic.result.read' AND g.target_kind='device' AND NOT EXISTS
 (SELECT 1 FROM public.managed_support_route_result_readers i WHERE (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id));

-- Historical custody and current disclosure authority are deliberately separate.
-- Does not read publication, activation, a device session or consumed proof bytes.
CREATE OR REPLACE FUNCTION public.managed_support_route_result_locked(
 p_actor text,p_device text,p_id text,p_epoch bigint,p_at bigint,p_until bigint)
RETURNS TABLE(command bytea,approval bytea,permit bytea,result bytea,receipt bytea,requester text,
 request_incarnation bigint,reader_incarnation bigint,check_count integer,retained_until_ms bigint,
 accepted_at_ms bigint,admission_until_ms bigint,authority_until_ms bigint,custody_hash text,original_bounds bytea)
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE account_id text;actual_owner text;enabled boolean;active boolean;approved boolean;account_until bigint;
 grant_hash text;key_hash text;bound text;original_until bigint;reader_until bigint;actual_epoch bigint;actual_floor bigint;
 original_actor text;now_ms bigint;n bigint;witness record;canonical_input bytea;canonical_command bytea;
 c public.managed_support_route_diagnostic_commands%ROWTYPE;a public.managed_support_route_diagnostic_admissions%ROWTYPE;
 s public.managed_support_route_diagnostic_approvals%ROWTYPE;p public.managed_support_route_diagnostic_permits%ROWTYPE;
 d public.managed_support_route_diagnostic_deliveries%ROWTYPE;r public.managed_support_route_diagnostic_results%ROWTYPE;
BEGIN
 IF session_user<>'syn443_control_api' OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles role WHERE role.rolname=session_user
  AND NOT(role.rolsuper OR role.rolinherit OR role.rolbypassrls OR role.rolcreatedb OR role.rolcreaterole)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=role.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database db WHERE db.datname=current_database() AND pg_get_userbyid(db.datdba)=current_user)
  OR p_actor IS NULL OR p_actor !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_device IS NULL OR p_device !~ '^[A-Za-z0-9_-]{8,64}$'
  OR p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199254735991
  OR p_until IS NULL OR p_until<=p_at OR p_until>p_at+5000 THEN
  RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.owner INTO account_id FROM public.identity_devices x WHERE x.id=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.enabled,x.valid_until,x.grant_hash INTO enabled,account_until,grant_hash FROM public.identity_accounts x WHERE x.owner=account_id FOR SHARE;
 IF NOT FOUND OR NOT enabled OR account_until NOT BETWEEN 1 AND 9007199254740 OR grant_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.owner,x.jkt,x.active,x.approved INTO actual_owner,key_hash,active,approved FROM public.identity_devices x WHERE x.id=p_device FOR SHARE;
 IF NOT FOUND OR actual_owner IS DISTINCT FROM account_id OR NOT active OR NOT approved THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 -- A locator conveys no authority; the locked command must match it later.
 SELECT x.requested_by INTO original_actor FROM public.managed_support_route_diagnostic_commands x WHERE x.id=p_id AND x.device=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.expires INTO original_until FROM public.catalog_acl x WHERE x.actor=original_actor AND x.action='support.route-diagnostic.request'
  AND x.target_kind='device' AND x.target_id=p_device FOR SHARE;
 IF NOT FOUND OR original_until NOT BETWEEN 1 AND 9007199254740 THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.expires INTO reader_until FROM public.catalog_acl x WHERE x.actor=p_actor AND x.action='support.route-diagnostic.result.read'
  AND x.target_kind='device' AND x.target_id=p_device FOR SHARE;
 IF NOT FOUND OR reader_until NOT BETWEEN 1 AND 9007199254740 THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.security_epoch INTO actual_epoch FROM public.managed_support_status_epoch x WHERE x.singleton FOR SHARE;
 IF NOT FOUND OR actual_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT i.incarnation,j.incarnation,GREATEST(af.floor,df.floor) INTO request_incarnation,reader_incarnation,actual_floor
 FROM public.managed_support_route_diagnostic_incarnations i,public.managed_support_route_result_readers j,
 public.managed_support_status_account_floors af,public.managed_support_status_device_floors df
 WHERE i.actor=original_actor AND i.action='support.route-diagnostic.request' AND i.target_kind='device' AND i.target_id=p_device
 AND j.actor=p_actor AND j.action='support.route-diagnostic.result.read' AND j.target_kind='device' AND j.target_id=p_device
 AND af.owner=account_id AND df.device=p_device FOR SHARE OF i,j,af,df;
 IF NOT FOUND THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 -- Match ordinary owner/CONTROL/DEVICE lock order. No authority locks after this.
 PERFORM pg_advisory_xact_lock(hashtextextended('support-route-diagnostic/device/'||p_device,0));
 PERFORM pg_advisory_xact_lock(hashtextextended('support-route-diagnostic/'||p_id,0));
 SELECT x.* INTO c FROM public.managed_support_route_diagnostic_commands x WHERE x.id=p_id AND x.device=p_device FOR SHARE;
 IF NOT FOUND OR c.state<>'completed' OR c.requested_by IS DISTINCT FROM original_actor OR c.request_grant_incarnation IS DISTINCT FROM request_incarnation THEN
  RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 bound:=translate(encode(sha256(convert_to(key_hash,'UTF8')||decode('00','hex')||convert_to(grant_hash,'UTF8')),'base64'),'+/=','-_');
 canonical_input:=public.managed_support_route_control_input(c.input,p_device);
 canonical_command:=public.managed_support_route_control_command(p_id,p_device,key_hash,bound,p_epoch,actual_floor,c.requested_at_ms,c.expires_at_ms,canonical_input);
 IF c.command IS DISTINCT FROM canonical_command OR c.route_ref IS DISTINCT FROM canonical_input
 OR c.expires_at_ms-c.requested_at_ms IS DISTINCT FROM (convert_from(c.input,'UTF8')::jsonb->>'ttlSeconds')::bigint*1000
 OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_')
 OR c.input_hash IS DISTINCT FROM translate(encode(sha256(c.input),'base64'),'+/=','-_')
 OR p_id IS DISTINCT FROM translate(encode(sha256(convert_to('support.route-diagnostic.request','UTF8')||decode('00','hex')||convert_to(original_actor,'UTF8')||decode('00','hex')||convert_to(c.request_id,'UTF8')),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.* INTO a FROM public.managed_support_route_diagnostic_admissions x WHERE x.command_id=p_id FOR SHARE;
 IF NOT FOUND OR a.admitted_at_ms>c.requested_at_ms OR a.admission_until_ms IS DISTINCT FROM c.admission_until_ms
 OR a.admission_until_ms>LEAST(c.expires_at_ms,a.admitted_at_ms+180000) OR a.admission_until_ms<=c.created_at_ms
 OR a.body_hash IS DISTINCT FROM translate(encode(sha256(convert_to('{"action":"support.route-diagnostic.request","payload":','UTF8')||c.input||convert_to(format(',"requestId":"%s","version":1}',c.request_id),'UTF8')),'base64'),'+/=','-_')
 OR EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_proofs x WHERE x.command_id=p_id) THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.* INTO s FROM public.managed_support_route_diagnostic_approvals x WHERE x.command_id=p_id FOR SHARE;
 IF NOT FOUND OR s.approved_at_ms<c.created_at_ms OR s.expires_at_ms>a.admission_until_ms
 OR s.approval_hash IS DISTINCT FROM translate(encode(sha256(s.approval),'base64'),'+/=','-_') THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.* INTO p FROM public.managed_support_route_diagnostic_permits x WHERE x.command_id=p_id FOR SHARE;
 IF NOT FOUND OR p.approval_hash IS DISTINCT FROM s.approval_hash OR p.issued_at_ms<s.approved_at_ms OR p.issued_at_ms-s.approved_at_ms>180000
 OR p.expires_at_ms>s.expires_at_ms OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_') THEN RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.* INTO d FROM public.managed_support_route_diagnostic_deliveries x WHERE x.command_id=p_id FOR SHARE;
 IF NOT FOUND OR d.permit_hash IS DISTINCT FROM p.permit_hash OR d.delivered_at_ms<p.issued_at_ms OR d.delivered_at_ms>=p.expires_at_ms
 OR d.offer IS DISTINCT FROM convert_to('{"command":','UTF8')||c.command||convert_to(',"permit":','UTF8')||convert_to(to_json(convert_from(p.permit,'UTF8'))::text,'UTF8')||convert_to('}','UTF8') THEN
  RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 SELECT x.* INTO r FROM public.managed_support_route_diagnostic_results x WHERE x.command_id=p_id FOR SHARE;
 IF NOT FOUND OR r.permit_hash IS DISTINCT FROM p.permit_hash OR r.result_hash IS DISTINCT FROM translate(encode(sha256(r.result),'base64'),'+/=','-_')
 OR r.accepted_at_ms<d.delivered_at_ms OR r.accepted_at_ms>=LEAST(p.expires_at_ms,s.expires_at_ms,a.admission_until_ms,c.expires_at_ms)
 OR r.receipt IS DISTINCT FROM convert_to(format('{"acceptedAtMs":%s,"action":"runtime.diagnostics.route.v1","commandId":"%s","requestHash":"%s","resultHash":"%s","schemaVersion":1}',r.accepted_at_ms,p_id,c.request_hash,r.result_hash),'UTF8') THEN
  RAISE EXCEPTION 'route result denied' USING ERRCODE='42501'; END IF;
 FOR witness IN SELECT * FROM (VALUES
 (original_actor,'support.route-diagnostic.request',c.created_at_ms,c.input_hash,c.request_hash),
 (original_actor,'support.route-diagnostic.approve',s.approved_at_ms,c.request_hash,s.approval_hash),
 (original_actor,'support.route-diagnostic.issue',p.issued_at_ms,s.approval_hash,p.permit_hash),
 (p_device,'support.route-diagnostic.deliver',d.delivered_at_ms,p.permit_hash,translate(encode(sha256(d.offer),'base64'),'+/=','-_')),
 (p_device,'support.route-diagnostic.result.accept',r.accepted_at_ms,p.permit_hash,r.result_hash)) AS expected(actor,action,at_ms,before_hash,after_hash) LOOP
  SELECT count(*) INTO n FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=witness.actor AND q.action=witness.action
  AND q.target=p_device AND q.request_id=c.request_id AND q.observed_at=witness.at_ms/1000
  AND q.before_hash=witness.before_hash AND q.after_hash=witness.after_hash AND q.outcome='allowed' FOR SHARE) evidence;
  IF n<>1 THEN RAISE EXCEPTION 'route result custody unavailable' USING ERRCODE='55000'; END IF;
 END LOOP;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 authority_until_ms:=LEAST(account_until*1000,original_until*1000,reader_until*1000,p_until,c.retention_until_ms);
 IF r.accepted_at_ms>now_ms OR authority_until_ms<=now_ms THEN RAISE EXCEPTION 'route result expired' USING ERRCODE='42501'; END IF;
 command:=c.command;approval:=s.approval;permit:=p.permit;result:=r.result;receipt:=r.receipt;requester:=original_actor;
 check_count:=c.check_count;retained_until_ms:=c.retention_until_ms;accepted_at_ms:=r.accepted_at_ms;admission_until_ms:=a.admission_until_ms;
 custody_hash:=translate(encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(a),to_jsonb(s),to_jsonb(p),to_jsonb(d),to_jsonb(r))::text,'UTF8')),'base64'),'+/=','-_');
 original_bounds:=convert_to(jsonb_build_array(c.created_at_ms,s.approved_at_ms,s.expires_at_ms,p.issued_at_ms,p.expires_at_ms,d.delivered_at_ms)::text,'UTF8');
 RETURN NEXT;
END$$;

-- Proof consumption belongs to this standalone entry, not generic catalog dispatch.
CREATE OR REPLACE FUNCTION public.managed_support_route_result_read(
 p_actor text,p_device text,p_id text,p_epoch bigint,p_at bigint,p_until bigint,p_jkt text,p_jti text)
RETURNS TABLE(command bytea,approval bytea,permit bytea,result bytea,receipt bytea,requester text,
 request_incarnation bigint,reader_incarnation bigint,check_count integer,retained_until_ms bigint,
 accepted_at_ms bigint,admission_until_ms bigint,authority_until_ms bigint,custody_hash text,original_bounds bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n bigint;now_ms bigint;
BEGIN
 IF session_user<>'syn443_control_api' OR p_jkt IS NULL OR p_jkt !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
 OR p_jti IS NULL OR p_jti !~ '^[A-Za-z0-9_-]{16,128}$' OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199254735991
 OR p_until IS NULL OR p_until<=p_at OR p_until>p_at+5000 THEN RAISE EXCEPTION 'route result proof denied' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('catalog/proofs/'||p_actor,0));
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 DELETE FROM public.catalog_proofs q WHERE q.actor=p_actor AND q.expires<=now_ms/1000;
 SELECT count(*) INTO n FROM public.catalog_proofs q WHERE q.actor=p_actor;
 IF n>=256 THEN RAISE EXCEPTION 'route result proof denied' USING ERRCODE='42501'; END IF;
 INSERT INTO public.catalog_proofs(actor,jkt,jti,expires) VALUES(p_actor,p_jkt,p_jti,now_ms/1000+120) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS n=ROW_COUNT;
 IF n<>1 THEN RAISE EXCEPTION 'route result replay denied' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT * FROM public.managed_support_route_result_locked(p_actor,p_device,p_id,p_epoch,p_at,p_until);
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_route_result_fence(p_actor text,p_device text,p_id text,p_epoch bigint,p_at bigint,p_until bigint)
RETURNS TABLE(command bytea,approval bytea,permit bytea,result bytea,receipt bytea,requester text,
 request_incarnation bigint,reader_incarnation bigint,check_count integer,retained_until_ms bigint,
 accepted_at_ms bigint,admission_until_ms bigint,authority_until_ms bigint,custody_hash text,original_bounds bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'syn443_control_api' THEN RAISE EXCEPTION 'route result reader required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT * FROM public.managed_support_route_result_locked(p_actor,p_device,p_id,p_epoch,p_at,p_until);
END$$;
REVOKE ALL ON public.managed_support_route_result_readers FROM PUBLIC;
REVOKE ALL ON SEQUENCE public.managed_support_route_result_reader_sequence FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_support_route_result_reader_change(),public.managed_support_route_result_locked(text,text,text,bigint,bigint,bigint),
 public.managed_support_route_result_read(text,text,text,bigint,bigint,bigint,text,text),public.managed_support_route_result_fence(text,text,text,bigint,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_source_worker','syn443_overlay_worker',
 'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
 EXECUTE format('REVOKE ALL ON public.managed_support_route_result_readers FROM %I',role_name);
 EXECUTE format('REVOKE ALL ON SEQUENCE public.managed_support_route_result_reader_sequence FROM %I',role_name);
 EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_result_reader_change(),public.managed_support_route_result_locked(text,text,text,bigint,bigint,bigint),public.managed_support_route_result_read(text,text,text,bigint,bigint,bigint,text,text),public.managed_support_route_result_fence(text,text,text,bigint,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_route_result_read(text,text,text,bigint,bigint,bigint,text,text),public.managed_support_route_result_fence(text,text,text,bigint,bigint,bigint) TO syn443_control_api;