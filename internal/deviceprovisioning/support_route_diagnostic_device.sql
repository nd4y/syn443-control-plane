-- Sixth explicit owner definition. Four fixed enrollment entries only.
-- No public table/column/sequence capability and no automatic installation.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database()
  AND current_user=pg_get_userbyid(datdba) AND session_user=current_user) THEN
  RAISE EXCEPTION 'route diagnostic owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_device_session(
 p_device text,p_key text,p_grant text,p_session text,p_generation bigint,p_epoch bigint,p_at bigint)
RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE until_ms bigint; actual_generation bigint; actual_epoch bigint;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() AND current_user=pg_get_userbyid(datdba))
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199253840991
  OR p_generation IS NULL OR p_generation NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'route diagnostic device denied' USING ERRCODE='42501'; END IF;
 until_ms:=public.managed_support_status_device_session(p_device,p_key,p_grant,p_session,p_epoch,p_at);
 SELECT s.generation INTO actual_generation FROM public.identity_sessions s WHERE s.id=p_session FOR SHARE;
 IF actual_generation IS DISTINCT FROM p_generation THEN RAISE EXCEPTION 'route diagnostic session changed' USING ERRCODE='42501'; END IF;
 -- The command path locks epoch only after the exact original ACL. Do not
 -- invert that order during this preliminary session check.
 SELECT e.security_epoch INTO actual_epoch FROM public.managed_support_status_epoch e WHERE e.singleton;
 IF actual_epoch IS DISTINCT FROM p_epoch OR until_ms<=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint) THEN
  RAISE EXCEPTION 'route diagnostic session expired' USING ERRCODE='42501'; END IF;
 RETURN until_ms;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_device_candidate(
 p_device text,p_key text,p_grant text,p_session text,p_generation bigint,p_epoch bigint,p_at bigint,p_session_only boolean)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE chosen text; now_ms bigint; actual_epoch bigint;
BEGIN
 PERFORM public.managed_support_route_device_session(p_device,p_key,p_grant,p_session,p_generation,p_epoch,p_at);
 IF p_session_only IS NULL THEN RAISE EXCEPTION 'route diagnostic candidate denied' USING ERRCODE='42501'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF NOT p_session_only THEN
 SELECT c.id INTO chosen FROM public.managed_support_route_diagnostic_commands c
 JOIN public.managed_support_route_diagnostic_admissions a ON a.command_id=c.id
 JOIN public.managed_support_route_diagnostic_approvals approval ON approval.command_id=c.id
 JOIN public.managed_support_route_diagnostic_permits permit ON permit.command_id=c.id
 JOIN public.catalog_acl g ON g.actor=c.requested_by AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=c.device
 JOIN public.managed_support_route_diagnostic_incarnations i ON (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id) AND i.incarnation=c.request_grant_incarnation
 JOIN public.identity_devices d ON d.id=c.device
 JOIN public.managed_support_status_account_floors af ON af.owner=d.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 WHERE c.device=p_device AND c.state='requested' AND c.expires_at_ms>now_ms AND c.requested_at_ms<=now_ms
  AND LEAST(c.expires_at_ms,c.retention_until_ms,a.admission_until_ms,approval.expires_at_ms,permit.expires_at_ms,g.expires*1000)>now_ms
  AND permit.issued_at_ms<=now_ms AND c.admission_until_ms=a.admission_until_ms
  AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=p_key
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=translate(encode(sha256(convert_to(p_key,'UTF8')||decode('00','hex')||convert_to(p_grant,'UTF8')),'base64'),'+/=','-_')
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=p_epoch::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=GREATEST(af.floor,df.floor)::text
  AND convert_from(c.route_ref,'UTF8')::jsonb->>'policyRevision'=d.revision::text
  AND NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_proofs proof WHERE proof.command_id=c.id)
 ORDER BY c.expires_at_ms,c.id LIMIT 1;
 END IF;
 IF chosen IS NULL THEN
  -- Empty replies never take a later ACL/command lock. Fence only their
  -- existing session and epoch; the postcommit 204 does not scan routes.
  SELECT e.security_epoch INTO actual_epoch FROM public.managed_support_status_epoch e WHERE e.singleton FOR SHARE;
  IF actual_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION 'route diagnostic epoch changed' USING ERRCODE='42501'; END IF;
  PERFORM public.managed_support_route_device_session(p_device,p_key,p_grant,p_session,p_generation,p_epoch,p_at);
 END IF;
 RETURN COALESCE(chosen,'');
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_device_lock(
 p_device text,p_key text,p_grant text,p_session text,p_generation bigint,p_epoch bigint,p_at bigint,p_id text,p_completed boolean)
RETURNS TABLE(command bytea,request_hash text,approval bytea,approval_hash text,approved_at_ms bigint,approval_until_ms bigint,
 permit bytea,permit_hash text,issued_at_ms bigint,permit_until_ms bigint,actor text,request_id text,grant_incarnation bigint,
 authority_until_ms bigint,check_count integer,state text,offer bytea,delivered_at_ms bigint,result bytea,receipt bytea,result_hash text,accepted_at_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE loc record; a record; s public.managed_support_route_diagnostic_approvals%ROWTYPE;
 p public.managed_support_route_diagnostic_permits%ROWTYPE; d public.managed_support_route_diagnostic_deliveries%ROWTYPE;
 r public.managed_support_route_diagnostic_results%ROWTYPE; session_until bigint; n bigint; now_ms bigint; expected_offer bytea;
BEGIN
 session_until:=public.managed_support_route_device_session(p_device,p_key,p_grant,p_session,p_generation,p_epoch,p_at);
 IF p_id IS NULL OR p_id !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR p_completed IS NULL THEN
  RAISE EXCEPTION 'route diagnostic device denied' USING ERRCODE='42501'; END IF;
 SELECT c.requested_by,c.request_id,c.device,c.input,c.request_hash,c.request_grant_incarnation,
  x.body_hash,x.admitted_at_ms,x.admission_until_ms INTO loc
 FROM public.managed_support_route_diagnostic_commands c JOIN public.managed_support_route_diagnostic_admissions x ON x.command_id=c.id
 WHERE c.id=p_id AND c.device=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'route diagnostic device denied' USING ERRCODE='42501'; END IF;
 -- Session account/device locks precede original ACL/epoch/floors/activation,
 -- device advisory, command advisory and command row. Reacquisition is safe.
 SELECT * INTO a FROM public.managed_support_route_control_scope(loc.requested_by,loc.request_id,p_device,loc.input,loc.body_hash,
  loc.admitted_at_ms,loc.admission_until_ms,p_epoch,p_at);
 IF a.command IS NULL OR a.state NOT IN('requested','completed') OR (a.state='completed' AND NOT p_completed)
  OR a.key_thumbprint IS DISTINCT FROM p_key OR a.binding_hash IS DISTINCT FROM translate(encode(sha256(convert_to(p_key,'UTF8')||decode('00','hex')||convert_to(p_grant,'UTF8')),'base64'),'+/=','-_')
  OR a.request_hash IS DISTINCT FROM loc.request_hash OR a.grant_incarnation IS DISTINCT FROM loc.request_grant_incarnation
  OR a.admission_until_ms IS DISTINCT FROM loc.admission_until_ms OR convert_from(a.command,'UTF8')::jsonb->>'commandId' IS DISTINCT FROM p_id
  OR EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_proofs proof WHERE proof.command_id=p_id) THEN
  RAISE EXCEPTION 'route diagnostic original denied' USING ERRCODE='42501'; END IF;
 SELECT q.* INTO s FROM public.managed_support_route_diagnostic_approvals q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR s.approval_hash IS DISTINCT FROM translate(encode(sha256(s.approval),'base64'),'+/=','-_')
  OR s.approved_at_ms<a.created_at_ms OR s.expires_at_ms>a.admission_until_ms THEN
  RAISE EXCEPTION 'route diagnostic CONFIG denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO n FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=loc.requested_by AND q.action='support.route-diagnostic.approve'
  AND q.target=p_device AND q.request_id=loc.request_id AND q.observed_at=s.approved_at_ms/1000 AND q.before_hash=a.request_hash AND q.after_hash=s.approval_hash AND q.outcome='allowed' FOR SHARE) checked;
 IF n<>1 THEN RAISE EXCEPTION 'route diagnostic CONFIG audit unavailable' USING ERRCODE='55000'; END IF;
 SELECT q.* INTO p FROM public.managed_support_route_diagnostic_permits q WHERE q.command_id=p_id FOR SHARE;
 IF NOT FOUND OR p.approval_hash IS DISTINCT FROM s.approval_hash OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_')
  OR p.issued_at_ms<s.approved_at_ms OR p.issued_at_ms-s.approved_at_ms>180000 OR p.expires_at_ms>s.expires_at_ms THEN
  RAISE EXCEPTION 'route diagnostic POLICY denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO n FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=loc.requested_by AND q.action='support.route-diagnostic.issue'
  AND q.target=p_device AND q.request_id=loc.request_id AND q.observed_at=p.issued_at_ms/1000 AND q.before_hash=s.approval_hash AND q.after_hash=p.permit_hash AND q.outcome='allowed' FOR SHARE) checked;
 IF n<>1 THEN RAISE EXCEPTION 'route diagnostic POLICY audit unavailable' USING ERRCODE='55000'; END IF;
 expected_offer:=convert_to('{"command":','UTF8')||a.command||convert_to(',"permit":','UTF8')||convert_to(to_json(convert_from(p.permit,'UTF8'))::text,'UTF8')||convert_to('}','UTF8');
 SELECT q.* INTO d FROM public.managed_support_route_diagnostic_deliveries q WHERE q.command_id=p_id FOR SHARE;
 IF FOUND THEN
  IF d.permit_hash IS DISTINCT FROM p.permit_hash OR d.offer IS DISTINCT FROM expected_offer OR d.delivered_at_ms<p.issued_at_ms OR d.delivered_at_ms>=p.expires_at_ms THEN
   RAISE EXCEPTION 'route diagnostic first delivery denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO n FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=p_device AND q.action='support.route-diagnostic.deliver'
   AND q.target=p_device AND q.request_id=loc.request_id AND q.observed_at=d.delivered_at_ms/1000 AND q.before_hash=p.permit_hash
   AND q.after_hash=translate(encode(sha256(d.offer),'base64'),'+/=','-_') AND q.outcome='allowed' FOR SHARE) checked;
  IF n<>1 THEN RAISE EXCEPTION 'route diagnostic delivery audit unavailable' USING ERRCODE='55000'; END IF;
 END IF;
 SELECT q.* INTO r FROM public.managed_support_route_diagnostic_results q WHERE q.command_id=p_id FOR SHARE;
 IF (a.state='completed') IS DISTINCT FROM (r.command_id IS NOT NULL) THEN RAISE EXCEPTION 'route diagnostic result state denied' USING ERRCODE='42501'; END IF;
 IF r.command_id IS NOT NULL THEN
  IF d.command_id IS NULL OR r.permit_hash IS DISTINCT FROM p.permit_hash OR r.result_hash IS DISTINCT FROM translate(encode(sha256(r.result),'base64'),'+/=','-_')
   OR r.accepted_at_ms<d.delivered_at_ms OR r.accepted_at_ms>=p.expires_at_ms THEN RAISE EXCEPTION 'route diagnostic first result denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO n FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=p_device AND q.action='support.route-diagnostic.result.accept'
   AND q.target=p_device AND q.request_id=loc.request_id AND q.observed_at=r.accepted_at_ms/1000 AND q.before_hash=p.permit_hash AND q.after_hash=r.result_hash AND q.outcome='allowed' FOR SHARE) checked;
  IF n<>1 THEN RAISE EXCEPTION 'route diagnostic result audit unavailable' USING ERRCODE='55000'; END IF;
 END IF;
 authority_until_ms:=LEAST(session_until,a.authority_until_ms,a.admission_until_ms,s.expires_at_ms,p.expires_at_ms);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF p.issued_at_ms>now_ms OR COALESCE(d.delivered_at_ms,0)>now_ms OR COALESCE(r.accepted_at_ms,0)>now_ms OR authority_until_ms<=now_ms THEN
  RAISE EXCEPTION 'route diagnostic device expired' USING ERRCODE='42501'; END IF;
 command:=a.command;request_hash:=a.request_hash;approval:=s.approval;approval_hash:=s.approval_hash;approved_at_ms:=s.approved_at_ms;approval_until_ms:=s.expires_at_ms;
 permit:=p.permit;permit_hash:=p.permit_hash;issued_at_ms:=p.issued_at_ms;permit_until_ms:=p.expires_at_ms;
 actor:=loc.requested_by;request_id:=loc.request_id;grant_incarnation:=a.grant_incarnation;check_count:=a.check_count;state:=a.state;
 offer:=COALESCE(d.offer,''::bytea);delivered_at_ms:=COALESCE(d.delivered_at_ms,0);result:=COALESCE(r.result,''::bytea);
 receipt:=COALESCE(r.receipt,''::bytea);result_hash:=COALESCE(r.result_hash,'');accepted_at_ms:=COALESCE(r.accepted_at_ms,0);
 RETURN NEXT;
END$$;

-- Fixed action helper; even a privileged fixture cannot substitute a silently
-- modified or suppressed required audit. No direct runtime EXECUTE.
CREATE OR REPLACE FUNCTION public.managed_support_route_device_audit(p_device text,p_action text,p_request text,p_at bigint,p_before text,p_after text)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE audited boolean;
BEGIN
 IF p_action NOT IN('support.route-diagnostic.deliver','support.route-diagnostic.deliver.retry','support.route-diagnostic.result.accept','support.route-diagnostic.result.accept.retry') THEN
  RAISE EXCEPTION 'route diagnostic audit denied' USING ERRCODE='42501'; END IF;
 WITH written AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p_device,p_action,p_device,p_request,p_at/1000,p_before,p_after,'allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(q.actor=p_device AND q.action=p_action AND q.target=p_device AND q.request_id=p_request
  AND q.observed_at=p_at/1000 AND q.before_hash=p_before AND q.after_hash=p_after AND q.outcome='allowed'),false) INTO audited FROM written q;
 IF NOT audited THEN RAISE EXCEPTION 'route diagnostic audit unavailable' USING ERRCODE='55000'; END IF;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_device_deliver(
 p_device text,p_key text,p_grant text,p_session text,p_generation bigint,p_epoch bigint,p_at bigint,p_id text,p_observed bigint)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; wire bytea; now_ms bigint; action text;
BEGIN
 SELECT * INTO a FROM public.managed_support_route_device_lock(p_device,p_key,p_grant,p_session,p_generation,p_epoch,p_at,p_id,false);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF p_observed IS NULL OR p_observed<p_at OR p_observed>now_ms OR p_observed<a.issued_at_ms OR p_observed<a.delivered_at_ms OR p_observed>=a.authority_until_ms THEN
  RAISE EXCEPTION 'route diagnostic delivery time denied' USING ERRCODE='42501'; END IF;
 wire:=convert_to('{"command":','UTF8')||a.command||convert_to(',"permit":','UTF8')||convert_to(to_json(convert_from(a.permit,'UTF8'))::text,'UTF8')||convert_to('}','UTF8');
 action:='support.route-diagnostic.deliver';
 IF octet_length(a.offer)=0 THEN
  INSERT INTO public.managed_support_route_diagnostic_deliveries(command_id,permit_hash,delivered_at_ms,offer) VALUES(p_id,a.permit_hash,p_observed,wire);
 ELSE action:=action||'.retry'; END IF;
 PERFORM public.managed_support_route_device_audit(p_device,action,a.request_id,p_observed,a.permit_hash,translate(encode(sha256(wire),'base64'),'+/=','-_'));
 SELECT * INTO a FROM public.managed_support_route_device_lock(p_device,p_key,p_grant,p_session,p_generation,p_epoch,p_at,p_id,false);
 RETURN a.authority_until_ms;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_device_complete(
 p_device text,p_key text,p_grant text,p_session text,p_generation bigint,p_epoch bigint,p_at bigint,p_id text,p_observed bigint,p_result bytea)
RETURNS TABLE(receipt bytea,authority_until_ms bigint) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; j json; item json; object jsonb; outcome text; code text; hash text; wire bytea; now_ms bigint; action text; n integer; decisive boolean:=false;
BEGIN
 SELECT * INTO a FROM public.managed_support_route_device_lock(p_device,p_key,p_grant,p_session,p_generation,p_epoch,p_at,p_id,true);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);
 IF p_observed IS NULL OR p_observed<p_at OR p_observed>now_ms OR p_observed<a.delivered_at_ms OR p_observed<a.issued_at_ms
  OR p_observed>=a.authority_until_ms OR octet_length(a.offer)=0 OR p_result IS NULL OR octet_length(p_result) NOT BETWEEN 1 AND 1024 THEN
  RAISE EXCEPTION 'route diagnostic result denied' USING ERRCODE='42501'; END IF;
 j:=convert_from(p_result,'UTF8')::json;object:=j::jsonb;
 IF json_typeof(j) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'route diagnostic result denied' USING ERRCODE='42501'; END IF;
 SELECT count(*) INTO n FROM json_each(j);
 IF n<>7 OR (SELECT count(*) FROM jsonb_object_keys(object))<>7
  OR object->'schemaVersion' IS DISTINCT FROM '1'::jsonb OR object->'action' IS DISTINCT FROM '"runtime.diagnostics.route.v1"'::jsonb
  OR object->'commandId' IS DISTINCT FROM to_jsonb(p_id) OR object->'requestHash' IS DISTINCT FROM to_jsonb(a.request_hash)
  OR object->'permitHash' IS DISTINCT FROM to_jsonb(a.permit_hash) OR json_typeof(j->'checks') IS DISTINCT FROM 'array'
  OR object->'outcome' NOT IN('"TRUE"'::jsonb,'"FALSE"'::jsonb,'"UNKNOWN"'::jsonb) OR object->'outcome' IS NULL THEN
  RAISE EXCEPTION 'route diagnostic result binding denied' USING ERRCODE='42501'; END IF;
 IF json_array_length(j->'checks') IS DISTINCT FROM a.check_count THEN RAISE EXCEPTION 'route diagnostic profile count denied' USING ERRCODE='42501'; END IF;
 FOR item IN SELECT value FROM json_array_elements(j->'checks') LOOP
  IF json_typeof(item) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'route diagnostic check denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO n FROM json_each(item);
  IF n<>2 OR (SELECT count(*) FROM jsonb_object_keys(item::jsonb))<>2 OR json_typeof(item->'outcome') IS DISTINCT FROM 'string' OR json_typeof(item->'code') IS DISTINCT FROM 'string' THEN
   RAISE EXCEPTION 'route diagnostic check denied' USING ERRCODE='42501'; END IF;
  outcome:=item->>'outcome';code:=item->>'code';
  IF NOT((outcome='TRUE' AND code='ok') OR(outcome='FALSE' AND code IN('dial_failed','check_timeout','tls_failed','ssh_banner_mismatch','request_failed','response_failed','http_response_mismatch','exit_evidence_invalid','exit_ip_mismatch','exit_country_mismatch'))
   OR(outcome='UNKNOWN' AND code IN('probe_unavailable','cancelled','check_timeout','unsupported','outbound_unavailable')) OR(outcome='SKIPPED' AND code='not_checked')) THEN
   RAISE EXCEPTION 'route diagnostic check denied' USING ERRCODE='42501'; END IF;
  decisive:=decisive OR outcome=object->>'outcome';
 END LOOP;
 IF object->>'outcome'<>'UNKNOWN' AND NOT decisive THEN RAISE EXCEPTION 'route diagnostic outcome denied' USING ERRCODE='42501'; END IF;
 hash:=translate(encode(sha256(p_result),'base64'),'+/=','-_');action:='support.route-diagnostic.result.accept';
 IF a.state='completed' THEN
  IF a.result IS DISTINCT FROM p_result OR a.result_hash IS DISTINCT FROM hash THEN RAISE EXCEPTION 'route diagnostic result conflict' USING ERRCODE='23505'; END IF;
  wire:=a.receipt;action:=action||'.retry';
 ELSE
  wire:=convert_to(format('{"acceptedAtMs":%s,"action":"runtime.diagnostics.route.v1","commandId":"%s","requestHash":"%s","resultHash":"%s","schemaVersion":1}',p_observed,p_id,a.request_hash,hash),'UTF8');
  INSERT INTO public.managed_support_route_diagnostic_results(command_id,result_hash,permit_hash,result,receipt,accepted_at_ms) VALUES(p_id,hash,a.permit_hash,p_result,wire,p_observed);
  UPDATE public.managed_support_route_diagnostic_commands SET state='completed' WHERE id=p_id AND state='requested';
  IF NOT FOUND THEN RAISE EXCEPTION 'route diagnostic result conflict' USING ERRCODE='23505'; END IF;
 END IF;
 PERFORM public.managed_support_route_device_audit(p_device,action,a.request_id,p_observed,a.permit_hash,hash);
 SELECT * INTO a FROM public.managed_support_route_device_lock(p_device,p_key,p_grant,p_session,p_generation,p_epoch,p_at,p_id,true);
 receipt:=wire;authority_until_ms:=a.authority_until_ms;RETURN NEXT;
END$$;

DO $$ DECLARE fn record; role_name text; BEGIN
 FOR fn IN SELECT p.oid::regprocedure AS name FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public' AND p.proname IN('managed_support_route_device_session','managed_support_route_device_audit','managed_support_route_device_candidate','managed_support_route_device_lock','managed_support_route_device_deliver','managed_support_route_device_complete') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn.name);
  FOR role_name IN SELECT rolname FROM pg_roles WHERE rolname IN('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker','syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',fn.name,role_name);
  END LOOP;
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_route_device_candidate(text,text,text,text,bigint,bigint,bigint,boolean),
 public.managed_support_route_device_lock(text,text,text,text,bigint,bigint,bigint,text,boolean),
 public.managed_support_route_device_deliver(text,text,text,text,bigint,bigint,bigint,text,bigint),
 public.managed_support_route_device_complete(text,text,text,text,bigint,bigint,bigint,text,bigint,bytea) TO syn443_identity_api;
