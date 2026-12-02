-- Exactly three restricted CONTROL entries. Explicit owner installation only.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'route diagnostic owner required' USING ERRCODE='42501'; END IF;
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_route_control_input(p_input bytea,p_device text)
RETURNS bytea LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE j jsonb; r jsonb; ref bytea; expected bytea;
BEGIN
 IF p_input IS NULL OR octet_length(p_input) NOT BETWEEN 1 AND 1024 THEN
  RAISE EXCEPTION 'route diagnostic input denied' USING ERRCODE='42501'; END IF;
 j:=convert_from(p_input,'UTF8')::jsonb;r:=j->'routeRef';
 IF jsonb_typeof(j) IS DISTINCT FROM 'object' OR jsonb_typeof(r) IS DISTINCT FROM 'object'
  OR j->>'action' IS DISTINCT FROM 'runtime.diagnostics.route.v1' OR j->>'schemaVersion' IS DISTINCT FROM '1'
  OR j->>'targetDevice' IS DISTINCT FROM p_device OR COALESCE(j->>'ttlSeconds','') !~ '^[0-9]{2,3}$'
  OR COALESCE(r->>'policyRevision','') !~ '^[1-9][0-9]{0,15}$' OR COALESCE(r->>'profileRevision','') !~ '^[1-9][0-9]{0,15}$'
  OR COALESCE(r->>'contentHash','') !~ '^[0-9a-f]{64}$'
  OR COALESCE(r->>'outboundTag','') !~ '^[a-z][a-z0-9._-]{0,63}$' OR COALESCE(r->>'profileId','') !~ '^[a-z][a-z0-9._-]{0,63}$' THEN
  RAISE EXCEPTION 'route diagnostic input denied' USING ERRCODE='42501'; END IF;
 IF (j->>'ttlSeconds')::integer NOT BETWEEN 60 AND 900 OR (r->>'policyRevision')::bigint>9007199254740991 OR (r->>'profileRevision')::bigint>9007199254740991 THEN
  RAISE EXCEPTION 'route diagnostic input denied' USING ERRCODE='42501'; END IF;
 ref:=convert_to(format('{"contentHash":"%s","outboundTag":"%s","policyRevision":%s,"profileId":"%s","profileRevision":%s}',
  r->>'contentHash',r->>'outboundTag',r->>'policyRevision',r->>'profileId',r->>'profileRevision'),'UTF8');
 expected:=convert_to('{"action":"runtime.diagnostics.route.v1","routeRef":','UTF8')||ref||
  convert_to(format(',"schemaVersion":1,"targetDevice":"%s","ttlSeconds":%s}',p_device,j->>'ttlSeconds'),'UTF8');
 IF expected IS DISTINCT FROM p_input THEN RAISE EXCEPTION 'route diagnostic input denied' USING ERRCODE='42501'; END IF;
 RETURN ref;
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_route_control_command(
 p_id text,p_device text,p_key text,p_binding text,p_epoch bigint,p_floor bigint,p_requested bigint,p_expires bigint,p_ref bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
 SELECT convert_to(format('{"action":"runtime.diagnostics.route.v1","authorizationBinding":"%s","commandId":"%s","expiresAtMs":%s,"keyThumbprint":"%s","requestedAtMs":%s,"revocationFloor":%s,"routeRef":',
 p_binding,p_id,p_expires,p_key,p_requested,p_floor),'UTF8')||p_ref||convert_to(format(',"schemaVersion":1,"securityEpoch":%s,"targetDevice":"%s"}',p_epoch,p_device),'UTF8')
$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_control_authority(
 p_actor text,p_device text,p_epoch bigint,p_at bigint,p_revision bigint)
RETURNS TABLE(key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,grant_incarnation bigint,authority_until_ms bigint,
 publication bytea,offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint)
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE account_id text; actual_account text; enabled boolean; active boolean; approved boolean; account_until bigint;
 acl_until bigint; grant_hash text; af bigint; df bigint; offline bigint; started timestamptz:=transaction_timestamp();
BEGIN
 IF session_user NOT IN ('syn443_control_api','syn443_identity_publisher','syn443_identity_api') OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user
  AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
  OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND pg_get_userbyid(d.datdba)=current_user)
  OR p_actor IS NULL OR p_actor !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_device IS NULL OR p_device !~ '^[A-Za-z0-9_-]{8,64}$'
  OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991 OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199253840991 THEN
  RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 SELECT d.owner INTO account_id FROM public.identity_devices d WHERE d.id=p_device;
 IF NOT FOUND THEN RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 SELECT a.enabled,a.valid_until,a.grant_hash INTO enabled,account_until,grant_hash FROM public.identity_accounts a WHERE a.owner=account_id FOR SHARE;
 IF NOT FOUND OR NOT enabled OR grant_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 SELECT d.owner,d.jkt,d.active,d.approved INTO actual_account,key_thumbprint,active,approved FROM public.identity_devices d WHERE d.id=p_device FOR SHARE;
 IF NOT FOUND OR actual_account IS DISTINCT FROM account_id OR NOT active OR NOT approved OR key_thumbprint !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 SELECT g.expires INTO acl_until FROM public.catalog_acl g WHERE g.actor=p_actor AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=p_device FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 SELECT e.security_epoch INTO security_epoch FROM public.managed_support_status_epoch e WHERE e.singleton FOR SHARE;
 IF NOT FOUND OR security_epoch IS DISTINCT FROM p_epoch THEN RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 SELECT a.floor,d.floor,i.incarnation INTO af,df,grant_incarnation FROM public.managed_support_status_account_floors a,
  public.managed_support_status_device_floors d,public.managed_support_route_diagnostic_incarnations i
 WHERE a.owner=account_id AND d.device=p_device AND i.actor=p_actor AND i.action='support.route-diagnostic.request'
  AND i.target_kind='device' AND i.target_id=p_device FOR SHARE OF a,d,i;
 IF NOT FOUND OR af NOT BETWEEN 1 AND 9007199254740991 OR df NOT BETWEEN 1 AND 9007199254740991 OR grant_incarnation NOT BETWEEN 1 AND 9007199254740991
  OR account_until NOT BETWEEN 1 AND 9007199254740 OR acl_until NOT BETWEEN 1 AND 9007199254740 THEN
  RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 SELECT CASE WHEN octet_length(d.publication) BETWEEN 1 AND 524352 THEN d.publication ELSE NULL END,d.offline_until,
  a.envelope_hash,a.activation_generation,a.received_at_ms INTO publication,offline,activation_hash,activation_generation,activation_at_ms
 FROM public.identity_devices d JOIN public.identity_policy_activation a ON a.device=d.id
 WHERE d.id=p_device AND d.owner=account_id AND d.jkt=key_thumbprint AND d.revision=p_revision AND d.publication_grant_hash=grant_hash
  AND a.policy_revision=p_revision AND a.active_policy_revision=p_revision AND a.outcome IN('committed','degraded') FOR SHARE OF d,a;
 IF NOT FOUND OR publication IS NULL OR offline NOT BETWEEN 1 AND 9007199254740
  OR activation_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' OR activation_generation NOT BETWEEN 1 AND 9007199254740991
  OR activation_at_ms NOT BETWEEN 1 AND p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'route diagnostic active policy denied' USING ERRCODE='42501'; END IF;
 offline_until_ms:=offline*1000;authority_until_ms:=LEAST(account_until,acl_until,offline)*1000;
 IF authority_until_ms<=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint) THEN
  RAISE EXCEPTION 'route diagnostic authority denied' USING ERRCODE='42501'; END IF;
 binding_hash:=translate(encode(sha256(convert_to(key_thumbprint,'UTF8')||decode('00','hex')||convert_to(grant_hash,'UTF8')),'base64'),'+/=','-_');
 revocation_floor:=GREATEST(af,df);RETURN NEXT;
END$$;

-- Private shared locking/read core. Only definer wrappers can reach it; no
-- caller-selected action or target kind. It never returns the original proof.
CREATE OR REPLACE FUNCTION public.managed_support_route_control_scope(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,state text,key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,grant_incarnation bigint,authority_until_ms bigint,
 publication bytea,offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint,check_count integer,request_hash text,created_at_ms bigint,admission_until_ms bigint)
LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; c public.managed_support_route_diagnostic_commands%ROWTYPE; original public.managed_support_route_diagnostic_admissions%ROWTYPE;
 ref bytea; expected_body bytea; expected_command bytea; exact_id text; now_ms bigint; n bigint; existed boolean; started timestamptz:=transaction_timestamp();
BEGIN
 IF p_request IS NULL OR p_request !~ '^[A-Za-z0-9_-]{24,128}$' OR p_body_hash IS NULL OR p_body_hash !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_accepted IS NULL OR p_accepted NOT BETWEEN 1 AND 9007199253840991 OR p_accepted%1000<>0
  OR p_principal_until IS NULL OR p_principal_until<=p_accepted OR p_principal_until>p_accepted+180000
  OR p_at IS NULL OR p_at<p_accepted OR p_at>=p_principal_until THEN RAISE EXCEPTION 'route diagnostic scope denied' USING ERRCODE='42501'; END IF;
 ref:=public.managed_support_route_control_input(p_input,p_device);
 expected_body:=convert_to('{"action":"support.route-diagnostic.request","payload":','UTF8')||p_input||convert_to(format(',"requestId":"%s","version":1}',p_request),'UTF8');
 IF p_body_hash IS DISTINCT FROM translate(encode(sha256(expected_body),'base64'),'+/=','-_') THEN RAISE EXCEPTION 'route diagnostic scope denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_route_control_authority(p_actor,p_device,p_epoch,p_at,(convert_from(ref,'UTF8')::jsonb->>'policyRevision')::bigint);
 PERFORM pg_advisory_xact_lock(hashtextextended('support-route-diagnostic/device/'||p_device,0));
 exact_id:=translate(encode(sha256(convert_to('support.route-diagnostic.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(p_request,'UTF8')),'base64'),'+/=','-_');
 PERFORM pg_advisory_xact_lock(hashtextextended('support-route-diagnostic/'||exact_id,0));
 SELECT q.* INTO c FROM public.managed_support_route_diagnostic_commands q WHERE q.id=exact_id FOR UPDATE;
 existed:=FOUND;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 authority_until_ms:=LEAST(a.authority_until_ms,p_principal_until);
 IF authority_until_ms<=now_ms THEN RAISE EXCEPTION 'route diagnostic scope denied' USING ERRCODE='42501'; END IF;
 IF existed THEN
  SELECT q.* INTO original FROM public.managed_support_route_diagnostic_admissions q WHERE q.command_id=exact_id FOR SHARE;
  IF NOT FOUND OR c.admission_until_ms IS NULL OR c.admission_until_ms IS DISTINCT FROM original.admission_until_ms
   OR c.request_grant_incarnation IS DISTINCT FROM a.grant_incarnation OR c.device IS DISTINCT FROM p_device OR c.requested_by IS DISTINCT FROM p_actor OR c.request_id IS DISTINCT FROM p_request THEN
   RAISE EXCEPTION 'route diagnostic original authority denied' USING ERRCODE='42501'; END IF;
  IF c.input IS DISTINCT FROM p_input OR c.route_ref IS DISTINCT FROM ref OR original.body_hash IS DISTINCT FROM p_body_hash THEN
   RAISE EXCEPTION 'route diagnostic request conflict' USING ERRCODE='23505'; END IF;
  expected_command:=public.managed_support_route_control_command(exact_id,p_device,a.key_thumbprint,a.binding_hash,a.security_epoch,a.revocation_floor,c.requested_at_ms,c.expires_at_ms,ref);
  IF c.command IS DISTINCT FROM expected_command OR c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_')
   OR c.input_hash IS DISTINCT FROM translate(encode(sha256(p_input),'base64'),'+/=','-_')
   OR c.expires_at_ms-c.requested_at_ms<>(convert_from(p_input,'UTF8')::jsonb->>'ttlSeconds')::bigint*1000
   OR c.requested_at_ms>now_ms OR LEAST(c.expires_at_ms,c.admission_until_ms,c.retention_until_ms)<=now_ms THEN
   RAISE EXCEPTION 'route diagnostic original authority denied' USING ERRCODE='42501'; END IF;
  SELECT count(*) INTO n FROM(SELECT q.id FROM public.catalog_audit q WHERE q.actor=p_actor AND q.action='support.route-diagnostic.request'
   AND q.target=p_device AND q.request_id=p_request AND q.observed_at=c.created_at_ms/1000
   AND q.before_hash=c.input_hash AND q.after_hash=c.request_hash AND q.outcome='allowed' FOR SHARE) q;
  IF n<>1 THEN RAISE EXCEPTION 'route diagnostic original audit unavailable' USING ERRCODE='55000'; END IF;
  command:=c.command;state:=c.state;check_count:=c.check_count;request_hash:=c.request_hash;created_at_ms:=c.created_at_ms;admission_until_ms:=c.admission_until_ms;
  authority_until_ms:=LEAST(authority_until_ms,c.expires_at_ms,c.admission_until_ms);
 ELSE
  command:=NULL;state:='';check_count:=0;request_hash:='';created_at_ms:=0;admission_until_ms:=0;
 END IF;
 key_thumbprint:=a.key_thumbprint;binding_hash:=a.binding_hash;security_epoch:=a.security_epoch;revocation_floor:=a.revocation_floor;grant_incarnation:=a.grant_incarnation;
 publication:=a.publication;offline_until_ms:=a.offline_until_ms;activation_hash:=a.activation_hash;activation_generation:=a.activation_generation;activation_at_ms:=a.activation_at_ms;
 RETURN NEXT;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_control_candidate(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,state text,key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,grant_incarnation bigint,authority_until_ms bigint,
 publication bytea,offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint,check_count integer,request_hash text,created_at_ms bigint,admission_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'syn443_control_api' THEN RAISE EXCEPTION 'route diagnostic CONTROL required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT * FROM public.managed_support_route_control_scope(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at);
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_route_control_fence(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,state text,key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,grant_incarnation bigint,authority_until_ms bigint,
 publication bytea,offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint,check_count integer,request_hash text,created_at_ms bigint,admission_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record;
BEGIN
 IF session_user<>'syn443_control_api' THEN RAISE EXCEPTION 'route diagnostic CONTROL required' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_route_control_scope(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at);
 IF a.command IS NULL THEN RAISE EXCEPTION 'route diagnostic original required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT a.command,a.state,a.key_thumbprint,a.binding_hash,a.security_epoch,a.revocation_floor,a.grant_incarnation,a.authority_until_ms,
  a.publication,a.offline_until_ms,a.activation_hash,a.activation_generation,a.activation_at_ms,a.check_count,a.request_hash,a.created_at_ms,a.admission_until_ms;
END$$;
-- Retire the earlier per-call-clock overload when an owner reapplies this
-- additive schema. Only the fixed fifteen-argument entry is executable.
DROP FUNCTION IF EXISTS public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint);
-- CONTROL receives metadata only. The owner-private scope may inspect the
-- enrollment row, but no callable CONTROL wrapper returns its ciphertext.
CREATE OR REPLACE FUNCTION public.managed_support_route_control_candidate_projection(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,state text,key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,grant_incarnation bigint,authority_until_ms bigint,
 offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint,check_count integer,request_hash text,created_at_ms bigint,admission_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'syn443_control_api' THEN RAISE EXCEPTION 'route diagnostic CONTROL required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT a.command,a.state,a.key_thumbprint,a.binding_hash,a.security_epoch,a.revocation_floor,a.grant_incarnation,a.authority_until_ms,
  a.offline_until_ms,a.activation_hash,a.activation_generation,a.activation_at_ms,a.check_count,a.request_hash,a.created_at_ms,a.admission_until_ms
 FROM public.managed_support_route_control_scope(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at) a;
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_route_control_fence_projection(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(command bytea,state text,key_thumbprint text,binding_hash text,security_epoch bigint,revocation_floor bigint,grant_incarnation bigint,authority_until_ms bigint,
 offline_until_ms bigint,activation_hash text,activation_generation bigint,activation_at_ms bigint,check_count integer,request_hash text,created_at_ms bigint,admission_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record;
BEGIN
 IF session_user<>'syn443_control_api' THEN RAISE EXCEPTION 'route diagnostic CONTROL required' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_route_control_scope(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at);
 IF a.command IS NULL THEN RAISE EXCEPTION 'route diagnostic original required' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT a.command,a.state,a.key_thumbprint,a.binding_hash,a.security_epoch,a.revocation_floor,a.grant_incarnation,a.authority_until_ms,
  a.offline_until_ms,a.activation_hash,a.activation_generation,a.activation_at_ms,a.check_count,a.request_hash,a.created_at_ms,a.admission_until_ms;
END$$;

CREATE OR REPLACE FUNCTION public.managed_support_route_control_admit(
 p_actor text,p_request text,p_device text,p_input bytea,p_body_hash text,p_accepted bigint,p_principal_until bigint,p_epoch bigint,p_at bigint,
 p_sealed bytea,p_activation_hash text,p_check_count integer,p_policy_until bigint,p_retention bigint,p_requested_at bigint)
RETURNS TABLE(command bytea,state text,response_until_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a record; c public.managed_support_route_diagnostic_commands%ROWTYPE; exact_id text; ref bytea; input_hash text;
 now_ms bigint; created_ms bigint; expires_ms bigint; proof_until bigint; ttl bigint; audited boolean; audit_action text; existed boolean; canonical_command bytea;
 started timestamptz:=transaction_timestamp();
BEGIN
 IF session_user<>'syn443_control_api' THEN RAISE EXCEPTION 'route diagnostic CONTROL required' USING ERRCODE='42501'; END IF;
 IF p_sealed IS NULL OR octet_length(p_sealed) NOT BETWEEN 29 AND 65564 OR p_check_count IS NULL OR p_check_count NOT BETWEEN 1 AND 4
  OR p_policy_until IS NULL OR p_policy_until NOT BETWEEN 1 AND 9007199254740991
  OR p_retention IS NULL OR p_retention NOT BETWEEN 900000 AND 2592000000
  OR p_requested_at IS NULL OR p_requested_at NOT BETWEEN 1 AND 9007199253840991 OR p_requested_at<p_at THEN
  RAISE EXCEPTION 'route diagnostic admission denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO a FROM public.managed_support_route_control_scope(p_actor,p_request,p_device,p_input,p_body_hash,p_accepted,p_principal_until,p_epoch,p_at);
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 IF p_requested_at>now_ms OR p_activation_hash IS DISTINCT FROM a.activation_hash OR p_policy_until>a.authority_until_ms OR p_policy_until<=now_ms THEN
  RAISE EXCEPTION 'route diagnostic policy binding denied' USING ERRCODE='42501'; END IF;
 exact_id:=translate(encode(sha256(convert_to('support.route-diagnostic.request','UTF8')||decode('00','hex')||convert_to(p_actor,'UTF8')||decode('00','hex')||convert_to(p_request,'UTF8')),'base64'),'+/=','-_');
 existed:=a.command IS NOT NULL;
 IF existed THEN
  SELECT q.* INTO c FROM public.managed_support_route_diagnostic_commands q WHERE q.id=exact_id;
  IF c.check_count IS DISTINCT FROM p_check_count THEN RAISE EXCEPTION 'route diagnostic profile conflict' USING ERRCODE='23505'; END IF;
  audit_action:='support.route-diagnostic.request.retry';response_until_ms:=LEAST(a.authority_until_ms,p_policy_until);
 ELSE
  IF current_setting('transaction_isolation')<>'read committed' OR LEAST(a.authority_until_ms,p_policy_until)-now_ms<60000 THEN
   RAISE EXCEPTION 'route diagnostic admission denied' USING ERRCODE='42501'; END IF;
  IF EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_commands q
   JOIN public.catalog_acl g ON g.actor=q.requested_by AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=q.device
   JOIN public.managed_support_route_diagnostic_incarnations i ON (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id) AND i.incarnation=q.request_grant_incarnation
   LEFT JOIN public.managed_support_route_diagnostic_approvals ca ON ca.command_id=q.id LEFT JOIN public.managed_support_route_diagnostic_permits pp ON pp.command_id=q.id
   WHERE q.device=p_device AND q.state='requested' AND q.expires_at_ms>now_ms AND g.expires>now_ms/1000
    AND(q.admission_until_ms IS NULL OR q.admission_until_ms>now_ms) AND(ca.command_id IS NULL OR ca.expires_at_ms>now_ms) AND(pp.command_id IS NULL OR pp.expires_at_ms>now_ms)
    AND convert_from(q.command,'UTF8')::jsonb->>'keyThumbprint'=a.key_thumbprint AND convert_from(q.command,'UTF8')::jsonb->>'authorizationBinding'=a.binding_hash
    AND convert_from(q.command,'UTF8')::jsonb->>'securityEpoch'=a.security_epoch::text AND convert_from(q.command,'UTF8')::jsonb->>'revocationFloor'=a.revocation_floor::text
    AND convert_from(q.route_ref,'UTF8')::jsonb->>'policyRevision'=convert_from(p_input,'UTF8')::jsonb->'routeRef'->>'policyRevision'
    AND convert_from(q.route_ref,'UTF8')::jsonb->>'contentHash'=convert_from(p_input,'UTF8')::jsonb->'routeRef'->>'contentHash') THEN
   RAISE EXCEPTION 'route diagnostic pending slot full' USING ERRCODE='23505'; END IF;
  -- Authority time conservatively includes the BEGIN round trip. The new
  -- immutable request time is the separately bounded fresh caller sample,
  -- so that conservatism cannot create a command in the caller's future.
  created_ms:=p_requested_at;
  ttl:=(convert_from(p_input,'UTF8')::jsonb->>'ttlSeconds')::bigint;
  expires_ms:=created_ms+ttl*1000;
  IF created_ms>9007199253840991 OR expires_ms+p_retention>9007199254740991 THEN RAISE EXCEPTION 'route diagnostic time denied' USING ERRCODE='42501'; END IF;
  ref:=public.managed_support_route_control_input(p_input,p_device);input_hash:=translate(encode(sha256(p_input),'base64'),'+/=','-_');
  canonical_command:=public.managed_support_route_control_command(exact_id,p_device,a.key_thumbprint,a.binding_hash,a.security_epoch,a.revocation_floor,created_ms,expires_ms,ref);
  proof_until:=LEAST(p_principal_until,p_accepted+180000,a.authority_until_ms,p_policy_until,expires_ms);
  INSERT INTO public.managed_support_route_diagnostic_commands(id,device,requested_by,request_id,input,input_hash,request_hash,route_ref,check_count,retention_until_ms,command,
   request_grant_incarnation,requested_at_ms,created_at_ms,expires_at_ms,state,admission_until_ms)
  VALUES(exact_id,p_device,p_actor,p_request,p_input,input_hash,translate(encode(sha256(canonical_command),'base64'),'+/=','-_'),ref,p_check_count,expires_ms+p_retention,canonical_command,
   a.grant_incarnation,created_ms,created_ms,expires_ms,'requested',proof_until) RETURNING * INTO c;
  INSERT INTO public.managed_support_route_diagnostic_admissions(command_id,body_hash,receipt_hash,admitted_at_ms,admission_until_ms)
   VALUES(exact_id,p_body_hash,translate(encode(sha256(p_sealed),'base64'),'+/=','-_'),p_accepted,proof_until);
  INSERT INTO public.managed_support_route_diagnostic_proofs VALUES(exact_id,p_sealed);
  audit_action:='support.route-diagnostic.request';response_until_ms:=proof_until;
 END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 WITH written AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES(p_actor,audit_action,p_device,p_request,CASE WHEN existed THEN now_ms/1000 ELSE c.created_at_ms/1000 END,c.input_hash,c.request_hash,'allowed') RETURNING *)
 SELECT count(*)=1 AND COALESCE(bool_and(w.actor=p_actor AND w.action=audit_action AND w.target=p_device AND w.request_id=p_request
  AND w.before_hash=c.input_hash AND w.after_hash=c.request_hash AND w.outcome='allowed'
  AND w.observed_at=CASE WHEN existed THEN now_ms/1000 ELSE c.created_at_ms/1000 END),false) INTO audited FROM written w;
 IF NOT audited THEN RAISE EXCEPTION 'route diagnostic audit unavailable' USING ERRCODE='55000'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM(clock_timestamp()-started))*1000)::bigint);
 IF response_until_ms<=now_ms OR NOT existed AND LEAST(a.authority_until_ms,p_policy_until)-now_ms<60000 THEN
  RAISE EXCEPTION 'route diagnostic admission expired' USING ERRCODE='42501'; END IF;
 command:=c.command;state:=c.state;RETURN NEXT;
END$$;


REVOKE ALL ON FUNCTION public.managed_support_route_control_input(bytea,text),public.managed_support_route_control_command(text,text,text,text,bigint,bigint,bigint,bigint,bytea),public.managed_support_route_control_authority(text,text,bigint,bigint,bigint),public.managed_support_route_control_scope(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_candidate(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
 ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
  'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_control_input(bytea,text),public.managed_support_route_control_command(text,text,text,text,bigint,bigint,bigint,bigint,bytea),public.managed_support_route_control_authority(text,text,bigint,bigint,bigint),public.managed_support_route_control_scope(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_candidate(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_route_control_candidate_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_fence_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint) FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
 ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
  'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_control_candidate_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_fence_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint) FROM %I',role_name);
 END LOOP;
END$$;
GRANT EXECUTE ON FUNCTION public.managed_support_route_control_candidate_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_fence_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint),public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint,bigint) TO syn443_control_api;
