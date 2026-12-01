-- Additive owner-only route-diagnostic storage. No runtime install/grants.
-- Requires existing identity/catalogue and status
-- epoch/floor schema; it does not install any runtime API or SQL grants.
DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=current_database() AND current_user=pg_get_userbyid(datdba) AND session_user=pg_get_userbyid(datdba)) THEN RAISE EXCEPTION 'route diagnostic owner required' USING ERRCODE='42501'; END IF; END$$;
CREATE SEQUENCE IF NOT EXISTS public.managed_support_route_diagnostic_incarnation_sequence
 AS bigint MINVALUE 1 MAXVALUE 9007199254740991 NO CYCLE;
CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_incarnations(
 actor text NOT NULL, action text NOT NULL CHECK(action='support.route-diagnostic.request'),
 target_kind text NOT NULL CHECK(target_kind='device'), target_id text NOT NULL,
 incarnation bigint NOT NULL CHECK(incarnation BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(actor,action,target_kind,target_id),
 FOREIGN KEY(actor,action,target_kind,target_id)
 REFERENCES public.catalog_acl(actor,action,target_kind,target_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
CREATE OR REPLACE FUNCTION public.managed_support_route_diagnostic_incarnation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,NEW.expires) IS NOT DISTINCT FROM
     (OLD.actor,OLD.action,OLD.target_kind,OLD.target_id,OLD.expires) THEN RETURN NEW; END IF;
  IF OLD.action='support.route-diagnostic.request' AND OLD.target_kind='device' THEN
   DELETE FROM public.managed_support_route_diagnostic_incarnations
    WHERE (actor,action,target_kind,target_id)=(OLD.actor,OLD.action,OLD.target_kind,OLD.target_id);
  END IF;
 END IF;
 IF NEW.action='support.route-diagnostic.request' AND NEW.target_kind='device' THEN
  INSERT INTO public.managed_support_route_diagnostic_incarnations(actor,action,target_kind,target_id,incarnation)
  VALUES(NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,nextval('public.managed_support_route_diagnostic_incarnation_sequence'::regclass));
 END IF;
 RETURN NEW;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_route_diagnostic_incarnation() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_route_diagnostic_incarnation_change ON public.catalog_acl;
CREATE TRIGGER managed_support_route_diagnostic_incarnation_change
 AFTER INSERT OR UPDATE OF actor,action,target_kind,target_id,expires ON public.catalog_acl
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_diagnostic_incarnation();
INSERT INTO public.managed_support_route_diagnostic_incarnations(actor,action,target_kind,target_id,incarnation)
 SELECT g.actor,g.action,g.target_kind,g.target_id,nextval('public.managed_support_route_diagnostic_incarnation_sequence'::regclass)
 FROM public.catalog_acl g WHERE g.action='support.route-diagnostic.request' AND g.target_kind='device' AND NOT EXISTS
 (SELECT 1 FROM public.managed_support_route_diagnostic_incarnations i
  WHERE (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id));

CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_commands(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),
 device text NOT NULL REFERENCES public.identity_devices(id) ON DELETE CASCADE,
 requested_by text NOT NULL, request_id text NOT NULL,
 input bytea NOT NULL CHECK(octet_length(input) BETWEEN 1 AND 1024),
 input_hash text NOT NULL, request_hash text NOT NULL,
 route_ref bytea NOT NULL CHECK(octet_length(route_ref) BETWEEN 1 AND 512),
 check_count integer NOT NULL CHECK(check_count BETWEEN 1 AND 4),
 retention_until_ms bigint NOT NULL CHECK(retention_until_ms BETWEEN 1 AND 9007199254740991),
 command bytea NOT NULL CHECK(octet_length(command) BETWEEN 1 AND 1024),
 request_grant_incarnation bigint NOT NULL CHECK(request_grant_incarnation BETWEEN 1 AND 9007199254740991),
 requested_at_ms bigint NOT NULL CHECK(requested_at_ms BETWEEN 1 AND 9007199254740991),
 created_at_ms bigint NOT NULL CHECK(created_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 state text NOT NULL CHECK(state IN ('requested','completed','canceled','expired')),
 UNIQUE(requested_by,request_id),
 CHECK(expires_at_ms-requested_at_ms BETWEEN 60000 AND 900000),
 CHECK((expires_at_ms-requested_at_ms)%1000=0),
 CHECK(created_at_ms>=requested_at_ms AND created_at_ms<expires_at_ms),
 CHECK(retention_until_ms-expires_at_ms BETWEEN 900000 AND 2592000000)
);
-- NULL preserves explicit owner fixtures. Restricted admission must set the
-- immutable shortest original authorization window and its matching sidecar.
ALTER TABLE public.managed_support_route_diagnostic_commands
 ADD COLUMN IF NOT EXISTS admission_until_ms bigint CHECK(admission_until_ms BETWEEN 1 AND 9007199254740991);
CREATE INDEX IF NOT EXISTS managed_support_route_diagnostic_expiry ON public.managed_support_route_diagnostic_commands(expires_at_ms,id);
CREATE INDEX IF NOT EXISTS managed_support_route_diagnostic_pending_device ON public.managed_support_route_diagnostic_commands(device,expires_at_ms,id) WHERE state='requested';
CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_approvals(
 command_id text PRIMARY KEY REFERENCES public.managed_support_route_diagnostic_commands(id) ON DELETE CASCADE,
 approval bytea NOT NULL CHECK(octet_length(approval) BETWEEN 1 AND 2048), approval_hash text NOT NULL,
 approved_at_ms bigint NOT NULL CHECK(approved_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 CHECK(approved_at_ms<expires_at_ms)
);
CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_permits(
 command_id text PRIMARY KEY REFERENCES public.managed_support_route_diagnostic_commands(id) ON DELETE CASCADE,
 approval_hash text NOT NULL,
 permit bytea NOT NULL CHECK(octet_length(permit) BETWEEN 1 AND 2048), permit_hash text NOT NULL,
 issued_at_ms bigint NOT NULL CHECK(issued_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 CHECK(issued_at_ms<expires_at_ms)
);
CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_deliveries(
 command_id text PRIMARY KEY REFERENCES public.managed_support_route_diagnostic_commands(id) ON DELETE CASCADE,
 permit_hash text NOT NULL, delivered_at_ms bigint NOT NULL CHECK(delivered_at_ms BETWEEN 1 AND 9007199254740991),
 offer bytea NOT NULL CHECK(octet_length(offer) BETWEEN 1 AND 4096)
);
CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_results(
 command_id text PRIMARY KEY REFERENCES public.managed_support_route_diagnostic_commands(id) ON DELETE CASCADE,
 result_hash text NOT NULL, permit_hash text NOT NULL,
 result bytea NOT NULL CHECK(octet_length(result) BETWEEN 1 AND 1024),
 receipt bytea NOT NULL CHECK(octet_length(receipt) BETWEEN 1 AND 1024),
 accepted_at_ms bigint NOT NULL CHECK(accepted_at_ms BETWEEN 1 AND 9007199254740991)
);
REVOKE ALL ON public.managed_support_route_diagnostic_commands,public.managed_support_route_diagnostic_permits,
 public.managed_support_route_diagnostic_results,public.managed_support_route_diagnostic_incarnations,
 public.managed_support_route_diagnostic_approvals,public.managed_support_route_diagnostic_deliveries FROM PUBLIC;
REVOKE ALL ON SEQUENCE public.managed_support_route_diagnostic_incarnation_sequence FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_route_diagnostic_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_TABLE_NAME<>'managed_support_route_diagnostic_commands' THEN
  IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_commands WHERE id=OLD.command_id) THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'immutable support route diagnostic record';
 END IF;
 IF (to_jsonb(NEW)-'state') IS DISTINCT FROM (to_jsonb(OLD)-'state')
    OR OLD.state<>'requested' OR NEW.state NOT IN ('completed','canceled','expired') THEN
  RAISE EXCEPTION 'immutable support route diagnostic command';
 END IF;
 RETURN NEW;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_route_diagnostic_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_route_diagnostic_command_guard ON public.managed_support_route_diagnostic_commands;
CREATE TRIGGER managed_support_route_diagnostic_command_guard BEFORE UPDATE ON public.managed_support_route_diagnostic_commands
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_diagnostic_immutable();
DROP TRIGGER IF EXISTS managed_support_route_diagnostic_permit_guard ON public.managed_support_route_diagnostic_permits;
CREATE TRIGGER managed_support_route_diagnostic_permit_guard BEFORE UPDATE OR DELETE ON public.managed_support_route_diagnostic_permits
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_diagnostic_immutable();
DROP TRIGGER IF EXISTS managed_support_route_diagnostic_result_guard ON public.managed_support_route_diagnostic_results;
CREATE TRIGGER managed_support_route_diagnostic_result_guard BEFORE UPDATE OR DELETE ON public.managed_support_route_diagnostic_results
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_diagnostic_immutable();

DROP TRIGGER IF EXISTS managed_support_route_diagnostic_approval_guard ON public.managed_support_route_diagnostic_approvals;
CREATE TRIGGER managed_support_route_diagnostic_approval_guard BEFORE UPDATE OR DELETE ON public.managed_support_route_diagnostic_approvals
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_diagnostic_immutable();
DROP TRIGGER IF EXISTS managed_support_route_diagnostic_delivery_guard ON public.managed_support_route_diagnostic_deliveries;
CREATE TRIGGER managed_support_route_diagnostic_delivery_guard BEFORE UPDATE OR DELETE ON public.managed_support_route_diagnostic_deliveries
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_diagnostic_immutable();

CREATE OR REPLACE FUNCTION public.managed_support_route_diagnostic_consistent() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE exact_id text; c public.managed_support_route_diagnostic_commands%ROWTYPE;
 a public.managed_support_route_diagnostic_approvals%ROWTYPE; p public.managed_support_route_diagnostic_permits%ROWTYPE;
 d public.managed_support_route_diagnostic_deliveries%ROWTYPE; r public.managed_support_route_diagnostic_results%ROWTYPE;
 expected bytea;
BEGIN
 IF TG_TABLE_NAME='managed_support_route_diagnostic_commands' THEN
  IF TG_OP='DELETE' THEN exact_id:=OLD.id; ELSE exact_id:=NEW.id; END IF;
 ELSIF TG_OP='DELETE' THEN exact_id:=OLD.command_id; ELSE exact_id:=NEW.command_id; END IF;
 SELECT * INTO c FROM public.managed_support_route_diagnostic_commands WHERE id=exact_id;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO a FROM public.managed_support_route_diagnostic_approvals WHERE command_id=exact_id;
 SELECT * INTO p FROM public.managed_support_route_diagnostic_permits WHERE command_id=exact_id;
 SELECT * INTO d FROM public.managed_support_route_diagnostic_deliveries WHERE command_id=exact_id;
 SELECT * INTO r FROM public.managed_support_route_diagnostic_results WHERE command_id=exact_id;
 IF c.request_hash IS DISTINCT FROM translate(encode(sha256(c.command),'base64'),'+/=','-_')
  OR c.input_hash IS DISTINCT FROM translate(encode(sha256(c.input),'base64'),'+/=','-_')
  OR convert_from(c.command,'UTF8')::jsonb->>'action' IS DISTINCT FROM 'runtime.diagnostics.route.v1'
  OR convert_from(c.command,'UTF8')::jsonb->>'commandId' IS DISTINCT FROM c.id
  OR convert_from(c.command,'UTF8')::jsonb->>'targetDevice' IS DISTINCT FROM c.device
  OR convert_from(c.command,'UTF8')::jsonb->'routeRef' IS DISTINCT FROM convert_from(c.route_ref,'UTF8')::jsonb
  OR (c.state='completed') IS DISTINCT FROM (r.command_id IS NOT NULL) THEN
  RAISE EXCEPTION 'inconsistent route diagnostic command' USING ERRCODE='23514'; END IF;
 IF a.command_id IS NOT NULL AND (a.approved_at_ms<c.requested_at_ms OR a.expires_at_ms>c.expires_at_ms
  OR a.approval_hash IS DISTINCT FROM translate(encode(sha256(a.approval),'base64'),'+/=','-_')) THEN
  RAISE EXCEPTION 'inconsistent route diagnostic approval' USING ERRCODE='23514'; END IF;
 IF p.command_id IS NOT NULL AND (a.command_id IS NULL OR p.approval_hash IS DISTINCT FROM a.approval_hash
  OR p.issued_at_ms<a.approved_at_ms OR p.issued_at_ms-a.approved_at_ms>180000 OR p.expires_at_ms>a.expires_at_ms
  OR p.permit_hash IS DISTINCT FROM translate(encode(sha256(p.permit),'base64'),'+/=','-_')) THEN
  RAISE EXCEPTION 'inconsistent route diagnostic permit' USING ERRCODE='23514'; END IF;
 IF d.command_id IS NOT NULL AND (p.command_id IS NULL OR d.permit_hash IS DISTINCT FROM p.permit_hash
  OR d.delivered_at_ms<p.issued_at_ms OR d.delivered_at_ms>=p.expires_at_ms) THEN
  RAISE EXCEPTION 'inconsistent route diagnostic delivery' USING ERRCODE='23514'; END IF;
 IF r.command_id IS NOT NULL THEN
  IF d.command_id IS NULL OR r.accepted_at_ms<d.delivered_at_ms OR r.accepted_at_ms>=p.expires_at_ms
   OR r.permit_hash IS DISTINCT FROM p.permit_hash OR r.result_hash IS DISTINCT FROM translate(encode(sha256(r.result),'base64'),'+/=','-_') THEN
   RAISE EXCEPTION 'inconsistent route diagnostic result' USING ERRCODE='23514'; END IF;
  expected:=convert_to('{"acceptedAtMs":'||r.accepted_at_ms::text||',"action":"runtime.diagnostics.route.v1","commandId":"'||c.id||
   '","requestHash":"'||c.request_hash||'","resultHash":"'||r.result_hash||'","schemaVersion":1}','UTF8');
  IF r.receipt IS DISTINCT FROM expected THEN RAISE EXCEPTION 'inconsistent route diagnostic receipt' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NULL;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_route_diagnostic_consistent() FROM PUBLIC;
DO $$ DECLARE name text; role_name text; BEGIN
 FOR name IN SELECT unnest(ARRAY['commands','approvals','permits','deliveries','results']) LOOP
  EXECUTE format('DROP TRIGGER IF EXISTS managed_support_route_diagnostic_consistency ON public.%I','managed_support_route_diagnostic_'||name);
  EXECUTE format('CREATE CONSTRAINT TRIGGER managed_support_route_diagnostic_consistency AFTER INSERT OR UPDATE OR DELETE ON public.%I DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_diagnostic_consistent()','managed_support_route_diagnostic_'||name);
 END LOOP;
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON public.managed_support_route_diagnostic_commands,public.managed_support_route_diagnostic_approvals,public.managed_support_route_diagnostic_permits,public.managed_support_route_diagnostic_deliveries,public.managed_support_route_diagnostic_results,public.managed_support_route_diagnostic_incarnations FROM %I',role_name);
  EXECUTE format('REVOKE ALL ON SEQUENCE public.managed_support_route_diagnostic_incarnation_sequence FROM %I',role_name);
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_diagnostic_incarnation(),public.managed_support_route_diagnostic_immutable(),public.managed_support_route_diagnostic_consistent() FROM %I',role_name);
 END LOOP;
END$$;
