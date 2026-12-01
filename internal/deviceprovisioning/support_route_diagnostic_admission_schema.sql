-- Explicit owner prerequisite after supportdiagnosticstore.Schema. No runtime
-- installer or table grants. Original encrypted proof can later be consumed;
-- its immutable identity/deadline cannot be replaced or adopted on a retry.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'route diagnostic owner required' USING ERRCODE='42501'; END IF;
END$$;
CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_admissions(
 command_id text PRIMARY KEY REFERENCES public.managed_support_route_diagnostic_commands(id) ON DELETE CASCADE,
 body_hash text NOT NULL CHECK(body_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 receipt_hash text NOT NULL CHECK(receipt_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 admitted_at_ms bigint NOT NULL CHECK(admitted_at_ms BETWEEN 1 AND 9007199254560991 AND admitted_at_ms%1000=0),
 admission_until_ms bigint NOT NULL CHECK(admission_until_ms>admitted_at_ms AND admission_until_ms-admitted_at_ms<=180000),
 recorded_xid bigint NOT NULL DEFAULT txid_current()
);
CREATE INDEX IF NOT EXISTS managed_support_route_admission_deadline
 ON public.managed_support_route_diagnostic_admissions(admission_until_ms,command_id);
CREATE TABLE IF NOT EXISTS public.managed_support_route_diagnostic_proofs(
 command_id text PRIMARY KEY REFERENCES public.managed_support_route_diagnostic_admissions(command_id) ON DELETE CASCADE,
 receipt bytea NOT NULL CHECK(octet_length(receipt) BETWEEN 29 AND 65564)
);
CREATE OR REPLACE FUNCTION public.managed_support_route_admission_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_commands WHERE id=OLD.command_id) THEN RETURN OLD; END IF;
 RAISE EXCEPTION 'immutable route diagnostic admission' USING ERRCODE='23514';
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_route_proof_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_admissions a WHERE a.command_id=NEW.command_id
  AND a.recorded_xid=txid_current() AND a.receipt_hash=translate(encode(sha256(NEW.receipt),'base64'),'+/=','-_')) THEN
  RAISE EXCEPTION 'route diagnostic proof cannot be replaced' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END$$;
DROP TRIGGER IF EXISTS managed_support_route_admission_guard ON public.managed_support_route_diagnostic_admissions;
CREATE TRIGGER managed_support_route_admission_guard BEFORE UPDATE OR DELETE ON public.managed_support_route_diagnostic_admissions
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_admission_immutable();
DROP TRIGGER IF EXISTS managed_support_route_proof_guard ON public.managed_support_route_diagnostic_proofs;
CREATE TRIGGER managed_support_route_proof_guard BEFORE UPDATE ON public.managed_support_route_diagnostic_proofs
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_admission_immutable();
DROP TRIGGER IF EXISTS managed_support_route_proof_insert_guard ON public.managed_support_route_diagnostic_proofs;
CREATE TRIGGER managed_support_route_proof_insert_guard BEFORE INSERT ON public.managed_support_route_diagnostic_proofs
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_proof_insert();
CREATE OR REPLACE FUNCTION public.managed_support_route_admission_complete() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE a public.managed_support_route_diagnostic_admissions%ROWTYPE; sealed bytea; n bigint;
BEGIN
 IF NEW.admission_until_ms IS NULL THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_commands WHERE id=NEW.id) THEN RETURN NULL; END IF;
 SELECT * INTO a FROM public.managed_support_route_diagnostic_admissions WHERE command_id=NEW.id;
 IF NOT FOUND OR a.recorded_xid<>txid_current() OR a.admitted_at_ms>NEW.requested_at_ms
  OR a.admission_until_ms IS DISTINCT FROM NEW.admission_until_ms OR a.admission_until_ms<=NEW.created_at_ms
  OR a.admission_until_ms>NEW.expires_at_ms THEN
  RAISE EXCEPTION 'incomplete route diagnostic admission' USING ERRCODE='23514'; END IF;
 SELECT receipt INTO sealed FROM public.managed_support_route_diagnostic_proofs WHERE command_id=NEW.id;
 IF NOT FOUND OR a.receipt_hash IS DISTINCT FROM translate(encode(sha256(sealed),'base64'),'+/=','-_') THEN
  RAISE EXCEPTION 'incomplete route diagnostic proof' USING ERRCODE='23514'; END IF;
 SELECT count(*) INTO n FROM public.catalog_audit WHERE actor=NEW.requested_by AND action='support.route-diagnostic.request'
  AND target=NEW.device AND request_id=NEW.request_id AND observed_at=NEW.created_at_ms/1000
  AND before_hash=NEW.input_hash AND after_hash=NEW.request_hash AND outcome='allowed';
 IF n<>1 THEN RAISE EXCEPTION 'incomplete route diagnostic audit' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END$$;
DROP TRIGGER IF EXISTS managed_support_route_admission_required ON public.managed_support_route_diagnostic_commands;
CREATE CONSTRAINT TRIGGER managed_support_route_admission_required AFTER INSERT ON public.managed_support_route_diagnostic_commands
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_route_admission_complete();
REVOKE ALL ON public.managed_support_route_diagnostic_admissions,public.managed_support_route_diagnostic_proofs FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_support_route_admission_immutable(),public.managed_support_route_proof_insert(),public.managed_support_route_admission_complete() FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
 ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
  'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON public.managed_support_route_diagnostic_admissions,public.managed_support_route_diagnostic_proofs FROM %I',role_name);
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_route_admission_immutable(),public.managed_support_route_proof_insert(),public.managed_support_route_admission_complete() FROM %I',role_name);
 END LOOP;
END$$;
