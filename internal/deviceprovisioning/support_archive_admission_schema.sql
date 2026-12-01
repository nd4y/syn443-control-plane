-- Explicit owner prerequisite only. No runtime function, grant or installer.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501';
 END IF;
END$$;

CREATE SEQUENCE IF NOT EXISTS public.managed_support_archive_incarnation_sequence
 AS bigint MINVALUE 1 MAXVALUE 9007199254740991 NO CYCLE;
CREATE TABLE IF NOT EXISTS public.managed_support_archive_incarnations(
 actor text NOT NULL, action text NOT NULL CHECK(action='support.archive.request'),
 target_kind text NOT NULL CHECK(target_kind='device'), target_id text NOT NULL,
 incarnation bigint NOT NULL CHECK(incarnation BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(actor,action,target_kind,target_id),
 FOREIGN KEY(actor,action,target_kind,target_id) REFERENCES public.catalog_acl(actor,action,target_kind,target_id)
 ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
CREATE OR REPLACE FUNCTION public.managed_support_archive_incarnation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,NEW.expires) IS NOT DISTINCT FROM
     (OLD.actor,OLD.action,OLD.target_kind,OLD.target_id,OLD.expires) THEN RETURN NEW; END IF;
  IF OLD.action='support.archive.request' AND OLD.target_kind='device' THEN
   DELETE FROM public.managed_support_archive_incarnations
    WHERE (actor,action,target_kind,target_id)=(OLD.actor,OLD.action,OLD.target_kind,OLD.target_id);
  END IF;
 END IF;
 IF NEW.action='support.archive.request' AND NEW.target_kind='device' THEN
  INSERT INTO public.managed_support_archive_incarnations VALUES
   (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,nextval('public.managed_support_archive_incarnation_sequence'::regclass));
 END IF;
 RETURN NEW;
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_incarnation_change ON public.catalog_acl;
CREATE TRIGGER managed_support_archive_incarnation_change AFTER INSERT OR UPDATE OF actor,action,target_kind,target_id,expires
 ON public.catalog_acl FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_incarnation();
-- Bootstrap tracks existing exact grants; it never adopts any historical command.
INSERT INTO public.managed_support_archive_incarnations
 SELECT g.actor,g.action,g.target_kind,g.target_id,nextval('public.managed_support_archive_incarnation_sequence'::regclass)
 FROM public.catalog_acl g WHERE g.action='support.archive.request' AND g.target_kind='device' AND NOT EXISTS
 (SELECT 1 FROM public.managed_support_archive_incarnations i
  WHERE (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id));

CREATE TABLE IF NOT EXISTS public.managed_support_archive_commands(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 device text NOT NULL REFERENCES public.identity_devices(id) ON DELETE CASCADE,
 requested_by text NOT NULL CHECK(requested_by ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 request_id text NOT NULL CHECK(request_id ~ '^[A-Za-z0-9_-]{24,128}$'),
 input bytea NOT NULL CHECK(octet_length(input) BETWEEN 1 AND 1024),
 input_hash text NOT NULL CHECK(input_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 command bytea NOT NULL CHECK(octet_length(command) BETWEEN 1 AND 1024),
 request_hash text NOT NULL CHECK(request_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 request_grant_incarnation bigint NOT NULL CHECK(request_grant_incarnation BETWEEN 1 AND 9007199254740991),
 requested_at_ms bigint NOT NULL CHECK(requested_at_ms BETWEEN 1 AND 9007199253840991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 CHECK(expires_at_ms-requested_at_ms BETWEEN 60000 AND 900000),
 CHECK((expires_at_ms-requested_at_ms)%1000=0), UNIQUE(requested_by,request_id)
);
CREATE INDEX IF NOT EXISTS managed_support_archive_device_deadline ON public.managed_support_archive_commands(device,expires_at_ms,id);
CREATE TABLE IF NOT EXISTS public.managed_support_archive_admissions(
 command_id text PRIMARY KEY REFERENCES public.managed_support_archive_commands(id) ON DELETE CASCADE,
 body_hash text NOT NULL CHECK(body_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 receipt_hash text NOT NULL CHECK(receipt_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 admitted_at_ms bigint NOT NULL CHECK(admitted_at_ms BETWEEN 1 AND 9007199254560991),
 admission_until_ms bigint NOT NULL CHECK(admission_until_ms BETWEEN 1 AND 9007199254740991),
 recorded_xid bigint NOT NULL DEFAULT txid_current(),
 CHECK(admitted_at_ms%1000=0 AND admission_until_ms>admitted_at_ms AND admission_until_ms-admitted_at_ms<=180000)
);
CREATE INDEX IF NOT EXISTS managed_support_archive_admission_deadline ON public.managed_support_archive_admissions(admission_until_ms,command_id);
CREATE TABLE IF NOT EXISTS public.managed_support_archive_admission_proofs(
 command_id text PRIMARY KEY REFERENCES public.managed_support_archive_admissions(command_id) ON DELETE CASCADE,
 receipt bytea NOT NULL CHECK(octet_length(receipt) BETWEEN 29 AND 65564)
);
CREATE OR REPLACE FUNCTION public.managed_support_archive_proof_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_admissions a WHERE a.command_id=NEW.command_id
  AND a.recorded_xid=txid_current() AND a.receipt_hash=translate(encode(sha256(NEW.receipt),'base64'),'+/=','-_')) THEN
  RAISE EXCEPTION 'archive proof cannot be replaced' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_proof_insert_guard ON public.managed_support_archive_admission_proofs;
CREATE TRIGGER managed_support_archive_proof_insert_guard BEFORE INSERT ON public.managed_support_archive_admission_proofs
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_proof_insert();
CREATE OR REPLACE FUNCTION public.managed_support_archive_admission_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_commands WHERE id=OLD.command_id) THEN RETURN OLD; END IF;
 END IF;
 RAISE EXCEPTION 'immutable support archive admission' USING ERRCODE='23514';
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_command_guard ON public.managed_support_archive_commands;
CREATE TRIGGER managed_support_archive_command_guard BEFORE UPDATE ON public.managed_support_archive_commands
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_admission_immutable();
DROP TRIGGER IF EXISTS managed_support_archive_admission_guard ON public.managed_support_archive_admissions;
CREATE TRIGGER managed_support_archive_admission_guard BEFORE UPDATE OR DELETE ON public.managed_support_archive_admissions
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_admission_immutable();
DROP TRIGGER IF EXISTS managed_support_archive_proof_guard ON public.managed_support_archive_admission_proofs;
CREATE TRIGGER managed_support_archive_proof_guard BEFORE UPDATE ON public.managed_support_archive_admission_proofs
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_admission_immutable();
CREATE OR REPLACE FUNCTION public.managed_support_archive_admission_complete() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE a public.managed_support_archive_admissions%ROWTYPE; sealed bytea;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_commands WHERE id=NEW.id) THEN RETURN NULL; END IF;
 SELECT * INTO a FROM public.managed_support_archive_admissions WHERE command_id=NEW.id;
 IF NOT FOUND OR a.admitted_at_ms>NEW.requested_at_ms OR a.admission_until_ms>NEW.expires_at_ms THEN
  RAISE EXCEPTION 'incomplete archive admission' USING ERRCODE='23514';
 END IF;
 SELECT receipt INTO sealed FROM public.managed_support_archive_admission_proofs WHERE command_id=NEW.id;
 IF NOT FOUND OR translate(encode(sha256(sealed),'base64'),'+/=','-_') IS DISTINCT FROM a.receipt_hash THEN
  RAISE EXCEPTION 'incomplete archive proof' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_admission_required ON public.managed_support_archive_commands;
CREATE CONSTRAINT TRIGGER managed_support_archive_admission_required AFTER INSERT ON public.managed_support_archive_commands
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_admission_complete();

REVOKE ALL ON public.managed_support_archive_commands,public.managed_support_archive_admissions,
 public.managed_support_archive_admission_proofs,public.managed_support_archive_incarnations FROM PUBLIC;
REVOKE ALL ON SEQUENCE public.managed_support_archive_incarnation_sequence FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_support_archive_incarnation(),public.managed_support_archive_admission_immutable(),
 public.managed_support_archive_admission_complete(),public.managed_support_archive_proof_insert() FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON public.managed_support_archive_commands,public.managed_support_archive_admissions,public.managed_support_archive_admission_proofs,public.managed_support_archive_incarnations FROM %I',role_name);
  EXECUTE format('REVOKE ALL ON SEQUENCE public.managed_support_archive_incarnation_sequence FROM %I',role_name);
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_incarnation(),public.managed_support_archive_admission_immutable(),public.managed_support_archive_admission_complete(),public.managed_support_archive_proof_insert() FROM %I',role_name);
 END LOOP;
END$$;
