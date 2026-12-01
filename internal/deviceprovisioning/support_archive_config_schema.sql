-- Explicit owner prerequisite only; no runtime installer or EXECUTE grant.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501';
 END IF;
END$$;
CREATE TABLE IF NOT EXISTS public.managed_support_archive_approvals(
 command_id text PRIMARY KEY REFERENCES public.managed_support_archive_admissions(command_id) ON DELETE CASCADE,
 approval bytea NOT NULL CHECK(octet_length(approval) BETWEEN 1 AND 2048),
 approval_hash text NOT NULL CHECK(approval_hash=translate(encode(sha256(approval),'base64'),'+/=','-_')),
 approved_at_ms bigint NOT NULL CHECK(approved_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 CHECK(expires_at_ms>approved_at_ms AND expires_at_ms-approved_at_ms<=900000)
);
CREATE OR REPLACE FUNCTION public.managed_support_archive_approval_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_admissions WHERE command_id=OLD.command_id) THEN RETURN OLD; END IF;
 END IF;
 RAISE EXCEPTION 'immutable support archive approval' USING ERRCODE='23514';
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_approval_guard ON public.managed_support_archive_approvals;
CREATE TRIGGER managed_support_archive_approval_guard BEFORE UPDATE OR DELETE ON public.managed_support_archive_approvals
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_approval_immutable();
CREATE OR REPLACE FUNCTION public.managed_support_archive_approval_complete() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_admissions WHERE command_id=NEW.command_id) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_commands c JOIN public.managed_support_archive_admissions a ON a.command_id=c.id
  WHERE c.id=NEW.command_id AND NEW.approved_at_ms>=c.requested_at_ms AND NEW.expires_at_ms<=LEAST(c.expires_at_ms,a.admission_until_ms))
  OR EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs WHERE command_id=NEW.command_id) THEN
  RAISE EXCEPTION 'incomplete support archive approval' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_approval_required ON public.managed_support_archive_approvals;
CREATE CONSTRAINT TRIGGER managed_support_archive_approval_required AFTER INSERT ON public.managed_support_archive_approvals
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_approval_complete();
REVOKE ALL ON public.managed_support_archive_approvals FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_support_archive_approval_immutable(),public.managed_support_archive_approval_complete() FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON public.managed_support_archive_approvals FROM %I',role_name);
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_approval_immutable(),public.managed_support_archive_approval_complete() FROM %I',role_name);
 END LOOP;
END$$;
