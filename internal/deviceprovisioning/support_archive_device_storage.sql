-- Additive wire evidence. Absence means legacy owner custody, never a runtime
-- receipt that can be reconstructed or adopted. No existing row is updated.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501';
 END IF;
END$$;
CREATE TABLE IF NOT EXISTS public.managed_support_archive_upload_receipts(
 archive_id text PRIMARY KEY REFERENCES public.managed_support_archive_receipts(archive_id) ON DELETE CASCADE,
 request_hash text NOT NULL CHECK(request_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 permit_hash text NOT NULL CHECK(permit_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 upload_hash text NOT NULL CHECK(upload_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 confirmation bytea NOT NULL CHECK(octet_length(confirmation) BETWEEN 1 AND 1024),
 wire_receipt bytea NOT NULL CHECK(octet_length(wire_receipt) BETWEEN 1 AND 1024)
);
CREATE OR REPLACE FUNCTION public.managed_support_archive_upload_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_receipts WHERE archive_id=OLD.archive_id) THEN RETURN OLD; END IF;
 END IF;
 RAISE EXCEPTION 'immutable support archive wire receipt' USING ERRCODE='23514';
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_upload_guard ON public.managed_support_archive_upload_receipts;
CREATE TRIGGER managed_support_archive_upload_guard BEFORE UPDATE OR DELETE ON public.managed_support_archive_upload_receipts
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_upload_immutable();
CREATE OR REPLACE FUNCTION public.managed_support_archive_upload_complete() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE r public.managed_support_archive_receipts%ROWTYPE; expected_confirmation bytea; expected_receipt bytea;
BEGIN
 SELECT * INTO r FROM public.managed_support_archive_receipts WHERE archive_id=NEW.archive_id;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_commands c JOIN public.managed_support_archive_permits p ON p.command_id=c.id
  WHERE c.id=r.command_id AND c.device=r.device_id AND c.request_hash=NEW.request_hash AND p.permit_hash=NEW.permit_hash
   AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=r.key_thumbprint
   AND r.accepted_at_ms>=p.issued_at_ms AND r.accepted_at_ms<p.expires_at_ms AND r.expires_at_ms>=c.expires_at_ms) THEN
  RAISE EXCEPTION 'unbound support archive wire receipt' USING ERRCODE='23514';
 END IF;
 expected_confirmation:=convert_to('{"action":"diagnostic.archive.upload.v1","archiveBytes":'||r.archive_bytes::text||',"commandId":"'||r.command_id||
  '","decision":"approved","manifestSha256":"'||r.approved_manifest_sha256||'","permitHash":"'||NEW.permit_hash||
  '","requestHash":"'||NEW.request_hash||'","schemaVersion":1,"zipSha256":"'||r.approved_zip_sha256||'"}','UTF8');
 expected_receipt:=convert_to('{"acceptedAtMs":'||r.accepted_at_ms::text||',"action":"diagnostic.archive.upload.v1","commandId":"'||r.command_id||
  '","requestHash":"'||NEW.request_hash||'","schemaVersion":1,"state":"stored","uploadHash":"'||NEW.upload_hash||'"}','UTF8');
 IF NEW.confirmation IS DISTINCT FROM expected_confirmation OR NEW.wire_receipt IS DISTINCT FROM expected_receipt THEN
  RAISE EXCEPTION 'noncanonical support archive wire receipt' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_upload_required ON public.managed_support_archive_upload_receipts;
CREATE CONSTRAINT TRIGGER managed_support_archive_upload_required AFTER INSERT ON public.managed_support_archive_upload_receipts
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_upload_complete();
CREATE INDEX IF NOT EXISTS managed_support_archive_device_deadline ON public.managed_support_archive_commands(device,expires_at_ms,id);
REVOKE ALL ON public.managed_support_archive_upload_receipts FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_support_archive_upload_immutable(),public.managed_support_archive_upload_complete() FROM PUBLIC;
DO $$ DECLARE name text; BEGIN
 FOR name IN SELECT rolname FROM pg_catalog.pg_roles WHERE rolname IN
  ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker','syn443_source_worker',
   'syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention') LOOP
  EXECUTE format('REVOKE ALL ON public.managed_support_archive_upload_receipts FROM %I',name);
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_upload_immutable(),public.managed_support_archive_upload_complete() FROM %I',name);
 END LOOP;
END$$;
