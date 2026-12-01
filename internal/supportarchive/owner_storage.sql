-- Optional owner migration. A future authenticated admission must verify
-- command, preview, consent and AEAD independently before inserting both rows.
DO $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
   AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501';
 END IF;
END$$;

CREATE TABLE IF NOT EXISTS public.managed_support_archive_receipts(
 archive_id text PRIMARY KEY CHECK(archive_id ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 command_id text NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 device_id text NOT NULL CHECK(device_id ~ '^[A-Za-z0-9_-]{8,64}$'),
 key_thumbprint text NOT NULL CHECK(key_thumbprint ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 approved_zip_sha256 text NOT NULL CHECK(approved_zip_sha256 ~ '^[0-9a-f]{64}$'),
 approved_manifest_sha256 text NOT NULL CHECK(approved_manifest_sha256 ~ '^[0-9a-f]{64}$'),
 ciphertext_sha256 text NOT NULL CHECK(ciphertext_sha256 ~ '^[0-9a-f]{64}$'),
 archive_bytes integer NOT NULL CHECK(archive_bytes BETWEEN 22 AND 524288),
 key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 accepted_at_ms bigint NOT NULL CHECK(accepted_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 CHECK(expires_at_ms>accepted_at_ms AND expires_at_ms-accepted_at_ms<=2592000000),
 CHECK(archive_id=translate(encode(sha256(convert_to('syn443/support-archive/receipt/v1','UTF8')||
  decode('00','hex')||convert_to(command_id,'UTF8')),'base64'),'+/=','-_'))
);
CREATE INDEX IF NOT EXISTS managed_support_archive_receipt_expiry
 ON public.managed_support_archive_receipts(expires_at_ms,archive_id);

CREATE TABLE IF NOT EXISTS public.managed_support_archive_ciphertexts(
 archive_id text PRIMARY KEY REFERENCES public.managed_support_archive_receipts(archive_id) ON DELETE CASCADE,
 ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 61 AND 524390)
);

CREATE OR REPLACE FUNCTION public.managed_support_archive_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_archive_receipts r WHERE r.archive_id=OLD.archive_id) THEN
  RETURN OLD;
 END IF;
 RAISE EXCEPTION 'immutable support archive record' USING ERRCODE='23514';
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_receipt_guard ON public.managed_support_archive_receipts;
CREATE TRIGGER managed_support_archive_receipt_guard BEFORE UPDATE ON public.managed_support_archive_receipts
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_immutable();
DROP TRIGGER IF EXISTS managed_support_archive_ciphertext_guard ON public.managed_support_archive_ciphertexts;
CREATE TRIGGER managed_support_archive_ciphertext_guard BEFORE UPDATE OR DELETE ON public.managed_support_archive_ciphertexts
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_immutable();

CREATE OR REPLACE FUNCTION public.managed_support_archive_require_ciphertext() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE sealed bytea; header bytea;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.managed_support_archive_receipts r WHERE r.archive_id=NEW.archive_id) THEN
  RETURN NULL;
 END IF;
 SELECT c.ciphertext INTO sealed FROM public.managed_support_archive_ciphertexts c WHERE c.archive_id=NEW.archive_id;
 header:=convert_to('SYN443AR','UTF8')||decode('01','hex')||
  set_byte(decode('00','hex'),0,octet_length(NEW.key_id))||convert_to(NEW.key_id,'UTF8');
 -- Verify structural ciphertext metadata. CiphertextCodec is responsible
 -- for authenticating content and the approved preview.
 IF NOT FOUND OR octet_length(sealed)<>NEW.archive_bytes+28+octet_length(header)
   OR substring(sealed FROM 1 FOR octet_length(header)) IS DISTINCT FROM header
   OR encode(sha256(sealed),'hex') IS DISTINCT FROM NEW.ciphertext_sha256 THEN
  RAISE EXCEPTION 'support archive ciphertext mismatch' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END$$;
DROP TRIGGER IF EXISTS managed_support_archive_ciphertext_required ON public.managed_support_archive_receipts;
CREATE CONSTRAINT TRIGGER managed_support_archive_ciphertext_required AFTER INSERT ON public.managed_support_archive_receipts
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_archive_require_ciphertext();

REVOKE ALL ON public.managed_support_archive_receipts,public.managed_support_archive_ciphertexts FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_support_archive_immutable(),public.managed_support_archive_require_ciphertext() FROM PUBLIC;
DO $$
DECLARE runtime_role text;
BEGIN
 FOR runtime_role IN SELECT rolname FROM pg_catalog.pg_roles
  WHERE rolname IN ('syn443_control_api','syn443_identity_api','syn443_identity_publisher','syn443_overlay_worker',
   'syn443_source_worker','syn443_telemetry_analysis','syn443_telemetry_ingest','syn443_telemetry_reader','syn443_telemetry_retention')
 LOOP
  EXECUTE format('REVOKE ALL ON public.managed_support_archive_receipts,public.managed_support_archive_ciphertexts FROM %I',runtime_role);
  EXECUTE format('REVOKE ALL(archive_id,command_id,device_id,key_thumbprint,approved_zip_sha256,approved_manifest_sha256,ciphertext_sha256,archive_bytes,key_id,accepted_at_ms,expires_at_ms) ON public.managed_support_archive_receipts FROM %I',runtime_role);
  EXECUTE format('REVOKE ALL(archive_id,ciphertext) ON public.managed_support_archive_ciphertexts FROM %I',runtime_role);
  EXECUTE format('REVOKE ALL ON FUNCTION public.managed_support_archive_immutable(),public.managed_support_archive_require_ciphertext() FROM %I',runtime_role);
 END LOOP;
END$$;
