-- Explicit owner prerequisite. Existing role gets only a closed atomic record
-- operation; the trusted Go service owns DPoP, AEAD and full signature checks.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba)) THEN
  RAISE EXCEPTION 'support archive owner required' USING ERRCODE='42501';
 END IF;
END$$;
CREATE OR REPLACE FUNCTION public.managed_support_archive_device_store(
 p_device text,p_key text,p_grant text,p_session text,p_id text,p_epoch bigint,p_at bigint,p_retention bigint,
 p_confirmation bytea,p_receipt bytea,p_ciphertext bytea,p_retention_end bigint)
RETURNS TABLE(wire_receipt bytea,authority_until_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE original record; final record; c jsonb; r jsonb; accepted bigint; zip_bytes integer; key_bytes integer;
 key_id text; storage_id text; upload_hash text; zip_hash text; manifest_hash text; now_ms bigint;
 expected_confirmation bytea; expected_receipt bytea; first_ciphertext bytea; audited boolean;
 started timestamptz:=clock_timestamp();
BEGIN
 IF p_confirmation IS NULL OR octet_length(p_confirmation) NOT BETWEEN 1 AND 1024
  OR p_receipt IS NULL OR octet_length(p_receipt) NOT BETWEEN 1 AND 1024
  OR p_ciphertext IS NULL OR octet_length(p_ciphertext) NOT BETWEEN 61 AND 524390
  OR p_retention_end IS NULL OR p_retention_end NOT BETWEEN 1 AND 9007199254740991 THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 SELECT * INTO original FROM public.managed_support_archive_device_lock(p_device,p_key,p_grant,p_session,p_id,p_epoch,p_at,p_retention);
 c:=convert_from(p_confirmation,'UTF8')::jsonb;r:=convert_from(p_receipt,'UTF8')::jsonb;
 IF c->>'archiveBytes' IS NULL OR c->>'archiveBytes' !~ '^[0-9]{2,6}$'
  OR r->>'acceptedAtMs' IS NULL OR r->>'acceptedAtMs' !~ '^[1-9][0-9]{0,15}$'
  OR c->>'zipSha256' IS NULL OR c->>'zipSha256' !~ '^[0-9a-f]{64}$'
  OR c->>'manifestSha256' IS NULL OR c->>'manifestSha256' !~ '^[0-9a-f]{64}$'
  OR r->>'uploadHash' IS NULL OR r->>'uploadHash' !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 accepted:=(r->>'acceptedAtMs')::bigint;zip_bytes:=(c->>'archiveBytes')::integer;
 zip_hash:=c->>'zipSha256';manifest_hash:=c->>'manifestSha256';upload_hash:=r->>'uploadHash';
 expected_confirmation:=convert_to('{"action":"diagnostic.archive.upload.v1","archiveBytes":'||zip_bytes::text||',"commandId":"'||p_id||
  '","decision":"approved","manifestSha256":"'||manifest_hash||'","permitHash":"'||original.permit_hash||
  '","requestHash":"'||original.request_hash||'","schemaVersion":1,"zipSha256":"'||zip_hash||'"}','UTF8');
 expected_receipt:=convert_to('{"acceptedAtMs":'||accepted::text||',"action":"diagnostic.archive.upload.v1","commandId":"'||p_id||
  '","requestHash":"'||original.request_hash||'","schemaVersion":1,"state":"stored","uploadHash":"'||upload_hash||'"}','UTF8');
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 IF p_confirmation IS DISTINCT FROM expected_confirmation OR p_receipt IS DISTINCT FROM expected_receipt
  OR zip_bytes NOT BETWEEN 22 AND 524288 OR accepted<original.issued_at_ms OR accepted>=original.permit_until_ms OR accepted>now_ms
  OR p_retention_end<(convert_from(original.command,'UTF8')::jsonb->>'expiresAtMs')::bigint
  OR p_retention_end<=now_ms OR p_retention_end>accepted+p_retention OR now_ms>=original.authority_until_ms THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 key_bytes:=get_byte(p_ciphertext,9);
 IF substring(p_ciphertext FROM 1 FOR 8) IS DISTINCT FROM convert_to('SYN443AR','UTF8') OR get_byte(p_ciphertext,8)<>1
  OR key_bytes NOT BETWEEN 1 AND 64 OR octet_length(p_ciphertext)<>zip_bytes+38+key_bytes THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 key_id:=encode(substring(p_ciphertext FROM 11 FOR key_bytes),'escape');
 IF key_id !~ '^[A-Za-z0-9_-]{1,64}$' THEN RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 storage_id:=translate(encode(sha256(convert_to('syn443/support-archive/receipt/v1','UTF8')||decode('00','hex')||convert_to(p_id,'UTF8')),'base64'),'+/=','-_');
 IF original.wire_receipt IS NOT NULL THEN
  SELECT sealed.ciphertext INTO first_ciphertext FROM public.managed_support_archive_ciphertexts sealed WHERE sealed.archive_id=storage_id;
  IF original.wire_receipt IS DISTINCT FROM p_receipt OR original.confirmation IS DISTINCT FROM p_confirmation
   OR original.retention_end_ms IS DISTINCT FROM p_retention_end OR first_ciphertext IS DISTINCT FROM p_ciphertext THEN
   RAISE EXCEPTION 'support archive device conflict' USING ERRCODE='23505'; END IF;
 ELSE
  INSERT INTO public.managed_support_archive_receipts(archive_id,command_id,device_id,key_thumbprint,approved_zip_sha256,
   approved_manifest_sha256,ciphertext_sha256,archive_bytes,key_id,accepted_at_ms,expires_at_ms)
   VALUES(storage_id,p_id,p_device,p_key,zip_hash,manifest_hash,encode(sha256(p_ciphertext),'hex'),zip_bytes,key_id,accepted,p_retention_end);
  INSERT INTO public.managed_support_archive_ciphertexts VALUES(storage_id,p_ciphertext);
  INSERT INTO public.managed_support_archive_upload_receipts VALUES(storage_id,original.request_hash,original.permit_hash,upload_hash,p_confirmation,p_receipt);
  WITH a AS(INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
   VALUES(p_device,'support.archive.upload.accept',storage_id,p_id,accepted/1000,original.permit_hash,upload_hash,'allowed') RETURNING *)
  SELECT count(*)=1 AND COALESCE(bool_and(actor=p_device AND action='support.archive.upload.accept' AND target=storage_id AND request_id=p_id
   AND observed_at=accepted/1000 AND before_hash=original.permit_hash AND after_hash=upload_hash AND outcome='allowed'),false) INTO audited FROM a;
  IF NOT audited THEN RAISE EXCEPTION 'support archive audit unavailable' USING ERRCODE='55000'; END IF;
 END IF;
 IF (SELECT count(*) FROM public.catalog_audit a WHERE a.actor=p_device AND a.action='support.archive.upload.accept' AND a.target=storage_id
  AND a.request_id=p_id AND a.observed_at=accepted/1000 AND a.before_hash=original.permit_hash AND a.after_hash=upload_hash AND a.outcome='allowed')<>1 THEN
  RAISE EXCEPTION 'support archive audit unavailable' USING ERRCODE='55000'; END IF;
 now_ms:=p_at+GREATEST(0,ceil(extract(epoch FROM (clock_timestamp()-started))*1000)::bigint);
 SELECT * INTO final FROM public.managed_support_archive_device_lock(p_device,p_key,p_grant,p_session,p_id,p_epoch,now_ms,p_retention);
 IF final.wire_receipt IS DISTINCT FROM p_receipt OR final.confirmation IS DISTINCT FROM p_confirmation
  OR final.retention_end_ms IS DISTINCT FROM p_retention_end OR final.authority_until_ms<=now_ms THEN
  RAISE EXCEPTION 'support archive device denied' USING ERRCODE='42501'; END IF;
 wire_receipt:=final.wire_receipt;authority_until_ms:=final.authority_until_ms;RETURN NEXT;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_archive_device_store(text,text,text,text,text,bigint,bigint,bigint,bytea,bytea,bytea,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.managed_support_archive_device_store(text,text,text,text,text,bigint,bigint,bigint,bytea,bytea,bytea,bigint)
 FROM syn443_control_api,syn443_identity_api,syn443_identity_publisher,syn443_source_worker;
GRANT EXECUTE ON FUNCTION public.managed_support_archive_device_store(text,text,text,text,text,bigint,bigint,bigint,bytea,bytea,bytea,bigint) TO syn443_identity_api;
