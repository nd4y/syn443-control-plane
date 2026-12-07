-- Installed only by the disposable PostgreSQL test. This is not owner DDL.
CREATE SCHEMA syn443_test_trial_baseline;
REVOKE ALL ON SCHEMA syn443_test_trial_baseline FROM PUBLIC;
GRANT USAGE ON SCHEMA syn443_test_trial_baseline TO syn443_test_trial_baseline_reader;

CREATE FUNCTION syn443_test_trial_baseline.read_exact(
 p_device text,p_key text,p_revision bigint,p_epoch bigint,p_at bigint)
RETURNS TABLE(support_epoch bigint,account_floor bigint,device_floor bigint,
 grant_hash text,envelope_hash text,generation bigint,ciphertext bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE now_ms bigint;
BEGIN
 IF session_user<>'syn443_test_trial_baseline_reader'
  OR NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database()
   AND current_user=pg_get_userbyid(datdba))
  OR p_device IS NULL OR p_device !~ '^[A-Za-z0-9_-]{8,64}$'
  OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
  OR p_revision IS NULL OR p_revision NOT BETWEEN 1 AND 9007199254740991
  OR p_epoch IS NULL OR p_epoch NOT BETWEEN 1 AND 9007199254740991
  OR p_at IS NULL OR p_at NOT BETWEEN 1 AND 9007199253840991
 THEN RAISE EXCEPTION 'test baseline reader denied' USING ERRCODE='42501'; END IF;
 now_ms:=p_at+greatest(0,ceil(extract(epoch FROM(clock_timestamp()-transaction_timestamp()))*1000)::bigint);

 -- One MVCC statement binds the independently observed values to the same
 -- exact holder, acknowledged publication and clock. No authority locks here.
 RETURN QUERY SELECT e.security_epoch,af.floor,df.floor,a.grant_hash,r.envelope_hash,
  r.activation_generation,d.publication
 FROM public.identity_devices d JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.identity_policy_activation r ON r.device=d.id
 JOIN public.managed_support_status_account_floors af ON af.owner=d.owner
 JOIN public.managed_support_status_device_floors df ON df.device=d.id
 JOIN public.managed_support_status_epoch e ON e.singleton
 JOIN public.identity_clock c ON c.id
 WHERE d.id=p_device AND d.jkt=p_key AND d.revision=p_revision AND e.security_epoch=p_epoch
  AND af.floor BETWEEN 1 AND 9007199254740991 AND df.floor BETWEEN 1 AND 9007199254740991
  AND a.enabled AND d.active AND d.approved AND d.publication_grant_hash=a.grant_hash
  AND octet_length(d.publication) BETWEEN 29 AND 524316
  AND a.valid_until BETWEEN 1 AND 9007199254740 AND a.valid_until>now_ms/1000
  AND d.offline_until BETWEEN 1 AND 9007199254740 AND d.offline_until>now_ms/1000
  AND c.second BETWEEN 0 AND p_at/1000
  AND r.outcome IN('committed','degraded') AND r.policy_revision=p_revision AND r.active_policy_revision=p_revision
  AND r.activation_generation BETWEEN 1 AND 9007199254740991 AND r.received_at_ms BETWEEN 1 AND now_ms;
 IF NOT FOUND THEN RAISE EXCEPTION 'test baseline reader denied' USING ERRCODE='42501'; END IF;
END$$;

REVOKE ALL ON FUNCTION syn443_test_trial_baseline.read_exact(text,text,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION syn443_test_trial_baseline.read_exact(text,text,bigint,bigint,bigint)
 TO syn443_test_trial_baseline_reader;
