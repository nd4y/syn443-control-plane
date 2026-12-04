-- Expected operator provisioning state. Device installation evidence is separate.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
  AND current_user=pg_get_userbyid(d.datdba) AND session_user=current_user) THEN
  RAISE EXCEPTION 'local trial owner required' USING ERRCODE='42501'; END IF;
END$$;

CREATE TABLE IF NOT EXISTS public.managed_local_trial_expected_bootstraps(
 device text PRIMARY KEY REFERENCES public.identity_devices(id) ON DELETE CASCADE,
 owner text NOT NULL REFERENCES public.identity_accounts(owner),
 key_thumbprint text NOT NULL CHECK(key_thumbprint ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 registry_revision bigint NOT NULL CHECK(registry_revision BETWEEN 1 AND 9007199254740991),
 service_id text NOT NULL CHECK(service_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 descriptor_revision bigint NOT NULL CHECK(descriptor_revision BETWEEN 1 AND 9007199254740991),
 descriptor_hash text NOT NULL CHECK(descriptor_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 descriptor text NOT NULL CHECK(octet_length(descriptor) BETWEEN 1 AND 6144),
 anchor bytea NOT NULL CHECK(octet_length(anchor) BETWEEN 1 AND 1024),
 anchor_hash text NOT NULL CHECK(anchor_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 service_authority text NOT NULL CHECK(service_authority ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
 profile_hash text NOT NULL CHECK(profile_hash ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$')
);

REVOKE ALL ON TABLE public.managed_local_trial_expected_bootstraps FROM PUBLIC;
DO $$ DECLARE role_name text; BEGIN
 FOR role_name IN SELECT rolname FROM pg_catalog.pg_roles WHERE left(rolname,7)='syn443_' LOOP
  IF role_name <> current_user THEN
   EXECUTE format('REVOKE ALL ON TABLE public.managed_local_trial_expected_bootstraps FROM %I',role_name);
  END IF;
 END LOOP;
END$$;
