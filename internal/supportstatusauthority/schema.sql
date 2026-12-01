-- Owner schema only. Installing it does not enable status commands: the
-- singleton must match the independently supplied deployment epoch.
CREATE TABLE IF NOT EXISTS public.managed_support_status_epoch(
 singleton boolean PRIMARY KEY CHECK(singleton),
 security_epoch bigint NOT NULL CHECK(security_epoch BETWEEN 1 AND 9007199254740991)
);
CREATE SEQUENCE IF NOT EXISTS public.managed_support_status_authority_sequence
 AS bigint MINVALUE 1 MAXVALUE 9007199254740991 NO CYCLE;
CREATE TABLE IF NOT EXISTS public.managed_support_status_account_floors(
 owner text PRIMARY KEY REFERENCES public.identity_accounts(owner) ON UPDATE CASCADE ON DELETE CASCADE,
 floor bigint NOT NULL CHECK(floor BETWEEN 1 AND 9007199254740991)
);
CREATE TABLE IF NOT EXISTS public.managed_support_status_device_floors(
 device text PRIMARY KEY REFERENCES public.identity_devices(id) ON UPDATE CASCADE ON DELETE CASCADE,
 floor bigint NOT NULL CHECK(floor BETWEEN 1 AND 9007199254740991)
);
CREATE TABLE IF NOT EXISTS public.managed_support_status_grant_incarnations(
 actor text NOT NULL, action text NOT NULL CHECK(action='support.status.request'),
 target_kind text NOT NULL CHECK(target_kind='device'), target_id text NOT NULL,
 incarnation bigint NOT NULL CHECK(incarnation BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(actor,action,target_kind,target_id),
 FOREIGN KEY(actor,action,target_kind,target_id)
 REFERENCES public.catalog_acl(actor,action,target_kind,target_id)
 ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
REVOKE ALL ON public.managed_support_status_epoch,public.managed_support_status_account_floors,
 public.managed_support_status_device_floors,public.managed_support_status_grant_incarnations FROM PUBLIC;
REVOKE ALL ON SEQUENCE public.managed_support_status_authority_sequence FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_status_keep_epoch() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'support status epoch cannot move backwards';
 END IF;
 IF NEW.security_epoch<OLD.security_epoch THEN
  RAISE EXCEPTION 'support status epoch cannot move backwards';
 END IF;
 RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.managed_support_status_keep_epoch() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_epoch_guard ON public.managed_support_status_epoch;
CREATE TRIGGER managed_support_status_epoch_guard BEFORE UPDATE OR DELETE ON public.managed_support_status_epoch
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_status_keep_epoch();

-- Existing writers retain their original column grants. These functions are
-- reachable only as effects of an authorized change to a source row.
CREATE OR REPLACE FUNCTION public.managed_support_status_account_floor() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.owner,NEW.issuer,NEW.subject,NEW.enabled,NEW.device_limit,NEW.valid_until,NEW.grant_hash)
     IS NOT DISTINCT FROM
     (OLD.owner,OLD.issuer,OLD.subject,OLD.enabled,OLD.device_limit,OLD.valid_until,OLD.grant_hash) THEN
   RETURN NEW;
  END IF;
 END IF;
 INSERT INTO public.managed_support_status_account_floors(owner,floor)
 VALUES(NEW.owner,nextval('public.managed_support_status_authority_sequence'::regclass))
 ON CONFLICT(owner) DO UPDATE SET floor=EXCLUDED.floor;
 RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.managed_support_status_account_floor() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_account_floor_change ON public.identity_accounts;
CREATE TRIGGER managed_support_status_account_floor_change
 AFTER INSERT OR UPDATE OF owner,issuer,subject,enabled,device_limit,valid_until,grant_hash ON public.identity_accounts
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_status_account_floor();

CREATE OR REPLACE FUNCTION public.managed_support_status_device_floor() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.id,NEW.owner,NEW.jkt,NEW.active,NEW.approved)
     IS NOT DISTINCT FROM (OLD.id,OLD.owner,OLD.jkt,OLD.active,OLD.approved) THEN
   RETURN NEW;
  END IF;
 END IF;
 INSERT INTO public.managed_support_status_device_floors(device,floor)
 VALUES(NEW.id,nextval('public.managed_support_status_authority_sequence'::regclass))
 ON CONFLICT(device) DO UPDATE SET floor=EXCLUDED.floor;
 RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.managed_support_status_device_floor() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_device_floor_change ON public.identity_devices;
CREATE TRIGGER managed_support_status_device_floor_change
 AFTER INSERT OR UPDATE OF id,owner,jkt,active,approved ON public.identity_devices
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_status_device_floor();

CREATE OR REPLACE FUNCTION public.managed_support_status_grant_incarnation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,NEW.expires)
     IS NOT DISTINCT FROM (OLD.actor,OLD.action,OLD.target_kind,OLD.target_id,OLD.expires) THEN
   RETURN NEW;
  END IF;
  IF OLD.action='support.status.request' AND OLD.target_kind='device' THEN
   DELETE FROM public.managed_support_status_grant_incarnations
    WHERE (actor,action,target_kind,target_id)=(OLD.actor,OLD.action,OLD.target_kind,OLD.target_id);
  END IF;
 END IF;
 IF NEW.action='support.status.request' AND NEW.target_kind='device' THEN
  INSERT INTO public.managed_support_status_grant_incarnations(actor,action,target_kind,target_id,incarnation)
  VALUES(NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,
    nextval('public.managed_support_status_authority_sequence'::regclass));
 END IF;
 RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.managed_support_status_grant_incarnation() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_grant_incarnation_change ON public.catalog_acl;
CREATE TRIGGER managed_support_status_grant_incarnation_change
 AFTER INSERT OR UPDATE OF actor,action,target_kind,target_id,expires ON public.catalog_acl
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_status_grant_incarnation();

-- Backfill only unrepresented rows. Reapplying the owner migration does not
-- relabel existing grants or advance already established authority floors.
INSERT INTO public.managed_support_status_account_floors(owner,floor)
 SELECT a.owner,nextval('public.managed_support_status_authority_sequence'::regclass)
 FROM public.identity_accounts a WHERE NOT EXISTS
 (SELECT 1 FROM public.managed_support_status_account_floors f WHERE f.owner=a.owner);
INSERT INTO public.managed_support_status_device_floors(device,floor)
 SELECT d.id,nextval('public.managed_support_status_authority_sequence'::regclass)
 FROM public.identity_devices d WHERE NOT EXISTS
 (SELECT 1 FROM public.managed_support_status_device_floors f WHERE f.device=d.id);
INSERT INTO public.managed_support_status_grant_incarnations(actor,action,target_kind,target_id,incarnation)
 SELECT g.actor,g.action,g.target_kind,g.target_id,nextval('public.managed_support_status_authority_sequence'::regclass)
 FROM public.catalog_acl g WHERE g.action='support.status.request' AND g.target_kind='device' AND NOT EXISTS
 (SELECT 1 FROM public.managed_support_status_grant_incarnations f
  WHERE (f.actor,f.action,f.target_kind,f.target_id)=(g.actor,g.action,g.target_kind,g.target_id));
