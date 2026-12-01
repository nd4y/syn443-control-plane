-- Additive, owner-only schema. Requires existing identity/catalogue and status
-- epoch/floor schema; it does not install any runtime API or SQL grants.
CREATE SEQUENCE IF NOT EXISTS public.managed_support_reconnect_incarnation_sequence
 AS bigint MINVALUE 1 MAXVALUE 9007199254740991 NO CYCLE;
CREATE TABLE IF NOT EXISTS public.managed_support_reconnect_incarnations(
 actor text NOT NULL, action text NOT NULL CHECK(action='support.reconnect.suggest'),
 target_kind text NOT NULL CHECK(target_kind='device'), target_id text NOT NULL,
 incarnation bigint NOT NULL CHECK(incarnation BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(actor,action,target_kind,target_id),
 FOREIGN KEY(actor,action,target_kind,target_id)
 REFERENCES public.catalog_acl(actor,action,target_kind,target_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
CREATE OR REPLACE FUNCTION public.managed_support_reconnect_incarnation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,NEW.expires) IS NOT DISTINCT FROM
     (OLD.actor,OLD.action,OLD.target_kind,OLD.target_id,OLD.expires) THEN RETURN NEW; END IF;
  IF OLD.action='support.reconnect.suggest' AND OLD.target_kind='device' THEN
   DELETE FROM public.managed_support_reconnect_incarnations
    WHERE (actor,action,target_kind,target_id)=(OLD.actor,OLD.action,OLD.target_kind,OLD.target_id);
  END IF;
 END IF;
 IF NEW.action='support.reconnect.suggest' AND NEW.target_kind='device' THEN
  INSERT INTO public.managed_support_reconnect_incarnations(actor,action,target_kind,target_id,incarnation)
  VALUES(NEW.actor,NEW.action,NEW.target_kind,NEW.target_id,nextval('public.managed_support_reconnect_incarnation_sequence'::regclass));
 END IF;
 RETURN NEW;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_incarnation() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_reconnect_incarnation_change ON public.catalog_acl;
CREATE TRIGGER managed_support_reconnect_incarnation_change
 AFTER INSERT OR UPDATE OF actor,action,target_kind,target_id,expires ON public.catalog_acl
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_incarnation();
INSERT INTO public.managed_support_reconnect_incarnations(actor,action,target_kind,target_id,incarnation)
 SELECT g.actor,g.action,g.target_kind,g.target_id,nextval('public.managed_support_reconnect_incarnation_sequence'::regclass)
 FROM public.catalog_acl g WHERE g.action='support.reconnect.suggest' AND g.target_kind='device' AND NOT EXISTS
 (SELECT 1 FROM public.managed_support_reconnect_incarnations i
  WHERE (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id));

CREATE TABLE IF NOT EXISTS public.managed_support_reconnect_commands(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),
 device text NOT NULL REFERENCES public.identity_devices(id) ON DELETE CASCADE,
 requested_by text NOT NULL, request_id text NOT NULL,
 input bytea NOT NULL CHECK(octet_length(input) BETWEEN 1 AND 1024),
 input_hash text NOT NULL, request_hash text NOT NULL,
 command bytea NOT NULL CHECK(octet_length(command) BETWEEN 1 AND 1024),
 request_grant_incarnation bigint NOT NULL CHECK(request_grant_incarnation BETWEEN 1 AND 9007199254740991),
 requested_at_ms bigint NOT NULL CHECK(requested_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 state text NOT NULL CHECK(state IN ('requested','completed','canceled','expired')),
 UNIQUE(requested_by,request_id),
 CHECK(expires_at_ms-requested_at_ms BETWEEN 60000 AND 900000),
 CHECK((expires_at_ms-requested_at_ms)%1000=0)
);
CREATE INDEX IF NOT EXISTS managed_support_reconnect_expiry ON public.managed_support_reconnect_commands(expires_at_ms,id);
CREATE INDEX IF NOT EXISTS managed_support_reconnect_pending_device ON public.managed_support_reconnect_commands(device,expires_at_ms,id) WHERE state='requested';
CREATE TABLE IF NOT EXISTS public.managed_support_reconnect_permits(
 command_id text PRIMARY KEY REFERENCES public.managed_support_reconnect_commands(id) ON DELETE CASCADE,
 approval bytea NOT NULL CHECK(octet_length(approval) BETWEEN 1 AND 2048), approval_hash text NOT NULL,
 permit bytea NOT NULL CHECK(octet_length(permit) BETWEEN 1 AND 2048), permit_hash text NOT NULL,
 issued_at_ms bigint NOT NULL CHECK(issued_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 CHECK(issued_at_ms<expires_at_ms)
);
CREATE TABLE IF NOT EXISTS public.managed_support_reconnect_results(
 command_id text PRIMARY KEY REFERENCES public.managed_support_reconnect_commands(id) ON DELETE CASCADE,
 result_hash text NOT NULL, permit_hash text NOT NULL,
 result bytea NOT NULL CHECK(octet_length(result) BETWEEN 1 AND 1024),
 receipt bytea NOT NULL CHECK(octet_length(receipt) BETWEEN 1 AND 1024),
 accepted_at_ms bigint NOT NULL CHECK(accepted_at_ms BETWEEN 1 AND 9007199254740991)
);
REVOKE ALL ON public.managed_support_reconnect_commands,public.managed_support_reconnect_permits,
 public.managed_support_reconnect_results,public.managed_support_reconnect_incarnations FROM PUBLIC;
REVOKE ALL ON SEQUENCE public.managed_support_reconnect_incarnation_sequence FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_TABLE_NAME<>'managed_support_reconnect_commands' THEN
  IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_reconnect_commands WHERE id=OLD.command_id) THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'immutable support reconnect record';
 END IF;
 IF (to_jsonb(NEW)-'state') IS DISTINCT FROM (to_jsonb(OLD)-'state')
    OR OLD.state<>'requested' OR NEW.state NOT IN ('completed','canceled','expired') THEN
  RAISE EXCEPTION 'immutable support reconnect command';
 END IF;
 RETURN NEW;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_reconnect_command_guard ON public.managed_support_reconnect_commands;
CREATE TRIGGER managed_support_reconnect_command_guard BEFORE UPDATE ON public.managed_support_reconnect_commands
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_immutable();
DROP TRIGGER IF EXISTS managed_support_reconnect_permit_guard ON public.managed_support_reconnect_permits;
CREATE TRIGGER managed_support_reconnect_permit_guard BEFORE UPDATE OR DELETE ON public.managed_support_reconnect_permits
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_immutable();
DROP TRIGGER IF EXISTS managed_support_reconnect_result_guard ON public.managed_support_reconnect_results;
CREATE TRIGGER managed_support_reconnect_result_guard BEFORE UPDATE OR DELETE ON public.managed_support_reconnect_results
 FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_immutable();

CREATE OR REPLACE FUNCTION public.managed_support_reconnect_consistent() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE exact_id text; state text; requested bigint; expires bigint; accepted bigint;
 issued bigint; permit_expires bigint; permit_digest text; result_permit_digest text;
BEGIN
 IF TG_TABLE_NAME='managed_support_reconnect_commands' THEN exact_id=NEW.id;
 ELSIF TG_OP='DELETE' THEN exact_id=OLD.command_id; ELSE exact_id=NEW.command_id; END IF;
 SELECT c.state,c.requested_at_ms,c.expires_at_ms,r.accepted_at_ms,p.issued_at_ms,p.expires_at_ms,p.permit_hash,r.permit_hash
 INTO state,requested,expires,accepted,issued,permit_expires,permit_digest,result_permit_digest
 FROM public.managed_support_reconnect_commands c
 LEFT JOIN public.managed_support_reconnect_results r ON r.command_id=c.id
 LEFT JOIN public.managed_support_reconnect_permits p ON p.command_id=c.id WHERE c.id=exact_id;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF (state='completed')<>(accepted IS NOT NULL)
    OR issued IS NOT NULL AND (issued<requested OR permit_expires>expires)
    OR accepted IS NOT NULL AND (issued IS NULL OR accepted<issued OR accepted>=permit_expires
      OR accepted<requested OR accepted>=expires OR result_permit_digest IS DISTINCT FROM permit_digest) THEN
  RAISE EXCEPTION 'inconsistent support reconnect receipt';
 END IF;
 RETURN NULL;
END$$;
REVOKE ALL ON FUNCTION public.managed_support_reconnect_consistent() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_reconnect_command_consistency ON public.managed_support_reconnect_commands;
CREATE CONSTRAINT TRIGGER managed_support_reconnect_command_consistency AFTER INSERT OR UPDATE ON public.managed_support_reconnect_commands
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_consistent();
DROP TRIGGER IF EXISTS managed_support_reconnect_result_consistency ON public.managed_support_reconnect_results;
CREATE CONSTRAINT TRIGGER managed_support_reconnect_result_consistency AFTER INSERT OR DELETE ON public.managed_support_reconnect_results
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_consistent();
DROP TRIGGER IF EXISTS managed_support_reconnect_permit_consistency ON public.managed_support_reconnect_permits;
CREATE CONSTRAINT TRIGGER managed_support_reconnect_permit_consistency AFTER INSERT OR DELETE ON public.managed_support_reconnect_permits
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.managed_support_reconnect_consistent();
