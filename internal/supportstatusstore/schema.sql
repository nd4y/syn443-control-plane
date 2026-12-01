-- Additive owner migration. This stage grants no runtime role access.
CREATE TABLE IF NOT EXISTS managed_support_status_commands(
 id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),
 device text NOT NULL REFERENCES identity_devices(id) ON DELETE CASCADE,
 requested_by text NOT NULL, request_id text NOT NULL,
 input_hash text NOT NULL, request_hash text NOT NULL,
 command bytea NOT NULL CHECK(octet_length(command) BETWEEN 1 AND 1024),
 requested_at_ms bigint NOT NULL CHECK(requested_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 state text NOT NULL CHECK(state IN ('requested','completed','canceled','expired')),
 UNIQUE(requested_by,request_id),
 CHECK(expires_at_ms-requested_at_ms BETWEEN 60000 AND 900000),
 CHECK((expires_at_ms-requested_at_ms)%1000=0)
);
-- Historical commands remain unbound. Never infer original admission from a
-- currently present ACL, which may have been revoked and granted again.
ALTER TABLE managed_support_status_commands ADD COLUMN IF NOT EXISTS
 request_grant_incarnation bigint CHECK(request_grant_incarnation BETWEEN 1 AND 9007199254740991);
CREATE INDEX IF NOT EXISTS managed_support_status_expiry ON managed_support_status_commands(expires_at_ms,id) WHERE state='requested';
-- Owner maintenance scans expiry order across requested and terminal commands.
CREATE INDEX IF NOT EXISTS managed_support_status_retention ON managed_support_status_commands(expires_at_ms,id);
CREATE TABLE IF NOT EXISTS managed_support_status_permits(
 command_id text PRIMARY KEY REFERENCES managed_support_status_commands(id) ON DELETE CASCADE,
 approval bytea NOT NULL CHECK(octet_length(approval) BETWEEN 1 AND 2048), approval_hash text NOT NULL,
 permit bytea NOT NULL CHECK(octet_length(permit) BETWEEN 1 AND 2048), permit_hash text NOT NULL,
 issued_at_ms bigint NOT NULL CHECK(issued_at_ms BETWEEN 1 AND 9007199254740991),
 expires_at_ms bigint NOT NULL CHECK(expires_at_ms BETWEEN 1 AND 9007199254740991),
 CHECK(issued_at_ms<expires_at_ms)
);
CREATE TABLE IF NOT EXISTS managed_support_status_results(
 command_id text PRIMARY KEY REFERENCES managed_support_status_commands(id) ON DELETE CASCADE,
 result_hash text NOT NULL, permit_hash text NOT NULL,
 result bytea NOT NULL CHECK(octet_length(result) BETWEEN 1 AND 1024),
 accepted_at_ms bigint NOT NULL CHECK(accepted_at_ms BETWEEN 1 AND 9007199254740991)
);
REVOKE ALL ON managed_support_status_commands,managed_support_status_permits,managed_support_status_results FROM PUBLIC;

CREATE OR REPLACE FUNCTION managed_support_status_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='managed_support_status_permits' THEN
  IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.managed_support_status_commands WHERE id=OLD.command_id) THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'immutable support status permit';
 END IF;
 IF TG_TABLE_NAME='managed_support_status_results' THEN
  RAISE EXCEPTION 'immutable support status result';
 END IF;
 IF (to_jsonb(NEW)-'state') IS DISTINCT FROM (to_jsonb(OLD)-'state')
    OR OLD.state<>'requested' OR NEW.state NOT IN ('completed','canceled','expired') THEN
  RAISE EXCEPTION 'immutable support status command';
 END IF;
 RETURN NEW;
END$$;
REVOKE ALL ON FUNCTION managed_support_status_immutable() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_command_guard ON managed_support_status_commands;
CREATE TRIGGER managed_support_status_command_guard BEFORE UPDATE ON managed_support_status_commands
 FOR EACH ROW EXECUTE FUNCTION managed_support_status_immutable();
DROP TRIGGER IF EXISTS managed_support_status_result_guard ON managed_support_status_results;
CREATE TRIGGER managed_support_status_result_guard BEFORE UPDATE ON managed_support_status_results
 FOR EACH ROW EXECUTE FUNCTION managed_support_status_immutable();
DROP TRIGGER IF EXISTS managed_support_status_permit_guard ON managed_support_status_permits;
CREATE TRIGGER managed_support_status_permit_guard BEFORE UPDATE OR DELETE ON managed_support_status_permits
 FOR EACH ROW EXECUTE FUNCTION managed_support_status_immutable();

-- Check the final transaction state, so result insertion and completion can be
-- atomic without temporarily claiming an accepted result in another session.
CREATE OR REPLACE FUNCTION managed_support_status_consistent() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE exact_id text; command_state text; requested bigint; expires bigint; accepted bigint;
 issued bigint; permit_expires bigint; permit_digest text; result_permit_digest text;
BEGIN
 IF TG_TABLE_NAME='managed_support_status_commands' THEN exact_id=NEW.id;
 ELSIF TG_OP='DELETE' THEN exact_id=OLD.command_id;
 ELSE exact_id=NEW.command_id; END IF;
 SELECT c.state,c.requested_at_ms,c.expires_at_ms,r.accepted_at_ms,p.issued_at_ms,p.expires_at_ms,p.permit_hash,r.permit_hash
 INTO command_state,requested,expires,accepted,issued,permit_expires,permit_digest,result_permit_digest FROM public.managed_support_status_commands c
 LEFT JOIN public.managed_support_status_results r ON r.command_id=c.id
 LEFT JOIN public.managed_support_status_permits p ON p.command_id=c.id WHERE c.id=exact_id;
 IF NOT FOUND THEN RETURN NULL; END IF; -- owner device deletion cascades
 IF (command_state='completed')<>(accepted IS NOT NULL)
    OR accepted IS NOT NULL AND (accepted<requested OR accepted>=expires)
    OR issued IS NOT NULL AND (issued<requested OR permit_expires>expires)
    OR accepted IS NOT NULL AND issued IS NOT NULL AND (accepted<issued OR accepted>=permit_expires OR result_permit_digest<>permit_digest)
    OR TG_TABLE_NAME='managed_support_status_results' AND TG_OP='INSERT' AND issued IS NULL THEN
  RAISE EXCEPTION 'inconsistent support status receipt';
 END IF;
 RETURN NULL;
END$$;
REVOKE ALL ON FUNCTION managed_support_status_consistent() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_support_status_command_consistency ON managed_support_status_commands;
CREATE CONSTRAINT TRIGGER managed_support_status_command_consistency AFTER INSERT OR UPDATE ON managed_support_status_commands
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION managed_support_status_consistent();
DROP TRIGGER IF EXISTS managed_support_status_result_consistency ON managed_support_status_results;
CREATE CONSTRAINT TRIGGER managed_support_status_result_consistency AFTER INSERT OR DELETE ON managed_support_status_results
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION managed_support_status_consistent();
DROP TRIGGER IF EXISTS managed_support_status_permit_consistency ON managed_support_status_permits;
CREATE CONSTRAINT TRIGGER managed_support_status_permit_consistency AFTER INSERT OR DELETE ON managed_support_status_permits
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION managed_support_status_consistent();
