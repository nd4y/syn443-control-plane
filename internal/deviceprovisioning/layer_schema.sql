-- Owner migration only. A mutable draft/request is never an approved layer head.
CREATE TABLE IF NOT EXISTS managed_configuration_drafts(
 actor text NOT NULL,id text NOT NULL,target_kind text NOT NULL CHECK(target_kind IN('template','group','user','device')),target_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),body_hash text NOT NULL,body bytea NOT NULL,
 saved_ms bigint NOT NULL,expires_ms bigint NOT NULL,PRIMARY KEY(actor,id),CHECK(expires_ms>saved_ms),CHECK(octet_length(body) BETWEEN 29 AND 262172)
);
CREATE TABLE IF NOT EXISTS managed_configuration_draft_ops(
 actor text NOT NULL,request_id text NOT NULL,body_hash text NOT NULL,response bytea NOT NULL,expires_ms bigint NOT NULL,
 PRIMARY KEY(actor,request_id),CHECK(octet_length(response) BETWEEN 29 AND 262172)
);
ALTER TABLE managed_configuration_drafts ADD COLUMN IF NOT EXISTS discarded boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS managed_configuration_drafts_live_scope ON managed_configuration_drafts(actor,target_kind,target_id,saved_ms DESC,id) WHERE NOT discarded;
CREATE OR REPLACE FUNCTION managed_configuration_draft_invariants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.actor,NEW.id,NEW.target_kind,NEW.target_id) IS DISTINCT FROM (OLD.actor,OLD.id,OLD.target_kind,OLD.target_id)
 OR OLD.discarded OR (NEW.discarded AND NEW.revision<>OLD.revision)
 OR (NOT NEW.discarded AND NEW.revision<>OLD.revision+1) THEN RAISE EXCEPTION 'configuration draft CAS'; END IF; RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS managed_configuration_draft_guard ON managed_configuration_drafts;
CREATE TRIGGER managed_configuration_draft_guard BEFORE UPDATE ON managed_configuration_drafts FOR EACH ROW EXECUTE FUNCTION managed_configuration_draft_invariants();
-- Non-authoritative row-lock guard for a consistent authorized device view.
ALTER TABLE identity_devices ADD COLUMN IF NOT EXISTS configuration_guard integer NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS managed_configuration_previews(
 id text PRIMARY KEY,actor text NOT NULL,request_id text NOT NULL,
 body_hash text NOT NULL,body bytea NOT NULL,ticket text NOT NULL,
 issued_at_ms bigint NOT NULL,expires_at_ms bigint NOT NULL,
 UNIQUE(actor,request_id),CHECK(expires_at_ms>issued_at_ms),
 CHECK(expires_at_ms-issued_at_ms<=180000),
 CHECK(octet_length(body) BETWEEN 29 AND 524316),
 CHECK(octet_length(ticket) BETWEEN 128 AND 90000)
);
-- Keep web display metadata outside the legacy job result. The immutable preview
-- row owns both the sealed proposal and its optional separately sealed review.
ALTER TABLE managed_configuration_previews ADD COLUMN IF NOT EXISTS review bytea
 CHECK(octet_length(review) BETWEEN 29 AND 100028);
CREATE TABLE IF NOT EXISTS managed_configuration_versions(
 device text NOT NULL REFERENCES identity_devices(id),revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 owner text NOT NULL REFERENCES identity_accounts(owner),jkt text NOT NULL,grant_hash text NOT NULL,
 actor text NOT NULL,preview text NOT NULL REFERENCES managed_configuration_previews(id),
 body_hash text NOT NULL,approved_at_ms bigint NOT NULL,approval_receipt bytea NOT NULL,
 PRIMARY KEY(device,revision),CHECK(octet_length(approval_receipt) BETWEEN 29 AND 524316)
);
ALTER TABLE managed_configuration_versions DROP CONSTRAINT IF EXISTS managed_configuration_versions_approval_receipt_check;
ALTER TABLE managed_configuration_versions ADD CONSTRAINT managed_configuration_versions_approval_receipt_check CHECK(octet_length(approval_receipt) BETWEEN 29 AND 524316);
ALTER TABLE managed_configuration_versions ADD COLUMN IF NOT EXISTS publication_comment bytea
 CONSTRAINT managed_configuration_versions_comment_check CHECK(octet_length(publication_comment) BETWEEN 29 AND 284);
CREATE TABLE IF NOT EXISTS managed_configuration_heads(
 device text PRIMARY KEY,revision bigint NOT NULL,body_hash text NOT NULL,
 guard integer NOT NULL DEFAULT 0,
 FOREIGN KEY(device,revision) REFERENCES managed_configuration_versions(device,revision)
);
-- API-owned immutable original receipts. The publisher alone owns work/result
-- fields, and a successful queue reply is never a configuration activation.
CREATE TABLE IF NOT EXISTS managed_configuration_requests(
 id text PRIMARY KEY,actor text NOT NULL,request_id text NOT NULL,
 action text NOT NULL CHECK(action IN('configuration.preview.request','configuration.publish')),
 target_kind text NOT NULL CHECK(target_kind IN('template','group','user','device')),target_id text NOT NULL,
 created_ms bigint NOT NULL,deadline_ms bigint NOT NULL,body_hash text NOT NULL,receipt bytea NOT NULL,
 state text NOT NULL DEFAULT 'queued' CHECK(state IN('queued','running','ready','published','applied','rejected','expired','cancelled')),
 lease text NOT NULL DEFAULT '',lease_until_ms bigint NOT NULL DEFAULT 0,next_ms bigint NOT NULL DEFAULT 0,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 3),
 error_code text NOT NULL DEFAULT '',result bytea,
 UNIQUE(actor,request_id),CHECK(deadline_ms>created_ms AND deadline_ms-created_ms<=180000),
 CHECK(octet_length(receipt) BETWEEN 29 AND 524316)
);
CREATE INDEX IF NOT EXISTS managed_configuration_due ON managed_configuration_requests(next_ms,lease_until_ms,state);
-- Old API replicas, exact replays and operation reconciliation keep the same
-- terminal receipt. Only the separately authorized review uses this bit.
ALTER TABLE managed_configuration_requests ADD COLUMN IF NOT EXISTS unsupported_chain boolean NOT NULL DEFAULT false
 CHECK (NOT unsupported_chain OR (state='rejected' AND error_code='configuration_denied' AND result IS NULL));
-- Retain legacy owner-fixture 'applied' receipts; new publisher code emits only
-- 'published'. Device activation has its own independent acknowledgement.
ALTER TABLE managed_configuration_requests DROP CONSTRAINT IF EXISTS managed_configuration_requests_state_check;
ALTER TABLE managed_configuration_requests ADD CONSTRAINT managed_configuration_requests_state_check CHECK(state IN('queued','running','ready','published','applied','rejected','expired','cancelled'));
CREATE OR REPLACE FUNCTION managed_configuration_request_invariants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.id,NEW.actor,NEW.request_id,NEW.action,NEW.target_kind,NEW.target_id,NEW.created_ms,NEW.deadline_ms,NEW.body_hash,NEW.receipt)
 IS DISTINCT FROM (OLD.id,OLD.actor,OLD.request_id,OLD.action,OLD.target_kind,OLD.target_id,OLD.created_ms,OLD.deadline_ms,OLD.body_hash,OLD.receipt)
 OR NEW.attempts<OLD.attempts OR OLD.state IN('ready','published','applied','rejected','expired','cancelled') AND NEW IS DISTINCT FROM OLD THEN
  RAISE EXCEPTION 'immutable configuration request'; END IF;
 RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS managed_configuration_request_guard ON managed_configuration_requests;
CREATE TRIGGER managed_configuration_request_guard BEFORE UPDATE ON managed_configuration_requests FOR EACH ROW EXECUTE FUNCTION managed_configuration_request_invariants();
CREATE OR REPLACE FUNCTION managed_configuration_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'immutable configuration evidence'; END; $$;
DROP TRIGGER IF EXISTS managed_configuration_preview_guard ON managed_configuration_previews;
CREATE TRIGGER managed_configuration_preview_guard BEFORE UPDATE OR DELETE ON managed_configuration_previews FOR EACH ROW EXECUTE FUNCTION managed_configuration_immutable();
DROP TRIGGER IF EXISTS managed_configuration_version_guard ON managed_configuration_versions;
CREATE TRIGGER managed_configuration_version_guard BEFORE UPDATE OR DELETE ON managed_configuration_versions FOR EACH ROW EXECUTE FUNCTION managed_configuration_immutable();
CREATE OR REPLACE FUNCTION managed_configuration_head_invariants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.device<>OLD.device OR (NEW.revision,NEW.body_hash) IS DISTINCT FROM (OLD.revision,OLD.body_hash) AND NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'configuration head CAS'; END IF;
 RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS managed_configuration_head_guard ON managed_configuration_heads;
CREATE TRIGGER managed_configuration_head_guard BEFORE UPDATE ON managed_configuration_heads FOR EACH ROW EXECUTE FUNCTION managed_configuration_head_invariants();

-- Shared layers keep one immutable history across all device configuration
-- snapshots. Membership is committed with an approved configuration version;
-- neither caller-supplied group names nor mutable API drafts create membership.
CREATE TABLE IF NOT EXISTS managed_configuration_layer_versions(
 kind text NOT NULL CHECK(kind IN('template','group','user','device','local')),
 id text NOT NULL,revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 body_hash text NOT NULL,body bytea NOT NULL,actor text NOT NULL,
 preview text NOT NULL REFERENCES managed_configuration_previews(id),approved_at_ms bigint NOT NULL,
 PRIMARY KEY(kind,id,revision),UNIQUE(kind,id,revision,body_hash),CHECK(octet_length(body) BETWEEN 29 AND 262172)
);
CREATE TABLE IF NOT EXISTS managed_configuration_layer_heads(
 kind text NOT NULL,id text NOT NULL,revision bigint NOT NULL,body_hash text NOT NULL,
 PRIMARY KEY(kind,id),FOREIGN KEY(kind,id,revision,body_hash) REFERENCES managed_configuration_layer_versions(kind,id,revision,body_hash)
);
CREATE TABLE IF NOT EXISTS managed_configuration_assignments(
 device text NOT NULL,position integer NOT NULL CHECK(position BETWEEN 0 AND 19),
 kind text NOT NULL,id text NOT NULL,revision bigint NOT NULL,body_hash text NOT NULL,
 configuration_revision bigint NOT NULL,
 PRIMARY KEY(device,position),UNIQUE(device,kind,id),
 FOREIGN KEY(device,configuration_revision) REFERENCES managed_configuration_versions(device,revision),
 FOREIGN KEY(kind,id,revision,body_hash) REFERENCES managed_configuration_layer_versions(kind,id,revision,body_hash)
);
DROP TRIGGER IF EXISTS managed_configuration_layer_version_guard ON managed_configuration_layer_versions;
CREATE TRIGGER managed_configuration_layer_version_guard BEFORE UPDATE OR DELETE ON managed_configuration_layer_versions FOR EACH ROW EXECUTE FUNCTION managed_configuration_immutable();
CREATE OR REPLACE FUNCTION managed_configuration_layer_head_invariants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.kind,NEW.id) IS DISTINCT FROM (OLD.kind,OLD.id) OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'shared configuration layer CAS'; END IF;
 RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS managed_configuration_layer_head_guard ON managed_configuration_layer_heads;
CREATE TRIGGER managed_configuration_layer_head_guard BEFORE UPDATE ON managed_configuration_layer_heads FOR EACH ROW EXECUTE FUNCTION managed_configuration_layer_head_invariants();

-- Outcome identities outlive the encrypted 24-hour response cache. No payload,
-- bearer, proof, URL or signing authority belongs in this compact immutable row.
CREATE TABLE IF NOT EXISTS managed_configuration_operations(
 actor text NOT NULL CHECK(actor ~ '^[A-Za-z0-9_-]{43}$'),
 family text NOT NULL CHECK(family IN('draft','job')),
 request_id text NOT NULL CHECK(request_id ~ '^[A-Za-z0-9_-]{24,128}$'),
 action text NOT NULL,body_hash text NOT NULL CHECK(body_hash ~ '^[0-9a-f]{64}$'),
 protocol_version integer NOT NULL CHECK(protocol_version IN(1,2)),
 target_kind text NOT NULL CHECK(target_kind IN('template','group','user','device')),
 target_id text NOT NULL CHECK(target_id ~ '^[A-Za-z0-9_-]{1,64}$'),
 disposition text NOT NULL CHECK(disposition IN('recorded','no_effect')),
 effect_id text NOT NULL DEFAULT '' CHECK(length(effect_id)<=128),
 effect_revision bigint NOT NULL DEFAULT 0 CHECK(effect_revision BETWEEN 0 AND 9007199254740991),
 recorded_ms bigint NOT NULL CHECK(recorded_ms BETWEEN 1 AND 9007199254740991),
 recorded_xid bigint NOT NULL DEFAULT txid_current(),backfill boolean NOT NULL DEFAULT false,
 PRIMARY KEY(actor,family,request_id),
 CHECK((family='draft' AND action IN('configuration.layers.draft.put','configuration.layers.draft.discard')) OR
       (family='job' AND action IN('configuration.preview.request','configuration.publish'))),
 CHECK((disposition='no_effect' AND protocol_version=2 AND effect_id='' AND effect_revision=0 AND NOT backfill) OR
       (disposition='recorded' AND effect_id ~ '^[A-Za-z0-9_-]{1,128}$' AND (family='job' AND effect_revision=0 OR family='draft' AND effect_revision>0))),
 CHECK(octet_length(actor)+octet_length(request_id)+octet_length(action)+octet_length(body_hash)+octet_length(target_kind)+octet_length(target_id)+octet_length(effect_id)<=2048)
);
CREATE TABLE IF NOT EXISTS managed_configuration_operation_counters(
 bucket text PRIMARY KEY,used bigint NOT NULL CHECK(used>=0)
);
DROP TRIGGER IF EXISTS managed_configuration_operation_immutable ON managed_configuration_operations;
CREATE TRIGGER managed_configuration_operation_immutable BEFORE UPDATE OR DELETE ON managed_configuration_operations FOR EACH ROW EXECUTE FUNCTION managed_configuration_immutable();

-- All writers first own their family lock, then these three counter rows in
-- this fixed order. Existing checked lookups do not create a row or burn quota.
CREATE OR REPLACE FUNCTION managed_configuration_operation_quota() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE category text; day text; buckets text[]; caps bigint[]; pos integer; used_count bigint;
BEGIN
 category:=CASE WHEN NEW.backfill THEN 'backfill' ELSE 'normal' END;
 day:=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD');
 buckets:=ARRAY[category||'/total',category||'/day/'||day,category||'/actor/'||NEW.actor||'/'||day];
 caps:=CASE WHEN NEW.backfill THEN ARRAY[65536,8192,128]::bigint[] ELSE ARRAY[1048576,32768,512]::bigint[] END;
 FOR pos IN 1..3 LOOP
  INSERT INTO public.managed_configuration_operation_counters(bucket,used) VALUES(buckets[pos],0) ON CONFLICT DO NOTHING;
  SELECT used INTO used_count FROM public.managed_configuration_operation_counters WHERE bucket=buckets[pos] FOR UPDATE;
  IF used_count>=caps[pos] THEN RAISE EXCEPTION 'configuration operation quota' USING ERRCODE='P0042'; END IF;
  UPDATE public.managed_configuration_operation_counters SET used=used+1 WHERE bucket=buckets[pos];
 END LOOP;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION managed_configuration_operation_quota() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_configuration_operation_quota_guard ON managed_configuration_operations;
CREATE TRIGGER managed_configuration_operation_quota_guard AFTER INSERT ON managed_configuration_operations FOR EACH ROW EXECUTE FUNCTION managed_configuration_operation_quota();

-- Only the table owner may import pre-upgrade history during an owner migration.
-- Runtime API transactions, including an old binary, must carry a RECORDED row
-- from their SAME SQL transaction before the final native effect INSERT.
CREATE OR REPLACE FUNCTION managed_configuration_operation_gateway() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE f text; op record;
BEGIN
 IF current_user=pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid=TG_RELID)) THEN RETURN NEW; END IF;
 f:=CASE WHEN TG_TABLE_NAME='managed_configuration_draft_ops' THEN 'draft' ELSE 'job' END;
 PERFORM pg_advisory_xact_lock(hashtextextended(CASE WHEN f='draft' THEN 'configuration-private-drafts/' ELSE 'configuration-requests/' END||NEW.actor,0));
 SELECT * INTO op FROM public.managed_configuration_operations WHERE actor=NEW.actor AND family=f AND request_id=NEW.request_id;
 IF NOT FOUND OR op.disposition<>'recorded' OR op.recorded_xid<>txid_current() OR op.body_hash<>NEW.body_hash OR op.backfill THEN
  RAISE EXCEPTION 'configuration operation fence';
 END IF;
 IF f='job' THEN
  IF op.action<>NEW.action OR op.effect_id<>NEW.id OR op.target_kind<>NEW.target_kind OR op.target_id<>NEW.target_id THEN RAISE EXCEPTION 'configuration operation reference'; END IF;
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION managed_configuration_operation_gateway() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_configuration_draft_operation_gateway ON managed_configuration_draft_ops;
CREATE TRIGGER managed_configuration_draft_operation_gateway BEFORE INSERT ON managed_configuration_draft_ops FOR EACH ROW EXECUTE FUNCTION managed_configuration_operation_gateway();
DROP TRIGGER IF EXISTS managed_configuration_request_operation_gateway ON managed_configuration_requests;
CREATE TRIGGER managed_configuration_request_operation_gateway BEFORE INSERT ON managed_configuration_requests FOR EACH ROW EXECUTE FUNCTION managed_configuration_operation_gateway();

CREATE OR REPLACE FUNCTION managed_configuration_operation_consistency() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE exists_effect boolean;
BEGIN
 IF NEW.family='job' THEN
  SELECT EXISTS(SELECT 1 FROM public.managed_configuration_requests WHERE actor=NEW.actor AND request_id=NEW.request_id) INTO exists_effect;
 ELSE
  SELECT EXISTS(SELECT 1 FROM public.managed_configuration_draft_ops WHERE actor=NEW.actor AND request_id=NEW.request_id) INTO exists_effect;
 END IF;
 IF NEW.disposition='no_effect' THEN
  IF exists_effect THEN RAISE EXCEPTION 'configuration effect already exists'; END IF;
  RETURN NEW;
 END IF;
 IF NOT exists_effect THEN RAISE EXCEPTION 'configuration recorded effect missing'; END IF;
 IF NEW.family='job' THEN
  IF NOT EXISTS(SELECT 1 FROM public.managed_configuration_requests WHERE actor=NEW.actor AND request_id=NEW.request_id AND id=NEW.effect_id AND action=NEW.action AND body_hash=NEW.body_hash AND target_kind=NEW.target_kind AND target_id=NEW.target_id) THEN RAISE EXCEPTION 'configuration recorded job mismatch'; END IF;
 ELSE
  IF NOT EXISTS(SELECT 1 FROM public.managed_configuration_draft_ops WHERE actor=NEW.actor AND request_id=NEW.request_id AND body_hash=NEW.body_hash) THEN RAISE EXCEPTION 'configuration recorded draft mismatch'; END IF;
  IF NOT NEW.backfill AND NOT EXISTS(SELECT 1 FROM public.managed_configuration_drafts WHERE actor=NEW.actor AND id=NEW.effect_id AND revision=NEW.effect_revision AND target_kind=NEW.target_kind AND target_id=NEW.target_id AND discarded=(NEW.action='configuration.layers.draft.discard')) THEN RAISE EXCEPTION 'configuration recorded draft effect missing'; END IF;
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION managed_configuration_operation_consistency() FROM PUBLIC;
DROP TRIGGER IF EXISTS managed_configuration_operation_commit_guard ON managed_configuration_operations;
CREATE CONSTRAINT TRIGGER managed_configuration_operation_commit_guard AFTER INSERT ON managed_configuration_operations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION managed_configuration_operation_consistency();

-- A matching marker proves that all actual references, including an empty
-- selection, belong to this revision. Older writers naturally invalidate it.
ALTER TABLE managed_configuration_heads ADD COLUMN IF NOT EXISTS indexed_profile_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE managed_configuration_heads ADD COLUMN IF NOT EXISTS profile_retry_after_ms bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS managed_configuration_refs_pending ON managed_configuration_heads(profile_retry_after_ms,device) WHERE indexed_profile_revision<>revision;
CREATE TABLE IF NOT EXISTS managed_configuration_profile_refs(
 device text NOT NULL REFERENCES managed_configuration_heads(device) ON DELETE CASCADE,
 source_id text NOT NULL,profile_id text NOT NULL,PRIMARY KEY(device,source_id,profile_id)
);
CREATE INDEX IF NOT EXISTS managed_configuration_refs_source ON managed_configuration_profile_refs(source_id,profile_id);
CREATE OR REPLACE VIEW catalog_published_references AS
 SELECT r.source_id,r.profile_id FROM managed_configuration_profile_refs r JOIN managed_configuration_heads h USING(device)
 WHERE h.indexed_profile_revision=h.revision
 UNION ALL SELECT NULL::text,NULL::text WHERE EXISTS(SELECT 1 FROM managed_configuration_heads WHERE indexed_profile_revision<>revision);
-- Index the contributing layer versions independently of the older device
-- projection. Older installations already have valid device/profile rows.
-- A stale layer stamp must not discard those or require a new publication.
ALTER TABLE managed_configuration_heads ADD COLUMN IF NOT EXISTS indexed_layer_revision bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS managed_configuration_origin_pending ON managed_configuration_heads(profile_retry_after_ms,device)
 WHERE indexed_profile_revision<>revision OR indexed_layer_revision<>revision;
CREATE TABLE IF NOT EXISTS managed_configuration_layer_profile_refs(
 device text NOT NULL,source_id text NOT NULL,profile_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN('template','group','user','device','local')),
 id text NOT NULL,revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(device,source_id,profile_id,kind,id,revision),
 FOREIGN KEY(device,source_id,profile_id) REFERENCES managed_configuration_profile_refs(device,source_id,profile_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS managed_configuration_origin_source
 ON managed_configuration_layer_profile_refs(source_id,profile_id,kind,id,revision);
-- Aggregate by immutable origin before removing identifiers. A template used
-- by several devices contributes once for each profile in that revision.
CREATE OR REPLACE VIEW catalog_assigned_layer_references AS
 SELECT source_id,profile_id FROM (
  SELECT DISTINCT r.source_id,r.profile_id,r.kind,r.id,r.revision
  FROM managed_configuration_layer_profile_refs r JOIN managed_configuration_heads h USING(device)
  WHERE h.indexed_profile_revision=h.revision AND h.indexed_layer_revision=h.revision
 ) origins
 UNION ALL SELECT NULL::text,NULL::text WHERE EXISTS(
  SELECT 1 FROM managed_configuration_heads WHERE indexed_profile_revision<>revision OR indexed_layer_revision<>revision
 );
-- Identity and origin changes can leave every count unchanged. Expose one
-- aggregate per source, never a recipient, layer name or per-device token.
-- Fixed-size entries and a binary ordering keep the result unambiguous.
CREATE OR REPLACE VIEW catalog_source_membership AS
 SELECT source_id,sha256(string_agg(entry,''::bytea ORDER BY entry)) AS membership
 FROM (
  SELECT r.source_id,sha256(convert_to(jsonb_build_array(
   r.source_id,r.profile_id,r.device,h.revision,l.kind,l.id,l.revision)::text,'UTF8')) AS entry
  FROM managed_configuration_profile_refs r JOIN managed_configuration_heads h USING(device)
  LEFT JOIN managed_configuration_layer_profile_refs l
   ON (l.device,l.source_id,l.profile_id)=(r.device,r.source_id,r.profile_id)
   AND h.indexed_layer_revision=h.revision
  WHERE h.indexed_profile_revision=h.revision
 ) memberships GROUP BY source_id;
-- Administrative requests only. These rows authorize neither capture nor upload.
CREATE TABLE IF NOT EXISTS managed_diagnostic_windows(
 id text PRIMARY KEY, device text NOT NULL REFERENCES identity_devices(id) ON DELETE CASCADE,
 binding_hash text NOT NULL, requested_by text NOT NULL, ttl_seconds integer NOT NULL CHECK(ttl_seconds BETWEEN 60 AND 900),
 requested_at_ms bigint NOT NULL CHECK(requested_at_ms>0), expires_at_ms bigint NOT NULL,
 canceled_at_ms bigint, cancel_request text UNIQUE,
 CHECK(expires_at_ms>requested_at_ms AND expires_at_ms-requested_at_ms<=ttl_seconds*1000),
 CHECK((canceled_at_ms IS NULL)=(cancel_request IS NULL)),
 CHECK(canceled_at_ms IS NULL OR (canceled_at_ms>=requested_at_ms AND canceled_at_ms<expires_at_ms))
);
-- Legacy rows retain their historical timestamp order. New requests get an
-- ordinal under the device advisory lock. It never contributes to expiry.
ALTER TABLE managed_diagnostic_windows ADD COLUMN IF NOT EXISTS request_order bigint NOT NULL DEFAULT 0
 CHECK(request_order>=0);
CREATE INDEX IF NOT EXISTS managed_diagnostic_windows_device_time ON managed_diagnostic_windows(device,requested_at_ms DESC);

CREATE TABLE IF NOT EXISTS managed_diagnostic_window_admissions(
 window_id text PRIMARY KEY REFERENCES managed_diagnostic_windows(id) ON DELETE CASCADE,
 expires_at_ms bigint NOT NULL, receipt bytea NOT NULL CHECK(octet_length(receipt) BETWEEN 29 AND 24604)
);
CREATE INDEX IF NOT EXISTS managed_diagnostic_window_admission_expiry ON managed_diagnostic_window_admissions(expires_at_ms);
CREATE TABLE IF NOT EXISTS managed_diagnostic_window_approvals(
 window_id text PRIMARY KEY REFERENCES managed_diagnostic_windows(id) ON DELETE CASCADE,
 approval text NOT NULL CHECK(octet_length(approval) BETWEEN 128 AND 2048)
);

-- Read only active, exact-device, uncanceled requests with original receipts.
-- This projection avoids granting the worker general read access to catalog_acl.
CREATE OR REPLACE FUNCTION diagnostic_window_approval_candidates(at_ms bigint, exact_id text)
RETURNS TABLE(window_id text,device text,requester text,binding_hash text,ttl_seconds integer,
 requested_at_ms bigint,expires_at_ms bigint,admission_until_ms bigint,receipt bytea,thumbprint text,grant_hash text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp
AS $$
 SELECT w.id,w.device,w.requested_by,w.binding_hash,w.ttl_seconds,w.requested_at_ms,
 LEAST(w.expires_at_ms,a.valid_until*1000,acl.expires*1000),r.expires_at_ms,r.receipt,d.jkt,a.grant_hash
 FROM public.managed_diagnostic_windows w
 JOIN public.managed_diagnostic_window_admissions r ON r.window_id=w.id
 JOIN public.identity_devices d ON d.id=w.device
 JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.catalog_acl acl ON acl.actor=w.requested_by AND acl.action='diagnostics.window.create'
   AND acl.target_kind='device' AND acl.target_id=w.device
 WHERE session_user='syn443_identity_publisher' AND (exact_id='' OR w.id=exact_id)
   AND at_ms>=w.requested_at_ms AND w.canceled_at_ms IS NULL
   AND w.expires_at_ms>at_ms AND r.expires_at_ms>at_ms AND d.active AND d.approved AND a.enabled
   AND a.valid_until>at_ms/1000 AND acl.expires>at_ms/1000
 ORDER BY r.expires_at_ms,w.id LIMIT 8 FOR SHARE OF w,d,a,acl
$$;
REVOKE ALL ON FUNCTION diagnostic_window_approval_candidates(bigint,text) FROM PUBLIC;

CREATE TABLE IF NOT EXISTS managed_diagnostic_window_permits(
 window_id text PRIMARY KEY REFERENCES managed_diagnostic_window_approvals(window_id) ON DELETE CASCADE,
 expires_at_ms bigint NOT NULL,
 signed_permit text NOT NULL CHECK(octet_length(signed_permit) BETWEEN 128 AND 2048)
);

CREATE OR REPLACE FUNCTION diagnostic_window_issue_candidates(at_ms bigint, exact_id text)
RETURNS TABLE(window_id text,device text,requester text,binding_hash text,requested_at_ms bigint,expires_at_ms bigint,
 approval text,thumbprint text,grant_hash text,policy_revision bigint,encrypted_policy bytea)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp
AS $$
 SELECT w.id,w.device,w.requested_by,w.binding_hash,w.requested_at_ms,
 LEAST(w.expires_at_ms,a.valid_until*1000,g.expires*1000,d.offline_until*1000),
 v.approval,d.jkt,a.grant_hash,d.revision,d.publication
 FROM public.managed_diagnostic_window_approvals v
 JOIN public.managed_diagnostic_windows w ON w.id=v.window_id
 JOIN public.identity_devices d ON d.id=w.device
 JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.catalog_acl g ON g.actor=w.requested_by AND g.action='diagnostics.window.create'
   AND g.target_kind='device' AND g.target_id=w.device
 WHERE session_user='syn443_identity_publisher' AND (exact_id='' OR w.id=exact_id)
   AND at_ms>=w.requested_at_ms AND w.canceled_at_ms IS NULL AND w.expires_at_ms>at_ms
   AND d.active AND d.approved AND a.enabled AND a.valid_until>at_ms/1000 AND g.expires>at_ms/1000
   AND d.publication_grant_hash=a.grant_hash AND d.offline_until>at_ms/1000 AND d.publication IS NOT NULL
   AND NOT EXISTS(SELECT 1 FROM public.managed_diagnostic_window_permits p WHERE p.window_id=w.id)
 ORDER BY w.expires_at_ms,w.id LIMIT 8 FOR SHARE OF w,g
$$;
REVOKE ALL ON FUNCTION diagnostic_window_issue_candidates(bigint,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION diagnostic_window_device_permit(at_ms bigint, exact_device text, exact_binding text)
RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp
AS $$
 SELECT p.signed_permit FROM public.managed_diagnostic_window_permits p
 JOIN public.managed_diagnostic_windows w ON w.id=p.window_id
 JOIN public.identity_devices d ON d.id=w.device
 JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.catalog_acl g ON g.actor=w.requested_by AND g.action='diagnostics.window.create'
   AND g.target_kind='device' AND g.target_id=w.device
 WHERE session_user='syn443_identity_api' AND d.id=exact_device AND w.binding_hash=exact_binding
   AND w.canceled_at_ms IS NULL AND p.expires_at_ms>at_ms AND w.expires_at_ms>at_ms AND w.requested_at_ms<=at_ms
   AND d.active AND d.approved AND a.enabled AND a.valid_until>at_ms/1000 AND g.expires>at_ms/1000
   AND p.expires_at_ms<=a.valid_until*1000 AND p.expires_at_ms<=g.expires*1000
   AND d.publication_grant_hash=a.grant_hash AND d.offline_until>at_ms/1000
 ORDER BY w.requested_at_ms DESC,w.id LIMIT 1 FOR SHARE OF w,g
$$;
REVOKE ALL ON FUNCTION diagnostic_window_device_permit(bigint,text,text) FROM PUBLIC;

CREATE TABLE IF NOT EXISTS managed_diagnostic_window_results(
 window_id text PRIMARY KEY REFERENCES managed_diagnostic_window_permits(window_id) ON DELETE CASCADE,
 body_hash text NOT NULL CHECK(body_hash ~ '^[A-Za-z0-9_-]{43}$'),
 counters integer[] NOT NULL CHECK(
   array_ndims(counters)=1 AND array_lower(counters,1)=1 AND cardinality(counters)=7
   AND array_position(counters,NULL) IS NULL AND 0 <= ALL(counters) AND 4096 >= ALL(counters)
   AND counters[1]::bigint+counters[2]+counters[3]+counters[4]+counters[5]+counters[6]+counters[7]<=4096),
 received_at_ms bigint NOT NULL CHECK(received_at_ms>0)
);
CREATE INDEX IF NOT EXISTS managed_diagnostic_results_expiry ON managed_diagnostic_window_results(received_at_ms,window_id);
REVOKE ALL ON managed_diagnostic_window_results FROM PUBLIC;

-- The identity API holds the current account/device and session locks before
-- this projection. The same transaction also fences cancellation and creator ACL.
CREATE OR REPLACE FUNCTION diagnostic_window_result_authority(at_ms bigint, exact_window text, exact_device text, exact_binding text)
RETURNS TABLE(permit text,until_ms bigint,policy_revision bigint,policy_grant text,publication bytea)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp
AS $$
 SELECT p.signed_permit,p.expires_at_ms,d.revision,d.publication_grant_hash,d.publication
 FROM public.managed_diagnostic_window_permits p
 JOIN public.managed_diagnostic_windows w ON w.id=p.window_id
 JOIN public.identity_devices d ON d.id=w.device
 JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.catalog_acl g ON g.actor=w.requested_by AND g.action='diagnostics.window.create'
   AND g.target_kind='device' AND g.target_id=w.device
 WHERE session_user='syn443_identity_api' AND w.id=exact_window AND d.id=exact_device AND w.binding_hash=exact_binding
   AND w.canceled_at_ms IS NULL AND w.requested_at_ms<=at_ms AND w.expires_at_ms>at_ms
   AND d.active AND d.approved AND a.enabled AND d.publication_grant_hash=a.grant_hash AND d.publication IS NOT NULL
   AND p.expires_at_ms>at_ms AND p.expires_at_ms<=LEAST(w.expires_at_ms,a.valid_until*1000,g.expires*1000,d.offline_until*1000)
 FOR SHARE OF w,p,g
$$;
REVOKE ALL ON FUNCTION diagnostic_window_result_authority(bigint,text,text,text) FROM PUBLIC;

-- The caller verifies the exact projected POLICY signature before writing.
-- Direct table reads/writes are unavailable to both runtime roles.
CREATE OR REPLACE FUNCTION diagnostic_window_record_result(at_ms bigint, exact_window text, exact_device text,
 exact_binding text, verified_permit text, exact_body_hash text, closed_counters integer[])
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp
AS $$
BEGIN
 IF session_user<>'syn443_identity_api' OR NOT EXISTS(
   SELECT 1 FROM public.diagnostic_window_result_authority(at_ms,exact_window,exact_device,exact_binding) q
   WHERE q.permit=verified_permit
 ) THEN
   RETURN 0;
 END IF;
 INSERT INTO public.managed_diagnostic_window_results(window_id,body_hash,counters,received_at_ms)
 VALUES(exact_window,exact_body_hash,closed_counters,at_ms) ON CONFLICT(window_id) DO NOTHING;
 IF (SELECT r.body_hash FROM public.managed_diagnostic_window_results r WHERE r.window_id=exact_window)=exact_body_hash THEN
   RETURN 1;
 END IF;
 RETURN 2;
END;
$$;
REVOKE ALL ON FUNCTION diagnostic_window_record_result(bigint,text,text,text,text,text,integer[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION diagnostic_window_prune_results()
RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp
AS $$
 WITH expired AS (
   SELECT r.window_id FROM public.managed_diagnostic_window_results r
   WHERE session_user='syn443_identity_publisher'
     AND r.received_at_ms<=(SELECT second FROM public.identity_clock WHERE id=true)*1000-86400000
   ORDER BY r.received_at_ms,r.window_id LIMIT 128 FOR UPDATE SKIP LOCKED
 ), removed AS (
   DELETE FROM public.managed_diagnostic_window_results r USING expired x WHERE r.window_id=x.window_id RETURNING 1
 )
 SELECT count(*) FROM removed
$$;
REVOKE ALL ON FUNCTION diagnostic_window_prune_results() FROM PUBLIC;

-- Project the receipt time and counters. Body digests and policy signing
-- material remain unavailable through this administrative read function.
CREATE OR REPLACE FUNCTION diagnostic_window_support_result(at_ms bigint, reader text, exact_device text, exact_window text)
RETURNS TABLE(received_at_ms bigint,lifecycle integer,recovery integer,network integer,dns integer,
 transport integer,engine integer,engine_failure integer)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp
AS $$
 SELECT r.received_at_ms,r.counters[1],r.counters[2],r.counters[3],r.counters[4],r.counters[5],r.counters[6],r.counters[7]
 FROM public.managed_diagnostic_window_results r
 JOIN public.managed_diagnostic_windows w ON w.id=r.window_id
 JOIN public.identity_devices d ON d.id=w.device
 JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.catalog_acl acl ON acl.actor=reader AND acl.action='diagnostics.window.result.read'
   AND acl.target_kind='device' AND acl.target_id=w.device
 WHERE session_user='syn443_control_api' AND w.id=exact_window AND w.device=exact_device
   AND w.canceled_at_ms IS NULL AND d.active AND d.approved AND a.enabled
   AND a.valid_until>at_ms/1000 AND acl.expires>at_ms/1000
   AND w.binding_hash=translate(encode(sha256(convert_to(d.jkt,'UTF8') || decode('00','hex') ||
     convert_to(a.grant_hash,'UTF8')),'base64'),'+/=','-_')
   AND r.received_at_ms<=at_ms AND r.received_at_ms>at_ms-86400000
 FOR SHARE OF w,r
$$;
REVOKE ALL ON FUNCTION diagnostic_window_support_result(bigint,text,text,text) FROM PUBLIC;

-- A status read can address only the actor and device of its own uncommitted
-- audit record. No device selector, broker identifier or clock comes from the
-- function caller. The operator proof is checked by the control API.
CREATE OR REPLACE FUNCTION public.managed_device_revocation_peer(p_audit bigint)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 registration record;
 result text;
 now_second bigint;
BEGIN
 IF session_user<>'syn443_control_api' OR current_setting('transaction_isolation')<>'read committed' THEN
  RETURN NULL;
 END IF;
 SELECT d.id,d.owner,d.jkt,d.active,a.valid_until,g.expires,r.observed_at INTO registration
 FROM public.catalog_audit r
 JOIN public.identity_devices d ON d.id=r.target
 JOIN public.identity_accounts a ON a.owner=d.owner
 JOIN public.catalog_acl g ON g.actor=r.actor AND g.action IN ('configuration.drafts.read','*')
  AND g.target_kind IN ('device','*') AND g.target_id IN (d.id,'*')
 WHERE r.id=p_audit AND r.xmin::text::bigint=txid_current()%4294967296
  AND r.action='configuration.revocation.get' AND r.outcome='read' AND r.service_actor=session_user
  AND d.approved AND a.enabled
 ORDER BY g.expires DESC LIMIT 1 FOR SHARE OF g,d,a;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT greatest(floor(extract(epoch FROM clock_timestamp()))::bigint,second)
 INTO now_second FROM public.catalog_clock WHERE id;
 IF now_second IS NULL OR registration.expires<=now_second OR registration.valid_until<=now_second
  OR registration.observed_at<now_second-180 THEN RETURN NULL; END IF;

 -- A current peer or any unresolved attempt wins over a past retirement.
 -- Claim attempts are monotonic. A recovered provider key can be expired,
 -- but its immutable expiry must have been recorded before peer retirement.
 WITH operations AS (
  SELECT b.owner,b.jkt,b.state,b.attempts,b.retire,b.error_code,b.provider_used,
   (b.dispatched_ms=0 AND b.provider_id='' AND b.provider_expires_ms=0) AS undispatched,
   (b.attempts>0 AND b.dispatched_ms>0 AND b.dispatched_ms<b.deadline_ms
     AND b.provider_id ~ '^[A-Za-z0-9_-]{1,128}$' AND b.provider_expires_ms>0) AS issued_key,
   b.peer_evidence IS NULL AS no_evidence,
   (b.provider_used=1 AND b.peer_evidence IS NOT NULL AND octet_length(b.peer_evidence)>=29) AS witnessed
  FROM public.identity_overlay_broker b WHERE b.device=registration.id
 ), verdicts AS (
  SELECT CASE
   WHEN owner<>registration.owner OR jkt<>registration.jkt OR state='blocked' THEN 'blocked'
   WHEN state='retired' AND retire AND issued_key AND witnessed AND error_code='' THEN 'confirmed'
   WHEN (state='cleared' OR (state='retired' AND retire)) AND provider_used=0 AND no_evidence
    AND (undispatched OR (issued_key AND error_code='')) THEN 'never_issued'
   WHEN state IN ('cleared','retired') OR attempts>=10000 THEN 'blocked'
   WHEN state IN ('registered','established') AND NOT (issued_key AND witnessed) THEN 'blocked'
   WHEN state IN ('registered','established') AND registration.active AND NOT retire THEN 'managed'
   ELSE 'pending'
  END AS verdict FROM operations
 )
 SELECT CASE
  WHEN bool_or(verdict='blocked') THEN 'blocked'
  WHEN bool_or(verdict='pending') THEN 'pending'
  WHEN bool_or(verdict='managed') THEN 'managed'
  WHEN bool_or(verdict='confirmed') THEN 'confirmed'
  WHEN count(*)>0 THEN 'never_issued'
  ELSE 'untracked'
 END INTO result FROM verdicts;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION public.managed_device_revocation_peer(bigint) FROM PUBLIC;

-- One irreversible transition per registration. A lost HTTP response can
-- be recovered without storing the operator's request, proof or credentials.
CREATE TABLE IF NOT EXISTS public.managed_device_revocation_receipts(
 actor text NOT NULL CHECK(actor ~ '^[A-Za-z0-9_-]{43}$'),
 request_id text NOT NULL CHECK(request_id ~ '^[A-Za-z0-9_-]{24,128}$'),
 device text NOT NULL UNIQUE REFERENCES public.identity_devices(id) CHECK(device ~ '^[A-Za-z0-9_-]{1,64}$'),
 body_hash text NOT NULL CHECK(body_hash ~ '^[A-Za-z0-9_-]{43}$'),
 recorded_at_ms bigint NOT NULL CHECK(recorded_at_ms BETWEEN 1 AND 9007199254740991),
 PRIMARY KEY(actor,request_id)
);
REVOKE ALL ON public.managed_device_revocation_receipts FROM PUBLIC;
CREATE INDEX IF NOT EXISTS managed_device_revocation_review
 ON public.catalog_audit(actor,target,request_id,observed_at DESC)
 WHERE action='configuration.revocation.get' AND outcome='read' AND service_actor='syn443_control_api';

-- Go authenticates a fresh operator proof even on retry. Only a matching
-- authorization audit written in this transaction can identify the target.
CREATE OR REPLACE FUNCTION public.managed_device_revocation_apply(p_audit bigint,p_review text,p_until bigint)
RETURNS TABLE(outcome text,recorded_at_ms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
 op record;
 prior public.managed_device_revocation_receipts%ROWTYPE;
 account_id text;
 account_until bigint;
 read_until bigint;
 apply_until bigint;
 deadline bigint;
 now_second bigint;
 revoked_ms bigint;
 reviewed_at bigint;
 is_active boolean;
BEGIN
 IF session_user<>'syn443_control_api' OR current_setting('transaction_isolation')<>'read committed'
  OR p_review IS NULL OR p_review !~ '^[A-Za-z0-9_-]{24,128}$'
  OR p_until IS NULL OR p_until NOT BETWEEN 1 AND 9007199254740 THEN RETURN; END IF;
 SELECT a.actor,a.target,a.request_id,a.before_hash,a.observed_at INTO op
 FROM public.catalog_audit a
 WHERE a.id=p_audit AND a.xmin::text::bigint=txid_current()%4294967296
  AND a.service_actor=session_user AND a.action='configuration.revocation.apply' AND a.outcome='authorized'
  AND a.actor ~ '^[A-Za-z0-9_-]{43}$' AND a.target ~ '^[A-Za-z0-9_-]{1,64}$'
  AND a.request_id ~ '^[A-Za-z0-9_-]{24,128}$' AND a.request_id<>p_review
  AND a.before_hash ~ '^[A-Za-z0-9_-]{43}$' AND a.after_hash=''
  AND a.observed_at>0 AND a.observed_at<p_until AND a.observed_at>=p_until-180;
 IF NOT FOUND THEN RETURN; END IF;

 -- Serialize the same operation across different targets. The device row
 -- separately serializes different operations for the same registration.
 PERFORM pg_advisory_xact_lock(hashtextextended('device-revocation/'||op.actor||'/'||op.request_id,0));
 SELECT g.expires INTO read_until FROM public.catalog_acl g
 WHERE g.actor=op.actor AND g.action IN ('configuration.drafts.read','*')
  AND g.target_kind IN ('device','*') AND g.target_id IN (op.target,'*')
 ORDER BY g.expires DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT g.expires INTO apply_until FROM public.catalog_acl g
 WHERE g.actor=op.actor AND g.action='configuration.revocation.apply'
  AND g.target_kind='device' AND g.target_id=op.target FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;

 -- Follow enrollment's lock order. Recheck the immutable device binding
 -- after taking the account lock and before inspecting prior receipts.
 SELECT a.owner,a.valid_until INTO account_id,account_until FROM public.identity_accounts a
 WHERE a.owner=(SELECT d.owner FROM public.identity_devices d WHERE d.id=op.target)
  AND a.enabled FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT d.active INTO is_active FROM public.identity_devices d
 WHERE d.id=op.target AND d.owner=account_id AND d.approved FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT r.* INTO prior FROM public.managed_device_revocation_receipts r
 WHERE r.actor=op.actor AND r.request_id=op.request_id;
 deadline:=least(p_until,read_until,apply_until,account_until);
 SELECT greatest(floor(extract(epoch FROM clock_timestamp()))::bigint,c.second)
 INTO now_second FROM public.catalog_clock c WHERE c.id;
 IF NOT FOUND OR now_second<op.observed_at OR now_second>=deadline THEN RETURN; END IF;
 IF prior.actor IS NOT NULL THEN
  IF prior.device<>op.target OR prior.body_hash<>op.before_hash THEN
   RETURN QUERY SELECT 'conflict'::text,0::bigint;
  ELSIF NOT is_active THEN
   RETURN QUERY SELECT 'revoked'::text,prior.recorded_at_ms;
  END IF;
  RETURN;
 END IF;
 IF NOT is_active THEN RETURN QUERY SELECT 'conflict'::text,0::bigint; RETURN; END IF;

 -- A new revocation requires a previously committed review of this device.
 SELECT a.observed_at INTO reviewed_at FROM public.catalog_audit a
 WHERE a.actor=op.actor AND a.target=op.target AND a.request_id=p_review
  AND a.action='configuration.revocation.get' AND a.outcome='read' AND a.service_actor='syn443_control_api'
  AND a.xmin::text::bigint<>txid_current()%4294967296
  AND a.observed_at<=op.observed_at AND a.observed_at>now_second-180
 ORDER BY a.observed_at DESC LIMIT 1;
 IF NOT FOUND THEN RETURN; END IF;
 deadline:=least(deadline,reviewed_at+180);
 IF current_setting('session_replication_role')<>'origin' OR NOT EXISTS(
  SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid='public.identity_devices'::regclass AND t.tgname='identity_overlay_device_withdrawal'
   AND t.tgfoid=to_regprocedure('public.identity_overlay_on_device_revoke()')
   AND t.tgenabled IN ('O','A') AND t.tgtype=17
 ) THEN RETURN; END IF;

 -- A blocked session, broker row or receipt insert can outlive the review
 -- or either grant. Roll back all side effects even if the caller commits.
 BEGIN
  UPDATE public.identity_devices d SET active=false WHERE d.id=op.target AND d.active;
  IF NOT FOUND THEN RAISE SQLSTATE 'P0403'; END IF;
  UPDATE public.identity_sessions s SET active=false WHERE s.device=op.target AND s.active;
  IF EXISTS(SELECT 1 FROM public.identity_overlay_broker b WHERE b.device=op.target
    AND (NOT b.retire OR NOT b.withdraw_key OR b.secret IS NOT NULL))
   OR EXISTS(SELECT 1 FROM public.identity_sessions s WHERE s.device=op.target AND s.active)
   OR EXISTS(SELECT 1 FROM public.identity_devices d WHERE d.id=op.target AND d.active)
  THEN RAISE SQLSTATE 'P0403'; END IF;
  SELECT greatest(floor(extract(epoch FROM clock_timestamp())*1000)::bigint,c.second*1000)
  INTO revoked_ms FROM public.catalog_clock c WHERE c.id AND c.second BETWEEN 0 AND 9007199254740;
  IF NOT FOUND OR revoked_ms/1000<op.observed_at OR revoked_ms/1000>=deadline
  THEN RAISE SQLSTATE 'P0403'; END IF;
  INSERT INTO public.managed_device_revocation_receipts(actor,request_id,device,body_hash,recorded_at_ms)
  VALUES(op.actor,op.request_id,op.target,op.before_hash,revoked_ms);
  IF NOT FOUND THEN RAISE SQLSTATE 'P0403'; END IF;
  SELECT greatest(floor(extract(epoch FROM clock_timestamp()))::bigint,c.second)
  INTO now_second FROM public.catalog_clock c WHERE c.id;
  IF NOT FOUND OR now_second<revoked_ms/1000 OR now_second>=deadline
  THEN RAISE SQLSTATE 'P0403'; END IF;
 EXCEPTION WHEN SQLSTATE 'P0403' THEN RETURN;
 END;
 RETURN QUERY SELECT 'revoked'::text,revoked_ms;
END $$;
REVOKE ALL ON FUNCTION public.managed_device_revocation_apply(bigint,text,bigint) FROM PUBLIC;
