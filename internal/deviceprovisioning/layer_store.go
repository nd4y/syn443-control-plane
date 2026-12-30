package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

//go:embed layer_schema.sql
var configurationSchema string

//go:embed support_status_admission_schema.sql
var supportStatusAdmissionSchema string

//go:embed support_status_config_schema.sql
var supportStatusConfigSchema string

//go:embed support_status_device_schema.sql
var supportStatusDeviceSchema string

var ConfigurationSchema = configurationSchema + "\n" + supportstatusstore.Schema + "\n" + supportstatusauthority.Schema + "\n" +
	supportStatusAdmissionSchema + "\n" + supportStatusConfigSchema + "\n" +
	SupportStatusPolicyIssueSchema + "\n" + supportStatusRuntimeSchema + "\n" + supportStatusDeviceSchema + "\n" +
	supportreconnectstore.Schema + "\n" + reconnectAdmissionSchema + "\n" + reconnectConfigSchema + "\n" +
	reconnectPolicySchema + "\n" + SupportReconnectDeviceSchema

//go:embed layer_roles.sql
var configurationRoles string

//go:embed support_status_admission_roles.sql
var supportStatusAdmissionRoles string

//go:embed support_status_config_roles.sql
var supportStatusConfigRoles string

//go:embed support_status_device_roles.sql
var supportStatusDeviceRoles string

var ConfigurationRoles = configurationRoles + "\n" + supportstatusauthority.Roles + "\n" +
	supportStatusAdmissionRoles + "\n" + supportStatusConfigRoles + "\n" +
	SupportStatusPolicyIssueRoles + "\n" + supportStatusRuntimeRoles + "\n" + supportStatusDeviceRoles + "\n" +
	supportreconnectstore.Roles + "\n" + reconnectAdmissionRoles + "\n" + reconnectConfigRoles + "\n" +
	reconnectPolicyRoles + "\n" + SupportReconnectDeviceRoles

type LayerBundle = configuration.LayerBundle

// LayerProposal is portable, credential-free input. No field supplies the
// actual owner, device key, account grant or advertised capabilities.
type LayerProposal struct {
	DraftID         string        `json:"draftId"`
	DraftRevision   int64         `json:"draftRevision"`
	TargetKind      string        `json:"targetKind"`
	TargetID        string        `json:"targetId"`
	Mode            string        `json:"mode"`
	ApprovalUntilMs int64         `json:"approvalUntilMs"`
	Bundles         []LayerBundle `json:"bundles"`
}

func (LayerProposal) String() string   { return "ConfigurationProposal([redacted])" }
func (LayerProposal) GoString() string { return "ConfigurationProposal([redacted])" }

func configurationHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// effectiveProposalHash validates every recipient's complete inherited layers.
// The preview hashes portable effective values, not native profile credentials.
func effectiveProposalHash(ctx context.Context, proposal LayerProposal) (string, error) {
	if !networkMode(proposal.Mode) {
		return "", enrollment.ErrDenied
	}
	digest, err := configuration.EffectiveNetworkPlanHash(ctx, proposal.Bundles)
	if err != nil {
		return "", enrollment.ErrDenied
	}
	return digest, nil
}

// SQLNetworkLayers is a read/fence authority for already approved immutable
// artifacts. Its constructor does not approve a request. Only the independently
// verified publication transaction may INSERT versions or advance SQL heads.
type SQLNetworkLayers struct {
	Store         *enrollment.Store
	ControlOrigin string
	Roots         map[string]*ecdsa.PublicKey
}

// ConfigurationRuntimeRole is opt-in with this feature's owner migration. A
// broadened API role must fail before any request or approved body is opened.
func ConfigurationRuntimeRole(ctx context.Context, db *sql.DB, publisher bool) error {
	if ctx == nil || db == nil {
		return enrollment.ErrDenied
	}
	expected := "syn443_control_api"
	if publisher {
		expected = "syn443_identity_publisher"
	}
	var current, session string
	var unsafe bool
	if e := db.QueryRowContext(ctx, `SELECT current_user,session_user,rolsuper OR rolinherit OR rolbypassrls OR rolcreatedb OR rolcreaterole OR EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid) OR has_schema_privilege(current_user,'public','CREATE') FROM pg_roles r WHERE rolname=current_user`).Scan(&current, &session, &unsafe); e != nil || current != expected || session != expected || unsafe {
		return enrollment.ErrDenied
	}
	if !publisher && !revocationRoleRestricted(ctx, db) {
		return enrollment.ErrDenied
	}
	for _, table := range []string{"managed_configuration_previews", "managed_configuration_versions", "managed_configuration_heads"} {
		var read, insert, update, remove bool
		if e := db.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,$1::text,'SELECT'),has_any_column_privilege(current_user,$1::text,'INSERT'),has_any_column_privilege(current_user,$1::text,'UPDATE'),has_table_privilege(current_user,$1::text,'DELETE')`, table).Scan(&read, &insert, &update, &remove); e != nil || !read || remove || insert != publisher || update != (publisher && table == "managed_configuration_heads") {
			return enrollment.ErrDenied
		}
	}
	var insertRequest, updateRequest, mutableReceipt, insertState bool
	if e := db.QueryRowContext(ctx, `SELECT has_any_column_privilege(current_user,'managed_configuration_requests','INSERT'),has_any_column_privilege(current_user,'managed_configuration_requests','UPDATE'),has_column_privilege(current_user,'managed_configuration_requests','receipt','UPDATE'),has_column_privilege(current_user,'managed_configuration_requests','state','INSERT')`).Scan(&insertRequest, &updateRequest, &mutableReceipt, &insertState); e != nil || insertRequest == publisher || updateRequest != publisher || mutableReceipt || insertState {
		return enrollment.ErrDenied
	}
	for _, table := range []string{"managed_configuration_layer_versions", "managed_configuration_layer_heads", "managed_configuration_assignments"} {
		var read, insert, update, remove bool
		if e := db.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,$1::text,'SELECT'),has_any_column_privilege(current_user,$1::text,'INSERT'),has_any_column_privilege(current_user,$1::text,'UPDATE'),has_table_privilege(current_user,$1::text,'DELETE')`, table).Scan(&read, &insert, &update, &remove); e != nil || !read || insert != publisher || update != (publisher && table != "managed_configuration_layer_versions") || remove != (publisher && table == "managed_configuration_assignments") {
			return enrollment.ErrDenied
		}
	}
	for _, table := range []string{"managed_configuration_drafts", "managed_configuration_draft_ops"} {
		var read, insert, update, remove bool
		if e := db.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,$1::text,'SELECT'),has_any_column_privilege(current_user,$1::text,'INSERT'),has_any_column_privilege(current_user,$1::text,'UPDATE'),has_table_privilege(current_user,$1::text,'DELETE')`, table).Scan(&read, &insert, &update, &remove); e != nil || read == publisher || insert == publisher || update != (!publisher && table == "managed_configuration_drafts") || remove == publisher {
			return enrollment.ErrDenied
		}
	}
	// The API consumes the source-scoped projection. Only the publisher can
	// replace the underlying device index, including its layer origins.
	var referenceAccess bool
	if err := db.QueryRowContext(ctx, `SELECT bool_and(
	 CASE WHEN $1::boolean THEN
	  has_table_privilege(current_user,t.relation,'SELECT') AND
	  has_table_privilege(current_user,t.relation,'INSERT') AND
	  has_table_privilege(current_user,t.relation,'DELETE')
	 ELSE
	  NOT has_any_column_privilege(current_user,t.relation,'SELECT,INSERT') AND
	  NOT has_table_privilege(current_user,t.relation,'DELETE')
	 END AND NOT has_any_column_privilege(current_user,t.relation,'UPDATE,REFERENCES')
	 AND NOT has_table_privilege(current_user,t.relation,'TRUNCATE,TRIGGER'))
	 AND has_column_privilege(current_user,'public.managed_configuration_heads','indexed_layer_revision','UPDATE')=$1::boolean
	 FROM (VALUES ('public.managed_configuration_profile_refs'),('public.managed_configuration_layer_profile_refs')) t(relation)`, publisher).Scan(&referenceAccess); err != nil || !referenceAccess {
		return enrollment.ErrDenied
	}
	var reportMetadata, unsafeReportAccess bool
	var operationRead, operationInsert, operationUpdate, operationDelete, counterRead, counterWrite, operationXidInsert bool
	if e := db.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,'managed_configuration_operations','SELECT'),has_any_column_privilege(current_user,'managed_configuration_operations','INSERT'),has_any_column_privilege(current_user,'managed_configuration_operations','UPDATE'),has_table_privilege(current_user,'managed_configuration_operations','DELETE') OR has_table_privilege(current_user,'managed_configuration_operations','TRUNCATE') OR has_table_privilege(current_user,'managed_configuration_operations','TRIGGER'),has_table_privilege(current_user,'managed_configuration_operation_counters','SELECT'),has_any_column_privilege(current_user,'managed_configuration_operation_counters','INSERT') OR has_any_column_privilege(current_user,'managed_configuration_operation_counters','UPDATE') OR has_table_privilege(current_user,'managed_configuration_operation_counters','DELETE') OR has_table_privilege(current_user,'managed_configuration_operation_counters','TRUNCATE') OR has_table_privilege(current_user,'managed_configuration_operation_counters','TRIGGER'),has_column_privilege(current_user,'managed_configuration_operations','recorded_xid','INSERT')`).Scan(&operationRead, &operationInsert, &operationUpdate, &operationDelete, &counterRead, &counterWrite, &operationXidInsert); e != nil || operationRead == publisher || operationInsert == publisher || operationUpdate || operationDelete || counterRead || counterWrite || operationXidInsert {
		return enrollment.ErrDenied
	}
	if e := db.QueryRowContext(ctx, `SELECT has_column_privilege(current_user,'identity_policy_activation','outcome','SELECT'),
	 has_column_privilege(current_user,'identity_policy_activation','envelope_hash','SELECT') OR
	 has_any_column_privilege(current_user,'identity_policy_activation','INSERT') OR
	 has_any_column_privilege(current_user,'identity_policy_activation','UPDATE') OR
	 has_table_privilege(current_user,'identity_policy_activation','DELETE') OR
	 has_table_privilege(current_user,'identity_policy_activation','TRUNCATE')`).Scan(&reportMetadata, &unsafeReportAccess); e != nil || reportMetadata == publisher || unsafeReportAccess {
		return enrollment.ErrDenied
	}
	var sourceStamp, sourceRevision, sourceHash bool
	if e := db.QueryRowContext(ctx, `SELECT
	 has_column_privilege(current_user,'identity_devices','publication_source_policy_revision','UPDATE'),
	 has_column_privilege(current_user,'identity_devices','publication_source_revision','UPDATE'),
	 has_column_privilege(current_user,'identity_devices','publication_source_hash','UPDATE')`).Scan(&sourceStamp, &sourceRevision, &sourceHash); e != nil ||
		sourceStamp != publisher || sourceRevision != publisher || sourceHash != publisher {
		return enrollment.ErrDenied
	}
	return nil
}

func (*SQLNetworkLayers) String() string   { return "SQLNetworkLayers([redacted])" }
func (*SQLNetworkLayers) GoString() string { return "SQLNetworkLayers([redacted])" }

type approvedLayerRow struct {
	device, owner, jkt, grant, actor, preview, hash, ticket string
	revision, issued, approved, expires                     int64
	body                                                    []byte
}

func (approvedLayerRow) String() string   { return "ApprovedLayerRow([redacted])" }
func (approvedLayerRow) GoString() string { return "ApprovedLayerRow([redacted])" }

func layerProposalAAD(id string) string { return "configuration-preview/v1/" + id }

func (a *SQLNetworkLayers) read(ctx context.Context, device string) (approvedLayerRow, error) {
	var r approvedLayerRow
	e := a.Store.DB.QueryRowContext(ctx, `SELECT v.device,v.revision,v.owner,v.jkt,v.grant_hash,v.actor,v.preview,v.body_hash,v.approved_at_ms,p.body,p.ticket,p.issued_at_ms,p.expires_at_ms FROM managed_configuration_heads h JOIN managed_configuration_versions v ON v.device=h.device AND v.revision=h.revision AND v.body_hash=h.body_hash JOIN managed_configuration_previews p ON p.id=v.preview AND p.actor=v.actor AND p.body_hash=v.body_hash WHERE h.device=$1`, device).Scan(&r.device, &r.revision, &r.owner, &r.jkt, &r.grant, &r.actor, &r.preview, &r.hash, &r.approved, &r.body, &r.ticket, &r.issued, &r.expires)
	if e == sql.ErrNoRows {
		return r, enrollment.ErrConfigurationUnassigned
	}
	if e != nil {
		return r, enrollment.ErrUnavailable
	}
	return r, nil
}

func (a *SQLNetworkLayers) PrepareLayers(ctx context.Context, target enrollment.ConfigurationTarget, now time.Time) (*ApprovedNetworkLayers, error) {
	if ctx == nil || a == nil || a.Store == nil || a.Store.DB == nil || target.CurrentRevision < 0 {
		return nil, enrollment.ErrDenied
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	target.Capabilities = append([]string(nil), target.Capabilities...)
	if e := a.Store.RuntimeRole(ctx, true); e != nil {
		return nil, e
	}
	if e := ConfigurationRuntimeRole(ctx, a.Store.DB, true); e != nil {
		return nil, e
	}
	r, e := a.read(ctx, target.Device)
	if e != nil {
		return nil, e
	}
	if r.owner != target.Owner || r.jkt != target.Thumbprint || r.grant != target.GrantHash || r.approved < r.issued || r.approved >= r.expires || r.approved > now.UnixMilli() {
		return nil, enrollment.ErrDenied
	}
	// The active artifact was accepted inside the ticket's original interval.
	// Refresh authenticates that same publisher statement, not an expired admin
	// access token. Current SQL authority and every source fence still repeat.
	preview, e := configuration.VerifyPreview(ctx, r.ticket, a.Roots, a.ControlOrigin, r.actor, time.UnixMilli(r.issued))
	if e != nil || preview.IssuedAtMs != r.issued || preview.ExpiresAtMs != r.expires || preview.DraftHash != r.hash {
		return nil, enrollment.ErrDenied
	}
	raw, e := a.Store.Open(r.body, layerProposalAAD(r.preview))
	if e != nil || configurationHash(raw) != r.hash {
		return nil, enrollment.ErrUnavailable
	}
	var proposal LayerProposal
	if identity.DecodeConfiguration(raw, &proposal) != nil || proposal.DraftID != preview.DraftID || proposal.DraftRevision != preview.DraftRevision || proposal.TargetKind != preview.TargetKind || proposal.TargetID != preview.TargetID || proposal.Mode != preview.Mode || proposal.ApprovalUntilMs <= now.UnixMilli() || proposal.ApprovalUntilMs < r.approved || proposal.ApprovalUntilMs-r.approved > 366*24*time.Hour.Milliseconds() || len(proposal.Bundles) != len(preview.Recipients) {
		return nil, enrollment.ErrDenied
	}
	effective, e := effectiveProposalHash(ctx, proposal)
	if e != nil || effective != preview.EffectiveHash {
		return nil, enrollment.ErrDenied
	}
	capabilities, e := configuration.PreviewCapabilitiesHash(target.Capabilities)
	if e != nil {
		return nil, enrollment.ErrDenied
	}
	var selected *LayerBundle
	for i, bundle := range proposal.Bundles {
		recipient := preview.Recipients[i]
		if bundle.Device != recipient.Device || bundle.BaseRevision != recipient.BaseRevision || bundle.BaseHash != recipient.BaseHash {
			return nil, enrollment.ErrDenied
		}
		if bundle.Device == target.Device {
			if recipient.Owner != r.owner || recipient.Thumbprint != r.jkt || recipient.GrantHash != r.grant || recipient.CapabilitiesHash != capabilities || bundle.BaseRevision != r.revision-1 || selected != nil {
				return nil, enrollment.ErrDenied
			}
			copy := bundle
			selected = &copy
		}
	}
	if selected == nil {
		return nil, enrollment.ErrDenied
	}
	fence := &storedLayerFence{authority: a, row: r, kind: proposal.TargetKind, id: proposal.TargetID, until: min(proposal.ApprovalUntilMs, now.Add(7*24*time.Hour).UnixMilli())}
	tx, e := a.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if e = fence.Lock(ctx, tx, now); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, enrollment.ErrUnavailable
	}
	return &ApprovedNetworkLayers{Target: target, Layers: selected.Layers, Mode: proposal.Mode, UntilMs: fence.until,
		approvalKind: proposal.TargetKind, approvalID: proposal.TargetID,
		Fence: fence, Source: enrollment.ConfigurationSource{Revision: r.revision, Hash: r.hash}}, nil
}

type storedLayerFence struct {
	authority *SQLNetworkLayers
	row       approvedLayerRow
	kind, id  string
	until     int64
}

func (*storedLayerFence) String() string   { return "ApprovedLayerFence([redacted])" }
func (*storedLayerFence) GoString() string { return "ApprovedLayerFence([redacted])" }

func layerACL(ctx context.Context, tx *sql.Tx, actor, action, kind, id string, now int64) error {
	_, e := layerACLUntil(ctx, tx, actor, action, kind, id, now)
	return e
}

func layerACLUntil(ctx context.Context, tx *sql.Tx, actor, action, kind, id string, now int64) (int64, error) {
	var expires int64
	e := tx.QueryRowContext(ctx, `SELECT expires FROM catalog_acl WHERE actor=$1 AND (action=$2 OR action='*') AND (target_kind=$3 OR target_kind='*') AND (target_id=$4 OR target_id='*') AND expires>$5 ORDER BY target_id LIMIT 1 FOR SHARE`, actor, action, kind, id, now).Scan(&expires)
	if e == sql.ErrNoRows {
		return 0, enrollment.ErrDenied
	}
	if e != nil {
		return 0, enrollment.ErrUnavailable
	}
	return expires, nil
}

func (f *storedLayerFence) Lock(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if ctx == nil || tx == nil || f == nil || now.UnixMilli() >= f.until {
		return enrollment.ErrDenied
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	r := f.row
	var grant, owner, jkt string
	var active, enabled bool
	var until int64
	if e := tx.QueryRowContext(ctx, `SELECT enabled,grant_hash,valid_until FROM identity_accounts WHERE owner=$1 FOR SHARE`, r.owner).Scan(&enabled, &grant, &until); e != nil {
		return enrollment.ErrDenied
	}
	if e := tx.QueryRowContext(ctx, `SELECT owner,jkt,active FROM identity_devices WHERE id=$1 FOR SHARE`, r.device).Scan(&owner, &jkt, &active); e != nil {
		return enrollment.ErrDenied
	}
	if !active || !enabled || until*1000 <= now.UnixMilli() || grant != r.grant || owner != r.owner || jkt != r.jkt {
		return enrollment.ErrDenied
	}
	var revision int64
	var hash string
	if e := tx.QueryRowContext(ctx, `SELECT revision,body_hash FROM managed_configuration_heads WHERE device=$1 FOR SHARE`, r.device).Scan(&revision, &hash); e != nil {
		return enrollment.ErrDenied
	}
	if revision != r.revision || hash != r.hash {
		return enrollment.ErrConflict
	}
	if e := layerACL(ctx, tx, r.actor, "configuration.publish", f.kind, f.id, now.Unix()); e != nil {
		return e
	}
	return layerACL(ctx, tx, r.actor, "configuration.assignments.write", "device", r.device, now.Unix())
}

var _ NetworkLayerAuthority = (*SQLNetworkLayers)(nil)
