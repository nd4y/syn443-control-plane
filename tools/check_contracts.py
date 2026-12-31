from pathlib import Path
import base64,hashlib,json,re
root=Path(__file__).resolve().parent.parent
from check_local_trial_signing import verify_read_wiring
from check_local_trial_contract import load as load_trial_contract, verify_contract, verify_source
verify_contract(root)
verify_source(root)
lock=json.loads((root/"contracts/lock.json").read_text())
assert lock["version"]=="0.1.0"
for name,digest in lock["files"].items():
    assert re.fullmatch(r"[a-z0-9.-]+\.json",name)
    assert hashlib.sha256((root/"contracts/v1"/name).read_bytes()).hexdigest()==digest,name
data=json.loads((root/"contracts/v1/decision-vectors.json").read_text())
names=[c["name"] for c in data["cases"]+data["invalidCases"]]
assert len(names)==len(set(names))
for case in data["cases"]:
    ids={c["id"] for c in case["input"]["candidates"]}
    result=case["expected"]; order=result["orderedPathIds"]
    assert len(order)==len(set(order)) and set(order)<=ids
    assert result["selectedPathId"]==(order[0] if order else None)
    assert {r["pathId"] for r in result["rejected"]}==ids-set(order)
print(f'Contract {lock["version"]}: hashes, {len(data["cases"])} valid and {len(data["invalidCases"])} invalid fixtures verified')

# Restrict schema metadata to the authorized capability snapshot and the
# two documented responses in the marked policy read.
enrollment_api = json.loads((root / "contracts/v1/enrollment-openapi.json").read_text())
inventory_schemas = enrollment_api["components"]["schemas"]
for name in ("Enroll", "CapabilityInput", "CapabilitySnapshot"):
    assert inventory_schemas[name]["properties"]["capabilities"]["maxItems"] == 22
for name in ("CapabilitySnapshot", "CapabilityRequest"):
    assert inventory_schemas[name]["properties"]["version"]["maximum"] == 19
hint = "X-SYN443-Device-Capability-Schema"
for path, methods in enrollment_api["paths"].items():
    for method, action in methods.items():
        if not isinstance(action, dict):
            continue
        proof_marker = [p for p in action.get("parameters", []) if p.get("name") == "X-SYN443-Accept-HTTPS-Body"]
        inventory = method in ("get", "post") and path in {"/v1/device/capabilities", "/v1/devices/capabilities"}
        extension = [p for p in action.get("parameters", []) if p.get("name") == "X-SYN443-Accept-Extended-Capabilities"]
        assert len(extension) == int(inventory)
        if inventory:
            item, = extension
            assert item["in"] == "header" and item["required"] is False
            assert item["schema"] == {"type": "string", "const": "1"}
        negotiated = inventory or (method == "get" and path == "/v1/device/policy")
        assert len(proof_marker) == int(negotiated)
        if negotiated:
            marker, = proof_marker
            assert marker["in"] == "header" and marker["required"] is False
            assert marker["schema"] == {"type": "string", "const": "1"}
        policy_get = method == "get" and path == "/v1/device/policy"
        expiry = [p for p in action.get("parameters", []) if p.get("name", "").lower() == "x-syn443-accept-subscription-expiry"]
        assert len(expiry) == int(policy_get)
        if policy_get:
            assert expiry[0]["in"] == "header" and expiry[0]["required"] is False
            assert expiry[0]["schema"] == {"type": "string", "const": "1"}
        for status, response in action.get("responses", {}).items():
            receipts = [v for k, v in response.get("headers", {}).items() if k.lower() == "x-syn443-subscription-expiry"]
            assert len(receipts) == int(policy_get and status == "200")
            if receipts:
                assert receipts[0]["schema"] == {"type": "string", "minLength": 1, "maxLength": 2048}
                fields = receipts[0]["x-syn443-payload-schema"]
                assert fields["type"] == "object" and fields["additionalProperties"] is False
                expected_keys = {"schemaVersion", "policySha256", "targetDevice", "keyThumbprint", "policyRevision", "expiresAtMs"}
                assert set(fields["required"]) == set(fields["properties"]) == expected_keys
                assert len(fields["required"]) == len(expected_keys)
                assert fields["properties"]["schemaVersion"]["const"] == 1
                assert fields["properties"]["expiresAtMs"]["multipleOf"] == 1000
            header = response.get("headers", {}).get(hint)
            expected = method == "get" and (
                (path == "/v1/device/policy" and status in {"200", "409"})
                or (path == "/v1/device/capabilities" and status == "200")
            )
            assert (header is not None) == expected
            if expected:
                versions = ["18/15", "19/16"] + (["22/19"] if inventory else [])
                assert header["schema"] == {"type": "string", "enum": versions}

# LOG-07 is a data/model contract, not an enabled endpoint or trusted permit.
assert {"support-status.schema.json", "support-status-vectors.json"} <= lock["files"].keys()
status = json.loads((root/"contracts/v1/support-status-vectors.json").read_text())
assert set(status) == {"schemaVersion", "nowMs", "documents", "hashes", "cases", "transitions"}
assert status["schemaVersion"] == 1
assert set(status["documents"]) == {"request", "command", "approval", "permit", "result", "receipt"}
assert len(status["cases"]) == 58 and len(status["transitions"]) == 16
for group in (status["cases"], status["transitions"]):
    assert len({case["name"] for case in group}) == len(group)
assert {"off-without-policy", "unknown-engine-is-not-off", "active-requires-positive-revision",
        "permit-mismatched-keyThumbprint", "permit-mismatched-securityEpoch",
        "diagnostic-permit-substitution", "cached-before-permit", "capture-crosses-expiry"} <= {case["name"] for case in status["cases"]}
assert {"exact-retry-after-expiry", "changed-completion-retry", "cancel-wins", "expiry-wins"} <= {case["name"] for case in status["transitions"]}
for name in ("command", "result"):
    canonical = json.dumps(status["documents"][name], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode().rstrip("=") == status["hashes"][name]
assert "support-status-openapi.json" in lock["files"]
status_transport = json.loads((root / "contracts/v1/support-status-openapi.json").read_text())
paths = status_transport["paths"]
offer_path, result_path = "/v1/device/support-status/offer", "/v1/device/support-status/result"
assert status_transport["openapi"] == "3.1.0" and set(paths) == {offer_path, result_path}
security = status_transport["components"]["securitySchemes"]
assert set(security) == {"deviceDPoP"} and security["deviceDPoP"]["scheme"] == "DPoP"
for path, response_size in ((offer_path, 4096), (result_path, 1024)):
    assert set(paths[path]) == {"post"}
    action = paths[path]["post"]
    assert action["security"] == [{"deviceDPoP": []}]
    assert [(header["name"], header["in"], header["required"]) for header in action["parameters"]] == [("DPoP", "header", True)]
    assert action["x-syn443-max-request-bytes"] == 1024 and action["x-syn443-max-success-response-bytes"] == response_size
    assert action["requestBody"]["required"]
offer = paths[offer_path]["post"]
result = paths[result_path]["post"]
assert offer["requestBody"]["content"]["application/json"]["schema"] == {
    "type": "object", "additionalProperties": False, "maxProperties": 0
}
assert "content" not in offer["responses"]["204"] and "204" not in result["responses"]
pair = offer["responses"]["200"]["content"]["application/json"]["schema"]
assert pair["additionalProperties"] is False and set(pair["required"]) == set(pair["properties"]) == {"command", "permit"}
assert pair["properties"]["command"]["$ref"] == "support-status.schema.json#/$defs/command"
assert pair["properties"]["permit"]["maxLength"] == 2048
assert result["requestBody"]["content"]["application/json"]["schema"]["$ref"] == "support-status.schema.json#/$defs/result"
receipt = result["responses"]["200"]["content"]["application/json"]["schema"]["allOf"]
assert receipt[0]["$ref"] == "support-status.schema.json#/$defs/receipt"
assert receipt[1]["properties"]["state"] == {"const": "completed"}
print("Support status v1: closed fixtures, cross-language hashes and two device transport shapes verified")


route_graph=json.loads((root/"contracts/v1/route-graph-vectors.json").read_text())
assert route_graph["schemaVersion"]==1
route_names=[c["name"] for c in route_graph["validCases"]+route_graph["invalidCases"]]
assert len(route_names)==len(set(route_names)) and len(route_graph["invalidCases"])>=60
assert {"route-graph.schema.json","route-graph-vectors.json"} <= lock["files"].keys()
print("Closed route graph: shared positive/negative contract fixtures locked")

profile_name="route-check-profile-v2"
assert {profile_name+".schema.json",profile_name+"-vectors.json"} <= lock["files"].keys()
profiles=json.loads((root/"contracts/v1"/(profile_name+"-vectors.json")).read_text())
assert profiles["schemaVersion"]==1
groups=("validCases","invalidCases","invalidRawCases","truthCases","legacyCases")
profile_names=[case["name"] for group in groups for case in profiles[group]]
assert len(profile_names)==len(set(profile_names))
assert all(re.fullmatch(r"[A-Za-z0-9-]{1,100}",name) for name in profile_names)
assert len(profiles["validCases"])>=9 and len(profiles["invalidCases"])>=37
assert len(profiles["invalidRawCases"])>=6 and len(profiles["truthCases"])>=51
assert {"any-two","all-two","quorum-two-of-three","sequential-stages",
        "unconditional-security-gates","unordered-leaves-ordered-branches",
        "html-escape-canonical-hash"} <= {case["name"] for case in profiles["validCases"]}
for case in profiles["validCases"]+profiles["legacyCases"]:
    assert re.fullmatch(r"[0-9a-f]{64}",case["sha256"])
for case in profiles["invalidRawCases"]:
    assert isinstance(case["raw"],str) and 0<len(case["raw"].encode())<=24000
for case in profiles["truthCases"]:
    leaves={leaf["id"] for leaf in case["profile"]["leaves"]}
    assert set(case["results"])==set(case["leafStates"])==leaves
    assert len(case["visited"])==len(set(case["visited"]))
    assert set(case["visited"])<=leaves and case["expected"] in {"TRUE","FALSE","UNKNOWN"}
    assert set(case["results"].values())<={"TRUE","FALSE","UNKNOWN"}
    assert set(case["leafStates"].values())<={"TRUE","FALSE","UNKNOWN","SKIPPED"}
    assert {key for key,value in case["leafStates"].items() if value!="SKIPPED"}==set(case["visited"])
print("Bounded route check profile: common syntax, truth and legacy-hash fixtures locked")

# Keep the actual authenticated HTTP Action schema in sync without external refs.
profile_schema=json.loads((root/"contracts/v1/route-check-profile-v2.schema.json").read_text())
profile_api=json.loads((root/"contracts/v1/control-openapi.json").read_text())["components"]["schemas"]
trial_actions = [p for p in profile_api["Action"]["oneOf"]
                 if p.get("properties", {}).get("action", {}).get("const") == "configuration.protocol.get"]
assert len(trial_actions) == 1
trial_opt_in = trial_actions[0]["properties"]["payload"]
assert trial_opt_in["additionalProperties"] is False
assert trial_opt_in["if"] == {"required": ["includeLocalTrialLaunch"]}
assert trial_opt_in["then"] == {"maxProperties": 1}
trial_reply = profile_api["ConfigurationProtocol"]
assert trial_reply["additionalProperties"] is False
assert trial_reply["if"] == {"required": ["localTrialLaunch"]}
assert trial_reply["then"] == {"maxProperties": 3, "properties": {"configurationRequestVersion": {"const": 2}}}
for field, trial_mode in (("localTrialPreflight", "checkOnly"), ("localTrialLaunch", "confirmAfterReview")):
    opt_in = "include" + field[0].upper() + field[1:]
    assert trial_opt_in["properties"][opt_in] == {"const": True} and opt_in not in trial_opt_in.get("required", [])
    values = {"version": 1, "witnessVersion": 2, "admissionVersion": 1, "reviewVersion": 1,
              "deliveryVersion": 1, "targetKind": "ownDevice", "mode": trial_mode}
    closed = {"type": "object", "additionalProperties": False, "required": list(values),
              "properties": {k: {"const": v} for k, v in values.items()}}
    assert field not in trial_reply["required"]
    assert json.dumps(trial_reply["properties"][field], sort_keys=True) == json.dumps(closed, sort_keys=True)
profile_refs={"check":"RouteCheckProfileV2Check","leaf":"RouteCheckProfileV2Leaf","expr":"RouteCheckProfileV2Expr"}
def profile_api_value(value):
    if isinstance(value,dict):return {key:profile_api_value(item) for key,item in value.items()}
    if isinstance(value,list):return [profile_api_value(item) for item in value]
    if isinstance(value,str) and value.startswith("#/$defs/"):
        return "#/components/schemas/"+profile_refs[value.removeprefix("#/$defs/")]
    return value
assert profile_api["RouteCheckProfileV2"]==profile_api_value({key:value for key,value in profile_schema.items() if key not in {"$schema","$id","$defs"}})
for key,value in profile_schema["$defs"].items():
    assert profile_api[profile_refs[key]]==profile_api_value(value)
profile_row=profile_api["PlanOutboundChecks"]
assert profile_row["additionalProperties"] is False and profile_row["required"]==["outbound","required"]
assert profile_row["properties"]["profile"]=={"$ref":"#/components/schemas/RouteCheckProfileV2"}
assert profile_row["oneOf"]==[{"required":["checks"],"not":{"required":["profile"]}},{"required":["profile"],"not":{"required":["checks"]}}]
body_digest = {"type":"string","minLength":64,"maxLength":64,"pattern":"^[0-9a-f]{64}$"}
body_checks = [item for item in profile_schema["$defs"]["check"]["oneOf"]
               if item["properties"]["method"].get("const") == "https_body"]
assert len(body_checks) == 1
body_check = body_checks[0]
assert body_check["additionalProperties"] is False
assert set(body_check["properties"]) == set(body_check["required"]) == {"method", "target", "expected_body_sha256"}
assert body_check["properties"]["expected_body_sha256"] == body_digest
assert body_check["properties"]["target"]["pattern"] == "^https://"
legacy_check = profile_row["properties"]["checks"]["items"]
assert "https_body" in legacy_check["properties"]["method"]["enum"]
assert legacy_check["properties"]["expected_body_sha256"] == body_digest
assert {"if":{"properties":{"method":{"const":"https_body"}}},
        "then":{"required":["expected_body_sha256"],"properties":{"target":{"pattern":"^https://"}}},
        "else":{"not":{"required":["expected_body_sha256"]}}} in legacy_check["allOf"]
body_payload = json.loads((root/"contracts/v1/policy-payload.schema.json").read_bytes())
assert "route.https-body.v1" in body_payload["properties"]["requiredCapabilities"]["items"]["enum"]
restricted = "netbird.restricted.v1"
assert body_payload["properties"]["requiredCapabilities"]["items"]["enum"].count(restricted) == 1
restricted_rule, = (item["then"]["properties"] for item in body_payload["allOf"]
                    if item.get("if") == {"properties": {"requiredCapabilities": {"contains": {"const": restricted}}}})
assert restricted_rule["schemaVersion"] == {"const": 2} and restricted_rule["operation"] == {"const": "configure"}
assert restricted_rule["requiredCapabilities"] == {"allOf": [{"contains": {"const": item}} for item in (
    "netbird.direct", "netbird.vless", "overlay.credentials.v1", "network.cellular-detection.v1", "route.adaptive-tcp.v1")]}
print("HTTP control Action uses the same closed check profile and exact XOR row")

reconnect = json.loads((root / "contracts/v1/support-reconnect.schema.json").read_text())["$defs"]
request_schema = reconnect["request"]
request_properties = dict(request_schema["properties"])
request_properties["action"] = reconnect["action"]
request_properties["targetDevice"] = reconnect["device"]
assert profile_api["SupportReconnectRequestPayload"] == {**request_schema, "properties": request_properties}
reconnect_actions = [
    action for action in profile_api["Action"]["oneOf"]
    if action.get("properties", {}).get("action") == {"const": "support.reconnect.suggest"}
]
assert len(reconnect_actions) == 1
reconnect_action = reconnect_actions[0]
assert reconnect_action["additionalProperties"] is False
assert reconnect_action["required"] == ["version", "action", "requestId", "payload"]
assert reconnect_action["properties"] == {
    "version": {"const": 1},
    "action": {"const": "support.reconnect.suggest"},
    "requestId": {"type": "string", "pattern": "^[A-Za-z0-9_-]{24,128}$"},
    "payload": {"$ref": "#/components/schemas/SupportReconnectRequestPayload"},
}
print("HTTP reconnect admission matches the closed informational request")

route_actions = [action for action in profile_api["Action"]["oneOf"]
                 if action.get("properties", {}).get("action") == {"const": "support.route-diagnostic.request"}]
assert len(route_actions) == 1
route_action = route_actions[0]
assert route_action["additionalProperties"] is False
assert route_action["required"] == ["version", "action", "requestId", "payload"]
route_schema_id = json.loads((root / "contracts/v1/support-assigned-route-diagnostic.schema.json").read_text())["$id"]
assert route_action["properties"] == {
    "version": {"const": 1}, "action": {"const": "support.route-diagnostic.request"},
    "requestId": {"type": "string", "pattern": "^[A-Za-z0-9_-]{24,128}$"},
    "payload": {"$ref": route_schema_id},
}
route_metadata = profile_api["SupportRouteDiagnosticMetadata"]
assert route_metadata["additionalProperties"] is False
assert set(route_metadata["required"]) == set(route_metadata["properties"]) == {
    "schemaVersion", "action", "targetDevice", "commandId", "state", "requestedAtMs", "expiresAtMs",
}
assert route_metadata["properties"]["action"] == {"const": "runtime.diagnostics.route.v1"}
assert route_metadata["properties"]["state"] == {"enum": ["requested", "completed", "canceled"]}
print("HTTP route diagnostic admission reuses the locked reference and seven-field metadata")

reconnect_transport = json.loads((root / "contracts/v1/support-reconnect-openapi.json").read_text())
assert "support-reconnect-openapi.json" in lock["files"]
assert reconnect_transport["components"] == status_transport["components"]
reconnect_paths = reconnect_transport["paths"]
reconnect_offer = "/v1/device/support-reconnect/offer"
reconnect_result = "/v1/device/support-reconnect/result"
assert set(reconnect_paths) == {reconnect_offer, reconnect_result}
for path, max_response in ((reconnect_offer, 4096), (reconnect_result, 1024)):
    assert set(reconnect_paths[path]) == {"post"}
    operation = reconnect_paths[path]["post"]
    assert operation["security"] == [{"deviceDPoP": []}]
    assert operation["parameters"] == status_transport["paths"][offer_path]["post"]["parameters"]
    assert operation["x-syn443-max-request-bytes"] == 1024
    assert operation["x-syn443-max-success-response-bytes"] == max_response
    assert operation["requestBody"]["required"] is True
    assert set(operation["requestBody"]["content"]) == {"application/json"}
    assert {"200", "400", "401", "403", "404", "413", "503"} <= set(operation["responses"])
offer, result = (reconnect_paths[p]["post"] for p in (reconnect_offer, reconnect_result))
assert offer["requestBody"]["content"]["application/json"]["schema"] == {
    "type": "object", "additionalProperties": False, "maxProperties": 0,
}
offer_reply = offer["responses"]["200"]["content"]["application/json"]["schema"]
assert offer_reply["additionalProperties"] is False and offer_reply["required"] == ["command", "permit"]
assert set(offer_reply["properties"]) == {"command", "permit"}
assert offer_reply["properties"]["command"] == {"$ref": "support-reconnect.schema.json#/$defs/command"}
assert offer_reply["properties"]["permit"]["maxLength"] == 2048
assert "content" not in offer["responses"]["204"] and offer["responses"]["204"]["headers"]["Date"]["required"] is True
assert "204" not in result["responses"] and "409" in result["responses"]
assert result["requestBody"]["content"]["application/json"]["schema"] == {"$ref": "support-reconnect.schema.json#/$defs/result"}
settlement = result["responses"]["200"]["content"]["application/json"]["schema"]["allOf"]
assert settlement == [
    {"$ref": "support-reconnect.schema.json#/$defs/receipt"},
    {"type": "object", "properties": {
        "state": {"enum": ["acknowledged", "dismissed"]},
        "resultHash": {"$ref": "support-reconnect.schema.json#/$defs/digest"},
        "acceptedAtMs": {"minimum": 1},
    }},
]
print("Reconnect device paths share the closed signed command, response and terminal receipt")

assigned_route_transport = "support-assigned-route-diagnostic-device-openapi.json"
assigned_route_request = "support-assigned-route-diagnostic.schema.json"
assert {assigned_route_transport, assigned_route_request} <= lock["files"].keys()
assigned_route_doc = json.loads((root / "contracts/v1" / assigned_route_transport).read_bytes())
assigned_route_paths = assigned_route_doc["paths"]
route_offer = "/v1/device/support-route-diagnostic/offer"
route_result = "/v1/device/support-route-diagnostic/result"
assert assigned_route_doc["openapi"] == "3.1.0" and set(assigned_route_paths) == {route_offer, route_result}
assert assigned_route_doc["components"]["securitySchemes"] == status_transport["components"]["securitySchemes"]
for path, reply_bound in ((route_offer, 4096), (route_result, 1024)):
    assert set(assigned_route_paths[path]) == {"post"}
    transport = assigned_route_paths[path]["post"]
    assert transport["security"] == [{"deviceDPoP": []}]
    assert transport["parameters"] == status_transport["paths"][offer_path]["post"]["parameters"]
    assert transport["x-syn443-max-request-bytes"] == 1024
    assert transport["x-syn443-max-success-response-bytes"] == reply_bound
    assert {"200", "400", "401", "403", "404", "413", "429", "503"} <= set(transport["responses"])
assert "content" not in assigned_route_paths[route_offer]["post"]["responses"]["204"]
assert "204" not in assigned_route_paths[route_result]["post"]["responses"]
assert "409" in assigned_route_paths[route_result]["post"]["responses"]
print("Assigned route diagnostic transport and referenced signed check shape locked")

# Device revocation is a separate, ID-only operator read. It must never
# silently return the complete inventory of an inactive device.
_rev = json.loads((root / "contracts/v1/control-openapi.json").read_bytes())["components"]["schemas"]
_read, = [a for a in _rev["Action"]["oneOf"]
          if a["properties"]["action"].get("const") == "configuration.revocation.get"]
_payload = _read["properties"]["payload"]
assert _read["additionalProperties"] is False and _payload["additionalProperties"] is False
assert _payload["required"] == ["id"] and set(_payload["properties"]) == {"id"}
assert _payload["properties"]["id"]["pattern"] == "^[A-Za-z0-9_-]{1,64}$"
_result = _rev["ConfigurationRevocationStatus"]
_fields = {"device", "controlAccess", "netbirdPeer", "proxyRevocation", "observedAtMs"}
assert _result["additionalProperties"] is False and set(_result["required"]) == set(_result["properties"]) == _fields
assert _result["properties"]["controlAccess"]["enum"] == ["active", "revoked"]
assert _result["properties"]["netbirdPeer"]["enum"] == [
    "untracked", "never_issued", "managed", "pending", "blocked", "confirmed"]
assert _result["properties"]["proxyRevocation"]["const"] == "unsupported"
print("Scoped five-field revocation status contract verified")

# A write is a separate, explicitly confirmed action. Both device reads and
# writes continue to use closed, independently versioned reply shapes.
_apply, = [a for a in _rev["Action"]["oneOf"]
           if a["properties"]["action"].get("const") == "configuration.revocation.apply"]
assert _apply["properties"]["version"] == {"const": 1}
assert _apply["additionalProperties"] is False and set(_apply["required"]) == set(_read["required"])
_body = _apply["properties"]["payload"]
assert _body["additionalProperties"] is False
assert set(_body["properties"]) == set(_body["required"]) == {"id", "confirmDevice", "reviewRequestId"}
assert _body["properties"]["id"] == _body["properties"]["confirmDevice"] == _payload["properties"]["id"]
assert _body["properties"]["reviewRequestId"] == _apply["properties"]["requestId"] == _read["properties"]["requestId"]
_receipt = _rev["ConfigurationRevocationReceipt"]
assert _receipt["additionalProperties"] is False
assert set(_receipt["properties"]) == set(_receipt["required"]) == {
    "device", "requestId", "controlAccess", "recordedAtMs", "proxyRevocation"}
assert _receipt["properties"]["device"] == _payload["properties"]["id"]
assert _receipt["properties"]["requestId"] == _apply["properties"]["requestId"]
assert _receipt["properties"]["recordedAtMs"] == _result["properties"]["observedAtMs"]
assert _receipt["properties"]["controlAccess"] == {"type": "string", "const": "revoked"}
assert _receipt["properties"]["proxyRevocation"] == {"type": "string", "const": "unsupported"}
print("Exact device revocation review, confirmation and restricted receipt verified")

# A recipient preview has no invitation ID, device, email, limit or link.
_find, = [a for a in _rev["Action"]["oneOf"]
          if a["properties"]["action"].get("const") == "invite.recipient.get"]
_issue, = [a for a in _rev["Action"]["oneOf"]
           if a["properties"]["action"].get("const") == "invite.issue"]
_lookup = _find["properties"]["payload"]
_inputs = _issue["properties"]["payload"]["properties"]
assert _find["additionalProperties"] is False and _lookup["additionalProperties"] is False
assert _find["required"] == _issue["required"]
assert _find["properties"]["requestId"] == _issue["properties"]["requestId"]
assert _find["properties"]["version"] == {"const": 1}
assert _lookup["required"] == ["owner"] and _lookup["properties"] == {"owner": _inputs["owner"]}
assert _inputs["owner"] == _inputs["grantHash"] == {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$", "maxLength": 43}
_recipient = _rev["InvitationRecipient"]
assert _recipient["additionalProperties"] is False
assert set(_recipient["properties"]) == set(_recipient["required"]) == {
    "owner", "grantHash", "observedAt", "maximumExpires", "serviceId", "bootstrapRevision"}
for _key in ("owner", "grantHash", "serviceId", "bootstrapRevision"):
    assert _recipient["properties"][_key] == _inputs[_key]
assert _recipient["properties"]["observedAt"] == _recipient["properties"]["maximumExpires"] == _inputs["expires"]
print("Owner-only invitation lookup and six review fields verified")

# Both reads use the original canonical v2 witness but distinct POST proof targets.
delivery_file = "local-trial-delivery-device-openapi.json"
assert delivery_file in lock["files"]
delivery = load_trial_contract(root / "contracts/v1" / delivery_file)
delivery_path = "/v1/device/local-trial/delivery"
review_path = "/v1/device/local-trial/review"
assert delivery["openapi"] == "3.1.0" and set(delivery["paths"]) == {delivery_path, review_path}
assert delivery["components"] == {"securitySchemes": status_transport["components"]["securitySchemes"]}
assert delivery["info"]["description"].startswith("Disabled by default.")

trial_defs = load_trial_contract(root / "contracts/v1/local-trial.schema.json")["$defs"]
positive = {"type": "integer", "minimum": 1, "maximum": 9007199254740991}
assert trial_defs["timestamp"] == positive
assert trial_defs["digest"] == {"type": "string", "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}
digest_ref = {"$ref": "local-trial.schema.json#/$defs/digest"}
time_ref = {"$ref": "local-trial.schema.json#/$defs/timestamp"}


def trial_object(properties):
    return {"type": "object", "additionalProperties": False, "required": list(properties), "properties": properties}


trial_witness = trial_object({
    "adminIntentHash": digest_ref,
    "baselineActivationGeneration": positive,
    "baselineEnvelopeHash": digest_ref,
    "baselinePolicyRevision": positive,
    "installedBootstrap": trial_object({
        "anchorHash": digest_ref,
        "descriptorHash": digest_ref,
        "descriptorRevision": positive,
        "serviceAuthority": digest_ref,
        "serviceId": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$"},
    }),
    "schemaVersion": {"const": 2},
    # Enrolled sessions enforce a longer device ID than synthetic trial vectors.
    "targetDevice": {"type": "string", "pattern": "^[a-zA-Z0-9_-]{24,64}$"},
    "trialId": digest_ref,
})
delivery_result = trial_object({
    "schemaVersion": {"const": 1},
    "permit": {"type": "string", "maxLength": 4096, "pattern": "^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$"},
    "candidate": {
        "type": "string", "minLength": 2, "pattern": "^[A-Za-z0-9_-]+$",
        "maxLength": len(base64.urlsafe_b64encode(bytes(262144)).rstrip(b"=")),
    },
})
review_result = trial_object({
    "schemaVersion": {"const": 1},
    "admissionId": digest_ref,
    "adminIntentHash": digest_ref,
    "previewHash": digest_ref,
    "proposalHash": digest_ref,
    "authorizationBinding": digest_ref,
    "candidateContentHash": {"$ref": "local-trial.schema.json#/$defs/contentHash"},
    "createdAtMs": time_ref,
    "trialUntilMs": time_ref,
    "restoreUntilMs": time_ref,
    "trialAuthorityUntilMs": time_ref,
    "baselineAuthorityUntilMs": time_ref,
})

for path, operation, limit, result in [
    (delivery_path, "readLocalTrialForOwnDevice", 353718, delivery_result),
    (review_path, "reviewLocalTrialForOwnDevice", 1024, review_result),
]:
    assert set(delivery["paths"][path]) == {"post"}
    op = delivery["paths"][path]["post"]
    assert set(op) == {"operationId", "description", "security", "parameters", "requestBody", "responses",
                       "x-syn443-max-request-bytes", "x-syn443-max-success-response-bytes"}
    assert op["operationId"] == operation and op["security"] == [{"deviceDPoP": []}]
    assert op["parameters"] == status_transport["paths"][offer_path]["post"]["parameters"]
    assert op["x-syn443-max-request-bytes"] == 1024 and op["x-syn443-max-success-response-bytes"] == limit
    body = {"required": True, "content": {"application/json": {"schema": trial_witness}}}
    # JSON comparison distinguishes booleans from numeric schema constants.
    assert json.dumps(op["requestBody"], sort_keys=True) == json.dumps(body, sort_keys=True), path
    responses = op["responses"]
    assert set(responses) == {"200", "401", "403", "404", "409", "429", "503"}
    for status, error in responses.items():
        if status != "200":
            assert set(error) == {"description"} and error == delivery["paths"][delivery_path]["post"]["responses"][status]
    success = responses["200"]
    assert set(success) == {"description", "headers", "content"}
    assert success["headers"] == {"Cache-Control": {"required": True, "schema": {"const": "no-store"}}}
    assert success["headers"]["Cache-Control"]["required"] is True
    content = success["content"]
    if path == delivery_path:
        for field in ("permit", "candidate"):
            # These existing descriptions do not affect the wire schema.
            content["application/json"]["schema"]["properties"][field].pop("description", None)
    expected = {"application/json": {"schema": result}}
    assert json.dumps(content, sort_keys=True) == json.dumps(expected, sort_keys=True), path

# Opening an independent reader cannot install the HTTP runtime.
for folder in ("internal", "cmd"):
    for file in (root / folder).rglob("*.go"):
        if not file.name.endswith("_test.go"):
            verify_read_wiring(file.relative_to(root).as_posix(), file.read_text(encoding="utf-8"))
print("Local trial review and delivery keep the exact witness, device proof and closed response fields")
