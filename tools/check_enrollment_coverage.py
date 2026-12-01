from pathlib import Path
import sys

# -coverpkg emits each package's blocks once for each test binary. A block is
# covered if any binary hit it; counting duplicate zero blocks halves coverage.
blocks = {}
for row in Path(sys.argv[1]).read_text().splitlines()[1:]:
    location, count, hits = row.split()
    blocks[location] = (int(count), max(int(hits), blocks.get(location, (0, 0))[1]))
covered = total = 0
for location, (count, hits) in blocks.items():
    if '/internal/enrollment/' in location and location.rsplit('/', 1)[-1].split(':')[0] in ('store.go', 'http.go', 'publisher.go', 'cleanup.go'):
        total += int(count)
        covered += int(count) if int(hits) else 0
assert total > 0
value = 100 * covered / total
print(f'Enrollment transaction/API/publisher coverage: {value:.1f}% (minimum 80%)')
assert value >= 80

# Separate gates prevent the larger identity suite from hiding untested chat ACL
# or SQL paths. Merge duplicate package coverage blocks by source location.
support_status = [(count, hits) for location, (count, hits) in blocks.items() if '/internal/enrollment/support_status_device.go:' in location]
assert support_status, 'Support status device transport coverage missing'
support_status_total = sum(count for count, _ in support_status)
assert support_status_total > 0, 'Empty support status coverage'
support_status_value = 100 * sum(count for count, hits in support_status if hits) / support_status_total
print(f'Support status device transport coverage: {support_status_value:.1f}% (minimum 80%)')
assert support_status_value >= 80
support_reconnect = [(count, hits) for location, (count, hits) in blocks.items() if '/internal/enrollment/support_reconnect_device.go:' in location]
assert support_reconnect, 'Reconnect device transport coverage missing'
support_reconnect_total = sum(count for count, _ in support_reconnect)
assert support_reconnect_total > 0, 'Empty reconnect coverage'
support_reconnect_value = 100 * sum(count for count, hits in support_reconnect if hits) / support_reconnect_total
print(f'Reconnect device transport coverage: {support_reconnect_value:.1f}% (minimum 80%)')
assert support_reconnect_value >= 80
for label, marker in (('Capability state and canonical reader', '/internal/enrollment/capability_state.go'), ('Capability authenticated queue API', '/internal/enrollment/capability_api.go'), ('Independent capability publisher', '/internal/enrollment/capability_publisher.go'), ('Encrypted overlay resource history', '/internal/enrollment/broker_resources.go'), ('Independent identity admission', '/internal/enrollment/admission.go'), ('Compiled configuration authority', '/internal/enrollment/configuration_authority.go'), ('Overlay delivery/SQL', '/internal/enrollment/overlay.go'), ('Overlay durable broker', '/internal/enrollment/broker.go'), ('Overlay worker bootstrap', '/internal/enrollment/broker_runtime.go'), ('Overlay policy materializer', '/internal/enrollment/broker_policy.go'), ('Device session transaction', '/internal/enrollment/device_transaction.go'), ('Chat SQL/store', '/internal/supportchat/'), ('Chat authenticated HTTP', '/internal/enrollment/chat.go')):
    selected = [(count, hits) for location, (count, hits) in blocks.items() if marker in location]
    assert selected, label
    value = 100 * sum(count for count, hits in selected if hits) / sum(count for count, _ in selected)
    print(f'{label} coverage: {value:.1f}% (minimum 80%)')
    assert value >= 80

selected=[(count,hits) for location,(count,hits) in blocks.items() if "/internal/enrollment/runtime_observation.go:" in location]
assert selected,"Bounded device runtime observation ingestion"
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f"Device runtime observation ingestion coverage: {value:.1f}% (minimum80%)")
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if "/internal/enrollment/chat_admin_grant.go:" in location]
assert selected,"Owner-issued web-only chat grants"
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f"Web-only chat administrator grant coverage: {value:.1f}% (minimum80%)")
assert value>=80
