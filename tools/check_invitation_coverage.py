from pathlib import Path

# Multiple binaries exercise the same package; count each source block once.
blocks={}
for name in ('invitation-coverage.out','provisioning-coverage.out'):
    for line in Path(name).read_text().splitlines()[1:]:
        location,count,hits=line.split()
        blocks[location]=(int(count),max(int(hits),blocks.get(location,(0,0))[1]))
selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/runtime_observation.go:' in location]
assert selected,'Scoped current-key runtime observation reader'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Scoped runtime observation reader coverage: {value:.1f}% (minimum80%)')
assert value>=80
selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/reauthentication_authority.go:' in location]
assert selected,'Scoped reauthentication challenge authority'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Scoped reauthentication challenge authority coverage: {value:.1f}% (minimum80%)')
assert value>=80
for package,label in (('/internal/invitation/','Invitation SQL and role'),('/internal/deviceprovisioning/','Independent invitation publisher')):
    selected=[(count,hits) for location,(count,hits) in blocks.items() if package in location]
    assert selected,label
    value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
    print(f'{label} coverage: {value:.1f}% (minimum80%)')
    assert value>=80

# A larger established bridge must not hide an untested approved-layer reader.
selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_store.go:' in location]
assert selected,'Persistent approved layers'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Persistent approved layers coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_requests.go:' in location]
assert selected,'Original configuration request authority'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Original configuration request authority coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_work.go:' in location]
assert selected,'Configuration work lease and commit fences'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Configuration work lease and commit fences coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_catalog.go:' in location]
assert selected,'Actual configuration recipients and shared layer authority'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Actual configuration recipients and shared layer authority coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if any('/internal/deviceprovisioning/'+name+':' in location for name in ('layer_publisher.go','layer_publish.go'))]
assert selected,'Independent configuration preview and publication producer'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Independent configuration preview and publication producer coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_runtime.go:' in location]
assert selected,'Protected configuration runtime composition'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Protected configuration runtime composition coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_inventory.go:' in location]
assert selected,'Authorized scoped desired-configuration view'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Authorized scoped desired-configuration view coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_drafts.go:' in location]
assert selected,'Private layered draft persistence and CAS'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Private layered draft persistence and CAS coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_draft_inventory.go:' in location]
assert selected,'Actor-private target-scoped draft inventory'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Actor-private draft inventory coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if '/internal/deviceprovisioning/layer_draft_discard.go:' in location]
assert selected,'Actor-private discard and old-operation replay fences'
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f'Actor-private discard coverage: {value:.1f}% (minimum80%)')
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if "/internal/deviceprovisioning/device_inventory.go:" in location]
assert selected,"Authorized device discovery"
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f"Authorized device discovery coverage: {value:.1f}% (minimum80%)")
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if "/internal/deviceprovisioning/user_inventory.go:" in location]
assert selected,"Authorized user discovery"
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f"Authorized user discovery coverage: {value:.1f}% (minimum80%)")
assert value>=80

selected=[(count,hits) for location,(count,hits) in blocks.items() if "/internal/deviceprovisioning/revocation_apply.go:" in location]
assert selected,"Device registration revocation"
value=100*sum(count for count,hits in selected if hits)/sum(count for count,_ in selected)
print(f"Device registration revocation coverage: {value:.1f}% (minimum80%)")
assert value>=80
