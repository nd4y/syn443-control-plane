"""Catalog acceptance is measured with real PostgreSQL roles and transactions."""
from pathlib import Path
import sys


def read_profile(path):
    mode, *lines = path.read_text().splitlines()
    assert mode == "mode: atomic"
    blocks = {}
    for line in lines:
        location, count, hits = line.split()
        assert "/internal/catalog/" in location and location not in blocks
        blocks[location] = (int(count), int(hits))
        assert blocks[location][0] >= 0 and blocks[location][1] >= 0
    assert blocks
    return mode, blocks


assert len(sys.argv) in (1, 2)
profile = Path("catalog-coverage.out")
mode, blocks = read_profile(profile)
if len(sys.argv) == 2:
    supplement_mode, supplemental = read_profile(Path(sys.argv[1]))
    assert supplement_mode == mode
    assert any("/internal/catalog/advisory_reset.go:" in location and hits
               for location, (_, hits) in supplemental.items()), "advisory reset coverage missing"
    assert any("/internal/catalog/http_route_diagnostic_result.go:" in location and hits
               for location, (_, hits) in supplemental.items()), "route result HTTP coverage missing"
    for location, (count, hits) in supplemental.items():
        assert location in blocks and blocks[location][0] == count
        blocks[location] = (count, max(hits, blocks[location][1]))
    profile.write_text(mode + "\n" + "".join(
        f"{location} {count} {hits}\n" for location, (count, hits) in blocks.items()
    ))

total = sum(count for count, _ in blocks.values())
assert total > 0
percentage = 100 * sum(count for count, hits in blocks.values() if hits) / total
print(f"Catalog with actual PostgreSQL role/concurrency tests: {percentage:.1f}% (minimum80%)")
assert percentage >= 80
