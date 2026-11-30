# Pinned CycloneDX 1.6 schemas

These unmodified files come from the public
[CycloneDX specification repository](https://github.com/CycloneDX/specification/tree/55343ba19dee1785acf1ce9191540d5fd7b590db)
at commit 55343ba19dee1785acf1ce9191540d5fd7b590db (the observed 1.6 branch on
2026-12-01). The release SBOM validator embeds these resources and rejects any
fallback resource load. It does not fetch schemas while validating a BOM.

| Local file | Upstream path | Git blob SHA-1 |
| --- | --- | --- |
| bom-1.6.schema.json | schema/bom-1.6.schema.json | d52d4631b42c3c6370bc545e369611327ff6e1c8 |
| spdx.schema.json | schema/spdx.schema.json | d081ef979232166476cb25eb4e33edb1f6ba83da |
| jsf-0.82.schema.json | schema/jsf-0.82.schema.json | f46bfb1e52731ad1280123ff3e2bd29bd18d4bc2 |
| LICENSE | LICENSE | 0808751c23d827d483dc3673d6e3f49514e49d1f |

The files were downloaded as bytes from the exact commit and their Git blob
hashes checked against the GitHub connector's file metadata. SHA256SUMS records
their byte hashes; the Go tests pin those hashes independently.

The official schema IDs use http://cyclonedx.org/schema/. Their relative SPDX
and JSON Signature Format references resolve to the bundled files under those
same IDs. These identifiers are not network requests. The included upstream
LICENSE is Apache License 2.0 and applies to these schema resources; it makes no
claim about the licenses of modules listed in generated SBOMs.

The official schema accepts a string for specVersion. The wrapper additionally
requires 1.6, limits input to 256 KiB and returns a fixed error without rejected
values. The generator separately enforces the narrower release inventory and
its explicit incomplete composition claim.
