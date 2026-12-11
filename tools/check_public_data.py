"""Conservative privacy gate. Findings contain locations/rule names, never values.

This supplements secret scanning and human review; it cannot prove absence of PII.
Run before committing and before every public artifact upload.
"""
import argparse
import ipaddress
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import zipfile
import zlib

from verify_overlay_image import MAX_BLOB_BYTES, MAX_METADATA_BYTES, unique_object

ROOT = Path(__file__).resolve().parent.parent
PATTERNS = {
    "private-domain": re.compile(r"\b(?:[\w-]+\.)+(?:local|lan|internal)(?![\w.-])", re.I),
    "personal-path": re.compile(r"(?:[A-Z]:[\\/](?:Users|SynologyDrive)[\\/]|/home/(?!runner(?:/|\b))[a-z][\w-]+/)", re.I),
    "credential-url": re.compile(r"[a-z][a-z0-9+.-]*://[^\s/\"<>\x00-\x1f\x7f]+:[^\s/\"<>\x00-\x1f\x7f]+@", re.I),
}
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
TEST_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
# Publicly defined address allocations used by the connector destination denylist.
# Exact CIDR tokens only; individual private addresses are still forbidden.
PUBLIC_ALLOCATION_TOKENS = {"100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "10.0.0.0/8"}
FORBIDDEN = re.compile(r"(?:^|/)(?:\.env(?:\..*)?|local\.properties|[^/]*\.(?:jks|keystore|pem|key)|(?:bugreport|logcat|backup|diagnostic-bundle)[^/]*)$", re.I)
IMAGE_EXPORTS = {"overlay-worker.tar.gz", "telemetry-ingest.tar.gz", "support-chat-web.tar.gz"}
MAX_IMAGE_MEMBERS = 4096
IMAGE_ARCHIVE_SIGNATURES = (
    b"\x1f\x8b",  # gzip
    b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"PK\x07\x08",  # ZIP
    b"\xfd7zXZ\x00",  # xz
    b"BZh",  # bzip2
    b"\x28\xb5\x2f\xfd",  # zstd
)
GO_RODATA_BUILD_MARKERS = (
    b"go1.27.5",
    b"dep\tgithub.com/jackc/pgx/v5\tv5.11.0\t",
    b"dep\tgithub.com/santhosh-tekuri/jsonschema/v6\tv6.0.3\t",
)
GO_RODATA_USERINFO_PREFIX = "bad inst" + "https://"
GO_RODATA_USERINFO_SUFFIX = "".join((
    "password", "database", "passfile", "PGSSLKEY", "PGSSLSNI", "timezone",
    "DEK-Info", "root.crt", ":xxxxxx@",
))
OVERLAY_IDENTITY_FIELDS = {"audience", "ownerTag", "deviceId", "provider"}
GO_RODATA_ENROLLMENT_USERINFO_PREFIX = "".join((
    "Continue", "Accepted", "Conflict", "https://", "username", "password",
    "insecure", "short_id", "security", "protocol", "settings", "Settings",
))
# This larger run already contains the single password literal in its prefix.
GO_RODATA_ENROLLMENT_USERINFO_SUFFIX = GO_RODATA_USERINFO_SUFFIX[len("password"):]
GO_RODATA_ENROLLMENT_BACKTRACK_USERINFO_PREFIX = GO_RODATA_USERINFO_PREFIX + "".join((
    "username", "password", "insecure", "short_id", "security", "protocol",
    "settings", "Settings",
))


def is_public_go_rodata_userinfo(text, match):
    value = match[0]
    # Go1.27.5 can concatenate these exact public eight-byte constants in the
    # enrollment worker. Only one source-map field has two reviewed spellings;
    # the four public overlay keys may each appear once in any order. This is
    # not an exemption for other bytes, longer matches or non-ELF source text.
    if (len(value) == 208 and value.startswith(GO_RODATA_ENROLLMENT_USERINFO_PREFIX)
            and value[96:104] in {"host-key", "host_key"}
            and value[104:112] == "short-id"
            and {value[i:i + 8] for i in range(112, 144, 8)} == OVERLAY_IDENTITY_FIELDS
            and value[144:] == GO_RODATA_ENROLLMENT_USERINFO_SUFFIX):
        return True
    # The regexp begins at "inst", after the space in the first source literal.
    start = match.start() - len("bad ")
    if start < 0:
        return False
    # The same enrollment literals also have one reviewed 192-byte layout that
    # starts with the public regexp panic string rather than HTTP status names.
    # Include the four bytes before the regexp match in this exact closure.
    full = text[start:match.end()]
    if (len(full) == 192 and full.startswith(GO_RODATA_ENROLLMENT_BACKTRACK_USERINFO_PREFIX)
            and full[80:88] in {"host-key", "host_key"}
            and full[88:96] == "short-id"
            and {full[i:i + 8] for i in range(96, 128, 8)} == OVERLAY_IDENTITY_FIELDS
            and full[128:] == GO_RODATA_ENROLLMENT_USERINFO_SUFFIX):
        return True
    # The independent configuration worker dead-strips the overlay identity
    # fields. Its separately reviewed 160-byte run joins the same exact 80-byte
    # prefix, host spelling and short-id directly to the exact 64-byte suffix.
    if (len(full) == 160 and full.startswith(GO_RODATA_ENROLLMENT_BACKTRACK_USERINFO_PREFIX)
            and full[80:88] in {"host-key", "host_key"}
            and full[88:96] == "short-id"
            and full[96:] == GO_RODATA_ENROLLMENT_USERINFO_SUFFIX):
        return True
    if not text.startswith(GO_RODATA_USERINFO_PREFIX, start):
        return False
    end = match.end() - len(GO_RODATA_USERINFO_SUFFIX)
    if not text.startswith(GO_RODATA_USERINFO_SUFFIX, end, match.end()):
        return False
    middle = text[start + len(GO_RODATA_USERINFO_PREFIX):end]
    if middle == "Location":
        return True
    # Every one of the four exact eight-byte public field names must occur once.
    return len(middle) == 32 and {middle[i:i + 8] for i in range(0, 32, 8)} == OVERLAY_IDENTITY_FIELDS


def findings(data):
    text = data.decode("utf-8", errors="replace")
    is_elf = data.startswith(b"\x7fELF")
    if is_elf:
        # Exact Go standard-library type/symbol encodings, not hostnames.
        # Keep textual source/configuration and all other .local names scanned.
        text = text.replace("crypto/x509." + "local string; crypto/x509.domain string", "[go-x509-mailbox-fields]")
        text = text.replace("\x00time." + "Local\x00", "\x00[go-time-symbol]\x00")
        # Exact public pgx v5.11.0 redaction-regexp literal (pgconn/errors.go:309).
        # Adjacent Go rodata can join a URL delimiter, printf text and this
        # regexp into a fake userinfo. Do not exempt source, other regexps or
        # any credential URI; the function symbol and exact literal are needed.
        if b"github.com/jackc/pgx/v5/pgconn.redactURLPassword" in data:
            text = text.replace(":" + "[^@]+" + "@", "[pgx-userinfo-redaction-regexp]")

    public_go_rodata = is_elf and all(marker in data for marker in GO_RODATA_BUILD_MARKERS)
    result = set()
    for name, pattern in PATTERNS.items():
        if name == "credential-url" and public_go_rodata:
            if any(not is_public_go_rodata_userinfo(text, match) for match in pattern.finditer(text)):
                result.add(name)
        elif pattern.search(text):
            result.add(name)
    for match in IPV4.finditer(text):
        suffix = re.match(r"/\d+(?![\w./])", text[match.end():])
        if suffix and match[0] + suffix[0] in PUBLIC_ALLOCATION_TOKENS:
            continue
        try:
            address = ipaddress.ip_address(match[0])
        except ValueError:
            continue
        if (address.is_private or address in ipaddress.ip_network("100.64.0.0/10")) and not (
            address.is_loopback or address.is_unspecified or any(address in net for net in TEST_NETS)
        ):
            result.add("private-address")
    return result


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def reachable_blobs():
    rows = git("rev-list", "--objects", "--all").decode().splitlines()
    command = ["git", "-C", str(ROOT), "cat-file", "--batch-command"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as batch:
        def request(verb, oid):
            batch.stdin.write(verb + b" " + oid + b"\n")
            batch.stdin.flush()
            header = batch.stdout.readline().split()
            if len(header) != 3 or header[0] != oid:
                raise RuntimeError("Git history object is missing or returned invalid metadata")
            return header[1], int(header[2])

        for row in rows:
            oid, _, name = row.partition(" ")
            reference = oid.encode("ascii")
            kind, size = request(b"info", reference)
            if kind != b"blob":
                continue
            if request(b"contents", reference) != (kind, size):
                raise RuntimeError("Git history blob changed during scan")
            data = batch.stdout.read(size)
            if len(data) != size or batch.stdout.read(1) != b"\n":
                raise RuntimeError("Git history blob was truncated")
            yield oid, name, data
        batch.stdin.close()
        if batch.wait():
            raise RuntimeError("Git history object scan failed")


def scan_history():
    problems = []
    # Every reachable blob, including deleted files and other fetched branches.
    for oid, name, data in reachable_blobs():
        rules = findings(data)
        if FORBIDDEN.search(name) and name != ".env.example":
            rules.add("private-file")
        if b"\0" in data and name != "gradle/wrapper/gradle-wrapper.jar":
            rules.add("unreviewed-binary")
        problems.extend((oid[:12] + ":" + name, rule) for rule in sorted(rules))
    for email in git("log", "--all", "--format=%ae%n%ce").decode().splitlines():
        if email and email != "noreply@github.com" and not email.endswith("@users.noreply.github.com"):
            problems.append(("commit-metadata", "personal-email"))
    problems.extend(("commit-message", rule) for rule in sorted(findings(git("log", "--all", "--format=%B"))))
    return problems


def inflate_image_tar(data, limit):
    if len(data) < 18 or bytes(data[:4]) != b"\x1f\x8b\x08\x00":
        raise ValueError("Unsupported image gzip header")
    decoder = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    decoded = decoder.decompress(data, limit + 1)
    if len(decoded) > limit or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("Invalid or oversized image gzip stream")
    return decoded


def image_tar_members(data, rules, member_limit):
    block_size = tarfile.BLOCKSIZE
    data = memoryview(data)
    if len(data) > MAX_BLOB_BYTES or len(data) % block_size:
        raise ValueError("Invalid image tar size")
    names = set()
    files = {}
    offset = 0
    while offset < len(data):
        header = bytes(data[offset:offset + block_size])
        if not any(header):
            if len(data) - offset < 2 * block_size or any(data[offset:]):
                raise ValueError("Invalid image tar terminator")
            return files, len(names)
        # Read exactly one header so no extension, invalid block or extra entry
        # can be silently skipped by a general-purpose tar reader.
        if len(names) >= member_limit or header[257:265] != tarfile.POSIX_MAGIC:
            raise ValueError("Unsupported or excessive image tar members")
        item = tarfile.TarInfo.frombuf(header, encoding="utf-8", errors="strict")
        path = PurePosixPath(item.name)
        if (item.name != str(path) or path.is_absolute() or ".." in path.parts or "\\" in item.name
                or any(ord(character) < 32 or ord(character) == 127 for character in item.name)
                or item.name in names or (item.name == "." and not item.isdir())
                or item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                or item.linkname or item.size < 0 or (item.isdir() and item.size != 0)):
            raise ValueError("Invalid image tar member")
        start = offset + block_size
        end = start + item.size
        offset = start + ((item.size + block_size - 1) // block_size) * block_size
        if offset > len(data) or any(data[end:offset]):
            raise ValueError("Invalid image tar member size or padding")
        rules.update(findings(header))
        rules.update(findings(item.name.encode("utf-8")))
        if FORBIDDEN.search(item.name):
            rules.add("private-file")
        names.add(item.name)
        if item.isfile():
            files[item.name] = data[start:end]
    raise ValueError("Missing image tar terminator")


def image_metadata(data, rules):
    if len(data) > MAX_METADATA_BYTES:
        raise ValueError("Oversized image metadata")
    raw = bytes(data)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    rules.update(findings(raw))
    values = [value]
    while values:
        item = values.pop()
        if isinstance(item, str):
            rules.update(findings(item.encode("utf-8")))
        elif isinstance(item, dict):
            values.extend(item)
            values.extend(item.values())
        elif isinstance(item, list):
            values.extend(item)
    return value


def image_export_findings(file):
    rules = set()
    try:
        with file.open("rb") as stream:
            raw = stream.read(MAX_BLOB_BYTES + 1)
        if len(raw) > MAX_BLOB_BYTES:
            raise ValueError("Oversized image export")
        outer = inflate_image_tar(raw, MAX_BLOB_BYTES)
        files, count = image_tar_members(outer, rules, MAX_IMAGE_MEMBERS)
        manifest = image_metadata(files.pop("manifest.json"), rules)
        if not isinstance(manifest, list) or len(manifest) != 1 or not isinstance(manifest[0], dict):
            raise ValueError("Invalid Docker manifest")
        layers = manifest[0].get("Layers")
        if (not isinstance(layers, list) or len(layers) != 2 or not all(isinstance(name, str) for name in layers)
                or len(set(layers)) != len(layers)):
            raise ValueError("Invalid Docker layer members")

        remaining = 2 * MAX_BLOB_BYTES - len(outer)
        for name in layers:
            layer = files.pop(name)
            if bytes(layer[:2]) == b"\x1f\x8b":
                layer = inflate_image_tar(layer, min(MAX_BLOB_BYTES, remaining))
            remaining -= len(layer)
            if remaining < 0:
                raise ValueError("Oversized decoded image export")
            members, layer_count = image_tar_members(layer, rules, MAX_IMAGE_MEMBERS - count)
            count += layer_count
            for payload in members.values():
                prefix = bytes(payload[:6])
                if (prefix.startswith(IMAGE_ARCHIVE_SIGNATURES)
                        or (prefix[1:4] == b"\x2a\x4d\x18" and 0x50 <= prefix[0] <= 0x5F)
                        or bytes(payload[257:265]) in (tarfile.POSIX_MAGIC, tarfile.GNU_MAGIC)):
                    raise ValueError("Unexpected nested image layer archive")
                rules.update(findings(bytes(payload)))
        # The remaining Docker and OCI members are JSON descriptors/configuration.
        for metadata in files.values():
            image_metadata(metadata, rules)
    except (KeyError, OSError, RecursionError, ValueError, tarfile.TarError, zlib.error):
        rules.add("invalid-image-archive")
    return rules


def scan_files(paths):
    problems = []
    for path in paths:
        files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
        for file in files:
            if file.name in IMAGE_EXPORTS:
                problems.extend((file.name, rule) for rule in sorted(image_export_findings(file)))
                continue
            data = file.read_bytes()
            problems.extend((file.name, rule) for rule in sorted(findings(data)))
            if file.suffix in {".apk", ".zip"}:
                with zipfile.ZipFile(file) as archive:
                    for member in archive.infolist():
                        if not member.is_dir():
                            problems.extend((file.name + ":" + member.filename, rule)
                                            for rule in sorted(findings(archive.read(member))))
    return problems


def scan_staged():
    problems = []
    names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").decode().split("\0")
    for name in filter(None, names):
        data = git("show", ":" + name)
        rules = findings(data)
        if FORBIDDEN.search(name) and name != ".env.example":
            rules.add("private-file")
        if b"\0" in data and name != "gradle/wrapper/gradle-wrapper.jar":
            rules.add("unreviewed-binary")
        problems.extend((name, rule) for rule in sorted(rules))
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    if not args.history and not args.staged and not args.paths:
        parser.error("select history or files to scan")
    problems = scan_history() if args.history else []
    if args.staged:
        problems += scan_staged()
    problems += scan_files(args.paths)
    for location, rule in problems:
        print(f"Privacy gate: {rule}: {location}")
    if problems:
        raise SystemExit(1)
    print("Public data privacy gate passed (supplemental heuristic, not a confidentiality guarantee)")


if __name__ == "__main__":
    main()
