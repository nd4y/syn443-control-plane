import bz2
import gzip
import hashlib
import io
import json
import lzma
from pathlib import Path
from itertools import permutations
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from check_public_data import findings, is_public_go_rodata_userinfo, scan_files, scan_history


class DockerArchivePublicDataTest(unittest.TestCase):
    export = "telemetry-ingest.tar.gz"

    @staticmethod
    def tar(*items):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, payload in items:
                member = tarfile.TarInfo(name)
                if payload is None:
                    member.type = tarfile.DIRTYPE
                    archive.addfile(member)
                else:
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
        return stream.getvalue()

    def export_tar(self, first_layer=None, extra=(), missing=False):
        layers = (
            self.tar(("etc", None), ("etc/public.txt", b"public")) if first_layer is None else first_layer,
            self.tar(("telemetry-ingest", b"synthetic binary")),
        )
        names = ["blobs/sha256/" + hashlib.sha256(layer).hexdigest() for layer in layers]
        manifest = json.dumps([{"Layers": names}]).encode("utf-8")
        stored_layers = list(zip(names, layers))
        if missing:
            stored_layers.pop()
        return self.tar(("manifest.json", manifest), *stored_layers, *extra)

    def scan_export(self, data, name=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / (name or self.export)
            path.write_bytes(data)
            return scan_files([path])

    def test_decodes_docker_metadata_and_plain_or_compressed_content_addressed_layers(self):
        plain = self.tar(("public.txt", b"synthetic leaf"))
        for layer in (plain, gzip.compress(plain, mtime=0)):
            raw = gzip.compress(self.export_tar(layer, (("config.json", b"{}"),)), mtime=0)
            for name in ("overlay-worker.tar.gz", self.export, "support-chat-web.tar.gz"):
                with self.subTest(name=name, layer_length=len(layer)), patch("check_public_data.findings", wraps=findings) as inspect:
                    self.assertEqual(self.scan_export(raw, name), [])
                    inspected = [args[0] for args, _ in inspect.call_args_list]
                    self.assertIn(b"synthetic leaf", inspected)
                    self.assertNotIn(raw, inspected)

    def test_archive_names_and_actual_decoded_bytes_use_existing_rules(self):
        domain = b"synthetic-fixture." + b"local"
        layer_cases = (
            (("etc/example.txt", domain), "private-domain"),
            (("etc/" + domain.decode("ascii"), b"synthetic"), "private-domain"),
            (("etc/local.properties", b"synthetic"), "private-file"),
        )
        for entry, rule in layer_cases:
            with self.subTest(rule=rule, entry_kind=entry[0].split("/")[0]):
                layer = gzip.compress(self.tar(entry), mtime=0)
                self.assertEqual(self.scan_export(gzip.compress(self.export_tar(layer), mtime=0)), [(self.export, rule)])
        metadata_cases = (
            (("config.json", b'{"example": "synthetic-fixture\\u002e' + b'local"}'), "private-domain"),
            ((domain.decode("ascii"), b"{}"), "private-domain"),
            (("local.properties", b"{}"), "private-file"),
        )
        for entry, rule in metadata_cases:
            with self.subTest(rule=rule):
                outer = self.export_tar(extra=(entry,))
                self.assertEqual(self.scan_export(gzip.compress(outer, mtime=0)), [(self.export, rule)])

    def test_archive_metadata_scans_individual_decoded_keys_and_values(self):
        path = "C:" + r"\Users\synthetic-fixture"
        for metadata in ({path: "synthetic"}, {"example": [{"sample": path}]}):
            with self.subTest(key=path in metadata):
                raw = json.dumps(metadata).encode("utf-8")
                self.assertNotIn("personal-path", findings(raw))
                outer = self.export_tar(extra=(("config.json", raw),))
                self.assertEqual(self.scan_export(gzip.compress(outer, mtime=0)), [(self.export, "personal-path")])

    def test_invalid_or_unscanned_archive_bytes_fail_closed(self):
        outer = self.export_tar()
        zipped = gzip.compress(outer, mtime=0)
        bad_header = b"x" + outer[1:]
        bad_padding = outer[:1023] + b"x" + outer[1024:]
        nonzero_tar_tail = outer + b"x".ljust(tarfile.BLOCKSIZE, b"\x00")
        bad_layer = gzip.compress(self.tar(("public.txt", b"synthetic")), mtime=0) + b"x"
        nested = self.tar(("unexpected", self.tar(("public.txt", b"synthetic"))))
        for name, payload in {
            "malformed-gzip": b"synthetic data",
            "truncated-gzip": zipped[:-1],
            "bad-gzip-checksum": zipped[:-8] + bytes([zipped[-8] ^ 1]) + zipped[-7:],
            "concatenated-gzip": zipped + zipped,
            "trailing-gzip": zipped + b"\x00",
            "bad-tar-checksum": gzip.compress(bad_header, mtime=0),
            "bad-tar-padding": gzip.compress(bad_padding, mtime=0),
            "trailing-tar": gzip.compress(nonzero_tar_tail, mtime=0),
            "trailing-layer": gzip.compress(self.export_tar(bad_layer), mtime=0),
            "unexpected-nesting": gzip.compress(self.export_tar(nested), mtime=0),
            "missing-layer": gzip.compress(self.export_tar(missing=True), mtime=0),
        }.items():
            with self.subTest(case=name):
                self.assertEqual(self.scan_export(payload), [(self.export, "invalid-image-archive")])

    def test_archive_size_and_member_limits_fail_closed(self):
        payload = gzip.compress(self.export_tar(), mtime=0)
        with patch("check_public_data.MAX_BLOB_BYTES", len(payload) + 1):
            self.assertEqual(self.scan_export(payload), [(self.export, "invalid-image-archive")])
        with patch("check_public_data.MAX_IMAGE_MEMBERS", 4):
            self.assertEqual(self.scan_export(payload), [(self.export, "invalid-image-archive")])

    def test_unhandled_nested_compression_is_rejected_even_without_an_extension(self):
        zipped = io.BytesIO()
        with zipfile.ZipFile(zipped, mode="w") as archive:
            archive.writestr("sample", b"synthetic")
        for name, nested in {
            "zip": zipped.getvalue(),
            "xz": lzma.compress(b"synthetic"),
            "bzip2": bz2.compress(b"synthetic"),
            "zstd": b"\x28\xb5\x2f\xfd",
            "zstd-skippable": b"\x5f\x2a\x4d\x18\x00\x00\x00\x00",
        }.items():
            with self.subTest(name=name):
                layer = self.tar(("extensionless", nested))
                self.assertEqual(self.scan_export(gzip.compress(self.export_tar(layer), mtime=0)),
                                 [(self.export, "invalid-image-archive")])

    def test_other_release_names_keep_the_existing_dispatch(self):
        self.assertEqual(self.scan_export(b"public fixture", "another-release.tar.gz"), [])


class PublicDataTest(unittest.TestCase):
    def test_history_scans_deleted_blobs_and_binary_bytes_on_other_refs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args])

            git("init", "--quiet", "--initial-branch=main")
            git("config", "user.name", "Synthetic Test")
            git("config", "user.email", "fixture@users.noreply.github.com")
            git("config", "commit.gpgsign", "false")
            sample = root / "probe.txt"
            sample.write_bytes(b"first\nserver." + b"local\nlast\n")
            git("add", "probe.txt")
            git("commit", "--quiet", "-m", "Synthetic history fixture")
            old = git("rev-parse", "HEAD:probe.txt").decode().strip()
            git("rm", "--quiet", "probe.txt")
            git("commit", "--quiet", "-m", "Remove synthetic history fixture")
            git("switch", "--quiet", "-c", "other")
            (root / "probe.bin").write_bytes(b"line\n\0bytes\n")
            git("add", "probe.bin")
            git("commit", "--quiet", "-m", "Synthetic binary fixture")
            binary = git("rev-parse", "HEAD:probe.bin").decode().strip()
            git("switch", "--quiet", "main")
            with patch("check_public_data.ROOT", root):
                self.assertEqual(set(scan_history()), {
                    (old[:12] + ":probe.txt", "private-domain"),
                    (binary[:12] + ":probe.bin", "unreviewed-binary"),
                })

    def test_private_addresses(self):
        for octets in ((10, 2, 3, 4), (192, 168, 5, 6), (172, 16, 2, 3), (100, 106, 1, 2)):
            self.assertIn("private-address", findings(".".join(map(str, octets)).encode()))

    def test_documentation_and_loopback(self):
        self.assertFalse(findings(b"100.64.0.0/10"))
        for address in (b"127.0.0.1", b"0.0.0.0", b"192.0.2.4", b"198.51.100.8", b"203.0.113.9"):
            self.assertFalse(findings(address))

    def test_public_denylist_allocations_do_not_allow_private_hosts(self):
        from check_public_data import PUBLIC_ALLOCATION_TOKENS
        for token in PUBLIC_ALLOCATION_TOKENS:
            self.assertFalse(findings(token.encode()))
        for octets in ((192, 0, 0, 1), (198, 18, 0, 1), (240, 0, 0, 1), (10, 0, 0, 1)):
            self.assertIn("private-address", findings(".".join(map(str, octets)).encode()))
        # Neither a longer prefix nor a token prefix is an approved allocation.
        raw = ".".join(map(str, (100, 64, 0, 0)))
        for suffix in ("/100", "/10/extra", "/10extra"):
            self.assertIn("private-address", findings((raw + suffix).encode()))

    def test_private_domains_and_paths(self):
        self.assertIn("private-domain", findings(("server." + "local").encode()))
        self.assertIn("personal-path", findings(("C:/" + "Users/person/").encode()))
        self.assertFalse(findings(b"/home/runner/work/syn443"))
        self.assertFalse(findings(b"https://example.invalid/path"))
        self.assertFalse(findings(b"kotlinx.coroutines.internal.MainDispatcherFactory"))

    def test_credential_url(self):
        self.assertIn("credential-url", findings(("https://" + "synthetic:placeholder@" + "example.invalid").encode()))
        self.assertFalse(findings(b"https://example.invalid:443/path"))

    def test_url_userinfo_cannot_cross_a_binary_control_separator(self):
        # C0/DEL are not URL userinfo. Go constants separated by these bytes do
        # not become a credential URI just because another constant has an @.
        for delimiter in (bytes([0]),bytes([1]),bytes([31]),bytes([127])):
            broken=b"https://"+b"synthetic"+delimiter+b"unrelated:constant@"+b"example.invalid"
            self.assertNotIn("credential-url",findings(bytes([127])+b"ELF"+broken))
            real=b"https://"+b"synthetic:placeholder@"+b"example.invalid"
            self.assertIn("credential-url",findings(bytes([127])+b"ELF"+delimiter+real+delimiter))
        encoded=b"https://"+b"synthetic%00:placeholder@"+b"example.invalid"
        self.assertIn("credential-url",findings(encoded))

    def test_only_exact_public_pgx_elf_regexp_is_not_a_credential_uri(self):
        symbol=b"github.com/jackc/pgx/v5/pgconn.redactURLPassword"
        regexp=b":"+b"[^@]+"+b"@"
        joined=b"formatconstant://a=,b=%s%s,c=%v"+regexp
        elf=bytes([127])+b"ELF"+bytes([0])+symbol+bytes([0])
        self.assertNotIn("credential-url",findings(elf+joined))
        self.assertIn("credential-url",findings(joined))
        self.assertIn("credential-url",findings(bytes([127])+b"ELF"+joined))
        self.assertIn("credential-url",findings(elf+joined.replace(regexp,b":"+b"[^@]*"+b"@")))
        real=b"https://"+b"synthetic:placeholder@"+b"example.invalid"
        self.assertIn("credential-url",findings(elf+joined+bytes([0])+real))

    def test_only_exact_go_elf_symbols_are_not_mistaken_for_domains(self):
        fields = b"crypto/x509." + b"local string; crypto/x509.domain string"
        symbol = b"\x00time." + b"Local\x00"
        self.assertFalse(findings(b"\x7fELF\x00" + fields + symbol))
        self.assertIn("private-domain", findings(fields + symbol))
        for value in (b"time." + b"local", b"other." + b"local", b"x509." + b"local"):
            self.assertIn("private-domain", findings(b"\x7fELF\x00" + value + b"\x00"))

    def test_only_exact_public_go_rodata_userinfo_is_exempt(self):
        metadata = (
            b"\x7fELF\x00go1.27.5\x00"
            b"dep\tgithub.com/jackc/pgx/v5\tv5.11.0\tchecksum\n"
            b"dep\tgithub.com/santhosh-tekuri/jsonschema/v6\tv6.0.3\tchecksum\n"
        )
        prefix = b"bad inst" + b"https://"
        suffix = (
            b"passworddatabasepassfilePGSSLKEYPGSSLSNItimezoneDEK-Inforoot.crt"
            + b":xxxxxx@"
        )
        real = b"https://" + b"synthetic:placeholder@" + b"example.invalid"
        for middle in (b"Location", b"audienceownerTagdeviceIdprovider"):
            public = prefix + middle + suffix
            with self.subTest(middle=middle):
                self.assertNotIn("credential-url", findings(metadata + public))
                self.assertIn("credential-url", findings(public))
                self.assertIn("credential-url", findings(metadata.replace(b"go1.27.5", b"go1.27.4") + public))
                self.assertIn("credential-url", findings(metadata.replace(b"go1.27.5", b"go1.27.6") + public))
                self.assertIn("credential-url", findings(metadata + public.replace(b"root.crt", b"root.key")))
                self.assertIn("credential-url", findings(metadata + public + b"\x00" + real))
                self.assertIn("credential-url", findings(metadata + public + b"extra@"))
        self.assertIn("credential-url", findings(metadata + prefix + b"audienceownerTagdeviceIdaudience" + suffix))

    def test_only_exact_208_byte_go_rodata_literals_are_exempt(self):
        metadata = (
            b"\x7fELF\x00go1.27.5\x00"
            b"dep\tgithub.com/jackc/pgx/v5\tv5.11.0\tchecksum\n"
            b"dep\tgithub.com/santhosh-tekuri/jsonschema/v6\tv6.0.3\tchecksum\n"
        )
        prefix = b"".join((
            b"Continue", b"Accepted", b"Conflict", b"https://", b"username", b"password",
            b"insecure", b"short_id", b"security", b"protocol", b"settings", b"Settings",
        ))
        fields = (b"audience", b"ownerTag", b"deviceId", b"provider")
        suffix = b"".join((
            b"database", b"passfile", b"PGSSLKEY", b"PGSSLSNI", b"timezone",
            b"DEK-Info", b"root.crt", b":xxxxxx@",
        ))
        real = b"https://" + b"synthetic:placeholder@" + b"example.invalid"
        for host_key in (b"host-key", b"host_key"):
            for order in permutations(fields):
                public = prefix + host_key + b"short-id" + b"".join(order) + suffix
                with self.subTest(host_key=host_key, order=order):
                    self.assertEqual(208, len(public))
                    self.assertNotIn("credential-url", findings(metadata + public))
                    self.assertIn("credential-url", findings(public))
                    self.assertIn("credential-url", findings(b"// public source literal: " + public))
                    self.assertIn("credential-url", findings(metadata[4:] + public))
                    for before, after in ((b"go1.27.5", b"go1.27.4"), (b"v5.11.0", b"v5.10.0"), (b"v6.0.3", b"v6.0.4")):
                        self.assertIn("credential-url", findings(metadata.replace(before, after) + public))
                    self.assertIn("credential-url", findings(metadata + public + b"extra@"))
                    self.assertIn("credential-url", findings(metadata + public + b"\x00" + real))
            public = prefix + host_key + b"short-id" + b"".join(fields) + suffix
            duplicate = prefix + host_key + b"short-id" + fields[0] + fields[1] + fields[2] + fields[0] + suffix
            self.assertIn("credential-url", findings(metadata + duplicate))
            self.assertIn("credential-url", findings(metadata + public.replace(b"root.crt", b"root.key")))
            # Directly exercise the exact-shape predicate for every changed
            # byte, including delimiters whose mutation stops being a URI.
            # The integration assertions above use the real credential regexp.
            for offset in range(len(public)):
                replacement = b"Z" if public[offset:offset + 1] != b"Z" else b"Y"
                changed = (public[:offset] + replacement + public[offset + 1:]).decode("ascii")
                with self.subTest(host_key=host_key, changed_offset=offset):
                    self.assertFalse(is_public_go_rodata_userinfo(changed, re.fullmatch(r".*", changed)))
            for separator in (bytes([0]), bytes([1]), bytes([31]), bytes([127])):
                broken = public[:40] + separator + public[40:]
                self.assertNotIn("credential-url", findings(metadata + broken))
                # An approved public run cannot hide a separate real URI on
                # either side of any binary control separator.
                self.assertIn("credential-url", findings(metadata + public + separator + real + separator))
                self.assertIn("credential-url", findings(metadata + separator + real + separator + public))

    def test_only_exact_192_byte_go_rodata_literals_include_pre_match_prefix(self):
        metadata = (
            b"\x7fELF\x00go1.27.5\x00"
            b"dep\tgithub.com/jackc/pgx/v5\tv5.11.0\tchecksum\n"
            b"dep\tgithub.com/santhosh-tekuri/jsonschema/v6\tv6.0.3\tchecksum\n"
        )
        prefix = b"".join((
            b"bad inst", b"https://", b"username", b"password", b"insecure",
            b"short_id", b"security", b"protocol", b"settings", b"Settings",
        ))
        fields = (b"audience", b"ownerTag", b"deviceId", b"provider")
        suffix = b"".join((
            b"database", b"passfile", b"PGSSLKEY", b"PGSSLSNI", b"timezone",
            b"DEK-Info", b"root.crt", b":xxxxxx@",
        ))
        real = b"https://" + b"synthetic:placeholder@" + b"example.invalid"
        candidate = re.compile(r".+")
        for host_key in (b"host-key", b"host_key"):
            for order in permutations(fields):
                public = prefix + host_key + b"short-id" + b"".join(order) + suffix
                with self.subTest(host_key=host_key, order=order):
                    self.assertEqual(192, len(public))
                    text = public.decode("ascii")
                    self.assertTrue(is_public_go_rodata_userinfo(text, candidate.match(text, 4)))
                    self.assertNotIn("credential-url", findings(metadata + public))
                    self.assertIn("credential-url", findings(public))
                    self.assertIn("credential-url", findings(b"// public source literal: " + public))
                    self.assertIn("credential-url", findings(metadata[4:] + public))
                    for before, after in ((b"go1.27.5", b"go1.27.4"), (b"go1.27.5", b"go1.27.6"),
                                          (b"v5.11.0", b"v5.10.0"), (b"v6.0.3", b"v6.0.4")):
                        self.assertIn("credential-url", findings(metadata.replace(before, after) + public))
                    for marker in (b"go1.27.5", b"dep\tgithub.com/jackc/pgx/v5\tv5.11.0\t",
                                   b"dep\tgithub.com/santhosh-tekuri/jsonschema/v6\tv6.0.3\t"):
                        self.assertIn("credential-url", findings(metadata.replace(marker, b"") + public))
                    self.assertIn("credential-url", findings(metadata + public + b"extra@"))
            public = prefix + host_key + b"short-id" + b"".join(fields) + suffix
            duplicate = prefix + host_key + b"short-id" + fields[0] + fields[1] + fields[2] + fields[0] + suffix
            self.assertIn("credential-url", findings(metadata + duplicate))
            self.assertIn("credential-url", findings(metadata + public.replace(b"root.crt", b"root.key")))
            # The match deliberately starts at 4. Mutating any of the four
            # preceding bytes must fail even though they are outside match[0].
            # This also checks all delimiter bytes when no URI would remain.
            for offset in range(len(public)):
                replacement = b"Z" if public[offset:offset + 1] != b"Z" else b"Y"
                changed = (public[:offset] + replacement + public[offset + 1:]).decode("ascii")
                with self.subTest(host_key=host_key, changed_offset=offset):
                    self.assertFalse(is_public_go_rodata_userinfo(changed, candidate.match(changed, 4)))
            for separator in (bytes([0]), bytes([1]), bytes([31]), bytes([127])):
                broken = public[:40] + separator + public[40:]
                self.assertNotIn("credential-url", findings(metadata + broken))
                self.assertIn("credential-url", findings(metadata + public + separator + real + separator))
                self.assertIn("credential-url", findings(metadata + separator + real + separator + public))

    def test_only_exact_160_byte_configuration_worker_literals_without_overlay_fields(self):
        metadata = (
            b"\x7fELF\x00go1.27.5\x00"
            b"dep\tgithub.com/jackc/pgx/v5\tv5.11.0\tchecksum\n"
            b"dep\tgithub.com/santhosh-tekuri/jsonschema/v6\tv6.0.3\tchecksum\n"
        )
        prefix = b"".join((
            b"bad inst", b"https://", b"username", b"password", b"insecure",
            b"short_id", b"security", b"protocol", b"settings", b"Settings",
        ))
        suffix = b"".join((
            b"database", b"passfile", b"PGSSLKEY", b"PGSSLSNI", b"timezone",
            b"DEK-Info", b"root.crt", b":xxxxxx@",
        ))
        real = b"https://" + b"synthetic:placeholder@" + b"example.invalid"
        candidate = re.compile(r".+")
        for host_key in (b"host-key", b"host_key"):
            public = prefix + host_key + b"short-id" + suffix
            with self.subTest(host_key=host_key):
                self.assertEqual(80, len(prefix))
                self.assertEqual(64, len(suffix))
                self.assertEqual(160, len(public))
                text = public.decode("ascii")
                self.assertTrue(is_public_go_rodata_userinfo(text, candidate.match(text, 4)))
                self.assertNotIn("credential-url", findings(metadata + public))
                self.assertIn("credential-url", findings(public))
                self.assertIn("credential-url", findings(b"// public source literal: " + public))
                self.assertIn("credential-url", findings(metadata[4:] + public))
                for before, after in ((b"go1.27.5", b"go1.27.4"), (b"go1.27.5", b"go1.27.6"),
                                      (b"v5.11.0", b"v5.10.0"), (b"v6.0.3", b"v6.0.4")):
                    self.assertIn("credential-url", findings(metadata.replace(before, after) + public))
                for marker in (b"go1.27.5", b"dep\tgithub.com/jackc/pgx/v5\tv5.11.0\t",
                               b"dep\tgithub.com/santhosh-tekuri/jsonschema/v6\tv6.0.3\t"):
                    self.assertIn("credential-url", findings(metadata.replace(marker, b"") + public))
                self.assertIn("credential-url", findings(metadata + public + b"extra@"))
                self.assertIn("credential-url", findings(metadata + public.replace(b"root.crt", b"root.key")))
                # No optional/unknown middle bytes or overlay member belongs to
                # this 160-byte alternative. The separately reviewed 192-byte
                # complete four-field form retains its existing tests above.
                for extra in (b"audience", b"ownerTag", b"deviceId", b"provider", b"unknown!"):
                    changed = prefix + host_key + b"short-id" + extra + suffix
                    self.assertIn("credential-url", findings(metadata + changed))
            # Test all 160 positions, including the four bytes preceding match[0]
            # and URI delimiters whose mutation can remove the regexp match.
            for offset in range(len(public)):
                replacement = b"Z" if public[offset:offset + 1] != b"Z" else b"Y"
                changed = (public[:offset] + replacement + public[offset + 1:]).decode("ascii")
                with self.subTest(host_key=host_key, changed_offset=offset):
                    self.assertFalse(is_public_go_rodata_userinfo(changed, candidate.match(changed, 4)))
            for value in (*range(32), 127):
                separator = bytes([value])
                broken = public[:40] + separator + public[40:]
                self.assertNotIn("credential-url", findings(metadata + broken))
                self.assertIn("credential-url", findings(metadata + public + separator + real + separator))
                self.assertIn("credential-url", findings(metadata + separator + real + separator + public))
