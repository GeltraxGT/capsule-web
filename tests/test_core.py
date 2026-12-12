"""Slice A tests: capsule format, crypto, delta sync, negotiation, CLI.

Keys are generated ephemerally per test class; the only fixed key
material is the published RFC 8032 test vector.
"""

import base64
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from capsule import core, ed25519
from capsule.cli import main as cli_main
from capsule.core import CapsuleError

REPO_ROOT = Path(__file__).resolve().parent.parent

SITE_V1 = {
    "index.html": b"<!doctype html><title>Mini</title>"
                  b"<link rel=stylesheet href=style.css>"
                  b"<script src=app.js></script><h1>Hello</h1>",
    "style.css": b"body { color: #123456; }",
    "app.js": b"console.log('mini v1');",
    "data.json": b'{"version": 1}',
    "old.txt": b"to be removed",
}


def flip(data: bytes, offset: int) -> bytes:
    mutated = bytearray(data)
    mutated[offset] ^= 0x01
    return bytes(mutated)


class CapsuleTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = core.keygen()  # ephemeral, never committed

    def pack(self, files=None, **kwargs):
        kwargs.setdefault("name", "mini-site")
        kwargs.setdefault("version", 1)
        kwargs.setdefault("key", self.key)
        kwargs.setdefault("created_at", 1_700_000_000)
        return core.pack_files(dict(SITE_V1 if files is None else files),
                               **kwargs)


class TestEd25519(unittest.TestCase):
    def test_rfc8032_test_vector_1(self):
        # RFC 8032 section 7.1, TEST 1 (empty message).
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        public, returned_seed = ed25519.generate_keypair(seed)
        self.assertEqual(returned_seed, seed)
        self.assertEqual(
            public.hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        signature = ed25519.sign(seed, b"")
        self.assertEqual(
            signature.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        self.assertTrue(ed25519.verify(public, b"", signature))

    def test_verify_rejects_tampering_and_garbage(self):
        public, seed = ed25519.generate_keypair()
        signature = ed25519.sign(seed, b"capsule")
        self.assertTrue(ed25519.verify(public, b"capsule", signature))
        self.assertFalse(ed25519.verify(public, b"capsulf", signature))
        self.assertFalse(ed25519.verify(public, b"capsule", flip(signature, 10)))
        self.assertFalse(ed25519.verify(public, b"capsule", b"short"))
        self.assertFalse(ed25519.verify(b"short", b"capsule", signature))
        other_public, _ = ed25519.generate_keypair()
        self.assertFalse(ed25519.verify(other_public, b"capsule", signature))


class TestPackVerify(CapsuleTestCase):
    def test_round_trip_and_format_layout(self):
        data = self.pack()
        self.assertEqual(data[:4], b"CAP1")
        (header_len,) = struct.unpack(">I", data[4:8])
        header = data[8:8 + header_len]
        manifest = json.loads(header)
        # Canonical manifest: sorted keys, compact separators.
        self.assertEqual(
            header,
            json.dumps(manifest, sort_keys=True,
                       separators=(",", ":")).encode(),
        )
        self.assertEqual(manifest["format"], 1)
        self.assertEqual(manifest["kind"], "full")
        self.assertIsNone(manifest["base_version"])
        self.assertEqual(manifest["entry"], "index.html")
        self.assertEqual(manifest["publisher"], self.key["public"])
        self.assertEqual(
            [f["path"] for f in manifest["files"]], sorted(SITE_V1)
        )
        # manifest_hash over the canonical manifest without the field.
        stripped = {k: v for k, v in manifest.items()
                    if k != "manifest_hash"}
        self.assertEqual(
            manifest["manifest_hash"],
            hashlib.sha256(json.dumps(
                stripped, sort_keys=True, separators=(",", ":")
            ).encode()).hexdigest(),
        )
        # Payload: per-file zlib in manifest order at the given offsets.
        payload = data[8 + header_len:-64]
        for entry in manifest["files"]:
            chunk = payload[entry["offset"]:entry["offset"] + entry["stored"]]
            self.assertEqual(zlib.decompress(chunk), SITE_V1[entry["path"]])
            self.assertEqual(
                entry["sha256"],
                hashlib.sha256(SITE_V1[entry["path"]]).hexdigest(),
            )
            self.assertFalse(entry["deleted"])
        mimes = {f["path"]: f["mime"] for f in manifest["files"]}
        self.assertEqual(mimes["index.html"], "text/html")
        self.assertEqual(mimes["style.css"], "text/css")
        self.assertEqual(mimes["data.json"], "application/json")

        self.assertEqual(core.verify(data), manifest)
        self.assertEqual(core.inspect_manifest(data), manifest)
        self.assertEqual(core.extract_files(data), SITE_V1)

    def test_pack_is_deterministic(self):
        self.assertEqual(self.pack(), self.pack())

    def test_pack_dir_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "site"
            (site / "sub").mkdir(parents=True)
            (site / "index.html").write_bytes(b"<h1>dir</h1>")
            (site / "sub" / "page.html").write_bytes(b"<p>nested</p>")
            data = core.pack_dir(site, key=self.key, name="dir-site",
                                 version=7, created_at=1_700_000_000)
            manifest = core.verify(data)
            self.assertEqual(manifest["version"], 7)
            self.assertEqual(
                core.extract_files(data),
                {"index.html": b"<h1>dir</h1>",
                 "sub/page.html": b"<p>nested</p>"},
            )
            out = Path(tmp) / "out"
            core.extract_to_dir(data, out)
            self.assertEqual((out / "sub" / "page.html").read_bytes(),
                             b"<p>nested</p>")

    def test_pack_requires_entry(self):
        with self.assertRaises(CapsuleError):
            self.pack({"style.css": b"x"})

    def test_expected_publisher_pinning(self):
        data = self.pack()
        core.verify(data, expected_publisher=self.key["public"])
        other = core.keygen()
        with self.assertRaises(CapsuleError):
            core.verify(data, expected_publisher=other["public"])


class TestTampering(CapsuleTestCase):
    def test_tampered_payload_rejected(self):
        data = self.pack()
        (header_len,) = struct.unpack(">I", data[4:8])
        payload_start = 8 + header_len
        with self.assertRaises(CapsuleError):
            core.verify(flip(data, payload_start + 2))

    def test_tampered_manifest_rejected(self):
        data = self.pack()
        # Flip a byte inside the manifest JSON (the site name).
        offset = data.index(b"mini-site")
        with self.assertRaises(CapsuleError):
            core.verify(flip(data, offset))

    def test_tampered_signature_rejected(self):
        data = self.pack()
        with self.assertRaises(CapsuleError):
            core.verify(flip(data, len(data) - 1))
        with self.assertRaises(CapsuleError):
            core.verify(flip(data, len(data) - 64))

    def test_bad_magic_truncation_and_garbage_rejected(self):
        data = self.pack()
        for bad in (flip(data, 0), data[:20], data[:-10], b"", b"CAP1",
                    b"not a capsule at all, honestly........"):
            with self.assertRaises(CapsuleError):
                core.verify(bad)

    def test_resigned_wrong_hash_rejected(self):
        # Even a validly signed capsule fails if a file hash lies:
        # verification checks every file, not just the signature.
        files = dict(SITE_V1)
        entries, payload, offset = [], [], 0
        for path in sorted(files):
            compressed = zlib.compress(files[path])
            entry = core._file_entry(path, files[path], offset,
                                     len(compressed))
            if path == "app.js":
                entry["sha256"] = "0" * 64
            entries.append(entry)
            payload.append(compressed)
            offset += len(compressed)
        _, seed = core._coerce_key(self.key)
        manifest = core._build_manifest(
            kind="full", name="mini-site", version=1, base_version=None,
            created_at=1_700_000_000, expires_at=None, entry="index.html",
            public=base64.b64decode(self.key["public"]), entries=entries,
        )
        forged = core._assemble(manifest, b"".join(payload), seed)
        with self.assertRaises(CapsuleError):
            core.verify(forged)


class TestExpiry(CapsuleTestCase):
    def test_expired_rejected_unless_allowed(self):
        past = int(time.time()) - 60
        data = self.pack(expires_at=past)
        with self.assertRaises(CapsuleError):
            core.verify(data)
        with self.assertRaises(CapsuleError):
            core.extract_files(data)
        manifest = core.verify(data, allow_expired=True)
        self.assertEqual(manifest["expires_at"], past)
        self.assertEqual(core.extract_files(data, allow_expired=True), SITE_V1)
        # Explicit clock: before expiry it verifies without the flag.
        core.verify(data, now=past - 1)

    def test_future_expiry_accepted(self):
        data = self.pack(expires_at=int(time.time()) + 3600)
        core.verify(data)


class TestPathSafety(CapsuleTestCase):
    def test_pack_rejects_traversal_and_absolute_paths(self):
        for bad in ("../evil.txt", "a/../../evil.txt", "/etc/passwd",
                    "a//b.txt", "./index.html", "a\\b.txt", ""):
            files = dict(SITE_V1)
            files[bad] = b"x"
            with self.assertRaises(CapsuleError, msg=bad):
                self.pack(files)

    def test_verify_rejects_signed_traversal_path(self):
        # A capsule signed by the real key but carrying ../ must still
        # be refused: path safety is checked, not just the signature.
        files = {"index.html": b"<h1>x</h1>", "../evil.txt": b"pwned"}
        entries, payload, offset = [], [], 0
        for path in sorted(files):
            compressed = zlib.compress(files[path])
            entries.append(core._file_entry(path, files[path], offset,
                                            len(compressed)))
            payload.append(compressed)
            offset += len(compressed)
        _, seed = core._coerce_key(self.key)
        manifest = core._build_manifest(
            kind="full", name="mini-site", version=1, base_version=None,
            created_at=1_700_000_000, expires_at=None, entry="index.html",
            public=base64.b64decode(self.key["public"]), entries=entries,
        )
        forged = core._assemble(manifest, b"".join(payload), seed)
        with self.assertRaises(CapsuleError):
            core.verify(forged)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(CapsuleError):
                core.extract_to_dir(forged, Path(tmp) / "out")
            self.assertFalse((Path(tmp) / "evil.txt").exists())


class TestDelta(CapsuleTestCase):
    def setUp(self):
        # A bulky unchanged asset makes the size claim meaningful.
        self.v1 = dict(SITE_V1)
        self.v1["big.txt"] = (b"unchanged payload line\n" * 4000)
        self.v2 = dict(self.v1)
        self.v2["app.js"] = b"console.log('mini v2');"
        self.v2["data.json"] = b'{"version": 2}'
        self.v2["new.txt"] = b"added in v2"
        del self.v2["old.txt"]
        self.base = self.pack(self.v1, version=1)
        self.base_manifest = core.inspect_manifest(self.base)

    def make_delta(self, **kwargs):
        kwargs.setdefault("version", 2)
        kwargs.setdefault("created_at", 1_700_000_100)
        return core.make_delta(self.base_manifest, self.v2, self.key,
                               **kwargs)

    def test_delta_smaller_than_full_and_applies(self):
        delta = self.make_delta()
        full_v2 = self.pack(self.v2, version=2)
        self.assertLess(len(delta), len(full_v2))
        self.assertLess(len(delta), len(self.base))

        manifest = core.verify(delta)
        self.assertEqual(manifest["kind"], "delta")
        self.assertEqual(manifest["base_version"], 1)
        self.assertEqual(manifest["version"], 2)
        carried = {f["path"]: f for f in manifest["files"]}
        self.assertEqual(
            set(carried), {"app.js", "data.json", "new.txt", "old.txt"}
        )
        self.assertTrue(carried["old.txt"]["deleted"])
        self.assertEqual(carried["old.txt"]["stored"], 0)

        files, new_manifest = core.apply_delta(self.base, delta)
        self.assertEqual(files, self.v2)
        self.assertNotIn("old.txt", files)  # tombstone honoured
        self.assertEqual(new_manifest["kind"], "full")
        self.assertEqual(new_manifest["version"], 2)
        self.assertIsNone(new_manifest["base_version"])
        self.assertEqual(new_manifest["manifest_hash"],
                         core.manifest_hash(new_manifest))
        # The merged manifest can anchor the next delta.
        v3 = dict(self.v2, **{"app.js": b"console.log('mini v3');"})
        delta3 = core.make_delta(new_manifest, v3, self.key, version=3,
                                 created_at=1_700_000_200)
        files3, manifest3 = core.apply_delta(
            core.pack_files(self.v2, name="mini-site", version=2,
                            key=self.key, created_at=1_700_000_100),
            delta3,
        )
        self.assertEqual(files3, v3)
        self.assertEqual(manifest3["version"], 3)

    def test_delta_from_directory_and_capsule_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "site"
            site.mkdir()
            for path, content in self.v2.items():
                (site / path).write_bytes(content)
            from_dir = core.make_delta(self.base_manifest, site, self.key,
                                       version=2,
                                       created_at=1_700_000_100)
            files, _ = core.apply_delta(self.base, from_dir)
            self.assertEqual(files, self.v2)
        new_capsule = self.pack(self.v2, version=2)
        from_capsule = core.make_delta(self.base, new_capsule, self.key,
                                       created_at=1_700_000_100)
        files, _ = core.apply_delta(self.base, from_capsule)
        self.assertEqual(files, self.v2)

    def test_apply_to_dir_removes_tombstones(self):
        delta = self.make_delta()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "site"
            out.mkdir()
            (out / "old.txt").write_bytes(b"stale")
            (out / "keep.me").write_bytes(b"unrelated")
            manifest = core.apply_to_dir(self.base, delta, out)
            self.assertEqual(manifest["version"], 2)
            self.assertFalse((out / "old.txt").exists())
            self.assertEqual((out / "app.js").read_bytes(), self.v2["app.js"])
            self.assertEqual((out / "keep.me").read_bytes(), b"unrelated")

    def test_base_mismatch_rejected(self):
        delta = self.make_delta()
        wrong_base = self.pack(self.v1, version=9)
        with self.assertRaises(CapsuleError):
            core.apply_delta(wrong_base, delta)
        # A full capsule is not a delta, and vice versa.
        with self.assertRaises(CapsuleError):
            core.apply_delta(self.base, self.pack(self.v2, version=2))
        with self.assertRaises(CapsuleError):
            core.apply_delta(delta, delta)

    def test_delta_requires_publisher_key_and_newer_version(self):
        other = core.keygen()
        with self.assertRaises(CapsuleError):
            core.make_delta(self.base_manifest, self.v2, other, version=2)
        with self.assertRaises(CapsuleError):
            core.make_delta(self.base_manifest, self.v2, self.key, version=1)


class TestNegotiate(unittest.TestCase):
    NOW = 1_700_000_000

    def server(self, **overrides):
        manifest = {
            "name": "mini-site", "version": 3, "format": 1, "kind": "full",
            "base_version": None, "expires_at": self.NOW + 86400,
        }
        manifest.update(overrides)
        return manifest

    def client(self, **overrides):
        state = {"name": "mini-site", "version": 3, "runtime": 1,
                 "caps": ["delta"]}
        state.update(overrides)
        return state

    def test_negotiation_matrix(self):
        cases = [
            # (client overrides, server overrides, expected action)
            ({"version": 3}, {}, "up-to-date"),
            ({"version": 2}, {}, "delta"),
            ({"version": 2}, {"delta_from": [2]}, "delta"),
            ({"version": 1}, {"delta_from": [2]}, "full"),
            ({"version": 2}, {"delta_from": []}, "full"),
            ({"version": None}, {}, "full"),
            ({"version": 2, "caps": []}, {}, "full"),
            ({"version": 2, "caps": ["offline"]}, {}, "full"),
            ({"version": 5}, {}, "full"),  # rollback
            ({"version": 2, "runtime": 0}, {}, "incompatible"),
            ({"version": 3, "runtime": 0}, {}, "incompatible"),
            ({"name": "other-site", "version": 2}, {}, "incompatible"),
            ({"version": 2}, {"expires_at": self.NOW - 1}, "full"),
            ({"version": 3}, {"expires_at": self.NOW - 1}, "full"),
            ({"version": None}, {"expires_at": self.NOW - 1}, "full"),
            ({"version": 2},
             {"kind": "delta", "base_version": 2}, "delta"),
            ({"version": 1},
             {"kind": "delta", "base_version": 2}, "full"),
        ]
        for client_over, server_over, expected in cases:
            with self.subTest(client=client_over, server=server_over):
                result = core.negotiate(
                    self.client(**client_over), self.server(**server_over),
                    now=self.NOW,
                )
                self.assertEqual(result["action"], expected)
                self.assertEqual(result["from"], client_over.get("version", 3))
                self.assertEqual(result["to"], 3)
                self.assertIsInstance(result["reason"], str)
                self.assertTrue(result["reason"])

    def test_expired_reason_mentions_expiry(self):
        result = core.negotiate(
            self.client(version=2),
            self.server(expires_at=self.NOW - 1),
            now=self.NOW,
        )
        self.assertEqual(result["action"], "full")
        self.assertIn("expir", result["reason"])


class TestKeys(CapsuleTestCase):
    def test_save_load_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "publisher.key"
            core.save_key(self.key, path)
            self.assertEqual(core.load_key(path), self.key)
            record = json.loads(path.read_text())
            self.assertEqual(set(record), {"public", "secret_seed"})
            self.assertEqual(len(base64.b64decode(record["public"])), 32)
            self.assertEqual(len(base64.b64decode(record["secret_seed"])), 32)

    def test_mismatched_key_pair_rejected(self):
        other = core.keygen()
        bad = {"public": other["public"],
               "secret_seed": self.key["secret_seed"]}
        with self.assertRaises(CapsuleError):
            self.pack(key=bad)


class TestCli(CapsuleTestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli_main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            site = tmp / "site"
            site.mkdir()
            for path, content in SITE_V1.items():
                (site / path).write_bytes(content)
            key_path = tmp / "publisher.key"
            code, out, _ = self.run_cli(["keygen", "--out", str(key_path)])
            self.assertEqual(code, 0)
            # Refuses to clobber an existing key without --force.
            code, _, _ = self.run_cli(["keygen", "--out", str(key_path)])
            self.assertEqual(code, 1)

            capsule = tmp / "mini.capsule"
            code, out, _ = self.run_cli([
                "pack", str(site), "--key", str(key_path),
                "--out", str(capsule), "--name", "mini-site",
                "--version", "1",
            ])
            self.assertEqual(code, 0, out)
            code, out, _ = self.run_cli(["verify", str(capsule)])
            self.assertEqual(code, 0)
            self.assertIn("OK mini-site v1", out)
            code, out, _ = self.run_cli(["inspect", str(capsule)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["name"], "mini-site")

            # Tampered capsule: verification refusal is exit 2.
            bad = tmp / "bad.capsule"
            bad.write_bytes(flip(capsule.read_bytes(),
                                 len(capsule.read_bytes()) - 1))
            code, _, err = self.run_cli(["verify", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("error", err)

            # Delta + apply through the CLI.
            (site / "app.js").write_bytes(b"console.log('mini v2');")
            (site / "old.txt").unlink()
            delta = tmp / "mini.delta"
            code, out, _ = self.run_cli([
                "delta", "--base", str(capsule), "--dir", str(site),
                "--key", str(key_path), "--out", str(delta),
                "--version", "2",
            ])
            self.assertEqual(code, 0, out)
            out_dir = tmp / "applied"
            code, out, _ = self.run_cli([
                "apply", "--base", str(capsule), "--delta", str(delta),
                "--out-dir", str(out_dir),
            ])
            self.assertEqual(code, 0, out)
            self.assertEqual((out_dir / "app.js").read_bytes(),
                             b"console.log('mini v2');")
            self.assertFalse((out_dir / "old.txt").exists())

            # Base mismatch is a refusal (2), usage errors are 1.
            code, _, _ = self.run_cli([
                "apply", "--base", str(delta), "--delta", str(delta),
                "--out-dir", str(tmp / "nope"),
            ])
            self.assertEqual(code, 2)
            code, _, _ = self.run_cli(["verify", str(tmp / "missing.capsule")])
            self.assertEqual(code, 1)
            code, _, _ = self.run_cli([])
            self.assertEqual(code, 1)
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stderr(io.StringIO()):
                    cli_main(["pack"])  # missing required args
            self.assertEqual(ctx.exception.code, 1)

    def test_cli_expired_verify_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            capsule = Path(tmp) / "expired.capsule"
            capsule.write_bytes(
                self.pack(expires_at=int(time.time()) - 60)
            )
            code, _, err = self.run_cli(["verify", str(capsule)])
            self.assertEqual(code, 2)
            self.assertIn("expired", err)
            code, out, _ = self.run_cli(
                ["verify", str(capsule), "--allow-expired"]
            )
            self.assertEqual(code, 0)

    def test_cli_negotiate_demo(self):
        code, out, _ = self.run_cli(["negotiate-demo"])
        self.assertEqual(code, 0)
        actions = [json.loads(line)["action"]
                   for line in out.strip().splitlines()]
        self.assertEqual(
            actions,
            ["up-to-date", "delta", "full", "full", "incompatible", "full"],
        )

    def test_bin_capsule_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            capsule = Path(tmp) / "mini.capsule"
            capsule.write_bytes(self.pack())
            proc = subprocess.run(
                [str(REPO_ROOT / "bin" / "capsule"), "verify", str(capsule)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("OK mini-site v1", proc.stdout)
            proc = subprocess.run(
                [sys.executable, "-m", "capsule", "verify", str(capsule)],
                capture_output=True, text=True, timeout=60,
                cwd=REPO_ROOT,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
