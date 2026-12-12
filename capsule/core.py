"""Capsule Web core: pack, verify, inspect, extract, delta, negotiate.

Implements capsule format v1 exactly as specified in CONTRACT.md:

    magic       4 bytes  b"CAP1"
    header_len  u32 BE   length of the manifest JSON
    manifest    UTF-8 JSON, sorted keys, compact separators
    payload     per-file zlib streams concatenated in manifest order,
                offsets relative to the payload start; tombstones
                (delta deletions) have stored == 0
    signature   64-byte Ed25519 signature over everything before it

``manifest_hash`` is the hex SHA-256 of the canonical manifest JSON
(sorted keys, compact, UTF-8) with the ``manifest_hash`` field itself
removed.

Verification is all-or-nothing: magic, lengths, canonical manifest
encoding, manifest_hash, signature, every file's SHA-256 after
decompression, expiry, path safety, and (for full capsules) that the
entry file exists.  Any failure raises :class:`CapsuleError`; a capsule
is never partially trusted.

Crypto is the pure-Python reference implementation in
:mod:`capsule.ed25519` (reference-speed, not constant-time).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import mimetypes
import os
import struct
import time
import zlib
from pathlib import Path

from . import ed25519

__all__ = [
    "MAGIC",
    "FORMAT_VERSION",
    "CapsuleError",
    "keygen",
    "generate_keypair",
    "save_key",
    "load_key",
    "pack_files",
    "pack_dir",
    "verify",
    "inspect_manifest",
    "extract_files",
    "extract_to_dir",
    "make_delta",
    "apply_delta",
    "apply_to_dir",
    "negotiate",
    "manifest_hash",
    "canonical_manifest_bytes",
]

MAGIC = b"CAP1"
FORMAT_VERSION = 1
_SIGNATURE_LEN = 64
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

_MIME_OVERRIDES = {
    ".html": "text/html",
    ".htm": "text/html",
    ".css": "text/css",
    ".js": "text/javascript",
    ".mjs": "text/javascript",
    ".json": "application/json",
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".wasm": "application/wasm",
}


class CapsuleError(Exception):
    """A capsule failed verification, or a capsule operation was refused."""


# --------------------------------------------------------------------------
# Keys: JSON files of the form {"public": b64, "secret_seed": b64}
# --------------------------------------------------------------------------


def generate_keypair(seed: bytes | None = None) -> dict:
    """Return a fresh key dict ``{"public": b64, "secret_seed": b64}``.

    ``seed`` (32 bytes) is accepted only for deterministic tests; real
    keys must be generated randomly and never committed to a repo.
    """
    public, secret_seed = ed25519.generate_keypair(seed)
    return {
        "public": base64.b64encode(public).decode("ascii"),
        "secret_seed": base64.b64encode(secret_seed).decode("ascii"),
    }


keygen = generate_keypair


def save_key(key: dict, path) -> Path:
    """Write ``key`` as JSON to ``path`` (mode 0600 where supported)."""
    public, seed = _coerce_key(key)
    record = {
        "public": base64.b64encode(public).decode("ascii"),
        "secret_seed": base64.b64encode(seed).decode("ascii"),
    }
    path = Path(path)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    # Write via os.open so the secret never sits in a world-readable file.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(record, indent=2, sort_keys=True) + "\n").encode())
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def load_key(path) -> dict:
    """Load and validate a key JSON file, returning the key dict."""
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CapsuleError(f"cannot load key file {path}: {exc}") from exc
    public, seed = _coerce_key(record)
    return {
        "public": base64.b64encode(public).decode("ascii"),
        "secret_seed": base64.b64encode(seed).decode("ascii"),
    }


def _b64decode(value, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if not isinstance(value, str):
        raise CapsuleError(f"{what} must be a base64 string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise CapsuleError(f"{what} is not valid base64") from exc


def _coerce_key(key):
    """Normalise a key argument to ``(public_bytes, seed_bytes)``.

    Accepts the key dict, a ``(public, seed)`` pair of bytes, a bare
    32-byte seed, or a path to a key JSON file.  The public key is
    always checked against the seed so a mismatched pair cannot sign
    capsules nobody can verify.
    """
    public = seed = None
    if isinstance(key, dict):
        if "secret_seed" not in key:
            raise CapsuleError("key dict has no 'secret_seed'")
        seed = _b64decode(key["secret_seed"], "secret_seed")
        if key.get("public") is not None:
            public = _b64decode(key["public"], "public")
    elif isinstance(key, (tuple, list)) and len(key) == 2:
        public, seed = bytes(key[0]), bytes(key[1])
    elif isinstance(key, (bytes, bytearray)):
        seed = bytes(key)
    elif isinstance(key, (str, os.PathLike)):
        return _coerce_key(load_key(key))
    else:
        raise CapsuleError(f"unsupported key argument: {type(key).__name__}")
    if len(seed) != 32:
        raise CapsuleError("secret_seed must decode to exactly 32 bytes")
    derived = ed25519.public_from_seed(seed)
    if public is not None and public != derived:
        raise CapsuleError("public key does not match secret_seed")
    return derived, seed


# --------------------------------------------------------------------------
# Manifest helpers
# --------------------------------------------------------------------------


def canonical_manifest_bytes(manifest: dict) -> bytes:
    """Canonical JSON encoding: sorted keys, compact, UTF-8."""
    return json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def manifest_hash(manifest: dict) -> str:
    """Hex SHA-256 of the canonical manifest without ``manifest_hash``."""
    stripped = {k: v for k, v in manifest.items() if k != "manifest_hash"}
    return hashlib.sha256(canonical_manifest_bytes(stripped)).hexdigest()


def _mime_for(path: str) -> str:
    suffix = Path(path).suffix.lower()
    if suffix in _MIME_OVERRIDES:
        return _MIME_OVERRIDES[suffix]
    guessed, _ = mimetypes.guess_type(path)
    return guessed or "application/octet-stream"


def _check_path(path) -> str:
    """Validate a capsule-internal path; return it unchanged if safe."""
    if not isinstance(path, str) or not path:
        raise CapsuleError(f"invalid file path: {path!r}")
    if "\x00" in path or "\\" in path:
        raise CapsuleError(f"unsafe file path: {path!r}")
    if path.startswith("/") or (len(path) >= 2 and path[1] == ":"):
        raise CapsuleError(f"absolute file path not allowed: {path!r}")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CapsuleError(f"unsafe file path: {path!r}")
    return path


def _check_int(value, what: str, *, minimum=None, allow_none=False):
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise CapsuleError(f"{what} must be an integer, got {value!r}")
    if minimum is not None and value < minimum:
        raise CapsuleError(f"{what} must be >= {minimum}, got {value}")
    return value


def _assemble(manifest_without_hash: dict, payload: bytes, seed: bytes) -> bytes:
    """Attach manifest_hash, serialise, and sign.  Internal builder."""
    manifest = dict(manifest_without_hash)
    manifest["manifest_hash"] = manifest_hash(manifest)
    header = canonical_manifest_bytes(manifest)
    body = MAGIC + struct.pack(">I", len(header)) + header + payload
    return body + ed25519.sign(seed, body)


def _file_entry(path: str, data: bytes, offset: int, stored: int) -> dict:
    return {
        "path": path,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "stored": stored,
        "offset": offset,
        "mime": _mime_for(path),
        "deleted": False,
    }


def _tombstone_entry(path: str, offset: int) -> dict:
    return {
        "path": path,
        "sha256": _EMPTY_SHA256,
        "size": 0,
        "stored": 0,
        "offset": offset,
        "mime": _mime_for(path),
        "deleted": True,
    }


def _normalise_files(files) -> dict:
    """Accept a dict or iterable of (path, bytes|str) -> {path: bytes}."""
    if isinstance(files, dict):
        items = list(files.items())
    else:
        items = list(files)
    result = {}
    for path, data in items:
        _check_path(path)
        if path in result:
            raise CapsuleError(f"duplicate file path: {path!r}")
        if isinstance(data, str):
            data = data.encode("utf-8")
        elif isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        elif not isinstance(data, bytes):
            raise CapsuleError(f"file {path!r} content must be bytes or str")
        result[path] = data
    return result


def _build_manifest(*, kind, name, version, base_version, created_at,
                    expires_at, entry, public, entries):
    return {
        "format": FORMAT_VERSION,
        "kind": kind,
        "name": name,
        "version": version,
        "base_version": base_version,
        "created_at": created_at,
        "expires_at": expires_at,
        "entry": entry,
        "publisher": base64.b64encode(public).decode("ascii"),
        "files": entries,
    }


def _validate_pack_args(name, version, entry, created_at, expires_at):
    if not isinstance(name, str) or not name:
        raise CapsuleError("capsule name must be a non-empty string")
    _check_int(version, "version", minimum=0)
    _check_path(entry)
    _check_int(created_at, "created_at", minimum=0)
    _check_int(expires_at, "expires_at", minimum=0, allow_none=True)


# --------------------------------------------------------------------------
# Packing
# --------------------------------------------------------------------------


def pack_files(files, *, name, version, key, entry="index.html",
               expires_at=None, created_at=None) -> bytes:
    """Pack a ``{path: bytes}`` mapping into a signed full capsule."""
    public, seed = _coerce_key(key)
    if created_at is None:
        created_at = int(time.time())
    _validate_pack_args(name, version, entry, created_at, expires_at)
    file_map = _normalise_files(files)
    if entry not in file_map:
        raise CapsuleError(f"entry file {entry!r} not present in capsule files")
    entries, payload_parts, offset = [], [], 0
    for path in sorted(file_map):
        data = file_map[path]
        compressed = zlib.compress(data, level=9)
        entries.append(_file_entry(path, data, offset, len(compressed)))
        payload_parts.append(compressed)
        offset += len(compressed)
    manifest = _build_manifest(
        kind="full", name=name, version=version, base_version=None,
        created_at=created_at, expires_at=expires_at, entry=entry,
        public=public, entries=entries,
    )
    return _assemble(manifest, b"".join(payload_parts), seed)


def _read_dir(root: Path) -> dict:
    if not root.is_dir():
        raise CapsuleError(f"not a directory: {root}")
    file_map = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            rel = full.relative_to(root).as_posix()
            _check_path(rel)
            if full.is_symlink():
                # Only follow links that stay inside the packed tree.
                target = full.resolve()
                if root.resolve() not in target.parents and target != root.resolve():
                    raise CapsuleError(f"symlink escapes packed directory: {rel!r}")
            file_map[rel] = full.read_bytes()
    return file_map


def pack_dir(directory, *, key, name=None, version=1, entry="index.html",
             expires_at=None, created_at=None) -> bytes:
    """Pack every file under ``directory`` into a signed full capsule.

    Paths in the capsule are relative, POSIX-separated, and sorted, so
    packing the same tree with the same key/timestamps is deterministic.
    """
    root = Path(directory)
    file_map = _read_dir(root)
    if name is None:
        name = root.resolve().name or "capsule"
    return pack_files(
        file_map, name=name, version=version, key=key, entry=entry,
        expires_at=expires_at, created_at=created_at,
    )


# --------------------------------------------------------------------------
# Parsing / verification
# --------------------------------------------------------------------------


def _parse(data, *, allow_expired=False, now=None):
    """Verify a capsule end to end; return (manifest, files_dict).

    ``files_dict`` holds the decompressed non-tombstone files.  Raises
    CapsuleError on any inconsistency; nothing is returned partially.
    """
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise CapsuleError("capsule data must be bytes")
    if len(data) < 4 + 4 + 2 + _SIGNATURE_LEN:
        raise CapsuleError("capsule too short")
    if data[:4] != MAGIC:
        raise CapsuleError("bad magic: not a CAP1 capsule")
    (header_len,) = struct.unpack(">I", data[4:8])
    header_end = 8 + header_len
    if header_end + _SIGNATURE_LEN > len(data):
        raise CapsuleError("header_len exceeds capsule length")
    header = data[8:header_end]
    payload = data[header_end:-_SIGNATURE_LEN]
    signature = data[-_SIGNATURE_LEN:]
    signed = data[:-_SIGNATURE_LEN]

    try:
        manifest = json.loads(header.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CapsuleError(f"manifest is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise CapsuleError("manifest must be a JSON object")
    if canonical_manifest_bytes(manifest) != header:
        raise CapsuleError("manifest JSON is not in canonical (sorted, compact) form")

    for field in ("format", "kind", "name", "version", "base_version",
                  "created_at", "expires_at", "entry", "publisher",
                  "files", "manifest_hash"):
        if field not in manifest:
            raise CapsuleError(f"manifest missing field {field!r}")
    if manifest["format"] != FORMAT_VERSION or isinstance(manifest["format"], bool):
        raise CapsuleError(f"unsupported capsule format: {manifest['format']!r}")
    kind = manifest["kind"]
    if kind not in ("full", "delta"):
        raise CapsuleError(f"unknown capsule kind: {kind!r}")
    if not isinstance(manifest["name"], str) or not manifest["name"]:
        raise CapsuleError("manifest name must be a non-empty string")
    _check_int(manifest["version"], "version", minimum=0)
    _check_int(manifest["created_at"], "created_at", minimum=0)
    _check_int(manifest["expires_at"], "expires_at", minimum=0, allow_none=True)
    if kind == "full":
        if manifest["base_version"] is not None:
            raise CapsuleError("full capsule must have base_version null")
    else:
        _check_int(manifest["base_version"], "base_version", minimum=0)
        if manifest["base_version"] >= manifest["version"]:
            raise CapsuleError("delta base_version must be older than version")
    _check_path(manifest["entry"])

    if not isinstance(manifest["manifest_hash"], str) or \
            manifest["manifest_hash"] != manifest_hash(manifest):
        raise CapsuleError("manifest_hash mismatch")

    publisher = _b64decode(manifest["publisher"], "publisher")
    if len(publisher) != 32:
        raise CapsuleError("publisher must decode to a 32-byte Ed25519 public key")
    if not ed25519.verify(publisher, signed, signature):
        raise CapsuleError("signature verification failed")

    expires_at = manifest["expires_at"]
    if expires_at is not None and not allow_expired:
        current = int(time.time()) if now is None else now
        if current >= expires_at:
            raise CapsuleError(
                f"capsule expired at {expires_at} (now {current})"
            )

    if not isinstance(manifest["files"], list):
        raise CapsuleError("manifest files must be a list")
    files = {}
    seen = set()
    expected_offset = 0
    for entry in manifest["files"]:
        if not isinstance(entry, dict):
            raise CapsuleError("manifest file entry must be an object")
        for field in ("path", "sha256", "size", "stored", "offset",
                      "mime", "deleted"):
            if field not in entry:
                raise CapsuleError(f"file entry missing field {field!r}")
        path = _check_path(entry["path"])
        if path in seen:
            raise CapsuleError(f"duplicate file path in manifest: {path!r}")
        seen.add(path)
        if not isinstance(entry["sha256"], str) or len(entry["sha256"]) != 64:
            raise CapsuleError(f"file {path!r} has an invalid sha256")
        try:
            int(entry["sha256"], 16)
        except ValueError:
            raise CapsuleError(f"file {path!r} has an invalid sha256") from None
        _check_int(entry["size"], f"file {path!r} size", minimum=0)
        _check_int(entry["stored"], f"file {path!r} stored", minimum=0)
        _check_int(entry["offset"], f"file {path!r} offset", minimum=0)
        if not isinstance(entry["mime"], str) or not entry["mime"]:
            raise CapsuleError(f"file {path!r} has an invalid mime type")
        if not isinstance(entry["deleted"], bool):
            raise CapsuleError(f"file {path!r} deleted flag must be a boolean")
        if entry["offset"] != expected_offset:
            raise CapsuleError(
                f"file {path!r} offset {entry['offset']} does not match "
                f"payload layout ({expected_offset})"
            )
        expected_offset += entry["stored"]
        if entry["deleted"]:
            if kind != "delta":
                raise CapsuleError(f"tombstone {path!r} in a full capsule")
            if entry["stored"] != 0 or entry["size"] != 0:
                raise CapsuleError(f"tombstone {path!r} must have stored=0, size=0")
            if entry["sha256"] != _EMPTY_SHA256:
                raise CapsuleError(f"tombstone {path!r} must hash the empty file")
            continue
        start, end = entry["offset"], entry["offset"] + entry["stored"]
        if end > len(payload):
            raise CapsuleError(f"file {path!r} extends past payload end")
        chunk = payload[start:end]
        try:
            decompressor = zlib.decompressobj()
            data_out = decompressor.decompress(chunk)
            data_out += decompressor.flush()
        except zlib.error as exc:
            raise CapsuleError(f"file {path!r} fails to decompress: {exc}") from exc
        if not decompressor.eof or decompressor.unused_data:
            raise CapsuleError(f"file {path!r} has a malformed zlib stream")
        if len(data_out) != entry["size"]:
            raise CapsuleError(f"file {path!r} size mismatch after decompression")
        if hashlib.sha256(data_out).hexdigest() != entry["sha256"]:
            raise CapsuleError(f"file {path!r} sha256 mismatch")
        files[path] = data_out
    if expected_offset != len(payload):
        raise CapsuleError("payload length does not match manifest file layout")
    if kind == "full" and manifest["entry"] not in files:
        raise CapsuleError(f"entry file {manifest['entry']!r} missing from capsule")
    return manifest, files


def verify(data, *, allow_expired=False, now=None, expected_publisher=None) -> dict:
    """Verify a capsule fully and return its manifest.

    ``expected_publisher`` (base64 string or raw 32 bytes) pins the
    signing key; a capsule signed by anyone else is refused.  Without
    it, verification proves integrity and self-consistency, not that
    the publisher is who you hoped -- key bootstrap is out of scope.
    """
    manifest, _ = _parse(data, allow_expired=allow_expired, now=now)
    if expected_publisher is not None:
        expected = _b64decode(expected_publisher, "expected_publisher")
        actual = _b64decode(manifest["publisher"], "publisher")
        if expected != actual:
            raise CapsuleError("publisher does not match expected_publisher")
    return manifest


def inspect_manifest(data, *, allow_expired=False, now=None) -> dict:
    """Verify a capsule and return its manifest (same checks as verify).

    Pass ``allow_expired=True`` to inspect an expired capsule's
    manifest; signature, hashes, and file contents are still checked.
    """
    manifest, _ = _parse(data, allow_expired=allow_expired, now=now)
    return manifest


def extract_files(data, *, allow_expired=False, now=None) -> dict:
    """Verify a capsule and return ``{path: bytes}`` for its live files.

    For a delta capsule this is only the changed/added files;
    tombstones are omitted.  Use :func:`apply_delta` to merge a delta
    onto its base.
    """
    _, files = _parse(data, allow_expired=allow_expired, now=now)
    return files


def _write_files_to_dir(files: dict, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    for path in sorted(files):
        _check_path(path)
        target = dest.joinpath(*path.split("/"))
        # Refuse to write through a pre-existing symlink component.
        cursor = dest
        for part in path.split("/")[:-1]:
            cursor = cursor / part
            if cursor.is_symlink():
                raise CapsuleError(f"refusing to write through symlink: {path!r}")
            cursor.mkdir(exist_ok=True)
        if target.is_symlink():
            raise CapsuleError(f"refusing to overwrite symlink: {path!r}")
        if root not in target.resolve().parents and target.resolve() != root:
            raise CapsuleError(f"path escapes destination directory: {path!r}")
        target.write_bytes(files[path])


def extract_to_dir(data, dest, *, allow_expired=False, now=None) -> dict:
    """Verify a capsule and write its live files under ``dest``.

    Returns the manifest.  Unrelated files already in ``dest`` are left
    alone; paths are validated before anything is written.
    """
    manifest, files = _parse(data, allow_expired=allow_expired, now=now)
    _write_files_to_dir(files, Path(dest))
    return manifest


# --------------------------------------------------------------------------
# Delta sync
# --------------------------------------------------------------------------


def _coerce_old_manifest(old) -> dict:
    if isinstance(old, (bytes, bytearray, memoryview)):
        # Base identity only: an expired base can still be delta'd from.
        manifest, _ = _parse(bytes(old), allow_expired=True)
        if manifest["kind"] != "full":
            raise CapsuleError("old capsule for a delta must be a full capsule")
        return manifest
    if isinstance(old, dict):
        manifest = old
        for field in ("name", "version", "entry", "publisher", "files"):
            if field not in manifest:
                raise CapsuleError(f"old manifest missing field {field!r}")
        _check_int(manifest["version"], "old version", minimum=0)
        if not isinstance(manifest["files"], list):
            raise CapsuleError("old manifest files must be a list")
        for entry in manifest["files"]:
            if not isinstance(entry, dict) or "path" not in entry \
                    or "sha256" not in entry:
                raise CapsuleError("old manifest file entries need path and sha256")
            _check_path(entry["path"])
        return manifest
    raise CapsuleError("old_manifest must be a manifest dict or capsule bytes")


def _coerce_new_source(source):
    """Return (files_dict, source_manifest_or_None) for a delta target."""
    if isinstance(source, dict):
        return _normalise_files(source), None
    if isinstance(source, (bytes, bytearray, memoryview)):
        manifest, files = _parse(bytes(source), allow_expired=True)
        if manifest["kind"] != "full":
            raise CapsuleError("new capsule for a delta must be a full capsule")
        return files, manifest
    if isinstance(source, (str, os.PathLike)):
        path = Path(source)
        if path.is_dir():
            return _read_dir(path), None
        if path.is_file():
            return _coerce_new_source(path.read_bytes())
        raise CapsuleError(f"new source does not exist: {path}")
    raise CapsuleError(f"unsupported new source: {type(source).__name__}")


def make_delta(old_manifest, new_source, key, *, version=None, name=None,
               entry=None, expires_at=None, created_at=None) -> bytes:
    """Build a signed delta capsule from an old manifest to a new site.

    ``old_manifest`` is a manifest dict (e.g. from
    :func:`inspect_manifest` or a previous :func:`apply_delta`) or the
    base capsule bytes.  ``new_source`` is a directory path, a full
    capsule (bytes or file path), or a ``{path: bytes}`` dict.

    The delta carries only added/changed files plus a tombstone for
    each removed file, with ``base_version`` set to the old version.
    ``version`` defaults to the new capsule's version, else old + 1,
    and must be newer than the base.  The signing key must be the
    base publisher's key.
    """
    public, seed = _coerce_key(key)
    old = _coerce_old_manifest(old_manifest)
    if _b64decode(old["publisher"], "publisher") != public:
        raise CapsuleError("signing key is not the base capsule's publisher")
    new_files, new_manifest = _coerce_new_source(new_source)

    if version is None:
        version = new_manifest["version"] if new_manifest else old["version"] + 1
    _check_int(version, "version", minimum=0)
    if version <= old["version"]:
        raise CapsuleError(
            f"delta version {version} must be newer than base {old['version']}"
        )
    if name is None:
        name = new_manifest["name"] if new_manifest else old["name"]
    if name != old["name"]:
        raise CapsuleError(
            f"delta name {name!r} does not match base name {old['name']!r}"
        )
    if entry is None:
        entry = new_manifest["entry"] if new_manifest else old["entry"]
    _check_path(entry)
    if entry not in new_files:
        raise CapsuleError(f"entry file {entry!r} missing from new site")
    if created_at is None:
        created_at = int(time.time())
    _validate_pack_args(name, version, entry, created_at, expires_at)

    old_hashes = {
        e["path"]: e["sha256"] for e in old["files"] if not e.get("deleted")
    }
    entries, payload_parts, offset = [], [], 0
    for path in sorted(set(new_files) | set(old_hashes)):
        if path not in new_files:
            entries.append(_tombstone_entry(path, offset))
            continue
        data = new_files[path]
        if old_hashes.get(path) == hashlib.sha256(data).hexdigest():
            continue  # unchanged: not carried in the delta
        compressed = zlib.compress(data, level=9)
        entries.append(_file_entry(path, data, offset, len(compressed)))
        payload_parts.append(compressed)
        offset += len(compressed)
    manifest = _build_manifest(
        kind="delta", name=name, version=version,
        base_version=old["version"], created_at=created_at,
        expires_at=expires_at, entry=entry, public=public, entries=entries,
    )
    return _assemble(manifest, b"".join(payload_parts), seed)


def apply_delta(base_capsule_bytes, delta_bytes, *, allow_expired=False,
                now=None):
    """Apply a delta to its base; return ``(files_dict, new_manifest)``.

    Both capsules are fully verified, the delta's ``base_version``
    must match the base version, and name/publisher/entry must agree.
    The result is *not* re-signed (that needs the publisher's key):
    ``new_manifest`` describes the merged full site, with a correct
    ``manifest_hash``, so it can serve as the base manifest for the
    next delta or be re-packed with :func:`pack_files` by the key
    holder.
    """
    base_manifest, base_files = _parse(
        base_capsule_bytes, allow_expired=allow_expired, now=now
    )
    delta_manifest, delta_files = _parse(
        delta_bytes, allow_expired=allow_expired, now=now
    )
    if base_manifest["kind"] != "full":
        raise CapsuleError("base capsule must be a full capsule")
    if delta_manifest["kind"] != "delta":
        raise CapsuleError("delta capsule must have kind 'delta'")
    if delta_manifest["base_version"] != base_manifest["version"]:
        raise CapsuleError(
            f"base version mismatch: delta expects base "
            f"{delta_manifest['base_version']}, capsule is "
            f"{base_manifest['version']}"
        )
    if delta_manifest["name"] != base_manifest["name"]:
        raise CapsuleError("delta name does not match base name")
    if delta_manifest["publisher"] != base_manifest["publisher"]:
        raise CapsuleError("delta publisher does not match base publisher")
    if delta_manifest["entry"] != base_manifest["entry"]:
        raise CapsuleError("delta entry does not match base entry")

    result = dict(base_files)
    for entry in delta_manifest["files"]:
        if entry["deleted"]:
            if entry["path"] not in result:
                raise CapsuleError(
                    f"tombstone for file not in base: {entry['path']!r}"
                )
            del result[entry["path"]]
    result.update(delta_files)
    if delta_manifest["entry"] not in result:
        raise CapsuleError("applying delta would remove the entry file")

    entries, offset = [], 0
    for path in sorted(result):
        data = result[path]
        stored = len(zlib.compress(data, level=9))
        entries.append(_file_entry(path, data, offset, stored))
        offset += stored
    new_manifest = _build_manifest(
        kind="full", name=base_manifest["name"],
        version=delta_manifest["version"], base_version=None,
        created_at=delta_manifest["created_at"],
        expires_at=delta_manifest["expires_at"],
        entry=delta_manifest["entry"],
        public=_b64decode(base_manifest["publisher"], "publisher"),
        entries=entries,
    )
    new_manifest["manifest_hash"] = manifest_hash(new_manifest)
    return result, new_manifest


def apply_to_dir(base_capsule_bytes, delta_bytes, dest, *,
                 allow_expired=False, now=None) -> dict:
    """Apply a delta and write the merged site under ``dest``.

    Tombstoned files are removed from ``dest`` if present; unrelated
    files are left alone.  Returns the new (unsigned) manifest.
    Everything is verified before anything is written or deleted.
    """
    files, new_manifest = apply_delta(
        base_capsule_bytes, delta_bytes, allow_expired=allow_expired, now=now
    )
    dest = Path(dest)
    _write_files_to_dir(files, dest)
    delta_manifest = inspect_manifest(
        delta_bytes, allow_expired=allow_expired, now=now
    )
    for entry in delta_manifest["files"]:
        if entry["deleted"]:
            target = dest.joinpath(*entry["path"].split("/"))
            if target.is_file() and not target.is_symlink():
                target.unlink()
    return new_manifest


# --------------------------------------------------------------------------
# Version negotiation
# --------------------------------------------------------------------------


def _delta_available(client_version, server: dict) -> bool:
    """Decide whether the server can serve a delta from client_version."""
    for field in ("delta_from", "available_deltas", "deltas"):
        if field in server and server[field] is not None:
            offered = server[field]
            if not isinstance(offered, (list, tuple, set)):
                return False
            for item in offered:
                if isinstance(item, dict):
                    if item.get("from", item.get("base_version")) == client_version:
                        return True
                elif item == client_version:
                    return True
            return False
    if server.get("kind") == "delta":
        return server.get("base_version") == client_version
    # A plain full manifest carries no delta catalogue; the server is
    # assumed able to build a delta from a base it published.  Servers
    # that cannot must say so via delta_from / available_deltas above.
    return True


def negotiate(client_state, server_manifest, *, now=None) -> dict:
    """Decide delta vs full vs up-to-date vs incompatible.

    ``client_state``: ``{"name", "version": int|None, "runtime": int,
    "caps": [..]}``.  ``server_manifest`` is a manifest dict or capsule
    bytes (verified, expiry aside, before it is trusted).

    Rules, in order: runtime older than the capsule format, or a name
    mismatch, is ``incompatible``; an expired server capsule is
    ``full`` (reason mentions expiry); no client version is ``full``;
    the same version is ``up-to-date``; an older client gets ``delta``
    when the server offers one from its version and the client
    advertises the ``"delta"`` capability (a missing ``caps`` key
    means capable; a present list without ``"delta"`` is not);
    anything else (including a client newer than the server, i.e. a
    rollback) is ``full``.
    """
    if not isinstance(client_state, dict):
        raise CapsuleError("client_state must be a dict")
    if isinstance(server_manifest, (bytes, bytearray, memoryview)):
        server, _ = _parse(bytes(server_manifest), allow_expired=True)
    elif isinstance(server_manifest, dict):
        server = server_manifest
    else:
        raise CapsuleError("server_manifest must be a manifest dict or capsule bytes")
    for field in ("name", "version"):
        if field not in server:
            raise CapsuleError(f"server manifest missing field {field!r}")
    _check_int(server["version"], "server version", minimum=0)
    server_format = server.get("format", FORMAT_VERSION)
    _check_int(server_format, "server format", minimum=0)

    client_version = client_state.get("version")
    _check_int(client_version, "client version", minimum=0, allow_none=True)
    runtime = client_state.get("runtime", FORMAT_VERSION)
    _check_int(runtime, "client runtime", minimum=0)
    to_version = server["version"]

    def result(action, reason):
        return {"action": action, "from": client_version,
                "to": to_version, "reason": reason}

    if runtime < server_format:
        return result(
            "incompatible",
            f"client runtime {runtime} cannot read capsule format "
            f"{server_format}",
        )
    client_name = client_state.get("name")
    if client_name is not None and client_name != server["name"]:
        return result(
            "incompatible",
            f"client holds {client_name!r}, server offers {server['name']!r}",
        )
    expires_at = server.get("expires_at")
    _check_int(expires_at, "server expires_at", minimum=0, allow_none=True)
    if expires_at is not None:
        current = int(time.time()) if now is None else now
        if current >= expires_at:
            return result(
                "full",
                f"server capsule expired at {expires_at}; "
                f"full capsule required",
            )
    if client_version is None:
        return result("full", "client has no capsule; full download required")
    if client_version == to_version:
        return result("up-to-date", f"client already at version {to_version}")
    if client_version > to_version:
        return result(
            "full",
            f"client version {client_version} is newer than server "
            f"{to_version}; full capsule required for rollback",
        )
    caps = client_state.get("caps")
    if caps is not None and "delta" not in caps:
        return result(
            "full", "client does not advertise the 'delta' capability"
        )
    if _delta_available(client_version, server):
        return result(
            "delta",
            f"delta available from version {client_version} to {to_version}",
        )
    return result(
        "full",
        f"no delta available from version {client_version}; "
        f"full capsule required",
    )
