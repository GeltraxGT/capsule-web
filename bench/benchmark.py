#!/usr/bin/env python3
"""Benchmark Capsule Web against the example mini-site.

Stdlib only. Two modes, always labelled in the output and in
``bench/results.json``:

* **Core mode** -- ``capsule.core`` (Slice A) is importable and its
  pack/delta functions can be driven from here. Sizes reported are
  real capsule / delta-capsule byte lengths.
* **Fallback mode** -- the core is unavailable (or its API cannot be
  driven from here). This script then does *pure size accounting*:
  raw page weight vs a per-file zlib bundle plus a manifest/signature
  overhead estimate, and a one-file-change delta simulated from file
  diff sizes. Fallback numbers are estimates, never presented as real
  capsule measurements. Re-run after Slice A merges for real numbers.

Either way it also measures an offline-load proxy: parse the manifest
JSON, zlib-decompress every file, and SHA-256 the results, repeated.
That proxies the work a runtime does before first render; it does not
measure browser rendering or network conditions.

Usage:
    python3 bench/benchmark.py [--quick] [--site DIR] [--out FILE]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import inspect
import json
import mimetypes
import statistics
import sys
import tempfile
import time
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SITE = REPO_ROOT / "examples" / "mini-site"
DEFAULT_OUT = REPO_ROOT / "bench" / "results.json"
SCHEMA_VERSION = 1
# File changed to simulate a one-file update for the delta measurement.
DELTA_TARGET = "data.json"


# ---------------------------------------------------------------------------
# Site accounting (always available, no core needed)
# ---------------------------------------------------------------------------

def site_files(site_dir: Path) -> list[Path]:
    """All files under site_dir, sorted by relative POSIX path."""
    return sorted(
        (p for p in site_dir.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(site_dir).as_posix(),
    )


def _mime(path: Path) -> str:
    guessed, _ = mimetypes.guess_type(path.name)
    return guessed or "application/octet-stream"


def _manifest_estimate(entries: list[dict], *, kind: str, version: int,
                       base_version) -> bytes:
    """Canonical-JSON manifest bytes as format v1 would encode them.

    Publisher key and manifest hash are placeholders of the correct
    length (44-char base64 for a 32-byte key, 64-char hex hash), so
    the byte count is exact for a real manifest with these entries.
    """
    manifest = {
        "format": 1,
        "kind": kind,
        "name": "mini-site",
        "version": version,
        "base_version": base_version,
        "created_at": 0,
        "expires_at": None,
        "entry": "index.html",
        "publisher": base64.b64encode(b"\x00" * 32).decode("ascii"),
        "files": entries,
        "manifest_hash": "0" * 64,
    }
    return json.dumps(manifest, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def account_site(site_dir: Path) -> dict:
    """Raw weight, per-file zlib sizes, and estimated capsule size."""
    entries = []
    offset = 0
    raw_total = 0
    stored_total = 0
    for path in site_files(site_dir):
        data = path.read_bytes()
        stored = zlib.compress(data)
        rel = path.relative_to(site_dir).as_posix()
        entries.append({
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "stored": len(stored),
            "offset": offset,
            "mime": _mime(path),
            "deleted": False,
        })
        offset += len(stored)
        raw_total += len(data)
        stored_total += len(stored)
    manifest = _manifest_estimate(entries, kind="full", version=1,
                                  base_version=None)
    # 4 magic + 4 header_len + manifest + payload + 64 signature.
    estimated_capsule = 8 + len(manifest) + stored_total + 64
    return {
        "entries": entries,
        "manifest_bytes": manifest,
        "raw_page_weight_bytes": raw_total,
        "zlib_bundle_bytes": stored_total,
        "estimated_capsule_bytes": estimated_capsule,
    }


def simulate_one_file_change(site_dir: Path) -> tuple[str, bytes, bytes]:
    """Return (relative path, original bytes, changed bytes).

    Changes exactly one small thing in ``data.json`` (a temperature),
    the way a real one-file site update would look. Falls back to the
    first file with a trailing newline appended if data.json or the
    expected value is absent.
    """
    target = site_dir / DELTA_TARGET
    if target.is_file():
        original = target.read_bytes()
        changed = original
        for old, new in ((b'"high": 24', b'"high": 25'),
                         (b'"high":24', b'"high":25'),
                         (b'"version": 1', b'"version": 2'),
                         (b'"version":1', b'"version":2')):
            changed = original.replace(old, new, 1)
            if changed != original:
                break
        if changed != original:
            return DELTA_TARGET, original, changed
    files = site_files(site_dir)
    if not files:
        raise ValueError(f"no files found under {site_dir}")
    first = files[0]
    original = first.read_bytes()
    return (first.relative_to(site_dir).as_posix(), original,
            original + b"\n<!-- benchmark one-file change -->\n")


def fallback_delta(site_dir: Path, full_bytes: int) -> dict:
    """Delta size estimate from file-diff sizes (fallback mode)."""
    rel, _original, changed = simulate_one_file_change(site_dir)
    changed_stored = zlib.compress(changed)
    entry = {
        "path": rel,
        "sha256": hashlib.sha256(changed).hexdigest(),
        "size": len(changed),
        "stored": len(changed_stored),
        "offset": 0,
        "mime": _mime(Path(rel)),
        "deleted": False,
    }
    manifest = _manifest_estimate([entry], kind="delta", version=2,
                                  base_version=1)
    delta_bytes = 8 + len(manifest) + len(changed_stored) + 64
    return {
        "changed_file": rel,
        "changed_file_raw_bytes": len(changed),
        "changed_file_stored_bytes": len(changed_stored),
        "delta_bytes": delta_bytes,
        "full_bytes": full_bytes,
        "delta_ratio_of_full": round(delta_bytes / full_bytes, 4)
        if full_bytes else None,
        "saved_bytes_vs_full": full_bytes - delta_bytes,
        "basis": "estimated: one changed file's zlib bytes + delta "
                 "manifest/signature overhead (fallback accounting)",
    }


def offline_load_proxy(site_dir: Path, accounting: dict,
                       iterations: int) -> dict:
    """Time parse-manifest + decompress-all + hash, repeated."""
    compressed = []
    for entry in accounting["entries"]:
        data = (site_dir / entry["path"]).read_bytes()
        compressed.append((entry, zlib.compress(data)))
    manifest_bytes = accounting["manifest_bytes"]

    samples_ms = []
    for _ in range(iterations + 5):  # first 5 are untimed warmup
        start = time.perf_counter()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        for entry, blob in compressed:
            data = zlib.decompress(blob)
            digest = hashlib.sha256(data).hexdigest()
            if digest != entry["sha256"] or len(data) != entry["size"]:
                raise ValueError(f"proxy verification failed for {entry['path']}")
            if entry["path"].endswith(".json"):
                json.loads(data.decode("utf-8"))
        if manifest["entry"] != "index.html":
            raise ValueError("proxy manifest entry mismatch")
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if _ >= 5:
            samples_ms.append(elapsed_ms)
    return {
        "description": "parse manifest JSON + zlib-decompress every file "
                       "+ SHA-256 each file (+ parse data.json); excludes "
                       "signature verification and browser rendering",
        "iterations": iterations,
        "mean_ms": round(statistics.fmean(samples_ms), 4),
        "median_ms": round(statistics.median(samples_ms), 4),
        "min_ms": round(min(samples_ms), 4),
    }


# ---------------------------------------------------------------------------
# Core mode (Slice A): best-effort adapter over capsule.core
# ---------------------------------------------------------------------------

def _key_variants(key) -> list:
    """Plausible representations of a generated key, best guess first."""
    variants = []
    if isinstance(key, dict):
        variants.append(key)
        for field in ("secret_seed", "secret", "private_key", "seed"):
            if field in key:
                variants.append(key[field])
    elif isinstance(key, (tuple, list)) and len(key) == 2:
        public, secret = key
        if isinstance(public, (bytes, bytearray)) and \
                isinstance(secret, (bytes, bytearray)):
            variants.append({
                "public": base64.b64encode(bytes(public)).decode("ascii"),
                "secret_seed": base64.b64encode(bytes(secret)).decode("ascii"),
            })
        variants.extend([secret, key, public])
    elif key is not None:
        variants.append(key)
    # De-duplicate while preserving order (values may be unhashable).
    unique = []
    for variant in variants:
        if not any(variant == seen for seen in unique):
            unique.append(variant)
    return unique


def _public_part(key):
    if isinstance(key, dict):
        return key.get("public")
    if isinstance(key, (tuple, list)) and len(key) == 2:
        return key[0]
    return None


def _generate_key(core, ed25519_mod):
    for module in (core, ed25519_mod):
        if module is None:
            continue
        for name in ("generate_keypair", "keygen", "generate_keys",
                     "generate"):
            func = getattr(module, name, None)
            if callable(func):
                try:
                    return func()
                except TypeError:
                    continue
    # Deterministic ephemeral benchmark-only seed, if the module can
    # derive a keypair from one. Never a real key; labelled as such.
    if ed25519_mod is not None:
        seed = b"\x01" * 32
        for name in ("keypair_from_seed", "from_seed", "keypair"):
            func = getattr(ed25519_mod, name, None)
            if callable(func):
                try:
                    return func(seed)
                except TypeError:
                    continue
    return None


def _call(func, values: dict):
    """Call func filling parameters by name from values.

    Raises TypeError if a required parameter has no supplied value,
    so callers can try the next candidate/variant.
    """
    signature = inspect.signature(func)
    kwargs = {}
    for param in signature.parameters.values():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL,
                          inspect.Parameter.VAR_KEYWORD):
            continue
        if param.name in values:
            kwargs[param.name] = values[param.name]
        elif param.default is inspect.Parameter.empty:
            raise TypeError(f"no value for parameter {param.name!r}")
    return func(**kwargs)


def _as_bytes(result) -> bytes | None:
    if isinstance(result, (bytes, bytearray)):
        return bytes(result)
    if isinstance(result, dict):
        for field in ("capsule", "bytes", "data", "content"):
            if isinstance(result.get(field), (bytes, bytearray)):
                return bytes(result[field])
    if isinstance(result, (str, Path)):
        path = Path(result)
        if path.is_file():
            return path.read_bytes()
    return None


def _try_core(site_dir: Path) -> dict:
    """Attempt real pack + delta via capsule.core.

    Returns a dict with core_available and, on success, real sizes.
    Any failure is reported, never hidden: the caller falls back to
    labelled size accounting.
    """
    try:
        from capsule import core
    except Exception as exc:  # ImportError, or core not merged yet
        return {
            "core_available": False,
            "core_message": (
                "capsule.core is unavailable "
                f"({type(exc).__name__}: "
                f"{str(exc).replace(str(REPO_ROOT) + '/', '')}). "
                "Slice A has not merged "
                "or is not importable; reporting fallback zlib size "
                "accounting, labelled as such. Re-run after Slice A "
                "merges for real capsule measurements."
            ),
        }
    try:
        from capsule import ed25519 as ed25519_mod
    except Exception:
        ed25519_mod = None

    errors = []
    try:
        key = _generate_key(core, ed25519_mod)
        if key is None:
            raise RuntimeError("no key generation function found in "
                               "capsule.core / capsule.ed25519")
        pack = next((getattr(core, name) for name in
                     ("pack", "pack_dir", "pack_site", "create_capsule",
                      "make_capsule", "build_capsule")
                     if callable(getattr(core, name, None))), None)
        if pack is None:
            raise RuntimeError("no pack function found in capsule.core")

        capsule_bytes = None
        for key_variant in _key_variants(key):
            for site_value in (str(site_dir), site_dir):
                values = {
                    "dir": site_value, "directory": site_value,
                    "path": site_value, "src": site_value,
                    "source": site_value, "input_dir": site_value,
                    "site_dir": site_value, "root": site_value,
                    "key": key_variant, "private_key": key_variant,
                    "secret": key_variant, "secret_seed": key_variant,
                    "keypair": key_variant, "keys": key_variant,
                    "signing_key": key_variant,
                    "publisher": _public_part(key),
                    "public_key": _public_part(key),
                    "name": "mini-site", "version": 1,
                    "entry": "index.html",
                    "expires_at": None, "expiry": None, "expires": None,
                }
                try:
                    capsule_bytes = _as_bytes(_call(pack, values))
                except Exception as exc:
                    errors.append(f"pack: {type(exc).__name__}: {exc}")
                    capsule_bytes = None
                if capsule_bytes:
                    break
            if capsule_bytes:
                break
        if not capsule_bytes:
            raise RuntimeError("pack did not return capsule bytes; "
                               + "; ".join(errors[-3:]))

        result = {
            "core_available": True,
            "core_message": "capsule.core importable; real capsule "
                            "measurements below.",
            "capsule_bytes": len(capsule_bytes),
        }

        # Real delta, if the core exposes it per CONTRACT.md:
        # make_delta(old_manifest, new_dir_or_capsule, key).
        make_delta = next((getattr(core, name) for name in
                           ("make_delta", "create_delta", "delta")
                           if callable(getattr(core, name, None))), None)
        manifest = None
        for name in ("inspect_manifest", "inspect", "verify", "parse_manifest",
                     "get_manifest", "read_manifest"):
            func = getattr(core, name, None)
            if not callable(func):
                continue
            try:
                inspected = func(capsule_bytes)
            except Exception as exc:
                errors.append(f"{name}: {type(exc).__name__}: {exc}")
                continue
            if isinstance(inspected, dict):
                manifest = inspected.get("manifest", inspected)
                break
        if make_delta is not None and isinstance(manifest, dict):
            rel, _orig, changed = simulate_one_file_change(site_dir)
            with tempfile.TemporaryDirectory() as tmp:
                new_site = Path(tmp) / "site"
                new_site.mkdir()
                for path in site_files(site_dir):
                    dest = new_site / path.relative_to(site_dir)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(path.read_bytes())
                (new_site / rel).write_bytes(changed)
                delta_bytes = None
                for key_variant in _key_variants(key):
                    for site_value in (str(new_site), new_site):
                        values = {
                            "old_manifest": manifest,
                            "manifest": manifest,
                            "base_manifest": manifest,
                            "new_dir_or_capsule": site_value, "new_source": site_value,
                            "new_dir": site_value, "new_path": site_value,
                            "dir": site_value, "directory": site_value,
                            "path": site_value, "src": site_value,
                            "key": key_variant,
                            "private_key": key_variant,
                            "secret": key_variant,
                            "secret_seed": key_variant,
                            "keypair": key_variant,
                            "signing_key": key_variant,
                            "name": "mini-site",
                            "version": 2, "new_version": 2,
                            "expires_at": None, "expiry": None,
                        }
                        try:
                            delta_bytes = _as_bytes(
                                _call(make_delta, values))
                        except Exception as exc:
                            errors.append(
                                f"make_delta: {type(exc).__name__}: {exc}")
                            delta_bytes = None
                        if delta_bytes:
                            break
                    if delta_bytes:
                        break
                if delta_bytes:
                    result["delta"] = {
                        "changed_file": rel,
                        "delta_bytes": len(delta_bytes),
                        "full_bytes": len(capsule_bytes),
                        "delta_ratio_of_full": round(
                            len(delta_bytes) / len(capsule_bytes), 4),
                        "saved_bytes_vs_full":
                            len(capsule_bytes) - len(delta_bytes),
                        "basis": "real delta capsule from "
                                 "capsule.core.make_delta",
                    }
        if "delta" not in result:
            result["core_message"] += (
                " Real delta unavailable via core adapter "
                f"({'; '.join(errors[-3:]) or 'no make_delta/manifest'});"
                " delta figures are fallback estimates.")
        return result
    except Exception as exc:
        return {
            "core_available": True,
            "core_message": (
                "capsule.core is importable but the benchmark adapter "
                f"could not drive it ({type(exc).__name__}: {exc}). "
                "Reporting fallback zlib size accounting, labelled as "
                "such. Coordinator: check the adapter against the "
                "merged Slice A API and re-run."
            ),
            "core_error": f"{type(exc).__name__}: {exc}",
        }


# ---------------------------------------------------------------------------
# Collect + report
# ---------------------------------------------------------------------------

def collect_metrics(site_dir: Path = DEFAULT_SITE,
                    quick: bool = False) -> dict:
    site_dir = Path(site_dir)
    if not site_dir.is_dir():
        raise ValueError(f"site directory not found: {site_dir}")
    # Make `import capsule.core` work when run from anywhere.
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))

    accounting = account_site(site_dir)
    core = _try_core(site_dir)
    iterations = 50 if quick else 500
    proxy = offline_load_proxy(site_dir, accounting, iterations)

    if core.get("capsule_bytes"):
        mode = "core"
        bundle_bytes = core["capsule_bytes"]
        bundle_kind = "real capsule (capsule.core pack)"
    else:
        mode = "fallback-zlib-accounting"
        bundle_bytes = accounting["estimated_capsule_bytes"]
        bundle_kind = ("estimated capsule: per-file zlib bundle + "
                       "manifest/signature overhead (fallback, "
                       "core unavailable)")

    delta = core.get("delta") or fallback_delta(site_dir, bundle_bytes)
    raw = accounting["raw_page_weight_bytes"]

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": int(time.time()),
        "mode": mode,
        "quick": quick,
        "site": str(site_dir.relative_to(REPO_ROOT))
        if site_dir.is_relative_to(REPO_ROOT) else str(site_dir),
        "core_available": core["core_available"],
        "core_message": core["core_message"],
        **({"core_error": core["core_error"]}
           if core.get("core_error") else {}),
        "methodology": [
            "Site: examples/mini-site (index.html, style.css, app.js, "
            "data.json), no external resources.",
            "Raw page weight: sum of uncompressed file sizes.",
            "Capsule/bundle size: real capsule bytes in core mode; in "
            "fallback mode, sum of per-file zlib.compress sizes plus "
            "canonical manifest JSON (correct-length placeholder key/"
            "hash) plus 8-byte header and 64-byte signature.",
            "Delta: change one small value in data.json; core mode "
            "measures a real delta capsule, fallback mode estimates "
            "changed-file zlib bytes + delta manifest/signature "
            "overhead from file diff sizes.",
            "Offline load proxy: parse manifest JSON, zlib-decompress "
            "every file, SHA-256 each file, parse data.json; repeated "
            f"{iterations} times ({'quick' if quick else 'full'} mode). "
            "Excludes signature verification and browser rendering.",
            "Timings are this machine, this run; sizes are exact for "
            "the stated basis. Fallback figures are estimates and are "
            "labelled as such everywhere they appear.",
        ],
        "metrics": {
            "file_count": len(accounting["entries"]),
            "files": [
                {"path": e["path"], "size": e["size"],
                 "stored": e["stored"], "mime": e["mime"]}
                for e in accounting["entries"]
            ],
            "raw_page_weight_bytes": raw,
            "zlib_bundle_bytes": accounting["zlib_bundle_bytes"],
            "capsule_or_bundle_size_bytes": bundle_bytes,
            "capsule_or_bundle_kind": bundle_kind,
            "size_ratio_vs_raw": round(bundle_bytes / raw, 4) if raw else None,
            "delta": delta,
            "offline_load_proxy": proxy,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark Capsule Web on the example mini-site.")
    parser.add_argument("--quick", action="store_true",
                        help="fewer offline-proxy iterations (50 vs 500)")
    parser.add_argument("--site", type=Path, default=DEFAULT_SITE,
                        help="site directory to benchmark")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT,
                        help="where to write results JSON")
    parser.add_argument("--no-write", action="store_true",
                        help="print only; do not write results JSON")
    args = parser.parse_args(argv)

    results = collect_metrics(args.site, quick=args.quick)
    metrics = results["metrics"]

    print("Capsule Web benchmark")
    print(f"  mode: {results['mode']}")
    print(f"  core: {results['core_message']}")
    print("  methodology:")
    for line in results["methodology"]:
        print(f"    - {line}")
    print("  metrics:")
    print(f"    files: {metrics['file_count']} "
          f"({', '.join(f['path'] for f in metrics['files'])})")
    print(f"    raw page weight: {metrics['raw_page_weight_bytes']} bytes")
    print(f"    zlib bundle: {metrics['zlib_bundle_bytes']} bytes")
    print(f"    capsule/bundle size: "
          f"{metrics['capsule_or_bundle_size_bytes']} bytes "
          f"({metrics['capsule_or_bundle_kind']})")
    print(f"    size ratio vs raw: {metrics['size_ratio_vs_raw']}")
    delta = metrics["delta"]
    print(f"    delta (one-file change to {delta['changed_file']}): "
          f"{delta['delta_bytes']} bytes vs full {delta['full_bytes']} "
          f"bytes (ratio {delta['delta_ratio_of_full']}, "
          f"saves {delta['saved_bytes_vs_full']} bytes)")
    print(f"      basis: {delta['basis']}")
    proxy = metrics["offline_load_proxy"]
    print(f"    offline load proxy: mean {proxy['mean_ms']} ms, "
          f"median {proxy['median_ms']} ms over "
          f"{proxy['iterations']} iterations")

    if not args.no_write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(
            json.dumps(results, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        print(f"  wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
