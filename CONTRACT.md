# Capsule Web — binding build contract

Idea: websites as signed capsules. One file contains HTML/CSS/JS/data,
a signature and an expiry. It runs fully offline and syncs deltas when
the connection returns. Version negotiation decides delta vs full.

## Capsule format v1 (binding)
Binary layout, all integers big-endian:
- magic: 4 bytes `CAP1`
- header_len: u32, length of manifest JSON (UTF-8, sorted keys, compact)
- manifest JSON: {
    "format": 1, "kind": "full"|"delta", "name": str, "version": int,
    "base_version": int|null, "created_at": int (unix), "expires_at": int|null,
    "entry": "index.html", "publisher": "<base64 Ed25519 public key>",
    "files": [{"path": str, "sha256": hex, "size": int, "stored": int,
               "offset": int, "mime": str, "deleted": bool (delta tombstone)}],
    "manifest_hash": hex sha256 of canonical manifest without this field
  }
- payload: concatenated per-file zlib-compressed bytes, offsets relative
  to payload start, in manifest order. Tombstones have stored=0.
- signature: 64-byte Ed25519 signature over
  b"CAP1" + header_len_bytes + manifest_json + payload
  (i.e. everything before the signature).

Verification MUST check: magic, lengths, manifest_hash, signature,
every file sha256 after decompression, expiry (reject if expired unless
explicitly allowed), path safety (no absolute, no ..), entry exists (full).
Any failure raises CapsuleError; never partially trust.

Crypto: pure-Python Ed25519 (RFC 8032) reference implementation in
capsule/ed25519.py, stdlib only, labelled reference-speed/not constant-time.
Key files: JSON {"public": b64, "secret_seed": b64}. Never commit real keys;
tests generate ephemeral keys. Demo keys are generated at build time and
labelled demo-only if shipped.

## Delta sync (binding)
make_delta(old_manifest, new_dir_or_capsule, key) -> delta capsule with
only changed/added files + tombstones for removed, base_version=old.version,
version=new.version. apply_delta(base_capsule_bytes, delta_bytes) verifies
both, checks base_version matches, returns new full capsule bytes (re-signed?
NO: apply returns extracted file dict + new manifest; re-packing needs key.
Provide apply_to_dir and in-memory result). Delta bytes must be < full for
small changes (benchmark proves).

## Version negotiation (binding)
negotiate(client_state, server_manifest) -> dict:
client_state: {"name", "version": int|null, "runtime": int, "caps": [..]}
returns {"action": "up-to-date"|"delta"|"full"|"incompatible",
         "from": int|null, "to": int, "reason": str}
Rules: runtime < format => incompatible; same version => up-to-date;
older version with delta available (server knows base) => delta; else full;
expired server capsule => full with reason mentioning expiry.

## Slices
- A (core): capsule/ed25519.py, capsule/core.py (pack/verify/inspect/
  extract/delta/apply/negotiate), capsule/cli.py + __main__ + bin/capsule
  (keygen/pack/verify/inspect/delta/apply/negotiate-demo), tests/test_core.py
- B (spec+bench): SPEC.md (RFC-style: format, delta sync, negotiation,
  trust model, security, expiry, limits), examples/mini-site/ (index.html,
  style.css, app.js, data.json — a small offline-capable site),
  bench/benchmark.py + bench/results.json (capsule size vs raw page weight,
  offline load time proxy, delta bytes vs full reload; methodology printed),
  tests/test_bench_contract.py (light: results schema if present)
- C (web runtime): web/index.html, web/capsule.js (JS verifier: parse
  capsule, SHA-256 via SubtleCrypto, Ed25519 verify via SubtleCrypto if
  available else clearly-labelled hash-only demo mode; render entry in
  sandboxed iframe srcdoc with inlined css/js/data; offline toggle,
  localStorage persistence, delta apply in JS, version negotiation sim),
  web/style.css, root index.html redirect to web/, tests/test_web_contract.py

## Rules
Stdlib only (Python), vanilla JS no external resources. Honest limits:
toy sites, key trust bootstrap discussed not solved, reference crypto.
Real PRs/issues, no backdating. CI Python 3.10+3.12 unittest discover.
