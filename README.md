# Capsule Web

**Websites as signed capsules.** One file contains the HTML, CSS, JS and
data, an Ed25519 signature and an expiry. It runs fully offline, and when
the connection returns it syncs only the delta — not a full reload.
Version negotiation decides: up-to-date, delta, full, or incompatible.

Live demo: https://geltraxgt.github.io/capsule-web/
Spec: [SPEC.md](SPEC.md) · Contract: [CONTRACT.md](CONTRACT.md)

![Capsule demo: pack, go offline, reconnect, delta sync](docs/screenshots/demo.gif)

## How it works

```
CAP1 | u32 header_len | manifest JSON | zlib payload | Ed25519 signature
```

- **Manifest** — name, version, created/expires, entry page, publisher key,
  per-file SHA-256/size/offset/mime, and a `manifest_hash` over the
  canonical manifest.
- **Verification is all-or-nothing** — magic, lengths, manifest hash,
  signature, every file hash after decompression, expiry, path safety,
  entry existence. Any failure: nothing renders.
- **Delta capsules** carry only changed/added files plus tombstones for
  deletions, pinned to a `base_version`. Applying a delta to the wrong
  base is refused.
- **Negotiation** — client reports name/version/runtime/caps; server
  answers `up-to-date`, `delta`, `full`, or `incompatible` with a reason.
- **Runtime** — the browser demo parses real CAP1 bytes, verifies hashes
  (and the Ed25519 signature via SubtleCrypto where supported, otherwise
  a clearly labelled hash-only demo mode), renders in a sandboxed iframe,
  persists offline edits, and applies deltas on reconnect.

![Synced by delta](docs/screenshots/synced.png)

## Quickstart

```bash
./bin/capsule keygen --out demo.key
./bin/capsule pack examples/mini-site --key demo.key --name mini-site --version 1 --out mini.capsule
./bin/capsule verify mini.capsule
./bin/capsule inspect mini.capsule
# change a file, then:
./bin/capsule delta mini.capsule examples/mini-site --key demo.key --version 2 --out mini.delta
./bin/capsule apply mini.capsule mini.delta --out-dir out/
```

Exit codes: 0 ok, 2 verification/refusal (tamper, expiry, base mismatch),
1 usage/IO. Python 3.10+, standard library only.

## Benchmark (real run, `python3 bench/benchmark.py`)

Example mini-site, 4 files, this machine; methodology in
[bench/results.json](bench/results.json):

| Metric | Value |
|---|---:|
| Raw page weight | 11,325 B |
| Capsule size | 5,549 B (0.49× raw) |
| Delta, one-file change | **888 B vs 5,549 B full (0.16×)** |
| Offline load proxy (parse+decompress+hash) | 0.086 ms median |

Sizes are exact; timings are this run. The delta is a real signed delta
capsule from `capsule.core.make_delta`, not an estimate.

## Honest limits

- Toy sites: the format suits small self-contained sites, not arbitrary
  web apps with server state, streaming, or large media.
- **Key trust bootstrap is discussed, not solved** (SPEC § trust model):
  a capsule proves *a* key signed it; learning *whose* key to trust is
  TOFU/fingerprint/WoT/CA territory this toy does not settle.
- Reference crypto: pure-Python Ed25519, not constant-time, not audited.
  Browser demo data uses a placeholder signature and says so; real
  `.capsule` files get full verification where SubtleCrypto supports it.
- No confidentiality, no revocation list, expiry trusts the local clock.
- Deltas are file-level, not byte-level diffs; manifest overhead dominates
  at very small sizes (the demo stats show this honestly).

## What it could become

Byte-level delta encoding, capsule registries with transparency logs,
service-worker runtime for real sites, streaming/partial capsules for
large media, capability-scoped capsules (a site that can only access
declared APIs), and capsule-to-capsule linking without a server.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Pack/verify round-trips, tamper/expiry/traversal rejection, delta apply
and tombstones, negotiation matrix, RFC 8032 vectors, web contract.

MIT licence. Part of the Crazy Concepts / out-of-box connections series
under GeltraxGT.
