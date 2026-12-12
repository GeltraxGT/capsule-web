# Capsule Web Specification

```
Status:       Experimental / reference specification
Format:       Capsule format version 1 ("CAP1")
Date:         2026-12-12
Binding:      CONTRACT.md in this repository is the build contract.
              Where this document and CONTRACT.md disagree, CONTRACT.md
              wins and this document is the bug.
```

## Abstract

Capsule Web packages a small website — its HTML, CSS, JavaScript, and
data files — into a single signed file called a *capsule*. A capsule
carries a manifest describing every file it contains, a cryptographic
signature over the whole package, and an optional expiry time. A
runtime that has a capsule can verify it and run the site fully
offline. When connectivity returns, the runtime and a server negotiate
whether the client is already up to date, can be brought up to date
with a small *delta* capsule containing only changed files, or needs a
fresh *full* capsule.

This document specifies capsule format version 1, the manifest, signing
and verification, expiry, delta sync, and version negotiation. It also
discusses the trust model — in particular key bootstrap, which this
specification deliberately does **not** solve — security considerations,
and the honest limits of the design.

Capsule Web is a reference/experimental design for toy and small sites.
It is not a replacement for HTTPS, a web browser, a package manager, or
a content distribution network.

## 1. Introduction

A conventional website is a set of resources fetched over a network,
with integrity and origin authentication provided (when present) by the
transport. That model works poorly when the network is intermittent:
the site either loads completely or not at all, and a one-line change
to one file can force re-downloading and re-validating many resources.

A capsule inverts the unit of distribution. The website *is* one file:

- It can be copied, archived, emailed, carried on removable media, or
  fetched over any transport, including untrusted ones, because
  integrity and publisher authentication are inside the file.
- It runs offline because everything it needs is inside the file.
  A capsule whose entry page references external resources is not
  self-contained and gives up this property; see Section 11.
- It carries an expiry so a publisher can bound how long a copy should
  be trusted without re-checking.
- It updates by delta: a new version can ship only the files that
  changed, plus tombstones for files that were removed.

The price is that trust has to start somewhere. A signature proves a
capsule was produced by whoever holds a particular private key; it does
not prove that key belongs to who the user thinks it does. Section 9
discusses this bootstrap problem and does not solve it.

## 2. Terminology

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and
**MAY** in this document are to be interpreted as in RFC 2119.

- **Capsule**: a single file in the format of Section 4.
- **Full capsule**: a capsule whose manifest `kind` is `"full"` and
  which contains every file of a site at some version. A full capsule
  is self-contained and runnable on its own.
- **Delta capsule**: a capsule whose manifest `kind` is `"delta"`,
  containing only files changed or added relative to a specific base
  version, plus tombstones for removed files. A delta capsule is not
  runnable on its own.
- **Manifest**: the JSON object at the front of a capsule describing
  its contents (Section 5).
- **Payload**: the concatenated per-file compressed bytes following
  the manifest (Section 4).
- **Publisher**: the holder of the Ed25519 key pair whose public key
  appears in the manifest as `publisher` and whose private key produced
  the signature.
- **Runtime**: software that verifies and runs capsules (for example
  the reference Python core or the browser runtime).
- **Entry**: the file a runtime renders first, named by the manifest
  `entry` field; in format version 1 this is `"index.html"`.
- **Tombstone**: a manifest file entry with `"deleted": true` in a
  delta capsule, indicating the file existed in the base version and
  does not exist in the new version.
- **Base version**: for a delta capsule, the version of the full
  capsule it applies to (`base_version`).
- **Canonical manifest**: the manifest JSON encoded as UTF-8 with
  sorted keys and compact separators. Hashing and signing are defined
  over exact bytes, so this encoding is part of the format, not a
  presentation choice.

## 3. Design goals and non-goals

Goals:

1. One file per site version; copyable over any transport.
2. Offline execution after a single successful fetch.
3. Integrity and publisher authentication verifiable without a network.
4. Small updates via deltas, with an explicit negotiation step that
   chooses between up-to-date, delta, full, and incompatible.
5. A format simple enough to implement and audit with only a standard
   library (the reference implementation is Python stdlib only, with a
   pure-Python Ed25519 reference implementation).

Non-goals:

1. Solving key trust/bootstrap (Section 9).
2. Confidentiality. Capsules are signed, not encrypted. Anyone with
   the file can read every byte of the site.
3. Large or highly dynamic sites, streaming media, or server-side
   logic. A capsule is a snapshot of static files.
4. Sandboxing hostile code beyond what the host runtime provides
   (Section 10).
5. Replacing TLS, DNS, or origin identity on the live web.

## 4. Capsule format

### 4.1 Byte layout

A capsule is a binary file with four consecutive regions. All integers
are big-endian.

```
 Offset  Size        Field
 ------  ----------  -------------------------------------------------
 0       4 bytes     magic: the ASCII bytes "CAP1"
 4       4 bytes     header_len: u32, length in bytes of the
                     manifest JSON that follows
 8       header_len  manifest JSON: UTF-8, sorted keys, compact
                     separators (the canonical manifest)
 8+H     P bytes     payload: concatenated per-file zlib-compressed
                     bytes (see 4.2), where H = header_len and
                     P = sum of "stored" over all manifest files
 8+H+P   64 bytes    signature: Ed25519 signature (see Section 6)
 ------  ----------  -------------------------------------------------
 Total: 8 + header_len + payload_len + 64 bytes. There is no trailing
 data; a capsule with extra bytes after the signature is malformed.
```

Notes:

- The magic embeds the format generation (`CAP1`). A future
  incompatible format is expected to use a different magic rather than
  silently reinterpreting these bytes; the manifest also carries an
  explicit `format` field (Section 5) for negotiation.
- `header_len` counts bytes, not characters. Manifest strings are
  UTF-8.
- There is no separate payload-length field. The payload length is
  derived from the manifest (`stored` sizes) and cross-checked against
  the actual file length during verification (Section 6.2).

### 4.2 Payload

The payload is the concatenation, in manifest order, of each file's
zlib-compressed bytes (RFC 1950 zlib format, as produced by Python's
`zlib.compress`). Each manifest file entry records:

- `offset`: byte offset of the file's compressed bytes relative to the
  start of the payload (not the start of the capsule), and
- `stored`: the length in bytes of those compressed bytes.

Tombstones (delta capsules only) have `stored` = 0 and contribute no
bytes to the payload. Their `offset` carries no meaning and SHOULD be
the offset at which the next real file would begin, or 0; verifiers
MUST NOT read payload bytes for a tombstone.

Compression is per-file, not whole-payload. This keeps delta capsules
simple (a changed file is one new compressed blob) and lets a runtime
decompress files independently, at the cost of a worse compression
ratio than compressing the whole site as one stream. That trade-off is
measured, not hidden: see `bench/benchmark.py`.

The compression level is a packer choice and is not recorded; any
valid zlib stream that decompresses to bytes matching the manifest
`sha256` and `size` is conforming.

## 5. Manifest

### 5.1 Fields

The manifest is a JSON object with these fields:

| Field           | Type           | Meaning |
| --------------- | -------------- | ------- |
| `format`        | int            | Capsule format version. `1` for this specification. |
| `kind`          | string         | `"full"` or `"delta"`. |
| `name`          | string         | Site/capsule name. Stable across versions of the same site; negotiation matches on it. |
| `version`       | int            | Version of the site this capsule represents (for a delta, the version *after* applying it). |
| `base_version`  | int or null    | For a delta, the version it applies to. `null` for a full capsule. |
| `created_at`    | int            | Creation time, Unix seconds. |
| `expires_at`    | int or null    | Expiry time, Unix seconds, or `null` for no expiry. See Section 7. |
| `entry`         | string         | Entry file path. `"index.html"` in format version 1. |
| `publisher`     | string         | Base64-encoded 32-byte Ed25519 public key of the publisher. |
| `files`         | array          | File entries, Section 5.2. Order defines payload order. |
| `manifest_hash` | string         | Hex SHA-256 of the canonical manifest without this field. See 5.3. |

Version numbers are integers chosen by the publisher. They SHOULD
increase monotonically per `name`. The format does not define semantic
versioning, branching, or merging; two different capsules with the
same `name` and `version` but different contents are a publisher error
that negotiation cannot detect (Section 8.3).

### 5.2 File entries

Each entry in `files` is a JSON object:

| Field     | Type    | Meaning |
| --------- | ------- | ------- |
| `path`    | string  | Relative path inside the site, using `/` separators. MUST NOT be absolute and MUST NOT contain `..` components (Section 10). |
| `sha256`  | string  | Hex SHA-256 of the file's *uncompressed* contents. For a tombstone, the hash of the file in the base version or the empty-string hash; verifiers MUST NOT require a tombstone's payload to match it. |
| `size`    | int     | Uncompressed size in bytes (0 for a tombstone, or the base size; see below). |
| `stored`  | int     | Compressed size in the payload. `0` for a tombstone. |
| `offset`  | int     | Offset of compressed bytes from payload start. |
| `mime`    | string  | MIME type, e.g. `text/html`. Advisory for runtimes; it is inside the signed manifest, so it cannot be altered undetected, but a publisher can still label a file wrongly. |
| `deleted` | boolean | `true` only for tombstones in delta capsules. In a full capsule every entry has `deleted` = `false`. |

For tombstones, packers SHOULD set `size` and `sha256` to describe the
removed base file if known, else `0` and the SHA-256 of the empty
string; consumers MUST rely only on `path` and `deleted`.

Paths MUST be unique within a manifest. A manifest listing the same
path twice is malformed and MUST be rejected rather than resolved by
"last one wins".

### 5.3 Manifest hash

`manifest_hash` is the hex SHA-256 of the canonical manifest (UTF-8,
sorted keys, compact separators) *with the `manifest_hash` field
removed*. It gives tools a short content identifier for a manifest and
lets a verifier detect manifest tampering even before (or without)
checking the signature. It is not a substitute for the signature: anyone
can recompute a hash, only the publisher can produce the signature.

### 5.4 Example manifest (illustrative)

```json
{
  "base_version": null,
  "created_at": 1765500000,
  "entry": "index.html",
  "expires_at": 1768084800,
  "files": [
    {
      "deleted": false,
      "mime": "text/html",
      "offset": 0,
      "path": "index.html",
      "sha256": "<hex sha256 of index.html>",
      "size": 1234,
      "stored": 512
    }
  ],
  "format": 1,
  "kind": "full",
  "manifest_hash": "<hex sha256, see 5.3>",
  "name": "mini-site",
  "publisher": "<base64 Ed25519 public key>",
  "version": 1
}
```

(The example is pretty-printed for readability; on the wire the
manifest is compact with sorted keys, exactly as hashed and signed.)

## 6. Signing and verification

### 6.1 Signing

The signature is a 64-byte Ed25519 signature (RFC 8032) over the byte
string:

```
b"CAP1" + header_len_bytes + manifest_json + payload
```

That is, everything in the capsule before the signature itself,
including the magic and the 4-byte big-endian `header_len`. Signing the
length prefix as well as the manifest prevents boundary-shifting
attacks in which bytes are moved between manifest and payload.

The signing key is the private key corresponding to the `publisher`
public key in the manifest. Key files in the reference implementation
are JSON: `{"public": "<base64>", "secret_seed": "<base64>"}`. Real
keys MUST NOT be committed to a repository; tests generate ephemeral
keys, and any demo key shipped with a demo MUST be labelled demo-only
and treated as public.

The reference Ed25519 implementation (`capsule/ed25519.py`) is
pure Python, stdlib only, and is a *reference-speed, not constant-time*
implementation. It exists so the format can be implemented and audited
without dependencies. It MUST NOT be relied on where timing side
channels against a long-lived signing key matter; production use
should sign with a vetted constant-time implementation. Verification
with the reference implementation is less sensitive (the public key and
signature are public), but it is still slow relative to native code,
which bounds practical capsule sizes (Section 11).

### 6.2 Verification

A verifier MUST check all of the following, and MUST reject the whole
capsule if any check fails. There is no partial trust: a capsule that
fails verification yields no files, no manifest fields to act on, and
no "mostly good" mode.

1. **Magic**: the first 4 bytes are exactly `CAP1`.
2. **Lengths**: the capsule is at least 8 + 64 bytes; `header_len`
   does not overrun the capsule; the manifest parses as a JSON object;
   the payload length implied by the manifest `stored` sizes plus
   header and signature exactly equals the capsule length (no
   truncation, no trailing bytes); each file's `offset`/`stored`
   range lies inside the payload and entries do not overlap in a way
   inconsistent with manifest order.
3. **Manifest hash**: recomputing Section 5.3 over the received
   manifest equals `manifest_hash`.
4. **Signature**: the Ed25519 signature verifies against the
   `publisher` public key over the bytes defined in 6.1.
5. **File hashes**: every non-tombstone file decompresses (zlib) to
   exactly `size` bytes whose SHA-256 equals the manifest `sha256`.
6. **Expiry**: if `expires_at` is not null and the current time is
   past it, the capsule is expired and MUST be rejected unless the
   caller explicitly allows expired capsules (Section 7).
7. **Path safety**: every `path` is relative, contains no `..`
   component, is not empty, and does not escape the extraction root
   (Section 10). Duplicate paths are rejected.
8. **Entry**: for a full capsule, a non-deleted file entry exists at
   the `entry` path.

Any failure raises an error (`CapsuleError` in the reference
implementation) rather than returning partial results.

Verification order among these checks is not specified, except that a
runtime MUST NOT extract, render, or otherwise act on file contents
before all checks have passed. In particular, decompressing to *check*
a hash is fine; writing files to disk or rendering the entry before the
signature check is not.

Note what verification does and does not establish. It establishes:
these exact bytes were signed by the holder of the `publisher` key,
the manifest accurately describes the payload, and the capsule is
within its stated validity window. It does not establish that the
publisher key belongs to any particular person or organisation, that
the site contents are safe or truthful, or that this is the newest
version. Those are Sections 9 and 10.

## 7. Expiry

`expires_at` is a Unix timestamp or `null`.

- `null` means the capsule does not expire. The publisher asserts the
  contents may be trusted indefinitely (or until superseded by a newer
  version the client happens to learn about).
- A non-null `expires_at` bounds trust: after that time a verifier
  MUST reject the capsule unless the caller explicitly opts in to
  accepting expired capsules (for example, an archival viewer, or a
  user who consciously opens an old copy offline).
- Expiry is a freshness/validity statement, not a deletion mechanism.
  An expired capsule's bytes still exist and can still be read by
  anyone; expiry only governs whether a conforming runtime will trust
  and run it.
- Expiry interacts with negotiation: an expired server capsule results
  in a `full` action with a reason mentioning expiry (Section 8),
  because syncing to an already-expired state is pointless.
- Clocks are trusted input. A client with a wrong clock will make
  wrong expiry decisions; the format has no trusted-time mechanism.
  Publishers SHOULD choose expiry windows generous enough to tolerate
  ordinary clock skew and offline periods, and runtimes SHOULD surface
  "expired" distinctly from "invalid signature" so users can tell a
  stale-but-authentic capsule from a tampered one.

## 8. Delta sync and version negotiation

### 8.1 Delta capsules

A delta capsule moves a client from `base_version` to `version`
(`version` > `base_version` in normal use) for the same `name`. Its
manifest `files` contains:

- an entry (with payload bytes) for every file added or changed
  relative to the base version, and
- a tombstone (`deleted: true`, `stored: 0`) for every file present
  in the base version and absent in the new version.

Unchanged files are not mentioned. The delta manifest otherwise has
the same fields as a full manifest (`kind: "delta"`, non-null
`base_version`, its own `created_at`/`expires_at`, the publisher key,
and a signature over the delta capsule bytes exactly as in Section 6).

The reference operation is:

```
make_delta(old_manifest, new_dir_or_capsule, key) -> delta capsule
```

producing a delta from the old manifest and the new site contents,
signed with the publisher key.

### 8.2 Applying a delta

```
apply_delta(base_capsule_bytes, delta_bytes)
    -> extracted file dict + new manifest
```

Applying a delta MUST:

1. Verify the base capsule (Section 6.2) and confirm it is a full
   capsule.
2. Verify the delta capsule (Section 6.2, with entry existence not
   required of the delta itself) and confirm `kind` is `"delta"`.
3. Check the delta's `base_version` equals the base capsule's
   `version`, and that `name` matches. A mismatch MUST be rejected —
   applying a delta to the wrong base would silently produce a site
   that is neither version.
4. Produce the new file set: start from the base files, replace/add
   delta files, remove tombstoned files.
5. Confirm the resulting set contains the entry file.

Applying a delta does **not** produce a new signed full capsule, and
MUST NOT pretend to: re-signing requires the publisher's private key,
which the client does not have. The result is the extracted file set
plus the new manifest information (an in-memory result, or extraction
to a directory via `apply_to_dir` in the reference implementation).
A client that wants to keep the updated site as a capsule keeps the
base capsule plus the delta, or fetches a fresh full capsule.

This asymmetry is intentional and worth stating plainly: after a delta
sync, the client's local state is *derived* from two signed artifacts,
and its integrity rests on having verified both and checked the base
match. It is not itself a publisher-signed artifact.

For small changes, delta bytes MUST be smaller than full-capsule bytes
— that is the point of the mechanism — and the benchmark
(`bench/benchmark.py`) measures this rather than asserting it.

### 8.3 Version negotiation

Before transferring anything, client and server negotiate:

```
negotiate(client_state, server_manifest) -> decision

client_state:    {"name": str, "version": int|null,
                  "runtime": int, "caps": [str, ...]}
server_manifest: the manifest of the capsule the server offers
decision:        {"action": "up-to-date"|"delta"|"full"|"incompatible",
                  "from": int|null, "to": int, "reason": str}
```

`runtime` is the highest capsule `format` version the client runtime
supports. `caps` lists optional client capabilities (reserved for
future format features; format version 1 defines no required values).

Rules, in order:

1. If `runtime` < the server manifest `format`, the action is
   `"incompatible"`: the client cannot read what the server offers,
   and no transfer should be attempted.
2. If the client `version` equals the server `version` (same `name`),
   the action is `"up-to-date"`. Nothing transfers.
3. If the server capsule is expired, the action is `"full"` with a
   `reason` mentioning expiry. (Syncing by delta into an expired state
   is never the right answer; a full fetch at least re-establishes a
   known state, and the expiry is surfaced in the reason.)
4. If the client holds an older version and the server knows that base
   (i.e. can produce a delta from the client's version), the action is
   `"delta"`, with `from` = client version and `to` = server version.
5. Otherwise — no local copy (`version: null`), a version the server
   cannot delta from, or a name mismatch — the action is `"full"`.

`reason` is a human-readable explanation and SHOULD always be present;
UIs should show it rather than inventing their own. `from` is the
client's current version (or `null`), `to` is the server version, in
all actions.

Negotiation compares version *numbers*, not content hashes. If a
publisher re-issues different contents under an existing version
number, an up-to-date client will never learn of it. Publishers MUST
NOT reuse a version number for different contents under the same
`name`.

Negotiation is a decision procedure, not a transport. How the client
state reaches the server and how the chosen capsule travels back
(HTTP, file copy, sneakernet) is out of scope.

## 9. Trust model and key bootstrap

This section discusses the trust model. It does not solve it, and any
deployment that pretends otherwise is misrepresenting the design.

### 9.1 What the signature gives you

- **Integrity**: any modification to manifest or payload invalidates
  the signature and (independently) the manifest/file hashes.
- **Continuity**: if a client recorded the `publisher` key from a
  capsule it already trusts, later capsules (full or delta) signed by
  the same key are from the same publisher, and a key change is
  detectable and can be surfaced to the user.
- **Transport independence**: because integrity is in the file, the
  capsule can travel over untrusted channels (mirrors, email, USB
  sticks, peer-to-peer) without trusting the channel.

### 9.2 What it does not give you

- **Identity**: a public key is not a name. The first time a client
  sees a capsule for some `name`, nothing in the format proves the
  `publisher` key belongs to the expected publisher. An attacker who
  can substitute the *first* capsule (or the key a user is told to
  trust) wins completely, and every later check passes.
- **Freshness beyond expiry**: an attacker can replay an old, valid,
  unexpired capsule. Version negotiation helps only if the client
  already knows a newer version exists.
- **Revocation**: there is no revocation list, no key-rotation record,
  and no transparency log in format version 1. A compromised publisher
  key can sign arbitrary capsules until clients learn a new key out of
  band and expiry runs out on honestly-signed capsules.
- **Publisher honesty**: a valid signature over malicious or wrong
  content verifies perfectly.

### 9.3 Bootstrap options (discussed, not solved)

Real deployments would need at least one of:

1. **Trust on first use (TOFU)**: pin the publisher key on first
   encounter, warn loudly on change. Simple; the first encounter is
   unprotected, exactly as with SSH host keys.
2. **Out-of-band fingerprint comparison**: publish the key fingerprint
   through an independent channel (printed material, another site, a
   signed announcement) and have users or tooling compare it.
3. **Web-of-trust / endorsements**: third parties sign statements
   binding a name to a key. Powerful and historically hard to make
   usable.
4. **Certificate-style authorities**: a CA binds names to keys, as in
   TLS. This reintroduces the CA trust and operational machinery the
   capsule format was trying to avoid needing for offline use, though
   a CA-issued binding could itself be cached for offline verification.
5. **Transparency logs**: append-only public logs of capsules/keys so
   substitution and equivocation are at least detectable after the
   fact. Requires online checks or gossip to be effective.

Format version 1 implements none of these. The reference implementation
verifies signatures against the key *in the manifest*, which proves
internal consistency and continuity only if the caller compares that
key against one it already trusts. Callers that care about publisher
identity MUST do that comparison themselves and MUST NOT treat
"signature valid" as "publisher authenticated". Demo keys, where
shipped, are labelled demo-only and authenticate nothing.

## 10. Security considerations

- **Path traversal**: manifest paths are attacker-controlled input in
  an unverified capsule. Verifiers MUST reject absolute paths, `..`
  components, empty paths, and anything that would resolve outside the
  extraction root — including via symlinks already present in a target
  directory when extracting. Extraction MUST NOT follow pre-existing
  symlinks out of the root. (Verification checks paths before any
  extraction; see 6.2.)
- **Decompression bombs**: a small `stored` blob can decompress to a
  huge file. Verifiers MUST enforce the manifest `size` during
  decompression (abort if output exceeds `size`) rather than
  decompressing unboundedly and checking afterwards, and SHOULD impose
  sane total-size limits for their environment.
- **Length and offset attacks**: `header_len`, `offset`, and `stored`
  are untrusted until the signature verifies, and must be bounds-checked
  against the actual capsule length before use, without integer
  overflow (a non-issue in Python, a real one in fixed-width ports).
  Overlapping or out-of-order payload ranges inconsistent with the
  manifest MUST be rejected.
- **Manifest parsing**: JSON parsing of an unverified manifest is
  unavoidable (the manifest is needed to verify), so parsers must be
  robust to deeply nested or huge inputs; `header_len` itself should
  be sanity-bounded by the runtime before allocation. Duplicate JSON
  keys and duplicate file paths MUST NOT be resolved by last-one-wins.
- **Code execution**: a capsule contains JavaScript that a runtime will
  execute. A verified capsule is authentic, not safe. Runtimes SHOULD
  render capsules in a sandboxed context (the browser runtime uses a
  sandboxed iframe) with no access to the host origin's storage,
  credentials, or network beyond what the user explicitly grants.
  Granting a capsule network access reintroduces every web threat the
  offline model avoided, and external resource references from inside a
  capsule break self-containment and can leak the fact/timing of use.
- **MIME confusion**: the manifest `mime` is publisher-asserted. A
  runtime serving extracted files over HTTP MUST NOT let a capsule
  declare active content types for paths that will be served from a
  trusted origin, and should serve with content-type protections
  appropriate to untrusted content.
- **Expiry and clocks**: see Section 7. Expired is not the same as
  forged; UIs must not train users to click through both with the same
  gesture. An explicit allow-expired override should be per-open, not
  a global disable.
- **Key handling**: `secret_seed` key files are private keys. They
  MUST NOT be committed to repositories, shipped in capsules, or
  included in deltas. The reference implementation's pure-Python
  Ed25519 is not constant-time (Section 6.1); signing keys used with
  it should be treated as demo/reference grade. Ephemeral test keys
  and labelled demo keys are the only keys that should ever appear in
  this repository's history.
- **Replay and rollback**: old valid capsules remain valid until
  expiry. Clients that have seen version N SHOULD refuse to silently
  roll back to a lower version of the same `name`, and negotiation
  `reason` strings should make rollbacks visible.
- **Privacy**: capsules are unencrypted and self-describing; the
  manifest reveals file names, sizes, version, and publisher key to
  anyone holding the file. Fetching a delta reveals the client's
  current version to the server. Neither is hidden by this format.

## 11. Honest limits

- **Toy/small sites.** The format, the reference crypto speed, and
  per-file zlib compression all assume small static sites. There is no
  streaming, no range requests, no lazy loading of large assets, and
  no incremental rendering story for big applications.
- **Key trust is unsolved** (Section 9). Without an out-of-band
  bootstrap, a capsule proves consistency, not identity.
- **Reference crypto.** Pure-Python Ed25519 is for auditability and
  zero dependencies. It is slow and not constant-time. Do not protect
  anything valuable with keys used through it.
- **No confidentiality, no revocation, no trusted time** (Sections
  7, 9, 10).
- **Self-containment is a publisher discipline, not a format
  guarantee.** Nothing stops a capsule's HTML from referencing external
  URLs; such a capsule will not work offline and may leak usage. The
  example site in `examples/mini-site/` deliberately references no
  external resources, and packers/linters SHOULD warn on external
  references, but format version 1 does not forbid them.
- **Delta state is derived, not signed** (Section 8.2). A client
  running from base+delta trusts its own application of the delta.
- **Version numbers are publisher discipline** (Section 8.3). Reused
  or non-monotonic versions defeat negotiation silently.
- **Browser verification depends on platform crypto.** Where
  SubtleCrypto Ed25519 verification is unavailable, a browser runtime
  can only offer a clearly-labelled hash-only demo mode, which checks
  integrity against the manifest but does not authenticate the
  publisher. That mode must never be presented as full verification.
- **Benchmarks are proxies.** `bench/benchmark.py` measures sizes and
  a parse+decompress offline-load proxy on the example site. It does
  not measure browser rendering, real network conditions, or large
  sites, and its fallback mode (when the core is unavailable) is
  labelled size accounting, not a capsule measurement.

## 12. Example and benchmark

- `examples/mini-site/` is a small offline-capable site
  (`index.html`, `style.css`, `app.js`, `data.json`) with no external
  resources, suitable as a first capsule to pack.
- `bench/benchmark.py` measures raw page weight vs capsule (or, in
  labelled fallback mode, zlib bundle) size, delta bytes vs full for a
  one-file change, and an offline-load proxy (parse + decompress
  time), writing `bench/results.json` with its methodology. When the
  capsule core is unavailable it says so plainly and reports fallback
  size accounting as such; it never presents fallback numbers as real
  capsule measurements.

## 13. References

- RFC 1950, ZLIB Compressed Data Format Specification.
- RFC 2119, Key words for use in RFCs to Indicate Requirement Levels.
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA).
- FIPS 180-4, Secure Hash Algorithm (SHA-256).
- `CONTRACT.md` in this repository — the binding build contract for
  format version 1.
