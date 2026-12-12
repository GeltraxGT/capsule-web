"use strict";
/*
 * Capsule Web runtime demo (Slice C). Vanilla JS, no external resources.
 *
 * Two capsule sources share one verification path:
 *  1. Built-in demo data generated in-page (mini site v1 + v2 delta, below),
 *     packed into real CAP1 bytes here, then parsed and hash-verified.
 *     Demo capsules carry a placeholder signature, so they are labelled
 *     hash-only demo mode and never presented as signed.
 *  2. A real .capsule file chosen by the user: CAP1 parse, SHA-256 per file
 *     via SubtleCrypto, Ed25519 verify via SubtleCrypto when supported,
 *     zlib payload via DecompressionStream("deflate").
 *
 * Format: see CONTRACT.md (magic CAP1, u32be header length, manifest JSON,
 * concatenated zlib payload, 64-byte Ed25519 signature over all before it).
 */

const HASH_ONLY_LABEL =
  "hash-only demo mode — signature not checked in this browser";
const NOTE_KEY = "capsule-web-note";
const RUNTIME_FORMAT = 1;

class CapsuleError extends Error {}

/* ------------------------------------------------------------------ */
/* Demo data (generated in-page; not a real signed capsule)            */
/* ------------------------------------------------------------------ */

const DEMO_NAME = "mini-site";

function demoIndexHtml(version, heading, blurb) {
  return [
    "<!DOCTYPE html>",
    '<html lang="en"><head><meta charset="utf-8">',
    "<title>Mini Site v" + version + "</title>",
    '<link rel="stylesheet" href="style.css">',
    "</head><body>",
    '<main class="site">',
    '  <p class="badge">capsule v' + version + "</p>",
    "  <h1>" + heading + "</h1>",
    "  <p>" + blurb + "</p>",
    '  <ul id="items"></ul>',
    '  <p id="count" class="count"></p>',
    '  <p id="note" class="note"></p>',
    '  <footer><p class="foot">Rendered from a verified capsule in a ' +
      "sandboxed iframe. No network requests were made for this page: the " +
      "stylesheet, the script and the data were inlined from capsule files " +
      "after their SHA-256 hashes checked out.</p></footer>",
    "</main>",
    '<script src="app.js"></' + "script>",
    "</body></html>",
    "",
  ].join("\n");
}

function demoCss(accent, badgeBg) {
  return [
    "body{margin:0;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;",
    "  background:#fbfaf6;color:#20241f;line-height:1.55}",
    ".site{max-width:36rem;margin:0 auto;padding:2.25rem 1.25rem 3rem}",
    ".badge{display:inline-block;background:" + badgeBg + ";color:#fff;",
    "  padding:.15rem .65rem;border-radius:999px;font-size:.8rem;font-weight:700;",
    "  letter-spacing:.04em;text-transform:uppercase}",
    "h1{color:" + accent + ";margin:.7rem 0 .5rem;font-size:1.9rem;line-height:1.2}",
    "p{margin:.6rem 0}",
    "ul{list-style:none;margin:1.1rem 0;padding:0}",
    "li{margin:0;padding:.65rem .9rem;background:#fff;border:1px solid #e3ddcd;",
    "  border-radius:8px}",
    "li+li{margin-top:.5rem}",
    ".count{color:#5c665f;font-size:.9rem}",
    ".note{border-left:4px solid " + accent + ";padding:.55rem .9rem;",
    "  background:#fff;border-radius:0 8px 8px 0;margin-top:1.2rem}",
    "footer{margin-top:2rem;border-top:1px solid #e3ddcd;padding-top:1rem}",
    ".foot{color:#5c665f;font-size:.88rem}",
    "@media (max-width:520px){.site{padding:1.4rem 1rem 2rem}h1{font-size:1.55rem}}",
    "",
  ].join("\n");
}

const DEMO_APP_JS = [
  '"use strict";',
  "/* Mini-site script. It runs inside the sandboxed capsule iframe and",
  "   reads its data from window.__CAPSULE_DATA__, which the runtime",
  "   inlines from data.json after hash verification. */",
  "var data = window.__CAPSULE_DATA__ || {};",
  "var items = data.items || [];",
  'var list = document.getElementById("items");',
  "items.forEach(function (item) {",
  '  var li = document.createElement("li");',
  "  li.textContent = item;",
  "  list.appendChild(li);",
  "});",
  'var count = document.getElementById("count");',
  "if (count) {",
  '  count.textContent = items.length + " points, all from data.json inside the capsule.";',
  "}",
  'var note = document.getElementById("note");',
  "note.textContent = data._note",
  '  ? "Your offline note: " + data._note',
  '  : "No offline note yet — go offline in the runtime and write one. " +',
  '    "It is kept in localStorage and survives the v2 delta update.";',
  "",
].join("\n");

const DEMO_V1_FILES = [
  {
    path: "index.html",
    content: demoIndexHtml(
      1,
      "Hello from inside a capsule",
      "This mini site was packed into one CAP1 file, hash-verified, and " +
        "rendered in a sandboxed iframe. It needs no network at all: the " +
        "markup, stylesheet, script and data below all travelled together, " +
        "compressed, with a manifest that pins every file to its SHA-256."
    ),
  },
  { path: "style.css", content: demoCss("#0f5c4d", "#0f5c4d") },
  { path: "app.js", content: DEMO_APP_JS },
  {
    path: "data.json",
    content: JSON.stringify(
      {
        title: "Mini Site",
        items: [
          "HTML, CSS, JS and data in one signed file",
          "Every file verified against its SHA-256 before rendering",
          "Runs fully offline — no requests, no cache roulette",
          "Carries an expiry, so stale copies refuse to run",
          "Updates arrive as small deltas, not full reloads",
        ],
      },
      null,
      2
    ),
  },
  {
    path: "legacy.txt",
    content:
      "Legacy file shipped in v1. The v2 delta tombstones (deletes) it, " +
      "which is how a capsule removes a file without re-sending the site.\n",
  },
];

/* v2 as a full file set (for the full-vs-delta size comparison). */
const DEMO_V2_FILES = [
  {
    path: "index.html",
    content: demoIndexHtml(
      2,
      "Updated by delta, not by reload",
      "Only the changed files travelled: this page, the stylesheet and the " +
        "data. app.js was already on the device and was not re-sent, and " +
        "legacy.txt was deleted by a tombstone in the delta. Version " +
        "negotiation picked the delta because the runtime knew the base."
    ),
  },
  { path: "style.css", content: demoCss("#8a3b12", "#8a3b12") },
  { path: "app.js", content: DEMO_APP_JS },
  {
    path: "data.json",
    content: JSON.stringify(
      {
        title: "Mini Site",
        items: [
          "HTML, CSS, JS and data in one signed file",
          "Every file verified against its SHA-256 before rendering",
          "Runs fully offline — no requests, no cache roulette",
          "Carries an expiry, so stale copies refuse to run",
          "Updates arrive as small deltas, not full reloads",
          "This v2 arrived as a delta on reconnect",
        ],
      },
      null,
      2
    ),
  },
];

/* The v2 delta: changed/added files only, plus a tombstone. */
const DEMO_DELTA_FILES = [
  DEMO_V2_FILES[0],
  DEMO_V2_FILES[1],
  DEMO_V2_FILES[3],
  { path: "legacy.txt", deleted: true },
];

/* ------------------------------------------------------------------ */
/* Byte / crypto helpers                                               */
/* ------------------------------------------------------------------ */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function concatBytes(parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/* Canonical JSON: sorted keys, compact — matches the manifest contract. */
function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(value).sort();
  return (
    "{" +
    keys.map((key) => JSON.stringify(key) + ":" + canonicalJson(value[key])).join(",") +
    "}"
  );
}

async function sha256Hex(bytes) {
  if (!window.crypto || !crypto.subtle) {
    throw new CapsuleError(
      "SubtleCrypto is unavailable in this browser/context, so SHA-256 " +
        "verification cannot run. Serve this page over HTTPS or localhost."
    );
  }
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function streamThrough(stream, bytes) {
  const writer = stream.writable.getWriter();
  /* The reader side surfaces stream errors; swallow the writer-side
     rejection so a corrupt payload cannot become an unhandled rejection. */
  writer.write(bytes).catch(() => {});
  writer.close().catch(() => {});
  const chunks = [];
  const reader = stream.readable.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  return concatBytes(chunks);
}

async function compressZlib(bytes) {
  if (typeof CompressionStream === "undefined") return null;
  /* "deflate" in the Compression Streams API is the zlib wrapper format,
     which is exactly what the CAP1 payload stores. */
  return streamThrough(new CompressionStream("deflate"), bytes);
}

async function decompressZlib(bytes) {
  if (typeof DecompressionStream === "undefined") {
    throw new CapsuleError(
      "DecompressionStream('deflate') is not available in this browser, so " +
        "the zlib capsule payload cannot be decompressed here."
    );
  }
  try {
    return await streamThrough(new DecompressionStream("deflate"), bytes);
  } catch (err) {
    throw new CapsuleError(
      "zlib decompression failed (corrupt or tampered payload)" +
        (err && err.message ? ": " + err.message : "")
    );
  }
}

function mimeFor(path) {
  if (path.endsWith(".html")) return "text/html";
  if (path.endsWith(".css")) return "text/css";
  if (path.endsWith(".js")) return "text/javascript";
  if (path.endsWith(".json")) return "application/json";
  if (path.endsWith(".txt")) return "text/plain";
  return "application/octet-stream";
}

function assertSafePath(path) {
  if (
    typeof path !== "string" ||
    path.length === 0 ||
    path.startsWith("/") ||
    path.includes("\\") ||
    path.split("/").includes("..")
  ) {
    throw new CapsuleError("unsafe file path in manifest: " + JSON.stringify(path));
  }
}

/* ------------------------------------------------------------------ */
/* Pack (demo capsules only — real packing/signing needs a real key)   */
/* ------------------------------------------------------------------ */

async function packDemoCapsule({ kind, version, baseVersion, files, expiresAt }) {
  const entries = [];
  const payloadParts = [];
  let offset = 0;
  let rawBytes = 0;
  let compressed = true;

  for (const file of files) {
    assertSafePath(file.path);
    if (file.deleted) {
      entries.push({
        path: file.path,
        sha256: await sha256Hex(new Uint8Array(0)),
        size: 0,
        stored: 0,
        offset,
        mime: mimeFor(file.path),
        deleted: true,
      });
      continue;
    }
    const raw = encoder.encode(file.content);
    rawBytes += raw.length;
    const stored = await compressZlib(raw);
    const payload = stored === null ? raw : stored;
    if (stored === null) compressed = false;
    entries.push({
      path: file.path,
      sha256: await sha256Hex(raw),
      size: raw.length,
      stored: payload.length,
      offset,
      mime: mimeFor(file.path),
      deleted: false,
    });
    payloadParts.push(payload);
    offset += payload.length;
  }

  const now = Math.floor(Date.now() / 1000);
  const manifest = {
    format: 1,
    kind,
    name: DEMO_NAME,
    version,
    base_version: baseVersion,
    created_at: now,
    expires_at: expiresAt === undefined ? now + 7 * 24 * 3600 : expiresAt,
    entry: "index.html",
    /* Demo placeholder publisher key (32 zero bytes) — not a real key. */
    publisher: bytesToBase64(new Uint8Array(32)),
    files: entries,
  };
  manifest.manifest_hash = await sha256Hex(encoder.encode(canonicalJson(manifest)));

  const manifestBytes = encoder.encode(canonicalJson(manifest));
  const headerLen = new Uint8Array(4);
  new DataView(headerLen.buffer).setUint32(0, manifestBytes.length, false);
  const payload = concatBytes(payloadParts);
  /* Demo placeholder signature (64 zero bytes). A real capsule is signed
     with Ed25519 over everything before the signature. */
  const signature = new Uint8Array(64);
  const bytes = concatBytes([
    encoder.encode("CAP1"),
    headerLen,
    manifestBytes,
    payload,
    signature,
  ]);
  return { bytes, manifest, rawBytes, compressed };
}

/* ------------------------------------------------------------------ */
/* Parse + verify (shared by demo bytes and loaded .capsule files)     */
/* ------------------------------------------------------------------ */

function isUnsupportedCryptoError(err) {
  return (
    err &&
    (err.name === "NotSupportedError" ||
      /unsupported|not supported|unrecognized|unknown algorithm/i.test(String(err.message || err)))
  );
}

async function verifySignature(bytes, manifest, demo) {
  if (demo) {
    return HASH_ONLY_LABEL + " (demo placeholder signature)";
  }
  let publicKey;
  try {
    publicKey = base64ToBytes(manifest.publisher || "");
  } catch (err) {
    throw new CapsuleError("publisher key in manifest is not valid base64");
  }
  if (publicKey.length !== 32) {
    throw new CapsuleError("publisher key must be a 32-byte Ed25519 public key");
  }
  const signed = bytes.subarray(0, bytes.length - 64);
  const signature = bytes.subarray(bytes.length - 64);
  let key;
  try {
    key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, [
      "verify",
    ]);
  } catch (err) {
    if (isUnsupportedCryptoError(err)) return HASH_ONLY_LABEL;
    throw new CapsuleError("could not import Ed25519 publisher key: " + err.message);
  }
  let ok;
  try {
    ok = await crypto.subtle.verify({ name: "Ed25519" }, key, signature, signed);
  } catch (err) {
    if (isUnsupportedCryptoError(err)) return HASH_ONLY_LABEL;
    throw new CapsuleError("Ed25519 verification errored: " + err.message);
  }
  if (!ok) throw new CapsuleError("Ed25519 signature verification FAILED — capsule rejected");
  return "Ed25519 signature verified via SubtleCrypto";
}

async function parseAndVerifyCapsule(bytes, options) {
  const demo = Boolean(options && options.demo);
  const payloadRaw = Boolean(options && options.payloadRaw);
  if (bytes.length < 4 + 4 + 64) throw new CapsuleError("file too short to be a capsule");
  const magic = decoder.decode(bytes.subarray(0, 4));
  if (magic !== "CAP1") throw new CapsuleError("bad magic " + JSON.stringify(magic) + " (expected CAP1)");
  const headerLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(4, false);
  const manifestStart = 8;
  const payloadStart = manifestStart + headerLen;
  const payloadEnd = bytes.length - 64;
  if (headerLen <= 0 || payloadStart > payloadEnd) {
    throw new CapsuleError("manifest length out of bounds");
  }
  let manifest;
  try {
    manifest = JSON.parse(decoder.decode(bytes.subarray(manifestStart, payloadStart)));
  } catch (err) {
    throw new CapsuleError("manifest is not valid JSON: " + err.message);
  }
  if (manifest.format !== 1) {
    throw new CapsuleError("unsupported capsule format " + JSON.stringify(manifest.format));
  }
  if (manifest.kind !== "full" && manifest.kind !== "delta") {
    throw new CapsuleError("unknown capsule kind " + JSON.stringify(manifest.kind));
  }
  if (!Array.isArray(manifest.files)) throw new CapsuleError("manifest has no files list");

  const claimedHash = manifest.manifest_hash;
  const unsignedManifest = Object.assign({}, manifest);
  delete unsignedManifest.manifest_hash;
  const actualHash = await sha256Hex(encoder.encode(canonicalJson(unsignedManifest)));
  if (claimedHash !== actualHash) {
    throw new CapsuleError("manifest_hash mismatch — manifest was tampered with");
  }

  if (manifest.expires_at !== null && manifest.expires_at !== undefined) {
    const now = Math.floor(Date.now() / 1000);
    if (now > manifest.expires_at) {
      throw new CapsuleError(
        "capsule expired at " + new Date(manifest.expires_at * 1000).toISOString() + " — rejected"
      );
    }
  }

  const verifyLabel = await verifySignature(bytes, manifest, demo);

  const files = new Map();
  for (const entry of manifest.files) {
    assertSafePath(entry.path);
    if (entry.deleted) {
      if (entry.stored !== 0) throw new CapsuleError("tombstone " + entry.path + " must have stored=0");
      files.set(entry.path, { deleted: true, mime: entry.mime });
      continue;
    }
    const start = payloadStart + entry.offset;
    const end = start + entry.stored;
    if (
      !Number.isInteger(entry.offset) || !Number.isInteger(entry.stored) ||
      entry.offset < 0 || entry.stored < 0 || end > payloadEnd
    ) {
      throw new CapsuleError("file " + entry.path + " points outside the payload");
    }
    const storedBytes = bytes.subarray(start, end);
    const raw = payloadRaw ? storedBytes : await decompressZlib(storedBytes);
    if (raw.length !== entry.size) {
      throw new CapsuleError(
        "file " + entry.path + " size mismatch (manifest " + entry.size + ", actual " + raw.length + ")"
      );
    }
    const digest = await sha256Hex(raw);
    if (digest !== entry.sha256) {
      throw new CapsuleError("SHA-256 mismatch for " + entry.path + " — file was tampered with");
    }
    files.set(entry.path, {
      deleted: false,
      mime: entry.mime || mimeFor(entry.path),
      bytes: raw,
      text: decoder.decode(raw),
    });
  }

  if (manifest.kind === "full") {
    const entryFile = files.get(manifest.entry || "index.html");
    if (!entryFile || entryFile.deleted) {
      throw new CapsuleError("entry file " + JSON.stringify(manifest.entry) + " missing from full capsule");
    }
  }
  return { manifest, files, verifyLabel };
}

/* ------------------------------------------------------------------ */
/* Version negotiation + delta apply (mirrors CONTRACT.md rules)       */
/* ------------------------------------------------------------------ */

function negotiate(clientState, serverManifest) {
  const to = serverManifest.version;
  const from = clientState.version === undefined ? null : clientState.version;
  if (clientState.runtime < serverManifest.format) {
    return {
      action: "incompatible",
      from,
      to,
      reason: "runtime format " + clientState.runtime + " < capsule format " + serverManifest.format,
    };
  }
  const now = Math.floor(Date.now() / 1000);
  if (serverManifest.expires_at && now > serverManifest.expires_at) {
    return { action: "full", from, to, reason: "server capsule expired — full download required" };
  }
  if (from === to) {
    return { action: "up-to-date", from, to, reason: "client already has v" + to };
  }
  const deltaFrom = serverManifest.delta_available_from || [];
  if (from !== null && deltaFrom.includes(from)) {
    return { action: "delta", from, to, reason: "delta available from v" + from + " to v" + to };
  }
  return {
    action: "full",
    from,
    to,
    reason: from === null ? "no capsule installed" : "no delta from v" + from,
  };
}

function applyDelta(installed, delta) {
  if (delta.manifest.kind !== "delta") throw new CapsuleError("capsule is not a delta");
  if (delta.manifest.name !== installed.name) {
    throw new CapsuleError(
      "delta is for " + JSON.stringify(delta.manifest.name) + ", installed is " + JSON.stringify(installed.name)
    );
  }
  if (delta.manifest.base_version !== installed.version) {
    throw new CapsuleError(
      "delta base_version " + delta.manifest.base_version +
        " does not match installed v" + installed.version
    );
  }
  const merged = new Map(installed.files);
  const changed = [];
  for (const [path, file] of delta.files) {
    if (file.deleted) {
      merged.delete(path);
      changed.push(path + " (deleted)");
    } else {
      merged.set(path, file);
      changed.push(path);
    }
  }
  return {
    name: installed.name,
    version: delta.manifest.version,
    entry: delta.manifest.entry || installed.entry,
    files: merged,
    changed,
  };
}

/* ------------------------------------------------------------------ */
/* Rendering: inline CSS/JS/data into a sandboxed iframe srcdoc        */
/* ------------------------------------------------------------------ */

function escapeClosingTag(text, tag) {
  return text.replace(new RegExp("</" + tag, "gi"), "<\\/" + tag);
}

function buildSrcdoc(installed, note) {
  const entryPath = installed.entry || "index.html";
  const entry = installed.files.get(entryPath);
  if (!entry || entry.deleted) {
    throw new CapsuleError("entry file " + entryPath + " not present to render");
  }
  let html = entry.text;

  /* Inline local stylesheets: <link rel="stylesheet" href="style.css"> */
  html = html.replace(/<link\b[^>]*>/gi, (tag) => {
    const hrefMatch = tag.match(/href\s*=\s*["']([^"']+)["']/i);
    if (!hrefMatch) return tag;
    const css = installed.files.get(hrefMatch[1]);
    if (!css || css.deleted) return "";
    return "<style>\n" + escapeClosingTag(css.text, "style") + "\n</style>";
  });

  /* Data payload for the site script, including the offline note. */
  let data = {};
  const dataFile = installed.files.get("data.json");
  if (dataFile && !dataFile.deleted) {
    try {
      data = JSON.parse(dataFile.text);
    } catch (err) {
      data = {};
    }
  }
  data._note = note || "";
  data._capsule = { name: installed.name, version: installed.version };
  const dataScript =
    "<script>window.__CAPSULE_DATA__ = " +
    escapeClosingTag(JSON.stringify(data), "script") +
    ";</" + "script>";

  /* Inline local scripts: <script src="app.js"></script> */
  let inlinedScript = false;
  html = html.replace(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>\s*<\/script>/gi, (tag, src) => {
    const js = installed.files.get(src);
    if (!js || js.deleted) return "";
    inlinedScript = true;
    return dataScript + "\n<script>\n" + escapeClosingTag(js.text, "script") + "\n</" + "script>";
  });
  if (!inlinedScript) {
    html = html.includes("</body>")
      ? html.replace("</body>", dataScript + "</body>")
      : html + dataScript;
  }
  return html;
}

/* ------------------------------------------------------------------ */
/* UI wiring                                                           */
/* ------------------------------------------------------------------ */

const els = {};
let installed = null; /* { name, version, entry, files: Map } */
let demoCapsules = null; /* { v1, delta, fullV2, expired } packed bytes */
let busy = false;

function log(message, kind) {
  const item = document.createElement("li");
  if (kind) item.className = "log-" + kind;
  item.textContent = message;
  els.log.appendChild(item);
  els.log.scrollTop = els.log.scrollHeight;
}

function showBanner(message, ok) {
  els.banner.textContent = message;
  els.banner.className = ok ? "banner banner-ok" : "banner";
  els.banner.hidden = false;
}

function hideBanner() {
  els.banner.hidden = true;
  els.banner.textContent = "";
}

async function withBusy(label, work) {
  if (busy) return;
  busy = true;
  els.loadingText.textContent = label;
  els.loading.hidden = false;
  document.body.setAttribute("aria-busy", "true");
  for (const button of document.querySelectorAll("button")) button.disabled = true;
  try {
    await work();
  } finally {
    busy = false;
    els.loading.hidden = true;
    document.body.removeAttribute("aria-busy");
    for (const button of document.querySelectorAll("button")) button.disabled = false;
  }
}

function formatBytes(count) {
  return count.toLocaleString("en-US") + " B";
}

function updateStats() {
  if (!demoCapsules) return;
  const raw = demoCapsules.v1.rawBytes;
  const capsule = demoCapsules.v1.bytes.length;
  const delta = demoCapsules.delta.bytes.length;
  const full = demoCapsules.fullV2.bytes.length;
  els.statRaw.textContent = formatBytes(raw);
  els.statCapsule.textContent = formatBytes(capsule);
  els.statDelta.textContent = formatBytes(delta);
  els.statFull.textContent = formatBytes(full);
  const saving = full > 0 ? Math.round((1 - delta / full) * 100) : 0;
  els.statSaving.textContent = saving + "% smaller (" + formatBytes(full - delta) + " saved)";
}

function renderInstalled(verifyLabel) {
  const note = els.noteInput.value;
  els.frame.srcdoc = buildSrcdoc(installed, note);
  els.versionLabel.textContent = installed.name + " v" + installed.version;
  els.previewMeta.textContent =
    installed.name + " v" + installed.version + " · sandboxed iframe · CSS/JS/data inlined";
  if (verifyLabel) els.verifyLabel.textContent = verifyLabel;
}

async function ensureDemoCapsules() {
  if (demoCapsules) return demoCapsules;
  const v1 = await packDemoCapsule({
    kind: "full", version: 1, baseVersion: null, files: DEMO_V1_FILES,
  });
  const delta = await packDemoCapsule({
    kind: "delta", version: 2, baseVersion: 1, files: DEMO_DELTA_FILES,
  });
  const fullV2 = await packDemoCapsule({
    kind: "full", version: 2, baseVersion: null, files: DEMO_V2_FILES,
  });
  const expired = await packDemoCapsule({
    kind: "full",
    version: 1,
    baseVersion: null,
    files: DEMO_V1_FILES,
    expiresAt: Math.floor(Date.now() / 1000) - 3600,
  });
  demoCapsules = { v1, delta, fullV2, expired };
  updateStats();
  return demoCapsules;
}

function demoParseOptions(packed) {
  return { demo: true, payloadRaw: !packed.compressed };
}

async function packAndInstallDemo() {
  await withBusy("Packing demo capsule…", async () => {
    hideBanner();
    const capsules = await ensureDemoCapsules();
    log(
      "Packed demo data generated in-page: " + DEMO_NAME + " v1, " +
        formatBytes(capsules.v1.bytes.length) + " capsule vs " +
        formatBytes(capsules.v1.rawBytes) + " raw" +
        (capsules.v1.compressed ? " (zlib payload)." : " (CompressionStream unavailable — payload stored raw in this browser).")
    );
    const parsed = await parseAndVerifyCapsule(capsules.v1.bytes, demoParseOptions(capsules.v1));
    log("Verified manifest_hash and SHA-256 for " + parsed.files.size + " files. " + parsed.verifyLabel + ".");
    installed = {
      name: parsed.manifest.name,
      version: parsed.manifest.version,
      entry: parsed.manifest.entry,
      files: parsed.files,
    };
    renderInstalled(parsed.verifyLabel);
    showBanner("Demo capsule v1 installed and rendering offline-capable in the preview.", true);
    log("Installed " + installed.name + " v1. Toggle offline, edit the note, then reconnect.", "ok");
  });
}

async function loadCapsuleFile(file) {
  await withBusy("Verifying " + file.name + "…", async () => {
    hideBanner();
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const parsed = await parseAndVerifyCapsule(bytes, { demo: false });
      log(
        "Loaded " + file.name + ": " + parsed.manifest.name + " v" + parsed.manifest.version +
          " (" + parsed.manifest.kind + "), " + parsed.files.size + " files, " +
          formatBytes(bytes.length) + ". " + parsed.verifyLabel + "."
      );
      if (parsed.manifest.kind === "delta") {
        if (!installed) throw new CapsuleError("delta capsule needs an installed base capsule first");
        installed = applyDelta(installed, parsed);
        log("Applied delta. Changed: " + installed.changed.join(", ") + ".", "ok");
      } else {
        installed = {
          name: parsed.manifest.name,
          version: parsed.manifest.version,
          entry: parsed.manifest.entry,
          files: parsed.files,
        };
      }
      renderInstalled(parsed.verifyLabel);
      showBanner("Capsule verified and installed: " + installed.name + " v" + installed.version + ".", true);
    } catch (err) {
      showBanner("Capsule rejected: " + err.message + " Installed site unchanged.");
      log("Rejected " + file.name + ": " + err.message, "error");
    }
  });
}

async function runSync() {
  if (!els.onlineToggle.checked) {
    log("Sync skipped: still offline. Reconnect to negotiate versions.", "error");
    return;
  }
  await withBusy("Negotiating versions…", async () => {
    hideBanner();
    const capsules = await ensureDemoCapsules();
    const server = {
      name: DEMO_NAME,
      version: 2,
      format: 1,
      expires_at: capsules.fullV2.manifest.expires_at,
      delta_available_from: [1],
    };
    /* Negotiation sim probes: same rules, four simulated clients. */
    const probes = [
      { label: "client already on v2", state: { name: DEMO_NAME, version: 2, runtime: RUNTIME_FORMAT, caps: [] } },
      { label: "client on v1, delta known", state: { name: DEMO_NAME, version: 1, runtime: RUNTIME_FORMAT, caps: [] } },
      { label: "fresh client, nothing installed", state: { name: DEMO_NAME, version: null, runtime: RUNTIME_FORMAT, caps: [] } },
      { label: "old runtime", state: { name: DEMO_NAME, version: 1, runtime: 0, caps: [] } },
    ];
    for (const probe of probes) {
      const result = negotiate(probe.state, server);
      log("negotiation sim [" + probe.label + "] -> " + result.action + " (" + result.reason + ")");
    }

    if (!installed || installed.name !== DEMO_NAME) {
      log("This client has no " + DEMO_NAME + " capsule installed, so negotiation says: full. Pack the demo v1 first.", "error");
      showBanner("Nothing to sync yet — pack the demo v1 capsule first.");
      return;
    }
    const decision = negotiate(
      { name: installed.name, version: installed.version, runtime: RUNTIME_FORMAT, caps: [] },
      server
    );
    log("negotiation [this client v" + installed.version + "] -> " + decision.action + " (" + decision.reason + ")");
    if (decision.action === "up-to-date") {
      showBanner("Already up-to-date on v" + installed.version + " — nothing downloaded.", true);
      return;
    }
    if (decision.action !== "delta") {
      showBanner("Negotiation chose " + decision.action + ": " + decision.reason);
      return;
    }
    const parsedDelta = await parseAndVerifyCapsule(capsules.delta.bytes, demoParseOptions(capsules.delta));
    log(
      "Delta capsule verified (" + formatBytes(capsules.delta.bytes.length) +
        " vs " + formatBytes(capsules.fullV2.bytes.length) + " full). " + parsedDelta.verifyLabel + "."
    );
    installed = applyDelta(installed, parsedDelta);
    renderInstalled(parsedDelta.verifyLabel);
    showBanner(
      "Updated to v2 via delta (" + formatBytes(capsules.delta.bytes.length) +
        " instead of " + formatBytes(capsules.fullV2.bytes.length) + " full).",
      true
    );
    log("Delta applied. Changed: " + installed.changed.join(", ") + ". Now rendering v2.", "ok");
  });
}

async function tamperDemo() {
  await withBusy("Tampering with payload…", async () => {
    hideBanner();
    const capsules = await ensureDemoCapsules();
    const tampered = new Uint8Array(capsules.v1.bytes);
    /* Flip the last payload byte (just before the 64-byte signature). */
    tampered[tampered.length - 65] ^= 0xff;
    log("Tamper demo: flipped one payload byte, manifest untouched. Verifying…");
    try {
      await parseAndVerifyCapsule(tampered, demoParseOptions(capsules.v1));
      showBanner("UNEXPECTED: tampered capsule passed verification. This is a bug.");
      log("Tampered capsule was NOT rejected — bug.", "error");
    } catch (err) {
      showBanner("Tamper rejected: " + err.message + " Installed site unchanged.");
      log("Tamper rejected: " + err.message, "error");
    }
  });
}

async function expiryDemo() {
  await withBusy("Loading expired capsule…", async () => {
    hideBanner();
    const capsules = await ensureDemoCapsules();
    log("Expiry demo: demo capsule whose expires_at is one hour in the past. Verifying…");
    try {
      await parseAndVerifyCapsule(capsules.expired.bytes, demoParseOptions(capsules.expired));
      showBanner("UNEXPECTED: expired capsule passed verification. This is a bug.");
      log("Expired capsule was NOT rejected — bug.", "error");
    } catch (err) {
      showBanner("Expired capsule rejected: " + err.message + " Installed site unchanged.");
      log("Expired capsule rejected: " + err.message, "error");
    }
  });
}

function setConnectionUi(online) {
  els.connectionLabel.textContent = online ? "Online" : "Offline";
  els.connectionLabel.className = "pill " + (online ? "pill-online" : "pill-offline");
}

function init() {
  els.frame = document.getElementById("site-frame");
  els.log = document.getElementById("log");
  els.banner = document.getElementById("banner");
  els.loading = document.getElementById("loading");
  els.loadingText = document.getElementById("loading-text");
  els.connectionLabel = document.getElementById("connection-label");
  els.versionLabel = document.getElementById("version-label");
  els.verifyLabel = document.getElementById("verify-label");
  els.previewMeta = document.getElementById("preview-meta");
  els.onlineToggle = document.getElementById("online-toggle");
  els.noteInput = document.getElementById("note-input");
  els.noteStatus = document.getElementById("note-status");
  els.statRaw = document.getElementById("stat-raw");
  els.statCapsule = document.getElementById("stat-capsule");
  els.statDelta = document.getElementById("stat-delta");
  els.statFull = document.getElementById("stat-full");
  els.statSaving = document.getElementById("stat-saving");

  const savedNote = window.localStorage.getItem(NOTE_KEY);
  if (savedNote) {
    els.noteInput.value = savedNote;
    els.noteStatus.textContent = "Note restored from localStorage.";
  }

  document.getElementById("pack-demo").addEventListener("click", () => {
    packAndInstallDemo().catch((err) => {
      showBanner("Packing failed: " + err.message);
      log("Packing failed: " + err.message, "error");
    });
  });

  document.getElementById("load-file").addEventListener("change", (event) => {
    const file = event.target.files && event.target.files[0];
    if (file) loadCapsuleFile(file);
    event.target.value = "";
  });

  document.getElementById("sync-btn").addEventListener("click", () => {
    runSync().catch((err) => {
      showBanner("Sync failed: " + err.message);
      log("Sync failed: " + err.message, "error");
    });
  });
  document.getElementById("tamper-btn").addEventListener("click", () => {
    tamperDemo().catch((err) => log("Tamper demo failed: " + err.message, "error"));
  });
  document.getElementById("expiry-btn").addEventListener("click", () => {
    expiryDemo().catch((err) => log("Expiry demo failed: " + err.message, "error"));
  });

  els.onlineToggle.addEventListener("change", () => {
    const online = els.onlineToggle.checked;
    setConnectionUi(online);
    if (!online) {
      log("Offline. The installed capsule keeps running; edits save to localStorage.");
      els.noteInput.focus();
    } else {
      log("Reconnected. Running version negotiation…");
      runSync().catch((err) => {
        showBanner("Sync failed: " + err.message);
        log("Sync failed: " + err.message, "error");
      });
    }
  });

  let noteTimer = null;
  els.noteInput.addEventListener("input", () => {
    window.clearTimeout(noteTimer);
    noteTimer = window.setTimeout(() => {
      window.localStorage.setItem(NOTE_KEY, els.noteInput.value);
      els.noteStatus.textContent =
        "Note saved to localStorage at " + new Date().toLocaleTimeString() +
        (els.onlineToggle.checked ? "." : " (offline — it will still be here after reconnect).");
      if (installed) renderInstalled(null);
    }, 350);
  });

  setConnectionUi(true);
  log("Runtime ready. Packing the built-in demo capsule…");
  packAndInstallDemo().catch((err) => {
    showBanner("Demo pack failed: " + err.message);
    log("Demo pack failed: " + err.message, "error");
  });
}

document.addEventListener("DOMContentLoaded", init);
