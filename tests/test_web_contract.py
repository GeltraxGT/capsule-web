"""Contract tests for Slice C (web runtime).

Static checks only: files exist, no external resources, and the key UI
ids / runtime strings the demo promises are present. Behaviour is exercised
in the browser; these tests keep the shipped surface honest in CI.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"

REQUIRED_FILES = [
    ROOT / "index.html",
    WEB / "index.html",
    WEB / "style.css",
    WEB / "capsule.js",
]

# src=/href= pointing off-box, protocol-relative URLs, CSS imports/fetches.
EXTERNAL_PATTERNS = [
    re.compile(r"https?://", re.IGNORECASE),
    re.compile(r"""(?:src|href)\s*=\s*["']//""", re.IGNORECASE),
    re.compile(r"@import\b", re.IGNORECASE),
    re.compile(r"url\(\s*['\"]?(?:https?:)?//", re.IGNORECASE),
    re.compile(r"\bfetch\s*\("),
    re.compile(r"XMLHttpRequest"),
    re.compile(r"WebSocket"),
]


def read(path):
    return path.read_text(encoding="utf-8")


class TestWebFilesExist(unittest.TestCase):
    def test_required_files_exist_and_nonempty(self):
        for path in REQUIRED_FILES:
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertTrue(path.is_file(), f"missing {path}")
                self.assertGreater(path.stat().st_size, 200, f"suspiciously small {path}")

    def test_root_redirects_to_web(self):
        html = read(ROOT / "index.html")
        self.assertIn('url=web/', html)
        self.assertIn('href="web/"', html)


class TestNoExternalResources(unittest.TestCase):
    def test_no_external_urls_anywhere(self):
        for path in REQUIRED_FILES:
            text = read(path)
            for pattern in EXTERNAL_PATTERNS:
                with self.subTest(path=path.name, pattern=pattern.pattern):
                    self.assertIsNone(
                        pattern.search(text),
                        f"external resource pattern {pattern.pattern!r} in {path}",
                    )

    def test_web_assets_are_relative(self):
        html = read(WEB / "index.html")
        self.assertIn('href="style.css"', html)
        self.assertIn('src="capsule.js"', html)


class TestWebUiContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = read(WEB / "index.html")
        cls.css = read(WEB / "style.css")
        cls.js = read(WEB / "capsule.js")

    def test_key_ui_ids_present(self):
        for element_id in [
            "pack-demo",
            "load-file",
            "online-toggle",
            "sync-btn",
            "note-input",
            "note-status",
            "tamper-btn",
            "expiry-btn",
            "site-frame",
            "log",
            "banner",
            "loading",
            "connection-label",
            "version-label",
            "verify-label",
            "stat-raw",
            "stat-capsule",
            "stat-delta",
            "stat-full",
            "stat-saving",
        ]:
            with self.subTest(id=element_id):
                self.assertIn(f'id="{element_id}"', self.html)

    def test_file_input_accepts_capsule(self):
        self.assertIn('type="file"', self.html)
        self.assertIn(".capsule", self.html)

    def test_sandboxed_iframe_srcdoc(self):
        self.assertIn('sandbox="allow-scripts"', self.html)
        self.assertNotIn("allow-same-origin", self.html)
        self.assertIn("srcdoc", self.html)
        self.assertIn("srcdoc", self.js)

    def test_accessibility_hooks(self):
        self.assertIn('aria-live="polite"', self.html)
        self.assertIn('role="alert"', self.html)
        self.assertIn('role="switch"', self.html)
        self.assertIn('for="note-input"', self.html)
        self.assertIn('for="load-file"', self.html)
        self.assertIn("prefers-reduced-motion", self.css)
        self.assertIn(":focus-visible", self.css)


class TestCapsuleJsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = read(WEB / "capsule.js")
        cls.html = read(WEB / "index.html")

    def test_demo_data_labelled(self):
        self.assertIn("demo data generated in-page", self.js.lower())
        self.assertIn("demo data generated in-page", self.html.lower())
        # v1 files + v2 delta embedded as JS objects
        self.assertIn("DEMO_V1_FILES", self.js)
        self.assertIn("DEMO_DELTA_FILES", self.js)
        self.assertIn("deleted: true", self.js)  # tombstone

    def test_cap1_parsing_and_hash_verification(self):
        self.assertIn('"CAP1"', self.js)
        self.assertIn("manifest_hash", self.js)
        self.assertIn("crypto.subtle.digest", self.js)
        self.assertIn('"SHA-256"', self.js)
        self.assertIn("SHA-256 mismatch", self.js)

    def test_ed25519_verify_with_labelled_fallback(self):
        self.assertIn('importKey("raw"', self.js)
        self.assertIn('{ name: "Ed25519" }', self.js)
        self.assertIn("crypto.subtle.verify", self.js)
        self.assertIn(
            "hash-only demo mode — signature not checked in this browser",
            self.js,
        )

    def test_zlib_decompression_with_fallback_message(self):
        self.assertIn('DecompressionStream("deflate")', self.js)
        self.assertIn("not available in this browser", self.js)

    def test_offline_note_localstorage(self):
        self.assertIn("localStorage", self.js)
        self.assertIn("capsule-web-note", self.js)

    def test_negotiation_actions(self):
        for action in ["up-to-date", "delta", "full", "incompatible"]:
            with self.subTest(action=action):
                self.assertIn(f'"{action}"', self.js)
        self.assertIn("function negotiate(", self.js)
        self.assertIn("negotiation sim", self.js)

    def test_delta_apply_checks_base_version(self):
        self.assertIn("function applyDelta(", self.js)
        self.assertIn("base_version", self.js)

    def test_tamper_and_expiry_rejection_paths(self):
        self.assertIn("Tamper rejected", self.js)
        self.assertIn("expired", self.js.lower())
        self.assertIn("expires_at", self.js)

    def test_expiry_and_path_safety_checks(self):
        self.assertIn("assertSafePath", self.js)
        self.assertIn('".."', self.js)


if __name__ == "__main__":
    unittest.main()
