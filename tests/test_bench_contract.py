"""Slice B contract tests: SPEC.md, example site, benchmark.

Light by design and must pass without capsule.core (Slice A): nothing
here imports the core. The benchmark is exercised through its fallback
accounting path / schema, whichever mode the current tree supports.
"""

import importlib.util
import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SITE = REPO_ROOT / "examples" / "mini-site"
EXAMPLE_FILES = ["index.html", "style.css", "app.js", "data.json"]


def load_benchmark():
    spec = importlib.util.spec_from_file_location(
        "capsule_benchmark", REPO_ROOT / "bench" / "benchmark.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def assert_results_schema(test, results):
    test.assertEqual(results["schema_version"], 1)
    test.assertIn(results["mode"], ("core", "fallback-zlib-accounting"))
    test.assertIsInstance(results["core_available"], bool)
    test.assertIsInstance(results["core_message"], str)
    test.assertTrue(results["core_message"])
    test.assertIsInstance(results["methodology"], list)
    test.assertTrue(results["methodology"])

    metrics = results["metrics"]
    test.assertEqual(metrics["file_count"], len(EXAMPLE_FILES))
    test.assertGreater(metrics["raw_page_weight_bytes"], 0)
    test.assertGreater(metrics["zlib_bundle_bytes"], 0)
    test.assertGreater(metrics["capsule_or_bundle_size_bytes"], 0)
    test.assertIsInstance(metrics["capsule_or_bundle_kind"], str)
    if results["mode"] == "fallback-zlib-accounting":
        # Fallback numbers must be labelled as estimates, never passed
        # off as real capsule measurements.
        test.assertIn("fallback", metrics["capsule_or_bundle_kind"])
        test.assertIn("estimated", metrics["delta"]["basis"])

    delta = metrics["delta"]
    test.assertIn(delta["changed_file"], EXAMPLE_FILES)
    test.assertGreater(delta["delta_bytes"], 0)
    test.assertGreater(delta["full_bytes"], 0)
    # A one-file change must ship fewer bytes than the full site.
    test.assertLess(delta["delta_bytes"], delta["full_bytes"])
    test.assertLess(delta["delta_ratio_of_full"], 1)

    proxy = metrics["offline_load_proxy"]
    test.assertGreater(proxy["iterations"], 0)
    test.assertGreaterEqual(proxy["mean_ms"], 0)
    test.assertIn("decompress", proxy["description"])


class TestSpec(unittest.TestCase):
    def test_spec_exists_with_required_sections(self):
        spec = REPO_ROOT / "SPEC.md"
        self.assertTrue(spec.is_file(), "SPEC.md missing")
        text = spec.read_text(encoding="utf-8")
        lowered = text.lower()
        for needle in (
            "abstract",
            "terminology",
            "byte layout",
            "cap1",
            "manifest",
            "signing",
            "verification",
            "expiry",
            "delta",
            "negotiat",
            "trust model",
            "bootstrap",
            "security considerations",
            "honest limits",
            "not constant-time",
            "manifest_hash",
            "base_version",
            "tombstone",
            "incompatible",
            "up-to-date",
        ):
            self.assertIn(needle, lowered, f"SPEC.md missing: {needle}")

    def test_spec_states_bootstrap_not_solved(self):
        text = (REPO_ROOT / "SPEC.md").read_text(encoding="utf-8").lower()
        self.assertRegex(text, r"bootstrap[^\n]*not solved|not.*solve.*bootstrap|does not solve")


class TestExampleSite(unittest.TestCase):
    def test_example_files_exist(self):
        for name in EXAMPLE_FILES:
            self.assertTrue((SITE / name).is_file(), f"missing {name}")

    def test_no_external_resources(self):
        external = re.compile(
            r"https?://|//cdn\.|url\(\s*['\"]?//|"
            r"(?:src|href)\s*=\s*['\"]//", re.IGNORECASE)
        for name in EXAMPLE_FILES:
            text = (SITE / name).read_text(encoding="utf-8")
            self.assertIsNone(external.search(text),
                              f"{name} references an external resource")

    def test_index_wires_local_assets(self):
        html = (SITE / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="style.css"', html)
        self.assertIn('src="app.js"', html)

    def test_data_json_valid_and_labelled_sample(self):
        data = json.loads((SITE / "data.json").read_text(encoding="utf-8"))
        self.assertIn("version", data)
        self.assertTrue(data["days"])
        for day in data["days"]:
            self.assertIn("condition", day)
            self.assertIn("high", day)
            self.assertIn("low", day)
        self.assertIn("sample", json.dumps(data).lower())


class TestBenchmark(unittest.TestCase):
    def test_benchmark_script_contract(self):
        script = REPO_ROOT / "bench" / "benchmark.py"
        self.assertTrue(script.is_file(), "bench/benchmark.py missing")
        text = script.read_text(encoding="utf-8")
        self.assertIn("--quick", text)
        self.assertIn("capsule.core", text)
        self.assertIn("fallback", text.lower())
        self.assertIn("results.json", text)

    def test_collect_metrics_quick_schema(self):
        benchmark = load_benchmark()
        results = benchmark.collect_metrics(SITE, quick=True)
        assert_results_schema(self, results)
        self.assertTrue(results["quick"])
        self.assertEqual(
            results["metrics"]["offline_load_proxy"]["iterations"], 50)

    def test_results_json_schema_if_present(self):
        results_path = REPO_ROOT / "bench" / "results.json"
        if not results_path.is_file():
            self.skipTest("bench/results.json not generated yet")
        results = json.loads(results_path.read_text(encoding="utf-8"))
        assert_results_schema(self, results)

    def test_raw_weight_matches_example_files(self):
        benchmark = load_benchmark()
        results = benchmark.collect_metrics(SITE, quick=True)
        expected = sum((SITE / name).stat().st_size
                       for name in EXAMPLE_FILES)
        self.assertEqual(
            results["metrics"]["raw_page_weight_bytes"], expected)


if __name__ == "__main__":
    unittest.main()
