"""Validate generated native site policies without a target build."""

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


GENERATOR = Path(__file__).resolve().parents[2] / "scripts/tcg-helper-specialization-registry.py"
spec = importlib.util.spec_from_file_location("helper_registry", GENERATOR)
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)


class SelectedSitesTest(unittest.TestCase):
    row = dict(pc=1, cs_base=2, flags=3, cflags=4, ordinal=0, symbol="first")
    indices = {"first": 3, "second": 7}

    def test_sorted_unique_contexts_and_ordinals(self):
        rows = [dict(self.row, ordinal=1, symbol="second"), self.row]
        self.assertEqual(registry.selected_site_keys(rows, self.indices),
                         [((1, 2, 3, 4, 0), 3), ((1, 2, 3, 4, 1), 7)])
        self.assertEqual(registry.selected_site_keys([], self.indices), [])

    def test_rejects_duplicate_site_even_with_another_symbol(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            registry.selected_site_keys([self.row, dict(self.row, symbol="second")], self.indices)

    def test_rejects_unusable_sites(self):
        for invalid in (dict(pc=-1), dict(cs_base=1 << 64), dict(flags=True),
                        dict(cflags=1 << 32), dict(cflags=0x20000), dict(ordinal=1 << 32),
                        dict(symbol="unknown"), dict(symbol=None), dict(extra=1)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                registry.selected_site_keys([self.row | invalid], self.indices)

    def test_global_and_explicit_empty_policy_have_different_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            obj = path / "variant.o"
            obj.write_bytes(b"registry fixture")
            row = dict(helper="helper_shift", symbol="scopt_spec_helper_shift_a1_i32_1",
                       constants={"1": 1}, object=obj.name,
                       sha256=hashlib.sha256(obj.read_bytes()).hexdigest())
            manifest = path / "variants.json"
            manifest.write_text(json.dumps({"variants": [row]}))
            self.assertNotIn("register_helper_specialization_sites", registry.generate(manifest))
            manifest.write_text(json.dumps({"variants": [row], "selected_sites": []}))
            self.assertIn("register_helper_specialization_sites(NULL, 0)", registry.generate(manifest))


if __name__ == "__main__":
    unittest.main()
