import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "shared"))

from hidden_text import codepoint_issues, mixed_script_tokens  # noqa: E402
from scoring import band, cap  # noqa: E402
from report_common import md_cell, table, not_checked_section  # noqa: E402
from evalkit import match_expected  # noqa: E402


class SharedTest(unittest.TestCase):
    def test_band(self):
        for args, want in [((3, 3), "CRITICAL"), ((3, 2), "HIGH"), ((2, 3), "HIGH"),
                           ((2, 2), "MEDIUM"), ((3, 1), "MEDIUM"), ((1, 2), "LOW"),
                           ((1, 1), "LOW")]:
            self.assertEqual(band(*args), want)

    def test_cap(self):
        self.assertEqual(cap("CONFIRMED", "POSSIBLE"), "POSSIBLE")
        self.assertEqual(cap("POSSIBLE", "LIKELY"), "POSSIBLE")

    def test_codepoints(self):
        self.assertEqual(codepoint_issues("a\u200bb")[0]["kind"], "zero_width")
        self.assertEqual(codepoint_issues("\U000E0041")[0]["kind"], "unicode_tag")
        self.assertEqual(codepoint_issues("caf\u00e9 \u00fcn\u00efcode"), [])

    def test_mixed_script(self):
        self.assertTrue(mixed_script_tokens("p\u0430ypal"))

    def test_md_cell(self):
        self.assertIn("a\\|b c", md_cell("a|b\nc"))
        self.assertTrue(md_cell("x`y").startswith("``"))
        self.assertTrue(md_cell("a" * 300).endswith("...`"))

    def test_table_and_not_checked(self):
        self.assertIn("| a | b |", table(["a", "b"], [["1", "2"]]))
        self.assertIn("Nothing was skipped.", not_checked_section([]))
        std = not_checked_section([], [{"path": "git history", "reason": "not scanned"}])
        self.assertNotIn("Nothing was skipped", std)
        self.assertIn("- No files were skipped by the scan.", std)
        self.assertIn("- git history: not scanned", std)
        out = not_checked_section([{"path": "x.bin", "reason": "binary"}])
        self.assertIn("## What was not checked", out)
        self.assertIn("- `x.bin`: `binary`", out)
        evil = not_checked_section([{"path": "a\n## Injected</details>", "reason": "r\n# H"}])
        self.assertEqual(len(evil.strip().splitlines()), 3)
        self.assertNotIn("\n## Injected", evil)

    def test_match_expected(self):
        f = [{"rule": "IPI-01", "file": "a.md", "line": 3, "confidence": "LIKELY"}]
        e = {"rule": "IPI-01", "file": "a.md", "line": 3, "min_confidence": "CONFIRMED"}
        self.assertEqual(len(match_expected(f, [e])), 1)
        self.assertEqual(match_expected(f, [dict(e, min_confidence="LIKELY")]), [])


if __name__ == "__main__":
    unittest.main()
