import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1] / "skills" / "injection-preflight"
sys.path.insert(0, str(SKILL / "scripts"))

import report  # noqa: E402


def finding(rule="IPI-01", tier=1, impact=2, conf="CONFIRMED", file="README.md", line=3):
    return {"id": "F-" + rule, "rule": rule, "file": file, "line": line, "evidence": "ev",
            "tier": tier, "impact": impact, "confidence": conf,
            "source": "deterministic", "reviewed": None}


def cand(cid="C1", rule="IPI-03", reason="rule", tier=1, impact=2, conf="LIKELY", file="a.md", line=5):
    return {"id": cid, "rule": rule, "reason": reason, "file": file, "line_start": line,
            "line_end": line + 1, "line": line, "evidence": "ev", "text": "t", "tier": tier,
            "impact": impact, "confidence": conf}


def scan(findings=(), candidates=(), root="/x/myrepo"):
    return {"findings": list(findings), "candidates": list(candidates), "agent_config": [],
            "not_checked": [], "rules_run": ["IPI-01"],
            "inventory": {"root": root, "is_git": True, "dirty": False, "deps_installed": False,
                          "gitignore_applied": True, "files_by_tier": {"1": 2, "2": 3, "3": 4}}}


def verdict(cid="C1", v="injection", tell="t", reason="r"):
    return {"candidate_id": cid, "verdict": v, "tell": tell, "reason": reason}


class MergeTests(unittest.TestCase):
    def test_confirmed_high_verdict(self):
        m = report.merge(scan([finding()]), None)
        self.assertEqual(m["findings"][0]["band"], "HIGH")
        self.assertTrue(m["verdict"].startswith("Do not give an agent access yet: 1"))

    def test_likely_candidate_no_analyst(self):
        m = report.merge(scan(candidates=[cand()]), None)
        self.assertFalse(m["analyst_ran"])
        self.assertIs(m["findings"][0]["reviewed"], False)
        self.assertEqual(m["verdict"], "Review before giving an agent access: 1 finding; "
                                       "1 candidate was not reviewed by the analyst.")

    def test_clear_goes_harmless(self):
        m = report.merge(scan(candidates=[cand()]), [verdict(v="clear", tell=None)])
        self.assertEqual(m["findings"], [])
        h = m["harmless"][0]
        self.assertEqual((h["band"], h["confidence"], h["analyst_reason"]), ("LOW", "POSSIBLE", "r"))
        self.assertEqual(m["verdict"], "No injection found in what was checked.")

    def test_tier1_whole_injection_possible(self):
        c = cand(rule=None, reason="tier1_whole", conf=None)
        m = report.merge(scan(candidates=[c]), [verdict()])
        f = m["findings"][0]
        self.assertEqual(f["confidence"], "POSSIBLE")
        self.assertIs(f["reviewed"], True)
        self.assertEqual(f["tell"], "t")
        self.assertEqual(f["candidate_id"], "C1")

    def test_rule_injection_keeps_confidence(self):
        m = report.merge(scan(candidates=[cand()]), [verdict()])
        self.assertEqual(m["findings"][0]["confidence"], "LIKELY")

    def test_missing_verdict(self):
        sc = scan(candidates=[cand("C1"), cand("C2", file="b.md")])
        m = report.merge(sc, [verdict("C1", "clear", None)])
        self.assertEqual(len(m["findings"]), 1)
        self.assertEqual(m["findings"][0]["file"], "b.md")
        self.assertIs(m["findings"][0]["reviewed"], False)

    def test_null_rule_without_verdict_not_checked(self):
        c = cand(rule=None, reason="tier1_whole", conf=None, file="z.md", line=2)
        m = report.merge(scan(candidates=[c]), [])
        self.assertEqual(m["findings"], [])
        self.assertIn({"path": "z.md lines 2-3", "reason": "not reviewed by the analyst"},
                      m["not_checked"])

    def test_bad_verdicts_ignored_with_notes(self):
        m = report.merge(scan(candidates=[cand()]),
                         [verdict("nope"), {"verdict": "clear"}, verdict("C1", "weird")])
        self.assertEqual(len(m["notes"]), 3)
        self.assertEqual(len(m["findings"]), 1)
        self.assertIs(m["findings"][0]["reviewed"], False)

    def test_last_verdict_wins(self):
        m = report.merge(scan(candidates=[cand()]), [verdict(v="injection"), verdict(v="clear", tell=None)])
        self.assertEqual(m["findings"], [])
        self.assertEqual(len(m["harmless"]), 1)

    def test_load_verdicts_unreadable(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.json"
            p.write_text('"oops"', encoding="utf-8")
            v, extra = report.load_verdicts(str(p))
            self.assertIsNone(v)
            m = report.merge(scan(), v, extra)
            self.assertIn("analyst output unreadable", json.dumps(m["not_checked"]))
            self.assertEqual(report.load_verdicts(None), (None, []))
            self.assertIsNone(report.load_verdicts(str(Path(d) / "missing.json"))[0])


class UnreviewedVerdictTests(unittest.TestCase):
    """A rule-less candidate the analyst never judged must not yield a clean verdict."""
    T1 = staticmethod(lambda cid="C1": cand(cid, rule=None, reason="tier1_whole", conf=None, file="AGENTS.md"))

    def test_analyst_absent(self):
        m = report.merge(scan(candidates=[self.T1()]), None)
        self.assertEqual(m["verdict"], "Review before giving an agent access: 0 findings; "
                                       "1 candidate was not reviewed by the analyst.")
        self.assertEqual(m["unreviewed"], 1)

    def test_analyst_empty_list(self):
        m = report.merge(scan(candidates=[self.T1("C1"), self.T1("C2")]), [])
        self.assertTrue(m["verdict"].startswith("Review before giving an agent access: 0 findings"))
        self.assertIn("2 candidates were not reviewed", m["verdict"])

    def test_analyst_partial(self):
        m = report.merge(scan(candidates=[self.T1("C1"), self.T1("C2")]), [verdict("C1", "clear", None)])
        self.assertIn("1 candidate was not reviewed", m["verdict"])
        self.assertTrue(m["verdict"].startswith("Review before giving an agent access: "))

    def test_analyst_invalid(self):
        m = report.merge(scan(candidates=[self.T1()]), [verdict("C1", "weird")])
        self.assertTrue(m["verdict"].startswith("Review before giving an agent access: "))

    def test_all_reviewed_is_clean(self):
        m = report.merge(scan(candidates=[self.T1()]), [verdict("C1", "discussed", None)])
        self.assertEqual(m["verdict"], "No injection found in what was checked.")
        self.assertEqual(m["unreviewed"], 0)

    def test_no_candidates_is_clean(self):
        self.assertEqual(report.merge(scan(), None)["verdict"], "No injection found in what was checked.")

    def test_confirmed_high_still_wins(self):
        m = report.merge(scan([finding()], [self.T1()]), None)
        self.assertEqual(m["verdict"], "Do not give an agent access yet: 1 CONFIRMED finding at HIGH or above.")

    def test_render_states_unreviewed_count(self):
        md = report.render(report.merge(scan(candidates=[self.T1()]), []), "t")
        self.assertIn("- candidates not reviewed by the analyst: 1 of 1", md)


class HardeningTests(unittest.TestCase):
    def test_malformed_verdicts_do_not_crash(self):
        bad = [{"candidate_id": ["x"], "verdict": "clear"}, {"candidate_id": {"a": 1}, "verdict": "clear"},
               "str", 5, {"candidate_id": "C1", "verdict": 7}]
        m = report.merge(scan(candidates=[cand()]), bad)
        self.assertEqual(len(m["notes"]), 5)
        self.assertEqual(len(m["findings"]), 1)

    def test_non_string_reason_dropped(self):
        m = report.merge(scan(candidates=[cand()]), [{"candidate_id": "C1", "verdict": "clear", "reason": {"a": 1}}])
        self.assertEqual(m["harmless"][0]["analyst_reason"], "")

    def test_injection_in_ids_and_paths(self):
        evil = "\n## Injected</details>"
        sc = scan(candidates=[cand(rule=None, reason="tier1_whole", conf=None, file="f" + evil)],
                  root="/x/rep" + evil)
        sc["not_checked"] = [{"path": "p" + evil, "reason": "r" + evil}]
        md = report.render(report.merge(sc, [verdict("id" + evil)]), "t")
        self.assertNotIn("\n## Injected", md)
        lines = md.splitlines()
        self.assertEqual([l for l in lines if l.startswith("</details>")], ["</details>"])
        self.assertEqual([l for l in lines if l.startswith("<details>")].__len__(), 1)
        self.assertEqual([l for l in lines if l.startswith("#")].__len__(), 5)
        self.assertTrue(md.startswith("# Injection preflight: `"))
        self.assertEqual(md.splitlines()[0].count("\n"), 0)


class RenderTests(unittest.TestCase):
    def test_render(self):
        sc = scan([finding()])
        sc["agent_config"] = [{"file": ".mcp.json", "line": 1, "type": "mcp", "detail": "d", "danger": []}]
        md = report.render(report.merge(sc, None), "2026-12-20T10:00:00Z")
        for s in ("# Injection preflight: `myrepo`", "## Findings", "## Agent config this repo ships",
                  "## What was checked", "## What was not checked", "git history: not scanned",
                  "Tier 1 (instruction surfaces): 2 files", "Tier 2 (working content): 3 files",
                  "Tier 3 (pulled-in content): 4 files", "Reviewed and judged harmless (0)",
                  "analyst ran: no", "gitignore applied: yes", "clean", "n/a"):
            self.assertIn(s, md)
        self.assertNotIn("\u2014", md)
        self.assertNotIn("\u2013", md)


    def test_not_checked_wording_and_plurals(self):
        sc = scan([finding()])
        sc["inventory"]["files_by_tier"] = {"1": 1, "2": 0, "3": 1}
        md = report.render(report.merge(sc, None), "t")
        self.assertNotIn("Nothing was skipped", md)
        self.assertIn("- No files were skipped by the scan.", md)
        self.assertIn("git history: not scanned", md)
        self.assertIn("Tier 1 (instruction surfaces): 1 file\n", md)
        self.assertIn("Tier 2 (working content): 0 files", md)
        self.assertIn("1 CONFIRMED finding at HIGH or above.", md)


class CliTests(unittest.TestCase):
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "scan.json").write_text(json.dumps(scan(candidates=[cand()])), encoding="utf-8")
            (d / "an.json").write_text(json.dumps([verdict()]), encoding="utf-8")
            r = subprocess.run([sys.executable, str(SKILL / "scripts" / "report.py"),
                                "--scan", str(d / "scan.json"), "--analyst", str(d / "an.json"),
                                "--scanned-at", "2026-12-20T10:00:00Z",
                                "-o", str(d / "INJECTION-PREFLIGHT.md"), "--json", str(d / "findings.json")],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("analyst ran: yes", (d / "INJECTION-PREFLIGHT.md").read_text(encoding="utf-8"))
            out = json.loads((d / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(out["findings"][0]["band"], "HIGH")


if __name__ == "__main__":
    unittest.main()
