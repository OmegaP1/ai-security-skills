"""The scripts are pre-approved by prefix, so any arguments run without a prompt.
Each one must refuse an output path that does not end in its fixed file name, and
inventory.py must refuse an output path inside the scanned repository."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

S = Path(__file__).resolve().parents[1] / "skills" / "injection-preflight" / "scripts"
AT = "2026-01-01T00:00:00Z"


def run(*args):
    return subprocess.run([sys.executable, str(S / args[0]), *map(str, args[1:])],
                          capture_output=True, text=True)


class OutputNameTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_text("hello\n", encoding="utf-8")
        self.work = self.root / "work"

    def tearDown(self):
        self.tmp.cleanup()

    def files(self):
        return sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file())

    def assertRefused(self, r, before):
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("refusing to write", r.stderr)
        self.assertEqual(self.files(), before)

    def make_scan(self):
        inv = self.work / "inventory.json"
        self.assertEqual(run("inventory.py", self.repo, "-o", inv).returncode, 0)
        scan = self.work / "scan.json"
        self.assertEqual(run("scan.py", inv, "-o", scan).returncode, 0)
        return inv, scan

    # inventory.py
    def test_inventory_accepts_fixed_name(self):
        out = self.work / "inventory.json"
        r = run("inventory.py", self.repo, "-o", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(out.is_file())

    def test_inventory_refuses_other_name(self):
        before = self.files()
        r = run("inventory.py", self.repo, "-o", self.work / ".bashrc")
        self.assertRefused(r, before)
        self.assertIn("inventory.json", r.stderr)

    def test_inventory_refuses_out_inside_repo(self):
        before = self.files()
        r = run("inventory.py", self.repo, "-o", self.repo / "sub" / "inventory.json")
        self.assertRefused(r, before)
        self.assertIn("outside the scanned repository", r.stderr)

    def test_inventory_refuses_repo_root_itself(self):
        before = self.files()
        r = run("inventory.py", self.repo, "-o", self.repo / "inventory.json")
        self.assertRefused(r, before)

    def test_inventory_accepts_sibling_with_repo_prefix(self):
        out = self.root / "repo-out" / "inventory.json"
        r = run("inventory.py", self.repo, "-o", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(out.is_file())

    # scan.py
    def test_scan_accepts_fixed_name(self):
        inv, scan = self.make_scan()
        self.assertTrue(scan.is_file())

    def test_scan_refuses_other_name(self):
        inv = self.work / "inventory.json"
        run("inventory.py", self.repo, "-o", inv)
        before = self.files()
        r = run("scan.py", inv, "-o", self.work / "evil.sh")
        self.assertRefused(r, before)
        self.assertIn("scan.json", r.stderr)

    # report.py
    def test_report_accepts_fixed_names(self):
        _, scan = self.make_scan()
        md, js = self.work / "INJECTION-PREFLIGHT.md", self.work / "findings.json"
        r = run("report.py", "--scan", scan, "--scanned-at", AT, "-o", md, "--json", js)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(md.is_file() and js.is_file())

    def test_report_refuses_other_md_name(self):
        _, scan = self.make_scan()
        before = self.files()
        r = run("report.py", "--scan", scan, "--scanned-at", AT, "-o", self.work / ".bashrc",
                "--json", self.work / "findings.json")
        self.assertRefused(r, before)
        self.assertIn("INJECTION-PREFLIGHT.md", r.stderr)

    def test_report_refuses_other_json_name(self):
        _, scan = self.make_scan()
        before = self.files()
        r = run("report.py", "--scan", scan, "--scanned-at", AT,
                "-o", self.work / "INJECTION-PREFLIGHT.md", "--json", self.work / "settings.json")
        self.assertRefused(r, before)
        self.assertIn("findings.json", r.stderr)


if __name__ == "__main__":
    unittest.main()
