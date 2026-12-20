import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

S = Path(__file__).resolve().parents[1] / "skills" / "injection-preflight" / "scripts"


def run(*args):
    return subprocess.run([sys.executable, str(S / args[0]), *map(str, args[1:])],
                          capture_output=True, text=True)


class OutputDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_text("hello\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_inventory_creates_parent(self):
        out = self.root / "a" / "b" / "inventory.json"
        r = run("inventory.py", self.repo, "-o", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(out.is_file())

    def test_scan_creates_parent(self):
        inv = self.root / "inventory.json"
        self.assertEqual(run("inventory.py", self.repo, "-o", inv).returncode, 0)
        out = self.root / "c" / "d" / "scan.json"
        r = run("scan.py", inv, "-o", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(out.is_file())

    def test_report_creates_parents(self):
        inv = self.root / "inventory.json"
        scan = self.root / "scan.json"
        run("inventory.py", self.repo, "-o", inv)
        run("scan.py", inv, "-o", scan)
        md = self.root / "e" / "INJECTION-PREFLIGHT.md"
        js = self.root / "f" / "g" / "findings.json"
        r = run("report.py", "--scan", scan, "--scanned-at", "2026-01-01T00:00:00Z",
                "-o", md, "--json", js)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(md.is_file() and js.is_file())
        json.loads(js.read_text(encoding="utf-8"))
