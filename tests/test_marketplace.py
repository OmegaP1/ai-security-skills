import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / ".claude-plugin" / "marketplace.json"
m = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {}


class MarketplaceTest(unittest.TestCase):
    def test_required_fields(self):
        self.assertEqual(m["name"], "ai-security-skills")
        self.assertEqual(m["owner"]["name"], "João Veloso")
        self.assertTrue(m["description"])

    def test_mcp38_pinned(self):
        e = {p["name"]: p for p in m["plugins"]}["mcp-threat-audit"]
        self.assertEqual(e["source"], {"source": "github", "repo": "OmegaP1/mcp38-audit",
                                       "sha": "93b86abfeeb4af036a0cf4f7a2c1fe4a489eed8c"})

    def test_local_sources_exist(self):
        for p in m["plugins"]:
            if isinstance(p["source"], str):
                self.assertTrue(p["source"].startswith("./") and ".." not in p["source"])
                self.assertTrue((ROOT / p["source"]).is_dir())


if __name__ == "__main__":
    unittest.main()
