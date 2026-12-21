import re
import unittest
from pathlib import Path

P = Path(__file__).resolve().parent.parent / "plugins" / "injection-preflight"
SKILL = P / "skills" / "injection-preflight" / "SKILL.md"
AGENT = P / "agents" / "injection-analyst.md"


def front(path):
    t = path.read_text(encoding="utf-8")
    m = re.match(r"---\n(.*?)\n---\n", t, re.S)
    assert m, path
    return dict(l.split(":", 1) for l in m.group(1).splitlines() if re.match(r"^[a-z_-]+:", l))


class PluginFilesTest(unittest.TestCase):
    def test_exist(self):
        self.assertTrue(SKILL.is_file())
        self.assertTrue(AGENT.is_file())

    def test_names(self):
        self.assertEqual(front(SKILL)["name"].strip(), "injection-preflight")
        self.assertEqual(front(AGENT)["name"].strip(), "injection-analyst")

    def test_agent_tools(self):
        self.assertEqual(front(AGENT)["tools"].strip(), "Read, Grep, Glob")

    def test_no_dashes(self):
        for f in (SKILL, AGENT):
            t = f.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", t)
            self.assertNotIn("\u2013", t)

    def test_agent_ids_uppercase(self):
        t = AGENT.read_text(encoding="utf-8")
        self.assertIn("C-0001", t)
        self.assertNotIn("c-0001", t)

    def test_skill_write_and_idset(self):
        t = SKILL.read_text(encoding="utf-8")
        self.assertIn("Write tool", t)
        self.assertIn("id-set", t)
        self.assertIn("run_in_background: false", t)

    def test_skill_turn_and_fallback_rules(self):
        t = " ".join(SKILL.read_text(encoding="utf-8").split())
        self.assertIn("Then write `analyst.json` and run `report.py` in the same turn, without "
                      "ending your reply in between", t)
        self.assertIn("Do not fall back to another command form.", t)

    def test_skill_workdir_advice(self):
        t = SKILL.read_text(encoding="utf-8")
        self.assertNotIn("mktemp", t)
        for name in ("inventory.json", "scan.json", "INJECTION-PREFLIGHT.md", "findings.json"):
            self.assertIn("`%s`" % name, t)

    def test_commands_match_allowed_tools(self):
        import fnmatch
        t = SKILL.read_text(encoding="utf-8")
        allowed = front(SKILL)["allowed-tools"]
        pats = re.findall(r"Bash\((.*?)\)(?:,|$)", allowed)
        self.assertEqual(pats, [
            '%s "${CLAUDE_PLUGIN_ROOT}/skills/injection-preflight/scripts/%s" *' % (py, script)
            for py in ("python3", "python") for script in ("inventory.py", "scan.py", "report.py")
        ])
        for py in ("python3", "python"):
            for bad in ('%s "${CLAUDE_PLUGIN_ROOT}/skills/injection-preflight/scripts/../../../x.py"',
                        '%s "${CLAUDE_PLUGIN_ROOT}/skills/injection-preflight/scripts/../../evil/inventory.py" a',
                        '%s "${CLAUDE_PLUGIN_ROOT}/skills/injection-preflight/scripts/other.py" a'):
                line = bad % py
                self.assertFalse(any(fnmatch.fnmatchcase(line, p.replace("[", "[[]")) for p in pats), line)
        blocks = re.findall(r"```bash\n(.*?)```", t, re.S)
        self.assertTrue(blocks)
        cmds = 0
        for b in blocks:
            self.assertNotIn("&&", b)
            self.assertNotRegex(b, r"\$(?!\{CLAUDE_PLUGIN_ROOT\})[A-Za-z_{(]")
            for line in b.strip().splitlines():
                cmds += 1
                self.assertNotRegex(line, r"[;|]")
                self.assertTrue(any(fnmatch.fnmatchcase(line, p.replace("[", "[[]")) for p in pats), line)
        self.assertEqual(cmds, 3)


if __name__ == "__main__":
    unittest.main()
