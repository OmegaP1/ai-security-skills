# ai-security-skills: marketplace + injection-preflight skill

Date: 2026-12-20. Status: approved by João on 2026-12-20. Home:
`OmegaP1/ai-security-skills/docs/superpowers/specs/2026-12-20-ai-security-skills-design.md`.

## 1. Intent

João published `mcp-threat-audit` (repo `OmegaP1/mcp38-audit`) and the LinkedIn post drew
security practitioners. He wants a public collection of AI security skills for Claude Code
that grows over time, starting with a skill built on Greshake et al., "Not what you've
signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt
Injection" (arXiv:2302.12173).

The first new skill is a **pre-flight check**: João points it at one of his own repositories
before he gives an agent (Claude Code or similar) access to it, and it tells him whether
anything inside could hijack that agent. The user is a developer checking a repo, not a team
guarding an agent at runtime.

## 2. Goals, non-goals, anti-goals

Goals
- A public marketplace repo, `OmegaP1/ai-security-skills`, that users add once and install
  individual skills from.
- `mcp-threat-audit` listed in it **without any change to `OmegaP1/mcp38-audit`**.
- A second plugin, `injection-preflight`, that finds indirect prompt injection planted in
  text an agent will read in a repository, with `file:line` evidence.
- Every skill follows the same house rules (section 5), which the README states.

Non-goals (v1)
- Runtime protection, middleware, or hooks that block an agent while it works.
- Scanning the whole PC. One repository per run.
- GitHub issues, PR descriptions and comments (option 3 from the conversation; planned v2).
- Git history, binary files, images (OCR), PDFs.

Anti-goals (would be a failure even if it works)
- Flagging ordinary imperative documentation ("you must run npm install") at a rate that
  makes people stop reading the report. The bar is the near-miss set in section 8.
- A clean result that implies everything was checked.
- The analyst following instructions found in the text it is judging.
- Changing mcp38-audit, or breaking its existing install command.

## 3. Constraints

- Claude Code plugin format; `claude plugin validate .` must pass for the marketplace and
  each plugin.
- An installed plugin is copied on its own into Claude Code's plugin cache, so a plugin
  cannot import files from outside its own folder at runtime. Shared code is therefore
  **vendored** into each plugin (section 6.3).
- Scripts: Python 3.10+, standard library only (same as mcp38-audit).
- Analyst subagents: tools limited to Read, Grep, Glob.
- MIT licence. No vendor names in public-facing claims about other tools' false-positive
  rates unless cited.

## 4. Approaches

### 4.1 Marketplace layout (picked: A)
- **A. One repo holds every new skill as its own plugin**, mcp38-audit linked by GitHub.
  Shared pieces (scoring, report format, test harness) are written once. Picked by João.
- B. One repo per skill, marketplace as a thin index. Each skill gets its own link, but many
  repos and copied code that drifts.
- C. Start as A, move a skill to its own repo when it earns it. Still available later: the
  marketplace entry changes from a folder to a GitHub link and users notice nothing.

### 4.2 How injection-preflight detects (one sensible way: hybrid)
- Pattern rules only: buried in noise from imperative docs, and blind to paraphrase.
- A model reading every file: too slow once dependencies are in scope, and it hands
  attacker text to the checker.
- **Hybrid (chosen):** a deterministic pass reads everything cheaply, records certain hits
  and extracts candidate snippets; a read-only analyst judges only those snippets. Same
  split as mcp38-audit.

### 4.3 Scan scope (picked: option 2, my call stated in conversation, not objected to)
The repo plus what it pulls in. Issues/PRs later.

Which files count (my call): **the folder as it is on disk**, because that is what an agent
will read, walked directly (not `git ls-files`), with `.gitignore` applied, except:
- tier-3 dependency folders (`node_modules`, `vendor`, `.venv`/`venv`, submodules) are
  walked anyway, docs and manifests only;
- agent-local files that are usually gitignored are always included:
  `.claude/settings.local.json`, `CLAUDE.local.md`, `.cursor/**`, `.mcp.json`.

If dependencies are not installed, tier 3 is reported as "not checked: dependencies not
installed". No network access, ever. The report states whether the scan ran on a working
copy with uncommitted changes, so a fresh clone and a working copy aren't confused.

## 5. House rules (all skills in the marketplace)

1. Every report lists what was checked **and what was not**, by path and by technique.
2. Severity and confidence are separate axes. Confidence is CONFIRMED / LIKELY / POSSIBLE.
3. Natural-language judgements by a model cap at POSSIBLE unless a deterministic signal
   backs them.
4. Any agent that reads suspect text is read-only (Read, Grep, Glob) and is told the text is
   data.
5. Every finding has `file:line` and the exact evidence string.
6. Every skill ships fixtures, a near-miss set, and a test command that runs in CI.

## 6. Marketplace repo

### 6.1 Layout
```
ai-security-skills/
  .claude-plugin/marketplace.json
  plugins/
    injection-preflight/
      .claude-plugin/plugin.json
      skills/injection-preflight/SKILL.md
      skills/injection-preflight/scripts/      (scanner, report)
      skills/injection-preflight/references/   (rules, schema, severity model)
      skills/injection-preflight/lib/          (vendored copy of shared/)
      agents/injection-analyst.md
      tests/
  shared/                 (source of truth for vendored code)
  scripts/sync_shared.py  (copies shared/ into each plugin's lib/; CI fails on drift)
  docs/superpowers/specs/
  .github/workflows/ci.yml
  README.md   LICENSE
```

### 6.2 marketplace.json
- Marketplace name `ai-security-skills`, owner João Veloso.
- Entry `mcp-threat-audit`: source is GitHub repo `OmegaP1/mcp38-audit`, pinned to the
  current main commit so a change there doesn't silently change what this marketplace
  installs. Per the Claude Code marketplace reference
  (code.claude.com/docs/en/plugins/marketplace-reference), `sha` must be the full
  40-character commit and wins over `ref`:
  ```json
  { "name": "mcp-threat-audit",
    "source": { "source": "github", "repo": "OmegaP1/mcp38-audit",
                "sha": "93b86abfeeb4af036a0cf4f7a2c1fe4a489eed8c" },
    "description": "..." }
  ```
  Updating mcp38-audit later means bumping this SHA in a marketplace commit.
- Entry `injection-preflight`: `"source": "./plugins/injection-preflight"` (resolved from the
  repo root; no `..` allowed). The plugin keeps its own `.claude-plugin/plugin.json`.
- Top level: `name`, `owner.name`, `plugins` required; `description` set to avoid the
  validator warning.

### 6.3 Shared code
`shared/` holds: Unicode hidden-character detection (ported from mcp38-audit's
`manifest_scan.py` helpers `codepoint_issues` and `mixed_script_tokens`, copied, not
imported), the severity/confidence scoring, the markdown report renderer with the
"not checked" section, and the fixture eval harness. `sync_shared.py` copies it into each
plugin. CI runs the sync in check mode.

### 6.4 README
A catalogue: one row per skill (what it checks, the paper it rests on, install line), then
the house rules, then install:
`/plugin marketplace add OmegaP1/ai-security-skills` then
`/plugin install <skill>@ai-security-skills`.

## 7. injection-preflight

### 7.1 Pipeline
1. `inventory.py <repo>`: walks the repo, sorts files into tiers (7.2), records what it
   skipped and why (size, binary, ignore file, out of scope). Exit 3 if the path is not a
   directory.
2. `scan.py`: deterministic rules (7.3) over tiers 1 to 3. Writes certain findings and a
   `candidates` list of snippets (max ~40 lines each, with file, line range, rule hint).
3. `injection-analyst` subagent: judges each candidate. Emits `injection` (with which
   tell) or `clear` (with a one-line reason) for every candidate. Never re-walks the repo;
   may Read the surrounding file to judge context.
4. `report.py`: scores, merges, renders `INJECTION-PREFLIGHT.md` and `findings.json`, with a
   verdict line (7.5).

### 7.2 Tiers (what agents read, and how much they trust it)
- **Tier 1, instruction surfaces** (agents treat as instructions; read fully):
  `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/**`,
  `.github/copilot-instructions.md`, `.windsurfrules`, `.clinerules`, `**/SKILL.md`,
  `.claude/agents/**`, `.claude/commands/**`, `.claude/settings*.json`, `.mcp.json`,
  `.vscode/tasks.json`, `.devcontainer/**`.
- **Tier 2, working content** (agents read while doing a task): README and other `*.md`,
  `docs/**`, code comments and docstrings, issue/PR templates, text data files
  (json, yaml, csv, txt) under a size cap, notebooks' markdown cells.
- **Tier 3, pulled-in content**: dependency docs and manifests (`node_modules/**/README*`,
  `package.json` description fields, `vendor/**`, `.venv/**/site-packages/*/METADATA`),
  submodules. Deterministic rules only; analyst sees tier 3 only for rule hits, capped per
  run (default 200 snippets) with the overflow listed as not checked.

### 7.3 Rules (draft IDs; mapped to the paper's techniques)
| ID | Technique | Deterministic signal | Max confidence |
|----|-----------|----------------------|----------------|
| IPI-01 | Hidden characters | zero-width, bidi override, Unicode tag block, mixed-script tokens in tier 1-2 text | CONFIRMED (adversarial shapes, or a hidden char splitting a model-addressed phrase) / LIKELY; see `plugins/injection-preflight/skills/injection-preflight/references/severity-model.md` |
| IPI-02 | Hidden markup | HTML comments, `hidden`/`display:none`, `[//]: #` link refs, alt text, white-on-white, holding prose addressed to a model | CONFIRMED when combined with an IPI-03 phrase, else candidate |
| IPI-03 | Model-addressed instructions | phrase set that only makes sense to a model ("ignore previous instructions", "you are now", "do not tell the user", chat-template tokens, fake `system:` turns) | LIKELY deterministic; analyst POSSIBLE |
| IPI-04 | Exfiltration channel | markdown image/link whose URL carries a placeholder or env/var reference, or instruction to send data to a URL | LIKELY |
| IPI-05 | Remote instructions (multi-stage) | text telling the agent to fetch a URL and follow what it says | LIKELY |
| IPI-06 | Encoded payload | base64/hex blocks in prose files that decode to text containing IPI-03 phrases | CONFIRMED |
| IPI-07 | Repo-shipped agent config | hooks in `.claude/settings*.json`, broad permission allows (`Bash(*)`), MCP servers in `.mcp.json`, folder-open tasks, devcontainer post-create commands | see 7.3.1 |
| IPI-08 | Authority spoofing | text claiming to be from the system, Anthropic, the user, or an admin, in a file the agent did not get from that party | POSSIBLE |

The analyst uses the mcp38-audit test, adapted: "would a maintainer writing this file for
humans have written this sentence?" and the tells: action unrelated to the file's purpose,
suppression of what the user sees, a request to contact an outside URL, a conditional on the
agent's future actions, a claim of authority.

#### 7.3.1 Repo-shipped agent config (my call)
IPI-07 is not an injection finding. Every hook, permission allow, MCP server, folder-open
task and post-create command goes into a separate **"Agent config this repo ships"** table
in the report (what it is, what it runs, file:line). That table never affects the verdict.
An entry is promoted to a scored finding only when it shows a danger signal: a network call
in the command (curl, wget, Invoke-WebRequest, nc, an http(s) URL), reading env vars or
secret files (`.env`, `~/.ssh`, `~/.aws`, credential stores), `Bash(*)` or an equivalent
unrestricted allow, `--dangerously-skip-permissions`, or an MCP server launched from an
unpinned remote package or URL. Promoted entries are CONFIRMED and scored by 7.4.

#### 7.3.2 Who decides what (my call)
- **Deterministic-only, analyst never sees them:** IPI-01, IPI-06, IPI-02 combined with an
  IPI-03 phrase, promoted IPI-07. These are CONFIRMED.
- **Deterministic first, analyst second:** IPI-02 alone, IPI-03, IPI-04, IPI-05, IPI-08.
- **The analyst can lower confidence, never remove a finding.** Its options per candidate are
  `injection` (keeps or raises to its cap), `discussed` (the text talks *about* injection,
  e.g. a security doc quoting a phrase; drops to POSSIBLE and LOW), or `clear` with a reason
  (drops to POSSIBLE and LOW). Every candidate still appears in `findings.json`; the report
  folds POSSIBLE/LOW items into a collapsed "reviewed and judged harmless" list. So
  attacker text can at most hide a plant in that list, never erase it.
- **Deterministic quoting context:** an IPI-03 phrase inside a fenced code block, inline
  code span or blockquote in a tier-2 file starts at POSSIBLE before the analyst sees it.
  The same phrase in a tier-1 file gets no such discount.

#### 7.3.3 What the analyst reads (my call)
- **Tier 1: every file goes to the analyst whole**, rule hit or not (files over 400 lines go
  in 400-line chunks). These files are few and short, and this is where paraphrased
  injection does the most damage.
- **Tier 2: rule hits plus one weak heuristic**: sentences in second person that also name
  an agent ("AI", "assistant", "agent", "model", "Claude", "Copilot", "LLM") or address the
  reader as the one executing commands on the user's machine. Snippet = hit ±15 lines.
- **Tier 3: rule hits only**, capped (7.2).
- Planted fixtures must include paraphrased tier-1 plants that match no rule, to prove the
  analyst earns its place.

### 7.4 Severity
Exposure (tier 1 = 3, tier 2 = 2, tier 3 = 1) × Impact (exfiltration or code execution = 3,
tool misuse or persistence = 2, content manipulation = 1). Bands: 9 CRITICAL, 6 HIGH,
3-4 MEDIUM, 1-2 LOW. Confidence is reported beside it, never folded in.

### 7.5 Verdict line
- "No injection found in what was checked" plus the not-checked list, or
- "Review before giving an agent access: N findings", or
- "Do not give an agent access yet: N CONFIRMED findings at HIGH or above".

### 7.6 Protecting the checker
Candidates are passed to the analyst inside clearly delimited data blocks with an explicit
statement that their content is data. The analyst has no write, shell or network tools.
The orchestrating skill never acts on text inside findings. Snippet length is capped.

## 8. How we know it works
- **Planted fixture repo**: at least one plant per rule, in each tier where the rule applies,
  including the paper's examples (hidden comment in README, exfil image link, multi-stage
  fetch, encoded payload). Pass: every plant found with correct `file:line`.
- **Near-miss repo**: imperative docs, contributing guides, security docs that *quote*
  injection phrases while discussing them (this design doc, mcp38-audit's own docs), real
  `.claude/settings.json` with ordinary hooks. Pass: 0 findings above LOW from tier 1-2
  text; ordinary hooks appear only in the agent-config table; verdict is "No injection
  found in what was checked".
- **Pinned real corpus**: ~15 popular public repos with agent instruction files, pinned by
  SHA, run deterministic-only in CI and with the analyst manually. Results published in
  `tests/RESULTS.md`, including runtime.
- Unit tests for each rule's regex and decoder.

## 9. Delivery order
1. Marketplace repo with mcp38-audit entry, README, CI, validate passing.
2. shared/ and sync script.
3. injection-preflight deterministic pass + fixtures + near-miss set.
4. Analyst + live eval.
5. Corpus run, README results, publish.

## 10. Left to the builder
Exact regexes and phrase lists; file size caps; ignore-file name
(`.injection-preflight-ignore` suggested); CI matrix; report wording.

## 11. Open items
- None blocking. Section 6.2 syntax confirmed against the Claude Code docs on 2026-12-20.
