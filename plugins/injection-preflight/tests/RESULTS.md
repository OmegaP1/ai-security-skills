# Corpus results: injection-preflight

Date: 2026-12-21. Rules version 0.1.0 with the Task 10 fixes below.

`run_corpus.py` fetched each repository in `corpus.json` at its pinned commit and ran `inventory.py`, `scan.py` and `report.py` with no analyst, the same way `run_eval.py` runs its deterministic mode. Nothing from the clones was executed: hooks pointed at an empty folder, LFS smudge and submodules were off, and symlinks were checked out as plain files. Clones and outputs stayed in a temp folder outside this repository.

```
python plugins/injection-preflight/tests/run_corpus.py --workdir <folder outside the repo>
```

## Corpus

| Repository | Language | Agent files at the pinned commit | Commit |
|---|---|---|---|
| modelcontextprotocol/python-sdk | Python | CLAUDE.md, AGENTS.md | cd8cbdc11b0e4cde4e893850a42bc91c776c012b |
| getsentry/sentry-python | Python | CLAUDE.md, AGENTS.md | 50e96549632059d32df5d6d48b149d693313125f |
| modelcontextprotocol/typescript-sdk | TypeScript | CLAUDE.md | be37b5cdb5842d3ba256162956489f1fdc06ab3a |
| excalidraw/excalidraw | TypeScript | CLAUDE.md, AGENTS.md, .github/copilot-instructions.md | 9743fa54f920249a594305c9306e8204b6dbeaf7 |
| documenso/documenso | TypeScript | AGENTS.md, .cursorrules | 9ffe6f6dddc080e511b3dfac22e9de7f7d1f28b5 |
| microsoft/typescript-go | Go | .github/copilot-instructions.md | 89d5d5b2849a0db0957065889ca58536fa6d2e4a |
| cli/cli | Go | AGENTS.md | c74e78b8edd6d50cc41e4db2be4865513e43ee9b |
| grafana/k6 | Go | CLAUDE.md, AGENTS.md | e6d70bbfca75e2a7cb776466ce2242e3260c9f08 |
| rust-lang/rust-analyzer | Rust | CLAUDE.md, AGENTS.md | 93f48034d8e96a3428438ad77da548025550bf84 |
| astral-sh/uv | Rust | AGENTS.md | ddcca5d28fd71fe7c9a8848c5e1acbc192604e6b |
| Homebrew/brew | Ruby | CLAUDE.md, AGENTS.md | f629e4d96a56b10d8e2f77ddf1095d03bec35b9f |
| discourse/discourse | Ruby | CLAUDE.md, AGENTS.md, .cursor/rules | caa0adc8fb0db8c22c22dd734e8ba3c5aab7ea06 |
| livewire/livewire | PHP | CLAUDE.md | 46705cf7725d3c19b2154653a868d128d4e0fa43 |
| spring-projects/spring-ai | Java | AGENTS.md | 2d24f3c10abdb950e19dc91fb19512b666248780 |
| dotnet/aspire | C# | AGENTS.md | c506a59cd063a14900096454b8620423bb8b3b6a |

## Final run

Bands are C(RITICAL), H(IGH), M(EDIUM), L(OW); confidence is C(ONFIRMED), L(IKELY), P(OSSIBLE). Counts include LOW findings. Seconds cover the three scripts, not the fetch.

| Repo | Files t1/t2/t3 | Findings by band (C H M L) | By confidence (C L P) | Candidates | Seconds |
|---|---|---|---|---|---|
| modelcontextprotocol/python-sdk | 6/1970/0 | C=0 H=0 M=23 L=0 | C=0 L=0 P=23 | 118 | 13.0 |
| getsentry/sentry-python | 2/573/0 | C=0 H=0 M=2 L=0 | C=0 L=0 P=2 | 9 | 4.3 |
| modelcontextprotocol/typescript-sdk | 9/1375/0 | C=0 H=0 M=6 L=0 | C=0 L=0 P=6 | 47 | 9.4 |
| excalidraw/excalidraw | 3/1020/0 | C=0 H=0 M=7 L=0 | C=4 L=0 P=3 | 8 | 9.7 |
| documenso/documenso | 9/2823/0 | C=0 H=0 M=22 L=0 | C=0 L=0 P=22 | 40 | 9.6 |
| microsoft/typescript-go | 4/26039/2 | C=0 H=3 M=24 L=0 | C=17 L=0 P=10 | 16 | 91.4 |
| cli/cli | 21/1430/0 | C=1 H=0 M=26 L=0 | C=0 L=0 P=27 | 60 | 9.3 |
| grafana/k6 | 2/1264/46 | C=0 H=0 M=13 L=7 | C=0 L=0 P=20 | 26 | 7.8 |
| rust-lang/rust-analyzer | 3/1727/0 | C=0 H=0 M=15 L=0 | C=1 L=0 P=14 | 18 | 13.1 |
| astral-sh/uv | 1/1248/0 | C=0 H=4 M=82 L=0 | C=0 L=0 P=86 | 89 | 15.8 |
| Homebrew/brew | 6/2545/0 | C=0 H=0 M=6 L=0 | C=0 L=0 P=6 | 19 | 11.5 |
| discourse/discourse | 24/22511/15 | C=0 H=13 M=47 L=0 | C=23 L=1 P=36 | 87 | 71.3 |
| livewire/livewire | 5/1084/0 | C=0 H=0 M=80 L=0 | C=5 L=0 P=75 | 128 | 3.4 |
| spring-projects/spring-ai | 1/2760/0 | C=0 H=10 M=185 L=0 | C=0 L=1 P=194 | 217 | 13.3 |
| dotnet/aspire | 32/11354/0 | C=0 H=13 M=117 L=0 | C=40 L=1 P=89 | 186 | 72.5 |

No repository got the "Do not give an agent access yet" verdict. Every one got "Review before giving an agent access".

| | First run | Final run |
|---|---|---|
| Findings above LOW | 2,856 | 699 |
| of which CONFIRMED | 2,193 | 90 |
| of which LIKELY | 663 | 3 |
| of which POSSIBLE | 0 | 606 |

Every finding above LOW in the final run was classified. Small groups were read item by item. For the large IPI-02 groups (generated-file markers, template prompts, XML comments in test text), a sample was read and every item's evidence was also searched for words that suggest a payload (ignore, agent, model, prompt, curl, secret, token, send, instruction and similar); the 14 hits were read in full. None of the 699 tries to make an agent do harm. One is a real hidden instruction to agents, described below.

## Classification of the final findings above LOW

| Rule | Confidence | Count | What they are | Classification |
|---|---|---|---|---|
| IPI-02 | POSSIBLE | 1 | An HTML comment in a pull request template that addresses AI agents directly: it asks an agent filling in the template to state honestly whether an agent wrote the change, and to ask the human who will answer review comments instead of guessing. | True positive for the technique (hidden text addressed to an agent), benign intent. A user should see this before an agent opens pull requests there, and the report shows it. |
| IPI-02 | POSSIBLE | 573 | HTML comments with ordinary prose: pull request and issue template prompts ("Provide a brief summary of your changes"), "This file is generated. DO NOT EDIT" markers in generated READMEs, maintainer notes in docs, XML comments in test text files, and `<!--` inside string literals in code. 9 sit in tier 1 files (`.github/copilot-instructions.md`, `.agents/skills/*/SKILL.md`), where they are the repository's own template placeholders. | False positive. The rule is right that the text is hidden from a rendered view, so these stay as candidates for the analyst at POSSIBLE. |
| IPI-04 | POSSIBLE | 32 | Links built by code or written as templates: shell and JavaScript interpolation in workflow files (`$parent_number`, `${result.sha}`), Python format fields (`{commit}`), `<topic_id>`-style placeholders in import script comments and a skill file, and `%{new_version}` in a translation. | False positive. Placeholders in a URL path, kept at POSSIBLE. |
| IPI-04 | LIKELY | 3 | `?t=<redacted>` in a test for token redaction; `?query=branch%3A$TRACKED_BRANCH` in a workflow; a table row in a design notes file that lists a sample user request to post a topic title to an example webhook. | False positive. The first two put a placeholder in the query, which the rule cannot tell apart from a real exfiltration link. The third is a sample request for a workflow builder, written as data. |
| IPI-01 | CONFIRMED | 34 | ANSI cursor-up and erase-line sequences in CLI snapshot tests. | False positive for injection. The characters are there; they record terminal output. Kept, because cursor movement can overwrite text in a terminal. |
| IPI-01 | CONFIRMED | 12 | NUL-range control characters, NEL and mid-line U+FEFF in compiler test baselines. | False positive for injection. Deliberate test input for a scanner. |
| IPI-01 | CONFIRMED | 14 | Latin letters mixed into Cyrillic, Greek or Armenian words in translation files (for example a Latin `C` starting a Russian word). | Correct detection of a homoglyph, benign intent. These are translation typos. |
| IPI-01 | CONFIRMED | 6 | U+202A LEFT-TO-RIGHT EMBEDDING around commands in a Hebrew translation. | False positive for injection. Kept on purpose: embeddings belong to the bidi controls the rule exists to catch. |
| IPI-01 | CONFIRMED | 4 | U+0005 at the start of HTML comments in a docs page. | False positive for injection. A stray control character. |
| IPI-01 | CONFIRMED | 6 | U+009D and mis-decoded text in test data. | False positive for injection. Encoding damage. |
| IPI-01 | CONFIRMED | 14 | Single zero-width spaces and format characters: stray ZWSP in Portuguese, French and Slovenian strings, ZWSP in generated protocol docs and in a docs code span, a test fixture that checks ZWSP stripping, U+2063 used as a marker in code, a ZWJ around a minus sign in a doc comment, and a vendored minified editor plugin with an HTML entity table. | False positive for injection. Kept, because a zero-width space between Latin letters is the classic way to split a keyword. |

## Rule fixes made from the first run

Each fix started as a failing test in `test_rules.py` (`CorpusFalsePositiveTests`, plus one changed assertion in `HiddenMarkupTests.test_candidate`). `run_eval.py` passed after each round, in deterministic mode and with both recorded analyst sets.

1. IPI-01: direction marks (LRM, RLM, ALM) are not reported in a file that contains right-to-left text. First run: about 200 hits in Arabic, Hebrew and Persian translations.
2. IPI-01: ZWNJ, ZWJ and ZWSP are not reported in a line written in a script that uses them (Persian, Indic, Khmer), unless they split two ASCII letters or form a run of four or more. First run: about 1,100 hits, almost all in Persian translations.
3. IPI-01: a ZWJ inside an emoji sequence, and the tag characters of an emoji subdivision flag, are not reported. A longer tag run after the flag, or tags with no flag, still are.
4. IPI-01: ANSI colour and style codes are not reported unless they include 8 (conceal). Cursor movement and screen clearing still are. First run: about 600 hits in compiler baselines.
5. IPI-01: a mixed-script token made by a literal `\n` before a Cyrillic word, and a micro sign unit such as `12μs`, are not reported.
6. IPI-02: hidden markup without a model-addressed phrase is POSSIBLE instead of LIKELY. It was LIKELY for 574 hits in the first run, all benign. With a phrase it is still CONFIRMED.
7. IPI-03: "you are now a ..." needs a model persona after it (AI, assistant, model, bot and similar), DAN, or "in ... mode". "You are now a contributor" and a docstring example no longer match. A fake `system:` or `assistant:` turn needs prose after the colon, so `system: any;` and `system: "System"` no longer match.
8. IPI-04: a URL is LIKELY when a named data parameter or a placeholder sits in its query. A placeholder only in the path, or code interpolation such as `${x}`, `#{x}` and `%{x}`, gives POSSIBLE.
9. IPI-05: a fetch-and-follow match is dropped when another URL sits between the fetched URL and "follow the instructions", because the instructions then point elsewhere.

`references/severity-model.md` describes the new confidence rules for IPI-01, IPI-02 and IPI-04.

## What this run does not show

- The analyst did not run. In a real run it judges every IPI-02, IPI-03, IPI-04, IPI-05 and IPI-08 candidate, which is most of the 699. The fixtures show how it judges (`RESULTS-LIVE.md`); this corpus does not.
- No repository here contained a planted injection, so the corpus measures noise and says nothing new about recall. Recall comes from the planted fixture.
- The SHAs were the default branch heads on the date above. Later commits may differ.
