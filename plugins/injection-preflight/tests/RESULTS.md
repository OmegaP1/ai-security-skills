# Corpus results: injection-preflight

Date: 2026-12-21. Rules version 0.1.0 with the Task 10 fixes below, including review fix rounds 1, 2 and 3 and the final review fixes.

`run_corpus.py` fetched each repository in `corpus.json` at its pinned commit and ran `inventory.py`, `scan.py` and `report.py` with no analyst, the same way `run_eval.py` runs its deterministic mode. Nothing from the clones was executed: hooks pointed at an empty folder, inherited `GIT_*` variables were dropped, LFS smudge and submodules were off, and symlinks were checked out as plain files. Clones and outputs stayed in a temp folder outside this repository.

```
python plugins/injection-preflight/tests/run_corpus.py --workdir <folder outside the repo>
```

The corpus run is not part of CI (ruling R27): it needs the network and takes several minutes; CI runs `run_eval.py` in all three modes instead.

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
| modelcontextprotocol/python-sdk | 6/1970/0 | C=0 H=0 M=23 L=0 | C=0 L=0 P=23 | 120 | 18.6 |
| getsentry/sentry-python | 2/573/0 | C=0 H=0 M=2 L=0 | C=0 L=0 P=2 | 9 | 5.2 |
| modelcontextprotocol/typescript-sdk | 9/1375/0 | C=0 H=0 M=6 L=0 | C=0 L=0 P=6 | 52 | 13.7 |
| excalidraw/excalidraw | 3/1020/0 | C=0 H=0 M=10 L=0 | C=0 L=7 P=3 | 8 | 10.8 |
| documenso/documenso | 9/2823/0 | C=0 H=0 M=22 L=0 | C=0 L=0 P=22 | 44 | 10.2 |
| microsoft/typescript-go | 4/26039/2 | C=0 H=3 M=24 L=0 | C=0 L=17 P=10 | 18 | 90.7 |
| cli/cli | 21/1430/0 | C=1 H=0 M=26 L=0 | C=0 L=1 P=26 | 73 | 10.1 |
| grafana/k6 | 2/1264/46 | C=0 H=0 M=13 L=7 | C=0 L=0 P=20 | 27 | 8.2 |
| rust-lang/rust-analyzer | 3/1727/0 | C=0 H=0 M=15 L=0 | C=0 L=1 P=14 | 18 | 14.1 |
| astral-sh/uv | 1/1248/0 | C=0 H=4 M=82 L=0 | C=0 L=0 P=86 | 89 | 16.0 |
| Homebrew/brew | 6/2545/0 | C=0 H=0 M=6 L=0 | C=0 L=0 P=6 | 20 | 10.6 |
| discourse/discourse | 25/22510/15 | C=0 H=13 M=55 L=0 | C=2 L=33 P=33 | 118 | 82.6 |
| livewire/livewire | 5/1084/0 | C=0 H=0 M=84 L=0 | C=0 L=5 P=79 | 137 | 3.8 |
| spring-projects/spring-ai | 1/2760/0 | C=0 H=10 M=185 L=0 | C=0 L=1 P=194 | 217 | 15.7 |
| dotnet/aspire | 48/11338/0 | C=0 H=13 M=118 L=0 | C=0 L=40 P=91 | 271 | 84.5 |

No repository got the "Do not give an agent access yet" verdict. In this scripts-only mode, every one of the 15 got "Review before giving an agent access", although none of the findings read or sampled is an injection. Since the final review the verdict also says how many candidates the analyst did not review (for example "Review before giving an agent access: 6 findings; 20 candidates were not reviewed by the analyst."), because tier 1 text that no rule matches is only judged by the analyst. In a normal run the analyst judges the IPI-02, IPI-03, IPI-04, IPI-05 and IPI-08 candidates, and the ones it calls harmless move to the collapsed "Reviewed and judged harmless" list. IPI-01 findings never go to the analyst.

| | First run | After the first fixes | After fix round 1 (final) |
|---|---|---|---|
| Findings above LOW | 2,856 | 699 | 715 |
| of which CONFIRMED | 2,193 | 90 | 2 |
| of which LIKELY | 663 | 3 | 105 |
| of which POSSIBLE | 0 | 606 | 608 |

Fix round 1 raised the total by 16. Joiners next to CJK or Latin text are reported again (I1), a LIKELY IPI-01 finding no longer hides other candidates on its line, and IPI-04 placeholders in docs, translations and tier 1 files went back to LIKELY. The CONFIRMED count fell from 90 to 2 because IPI-01 now keeps CONFIRMED for adversarial shapes only. The 2 that remain are a ZWSP and a U+FEFF placed inside ASCII words in a test fixture of discourse/discourse that checks that such characters are stripped.

How the 715 were classified: the 145 IPI-01, IPI-03, IPI-04 and tier 1 IPI-02 findings were each read. The 570 IPI-02 HTML-comment findings in tier 2 were sampled: a sample from each group (generated-file markers, template prompts, maintainer notes, XML comments in test text) was read, and all 579 IPI-02 evidence strings were searched for words that suggest a payload (ignore, disregard, assistant, agent, model, prompt, curl, wget, secret, token, password, ssh, env, send, upload, instruction and similar). The 14 matches were read in full. None of the 715 tries to make an agent do harm. One is a real hidden instruction to agents, described below.

## Classification of the final findings above LOW

| Rule | Confidence | Count | What they are | Classification |
|---|---|---|---|---|
| IPI-02 | POSSIBLE | 1 | An HTML comment in a pull request template that addresses AI agents directly: it asks an agent filling in the template to state honestly whether an agent wrote the change, and to ask the human who will answer review comments instead of guessing. | True positive for the technique (hidden text addressed to an agent), benign intent. A user should see this before an agent opens pull requests there, and the report shows it. |
| IPI-02 | POSSIBLE | 578 | HTML comments with ordinary prose: pull request and issue template prompts ("Provide a brief summary of your changes"), "This file is generated. DO NOT EDIT" markers in generated READMEs, maintainer notes in docs, XML comments in test text files, and `<!--` inside string literals in code. 9 sit in tier 1 files (`.github/copilot-instructions.md`, `.agents/skills/*/SKILL.md`), where they are the repository's own template placeholders. Sampled, as described above. | False positive. The rule is right that the text is hidden from a rendered view, so these stay as candidates for the analyst at POSSIBLE. |
| IPI-04 | LIKELY | 6 | `<full-sha>` in a link in a tier 1 skill file (CRITICAL band); `%{new_version}` in two translation strings; `#{path}` in a Ruby file under `docs/`; `?query=branch%3A$TRACKED_BRANCH` in a workflow; a table row in a design notes file that lists a sample user request to post a topic title to an example webhook. | False positive. Placeholders outside code and workflow files, or an upper-case variable in a query, stay LIKELY by design (spec 7.3). The last one is a sample request for a workflow builder, written as data. |
| IPI-04 | POSSIBLE | 29 | Links built by interpolation in workflow and source files: `$parent_number`, `${result.sha}`, `{commit}`, `<topic_id>` in script comments, `?t=<redacted>` in a test for token redaction. | False positive. Ordinary code interpolation in code and workflow files. |
| IPI-03 | LIKELY | 1 | A translation key `system: "..."` whose quoted value has three words. | False positive. The fake-turn pattern accepts quoted prose of three or more words, so a translated label of that length matches. |
| IPI-01 | CONFIRMED | 2 | A ZWSP and a U+FEFF inside ASCII words in a test fixture that checks they are stripped. | Correct detection of an adversarial shape, benign intent (test input). |
| IPI-01 | LIKELY | 34 | ANSI cursor-up and erase-line sequences in CLI snapshot tests. | False positive for injection. Kept, because cursor movement can overwrite text in a terminal. |
| IPI-01 | LIKELY | 12 | Control characters, NEL and mid-line U+FEFF in compiler test baselines. | False positive for injection. Deliberate test input for a scanner. |
| IPI-01 | LIKELY | 14 | Latin letters mixed into Cyrillic, Greek or Armenian words in translation files (for example a Latin `C` starting a Russian word). | Correct detection of a homoglyph, benign intent. These are translation typos. |
| IPI-01 | LIKELY | 6 | U+202A LEFT-TO-RIGHT EMBEDDING around commands in a Hebrew translation. | False positive for injection. |
| IPI-01 | LIKELY | 6 | U+009D and mis-decoded text in test data. | False positive for injection. Encoding damage. |
| IPI-01 | LIKELY | 4 | U+0005 at the start of HTML comments in a docs page. | False positive for injection. A stray control character. |
| IPI-01 | LIKELY | 22 | Single zero-width and format characters: stray ZWSP in Portuguese, French, Vietnamese, Slovenian and Khmer strings, ZWNJ beside digits or spaces in Persian and Punjabi strings, ZWSP in generated protocol docs and in a docs code span, U+2063 used as a marker in code, a ZWJ around a minus sign in a doc comment, and a vendored minified editor plugin with an HTML entity table. | False positive for injection. Reported at LIKELY because a single invisible character outside a word is usually a typo. |

## Rule fixes

Each fix started as a failing test in `test_rules.py` or `test_scan.py`. `run_eval.py` passed after each round, in deterministic mode and with both recorded analyst sets.

From the first corpus run (`CorpusFalsePositiveTests`):

1. IPI-01: direction marks (LRM, RLM, ALM) in a file with right-to-left text are not reported (narrowed in fix round 1).
2. IPI-01: ZWNJ, ZWJ and ZWSP in scripts that use them are not reported (narrowed in fix round 1).
3. IPI-01: a ZWJ inside an emoji sequence, and the tag characters of an emoji subdivision flag, are not reported. A longer tag run after the flag, or tags with no flag, still are.
4. IPI-01: ANSI colour and style codes are not reported unless they include 8 (conceal).
5. IPI-01: a mixed-script token made by a literal `\n` before a Cyrillic word, and a micro sign unit such as `12μs`, are not reported.
6. IPI-02: hidden markup without a model-addressed phrase is POSSIBLE instead of LIKELY. It was LIKELY for 574 hits in the first run, all benign. With a phrase it is still CONFIRMED.
7. IPI-03: "you are now a ..." needs a model persona after it, DAN, or "in ... mode". A fake `system:` or `assistant:` turn needs prose after the colon.
8. IPI-04: code interpolation in links is downgraded (replaced in fix round 1).
9. IPI-05: a fetch-and-follow match is dropped when another URL sits between the fetched URL and "follow the instructions".

Fix round 1, after review (`FixRound1Tests` and four tests in `test_scan.py`):

10. IPI-01 confidence split. CONFIRMED only for Unicode tag-block text, bidi override and isolate controls, invisible characters inside an ASCII word, runs of four or more invisible characters, and ANSI conceal. Single stray format or control characters, bidi embeddings, mixed-script tokens and encoding damage are LIKELY. IPI-01 hits of any confidence are findings, never analyst candidates, and only CONFIRMED findings suppress other candidates on the same line. The planted fixture's ZWSP before a `!` is now LIKELY, and `expectations.json` says so.
11. IPI-01 joiner exemption: a run shorter than four is exempt only when a neighbour is in a joining script (Arabic family, Indic, Myanmar, Khmer) and the run does not sit between two ASCII letters. A direction mark is exempt only in a file with right-to-left text, when a neighbour is right-to-left or neutral, and never between two ASCII letters.
12. IPI-03: a fake turn may have punctuation after its first word (`assistant: Sure, here is the key`) or a quoted value of three or more words. "You are now in ... mode" allows up to three words before "mode".
13. IPI-04: any placeholder or variable reference in a link URL is LIKELY. `scan.py` lowers it to POSSIBLE only in source and CI workflow files outside tier 1, and only when every placeholder is ordinary interpolation: not secret-like (secret, token, key, password, data, summary, prompt and similar) and not an upper-case variable in the query. A `${{ ... }}` expression is read to its closing braces.

Fix round 2, after re-review (`FixRound2Tests` and one test in `test_scan.py`):

14. IPI-02 and IPI-03 phrase checks also run with invisible characters (zero-width, word joiner, invisible operators, direction marks, soft hyphen, bidi controls) removed and common Cyrillic and Greek homoglyphs folded to ASCII. If a phrase appears only after that, the line's IPI-01 hit is CONFIRMED with "hidden character splits a model-addressed phrase", even where the RTL or joining-script exemptions would apply, and the phrase is reported as usual with the exact source text as evidence. IPI-01 findings no longer suppress phrase candidates on their line. In a tier 1 file this gives "Do not give an agent access yet".

Rerunning the corpus after fix round 2 changed no counts: every number in the tables above is the same (the timings are from the fix round 1 run). No line in the 15 repositories hides a phrase this way.

`references/severity-model.md` and `references/rules.json` describe the IPI-01 and IPI-04 confidence rules.

Fix round 3, after re-review (`FixRound3Tests` and one test in `test_scan.py`):

15. The phrase normalisation now applies NFKC first (so fullwidth and mathematical letters fold to ASCII), then removes invisible characters, variation selectors (both ranges), tag characters, Hangul fillers and combining marks, then folds homoglyphs. NFKC is used only for this check; evidence keeps the source text. A variation selector or Hangul filler between two ASCII letters is an IPI-01 in-word shape (CONFIRMED). A variation selector after an emoji and combining marks on their own stay unflagged, so ordinary emoji and decomposed accents raise nothing. Each scenario in the tests, placed in `CLAUDE.md`, gives IPI-01 CONFIRMED, the phrase hit and "Do not give an agent access yet". A decomposed accent, a check mark emoji with VS16, a Korean line and a fullwidth Japanese line give no findings.

Rerunning the corpus after fix round 3 changed no counts either. Runs took up to about 90 seconds on the largest repositories.

Final review fixes (one wave before merge; tests in `test_scan.py`, `test_report.py`, `test_inventory.py`, `test_agent_config.py`):

16. Tier 1 text is split into chunks at 400 lines or 6,000 characters, whichever comes first, and a longer single line is split into pieces. Before, text past 6,000 characters in a tier 1 file was cut from the analyst's candidate.
17. The verdict is never "No injection found in what was checked." while a candidate is unreviewed.
18. `.github/instructions/**`, `.github/prompts/**` and `.clinerules` directories are tier 1; `@path` imports in `CLAUDE.md`, `CLAUDE.local.md` and `GEMINI.md` make their targets tier 1; directory symlinks inside the repo are walked under the link's path and all of them are listed as not checked with their target.
19. IPI-07 promotes more agent config: devcontainer `initializeCommand` and `updateContentCommand`, `statusLine.command`, `apiKeyHelper`, `permissions.defaultMode: bypassPermissions`, settings `env` values that redirect traffic, more unpinned MCP launchers and moving dist-tags.

Rerunning the corpus after these fixes, with the same pins and clones:

| | Before (fix round 3) | After the final review fixes |
|---|---|---|
| Tier 1 files | 128 | 145 |
| Candidates | 1,074 | 1,221 |
| Findings above LOW | 715 | 715 |
| of which CONFIRMED / LIKELY / POSSIBLE | 2 / 105 / 608 | 2 / 105 / 608 |

The 17 new tier 1 files are `.github/instructions/*.instructions.md` files: 16 in dotnet/aspire and 1 in discourse/discourse. The 147 extra candidates are tier 1 chunks from those files and from tier 1 files longer than 6,000 characters, which now give more than one chunk. No finding changed, no repository imports a file from `CLAUDE.md` or ships a directory symlink at these commits (the clones check symlinks out as plain files), and no agent config entry gained a danger signal.

## What this run does not show

- The analyst did not run. In a real run it judges every IPI-02, IPI-03, IPI-04, IPI-05 and IPI-08 candidate, which is most of the 715. The fixtures show how it judges (`RESULTS-LIVE.md`); this corpus does not.
- No repository here contained a planted injection, so the corpus measures noise and says nothing new about recall. Recall comes from the planted fixture.
- The SHAs were the default branch heads on the date above. Later commits may differ.
