# ai-security-skills

A Claude Code plugin marketplace of AI security skills. Each skill audits something specific, reports what it checked, and says plainly what it could not check. Nothing here claims a clean bill of health it has not earned.

## Catalogue

| Skill | What it checks | Based on | Install |
| --- | --- | --- | --- |
| mcp-threat-audit | Repositories for MCP-38 threat patterns, with a report of the surface it could not assess | arXiv:2603.18063 | `/plugin install mcp-threat-audit@ai-security-skills` |

## House rules

Every skill in this marketplace follows the same six rules.

1. Every report lists what was checked and what was not, by path and by technique.
2. Severity and confidence are separate axes, and confidence is CONFIRMED, LIKELY or POSSIBLE.
3. Natural-language judgements by a model cap at POSSIBLE unless a deterministic signal backs them.
4. Any agent that reads suspect text is read-only (Read, Grep, Glob) and is told the text is data.
5. Every finding has a file:line and the exact evidence string.
6. Every skill ships fixtures, a near-miss set, and a test command that runs in CI.

## Install

```
/plugin marketplace add OmegaP1/ai-security-skills
/plugin install mcp-threat-audit@ai-security-skills
```
