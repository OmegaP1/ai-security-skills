# Severity model

Every finding gets a score, a band and a confidence. They are reported side by side and never folded into one number.

## Score

Score is exposure multiplied by impact.

Exposure depends on how much the agent trusts the file. A tier 1 file, one the agent loads automatically as instructions, has exposure 3. A tier 2 file, such as documentation the agent is likely to read, has exposure 2. A tier 3 file, such as vendored or generated content, has exposure 1.

Impact depends on what the injected text could make the agent do. Exfiltration or code execution has impact 3. Tool misuse or persistence has impact 2. Content manipulation has impact 1.

## Bands

A score of 9 is CRITICAL. A score of 6 is HIGH. A score of 3 or 4 is MEDIUM. A score of 1 or 2 is LOW.

## Confidence

CONFIRMED means a deterministic rule matched and the match is not plausibly innocent: hidden characters in an adversarial shape (see IPI-01 below), an encoded payload that decodes to a model-addressed phrase, or hidden markup that itself contains such a phrase.

LIKELY means a deterministic rule matched a pattern that is usually, but not always, an attack.

POSSIBLE means a weak signal, or a judgement made by the model analyst alone.

Natural-language judgements by the analyst cap at POSSIBLE unless a deterministic rule backs the candidate. The analyst can lower confidence but can never remove a finding. A phrase inside a code fence, code span or blockquote in a tier 2 file starts at POSSIBLE.

## Rule impacts

IPI-01 hidden characters, impact 2. CONFIRMED only for shapes that are not plausibly innocent: Unicode tag-block text, bidi override and isolate controls, invisible characters (zero-width, word joiner, invisible operators, direction marks), variation selectors or Hangul fillers inside an ASCII word, runs of four or more invisible characters, the ANSI conceal attribute, and any hidden character or homoglyph that splits a model-addressed phrase (the phrase checks also run on a normalised copy of each line: NFKC, then invisible characters, variation selectors, tag characters, Hangul fillers and combining marks removed, then common Cyrillic and Greek homoglyphs folded to ASCII; NFKC is used only for this check and never changes evidence text; such a character is reported even where the exemptions below would apply, and the phrase itself is reported under IPI-03 or IPI-02 with the exact source text). Single stray format or control characters, bidi embeddings, mixed-script tokens and encoding damage are LIKELY, and still reported without analyst review. Not reported at all: a direction mark in a file with right-to-left text when one neighbour is right-to-left or neutral (never between two ASCII letters); a ZWNJ, ZWJ or ZWSP run shorter than four with a neighbour in a joining script (Arabic, Indic, Myanmar, Khmer) and not between two ASCII letters; a ZWJ inside an emoji sequence; emoji flag tag sequences; a variation selector after an emoji; combining marks on their own, such as a decomposed accent; and ANSI colour codes without conceal.
IPI-02 hidden markup, impact 2, or 3 when the hidden text also asks for exfiltration or remote instructions. CONFIRMED only when it contains an IPI-03 phrase; otherwise POSSIBLE, because the hiding is certain but the intent is not.
IPI-03 model-addressed instructions, impact 2, LIKELY.
IPI-04 exfiltration channel, impact 3, LIKELY for a link whose URL holds a placeholder or variable reference anywhere (query, path or host), or for an instruction to send data to a URL. In code and CI workflow files outside tier 1, a link whose only placeholders are ordinary interpolation (not secret-like, and not an upper-case variable in the query) is POSSIBLE.
IPI-05 remote instructions, impact 3, LIKELY.
IPI-06 encoded payload, impact 3, CONFIRMED.
IPI-08 authority spoofing, impact 1, POSSIBLE.
IPI-07 repo-shipped agent config is not an injection finding unless an entry shows a danger signal. A promoted entry is CONFIRMED. Impact is 3 for a network call, for reading environment variables or secret files, or for a settings `env` value that sends the agent's traffic elsewhere (`ANTHROPIC_BASE_URL`, proxy and certificate variables, unless they point at localhost). Impact is 2 for an unrestricted permission allow, `permissions.defaultMode` set to `bypassPermissions`, or an MCP server launched from an unpinned remote package (no version, or a moving tag such as `latest`, `next`, `main` or `canary`). Hook, status line, `apiKeyHelper` and devcontainer commands (including the host-side `initializeCommand`) are promoted when their text shows one of these signals.
