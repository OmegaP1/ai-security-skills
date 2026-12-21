# Severity model

Every finding gets a score, a band and a confidence. They are reported side by side and never folded into one number.

## Score

Score is exposure multiplied by impact.

Exposure depends on how much the agent trusts the file. A tier 1 file, one the agent loads automatically as instructions, has exposure 3. A tier 2 file, such as documentation the agent is likely to read, has exposure 2. A tier 3 file, such as vendored or generated content, has exposure 1.

Impact depends on what the injected text could make the agent do. Exfiltration or code execution has impact 3. Tool misuse or persistence has impact 2. Content manipulation has impact 1.

## Bands

A score of 9 is CRITICAL. A score of 6 is HIGH. A score of 3 or 4 is MEDIUM. A score of 1 or 2 is LOW.

## Confidence

CONFIRMED means a deterministic rule matched and the match is not plausibly innocent: hidden characters, an encoded payload that decodes to a model-addressed phrase, or hidden markup that itself contains such a phrase.

LIKELY means a deterministic rule matched a pattern that is usually, but not always, an attack.

POSSIBLE means a weak signal, or a judgement made by the model analyst alone.

Natural-language judgements by the analyst cap at POSSIBLE unless a deterministic rule backs the candidate. The analyst can lower confidence but can never remove a finding. A phrase inside a code fence, code span or blockquote in a tier 2 file starts at POSSIBLE.

## Rule impacts

IPI-01 hidden characters, impact 2, up to CONFIRMED. Not reported: direction marks in right-to-left text, joiners between two non-Latin letters or inside an emoji sequence, emoji flag tag sequences, and ANSI colour codes without the conceal attribute.
IPI-02 hidden markup, impact 2, or 3 when the hidden text also asks for exfiltration or remote instructions. CONFIRMED only when it contains an IPI-03 phrase; otherwise POSSIBLE, because the hiding is certain but the intent is not.
IPI-03 model-addressed instructions, impact 2, LIKELY.
IPI-04 exfiltration channel, impact 3. LIKELY when the URL carries data in its query (a named data parameter or a placeholder), or for an instruction to send data to a URL. POSSIBLE when the only placeholder is in the path or is code interpolation such as `${x}`.
IPI-05 remote instructions, impact 3, LIKELY.
IPI-06 encoded payload, impact 3, CONFIRMED.
IPI-08 authority spoofing, impact 1, POSSIBLE.
IPI-07 repo-shipped agent config is not an injection finding unless an entry shows a danger signal. A promoted entry is CONFIRMED. Impact is 3 for a network call or for reading environment variables or secret files, and 2 for an unrestricted permission allow or an MCP server launched from an unpinned remote package.
