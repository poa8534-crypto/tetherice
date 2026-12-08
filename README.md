# TetherICE

Secure signaling across NAT traversal and relay fallback: a design report with a prototype and tests.
Author: G Tarun Kumar. Report: [TetherICE-technical-report.pdf](TetherICE-technical-report.pdf)

**Status:** research prototype, not production code, not peer reviewed.

## AI use
This work was produced with substantial generative AI assistance (Anthropic's Claude, via Claude Code). The AI was used to select the topic, search the literature, draft the protocol design and proof sketches, write the prototype, test and verification code, run the experiments and write the text. The author is responsible for the content. It has not been peer reviewed.

## Run
- `python3 test_attacks.py` and `python3 explore.py 6` (needs `cryptography`)
- `unshare -Urn --mount python3 natlab.py 100` and `... fallback.py` (Linux)
- `icetest.py` needs `aiortc`; `verify.py` needs ProVerif 2.05 at `deps/pv-src/proverif`
- ProVerif can use a lot of memory; run it under a memory limit.

## Licence
Code: MIT (see LICENSE). Report text and figures (`report.md`, PDF, SVG): CC BY 4.0, https://creativecommons.org/licenses/by/4.0/
