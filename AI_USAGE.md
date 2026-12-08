# AI usage

Nocturne-KX is developed with substantial help from AI coding assistants, mainly Claude Code (Anthropic). This file says how they are used and what that means for the trust you can place in the code.

## How AI assistance is used

- **Writing changes.** AI agents write and change code, tests, CI workflows and documentation under the maintainer's direction. The maintainer makes product and security decisions and merges.
- **Internal review.** The `NKX-AUD-###` findings cited in code and documentation, and their later re-checks, come from review sessions run with Claude-based agents in auditor and verifier roles; a separate agent session writes the fixes. They are the project's own review, not an external audit (see "Security Audit Status" in `SECURITY.md`).
- **Agent notes.** `CLAUDE.md` holds working notes for the agents. It is not a specification; where it disagrees with the code, the code wins.

## What AI review is not

- A review by an AI model of the same family as the one that wrote the code is not independent. Author and reviewer can share blind spots and make the same mistake. Such a review is not a human review, not a cryptographic audit and not formal verification.
- No external security audit and no formal verification of Nocturne-KX exists.
- AI-written code has had no independent human review unless its pull request records one. Where another document describes a stricter process (for example the two-reviewer rule in `SECURITY.md`), this file describes current practice until that document is corrected.

## How AI-written changes are verified

- **Tests.** Catch2 unit and integration suites and CLI end-to-end tests. A security fix must come with a test that shows the problem, fails before the fix, passes after it, and stays as a regression test; earlier fixes did not always have one.
- **Sanitizers.** ASan, UBSan and TSan builds run the test suites in CI (`.github/workflows/cmake.yml`, job `build-debug`).
- **Fuzzing.** libFuzzer harnesses for frames, the handshake, ReplayDB and decrypt run in CI (`cmake.yml`, job `fuzzing`).
- **Static analysis and secret scanning.** A cppcheck gate (`cmake.yml`, job `security-scan`), plus gitleaks and TruffleHog (`.github/workflows/security-scan.yml`).
- **Review.** Changes reach `main` through pull requests; AI review agents check them, and the maintainer decides.

Passing tests and AI reviews do not prove a security property. The documentation is meant to say whether a property is implemented, tested, internally reviewed or planned, and to claim nothing that code and tests do not show. It does not do so everywhere yet: some documents and header comments still claim more than the code delivers (NKX-AUD-027, partially fixed). Where they disagree, the code wins.

## Attribution

- Commits written with AI assistance end with a `Co-Authored-By: Claude ...` trailer that names the model. Up to commit `1b70c23`, 216 of 317 commits carry one; `git log -i --grep="Co-Authored-By: Claude" --oneline` lists them.
- Git history and contributor information are never rewritten to hide AI involvement or authorship.

## Secrets

Never give an AI session real private keys, PINs, passphrases, tokens or user data. Use keys generated for testing.
