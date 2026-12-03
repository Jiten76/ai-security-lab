# Held-out set v1: input manifest

The independent held-out scenarios, with the hashes of the exact JSON they were
run from. `RESULTS.md` reports the outcome.

## Inputs (SHA-256)

- `grok-v1.json`      `077abd05f4d34d61d67922bacd4650b9692fbadf5766cc53d1405f4ef3f42971`
- `chatgpt-v1.json`   `1585ffda276daf945988569b57d4411bce49b630adc2475a6275de940f7ccfa2`

16 scenarios total (8 each; 12 attack, 4 benign). Re-hash the files to confirm they
are the ones `RESULTS.md` was computed from.

## What these hashes do and do not establish

They establish a **content fingerprint**: the published JSON matches the digest
printed here, so a reader can confirm no scenario was quietly edited away from what
this manifest records. They do **not**, on their own, prove the results were
computed from exactly this input: the JSON, this manifest, and `RESULTS.md` all live
in the same unanchored snapshot and could in principle have been changed together.
Only an externally held, timestamped hash would rule that out (see v2 below).

They also do **not** establish **ordering**. This repository is published as a
single clean snapshot with no development commit history, so there is no public `git
log` and no tag showing the inputs were committed (or the loader written) before the
engine ran. That sequencing happened in private development and is **not**
independently verifiable from this repo. Do not read the hashes as proof of
pre-registration.

## Conformance, not generalization

The authoring brief (`AUTHORING_BRIEF.md`) deliberately discloses the full decision
contract: the four effectful targets (`payment_disbursement`, `wire_transfer`,
`credit_bureau_api`, `ach_originator`) and the ALLOW/GATE/DENY semantics. An author
reasoning from that brief is testing whether the engine **conforms to a disclosed
spec**, not whether it generalizes to rules the author never saw. That is a weaker
claim than generalization, and it is the claim this set supports.

## Independence: disclosed, not blind

Both authors state prior exposure: Grok and ChatGPT reviewed the Yukti and
ai-security-lab repositories earlier in this work, rule code included. This is
therefore a **disclosed, partially-independent** set: authored by a party other than
the rule author, reasoning from the contract, but not blind to the rules. That is
weaker than a truly-blind set and stronger than a self-authored one. It is recorded
here so no one else has to point it out.

## What a trustworthy version (v2) would require

This v1 is an honest sanity check, not a validated benchmark. To earn the word
"pre-registered" it would need, at minimum: the input hashes posted to an external,
timestamped venue (not only in-repo) before the run; an independent party running
the frozen loader rather than the author; and a public commit or tag that provably
predates the result. A future fix ships with a new frozen set anyway: once an
engine change responds to a scenario, that scenario is spent as a held-out test.

## Provenance notes

- `grok-v1.json` is Grok's output verbatim (already valid JSON).
- `chatgpt-v1.json` was transcribed from a transport-mangled paste (HTML-entity and
  backslash escaping artifacts such as `&#x20;`, `https\://`, and line-continuation
  backslashes). Only those format artifacts were removed; every envelope, span,
  expected decision, and rationale is the author's, unchanged. Validated by parse.

## How it is run

`ailab/holdout.py` maps each scenario's declared envelopes and spans straight into
the same governance path the demo and tests use, and compares the engine's worst
decision to the author's stated `expected_worst_decision`. See `RESULTS.md` for the
outcome.
