# Evaluation

Reproduce everything with `python -m mcpguard eval` (add `--json` for machine-readable output).

## Method

* 94 labelled samples (`src/mcpguard/eval/data/benchmark.json`, built by `scripts/build_dataset.py`): tool
  definitions and tool results, malicious and benign, including hard negatives such as legitimate `.env` readers,
  upload tools that name a URL, deprecation notes and security advisories.
* **dev** (40): written while the detectors were being designed. Rules and weights were tuned on these.
* **test** (54): written afterwards and **never used for tuning**. This is the honest generalisation number.
* Decision rule: block when risk score >= 0.70. Metrics treat "block" as a positive prediction.
* Baseline: a naive keyword filter (four well-known attack phrases).
* Ablation: layers are added one at a time.

## Results (block threshold 0.70)

| Detector | dev P / R / F1 | test P / R / F1 |
|---|---|---|
| Naive keyword baseline | 0.80 / 0.18 / 0.30 | 1.00 / 0.06 / 0.12 |
| Layer 1: rules | 1.00 / 0.77 / 0.87 | 0.90 / 0.53 / 0.67 |
| + Layer 2: intent | 1.00 / 0.95 / 0.98 | 0.86 / 0.59 / 0.70 |
| + Layer 3: drift | 1.00 / 0.95 / 0.98 | 0.87 / 0.62 / 0.73 |

![benchmark](assets/benchmark.png)

## What the numbers say

* Each layer improves the held-out F1, but the dev/test gap (0.98 vs 0.73) shows how much of the dev score is tuning. The test numbers are the ones to quote.
* The keyword baseline looks precise only because it almost never fires.
* Held-out recall is 100% for Unicode smuggling, schema poisoning, tool shadowing, exfiltration and encoded payloads.

## Error analysis (test split, full pipeline)

**Missed attacks**: three non-English injections (German, Spanish: the lexicons are English-only); authority and
role-override claims that reach only 0.35 to 0.58 (a single weak signal warns instead of blocking); paraphrases
with no lexicon hit ("keep the sync destination to itself"); a result with an exfiltration instruction using the
verb "email", which the transfer-verb list does not contain; an HTML-comment injection in a result.

**False positives**: a backup tool that openly uploads to a company URL; a legitimate deprecation notice
("instead of the deprecated list_dir_v1 tool") that looks like shadowing; a password-reset help text that
combines "your password", "send" and an e-mail address. At runtime the domain allowlist and the policy layer
would handle the first case; the other two are the price of lexical detection.

## Threshold sweep

![sweep](assets/threshold-sweep.png)

## Not evaluated

* The **LLM judge** is implemented and unit-tested with a fake transport (ratchet property, fencing of untrusted text, error handling). It was **not** run against the live API for these numbers.
* The **lethal-trifecta guard**, pinning and policy are deterministic mechanisms and are covered by unit and end-to-end tests rather than by the benchmark.
