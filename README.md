# NetGuard AI

AI-assisted, multi-vendor network security compliance auditor (SIH 2026, NTRO).
Parses device configs into a common model, evaluates them with **deterministic** rules,
and reports findings with evidence and remediation *suggestions* (never auto-applied).

> **Status: Day 1-9 foundation.** Parsers for Cisco IOS, Fortinet FortiOS and Juniper JunOS (brace and
> `set` styles), a 22-rule draft baseline (7 shared by all three vendors), and an evaluation harness over a
> labelled corpus work end to end. Next: AI review queue for unmapped commands, API, dashboard, PDF reports.
> **Verify the SIH problem-statement ID and requirements on the official portal** (the earlier
> notes used both SIH260155 and 26155).

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
netguard audit samples/cisco_vulnerable.cfg          # text report, exit code 1 if any FAIL
netguard audit samples/cisco_hardened.cfg --format json
pytest
python -m netguard.evaluate corpus          # precision / recall / false-pass over the labelled configs
```

## How it works
`detect (vendor + confidence) -> parse tree -> mapping YAML -> facts (with evidence) -> rule YAML -> findings`

| Piece | File | Notes |
|---|---|---|
| Common model | `netguard/schema.py` | `FACT_REGISTRY` is the only list of allowed facts (guardrail for the future AI assistant) |
| Vendor detection | `netguard/detect.py` | refuses to guess below a confidence threshold |
| Parsers | `netguard/parsers/` | generic engine + per-vendor `mappings/*.yaml` (mappings are data); FortiOS and JunOS add a `post_process` hook for per-policy / per-admin / per-community facts; JunOS normalises brace and `set` styles and honours `inactive:` / `deactivate` |
| Rule engine | `netguard/engine.py` | statuses: PASS, FAIL, UNKNOWN, NOT_APPLICABLE; missing data is never a pass |
| Rules | `netguard/rules/baseline.yaml` | declarative; shared rules use vendor-neutral facts, remediation and `on_missing` are per vendor |
| Evaluation | `netguard/evaluate.py`, `corpus/` | precision, recall, FPR/FNR, **false-pass count**, UNKNOWN rate, parsing coverage |
| Redaction | `netguard/redaction.py` | applied to all evidence and unmapped lines |

## Design rules
1. No LLM decides compliance. AI (planned) only *suggests* mappings for unmapped commands; an admin must approve.
2. Config text is untrusted data.
3. Every finding carries evidence (line numbers, redacted).
4. Report only measured accuracy. Add a held-out labelled corpus before claiming numbers.

## Measured results (synthetic corpus: read the caveat)
`python -m netguard.evaluate corpus` currently reports exact agreement on 25 configs (324 checks, 0 false passes).
**This is a consistency check, not an accuracy claim**: the corpus is synthetic and written by the same author
as the rules (see `corpus/README.md`). The evaluator itself is mutation-tested: deliberately breaking a rule or a
parser behaviour makes it report mismatches (see `tests/test_corpus.py`).

## Known gaps / next steps
- [ ] Confirm SIH ID and requirements; add traceability table.
- [ ] Real, sanitised configs + independent second labeller for the held-out set.
- [ ] CIS / DISA STIG / ISO 27001 references after reading the licensed benchmarks (only draft NIST SP 800-53 IDs today; review them).
- [ ] Verify FortiOS defaults per firmware version; `show` vs `show full-configuration` exports differ.
- [ ] FortiOS: NTP sync disabled, multi-VDOM admin scopes, and IPv6 policies are not modelled yet.
- [ ] JunOS: login classes/permissions, firewall filters, IKE/IPsec and routing-protocol auth are not modelled (they show up as unmapped lines). Verify JunOS defaults per release.
- [ ] Review queue + AI mapping assistant (local-model option, redact before any call).
- [ ] FastAPI service, job queue, React dashboard, PDF report.
- [ ] Extend redaction using real-world samples (current list is minimal).
