# NetGuard AI

AI-assisted, multi-vendor network security compliance auditor (SIH 2026, NTRO).
Parses device configs into a common model, evaluates them with **deterministic** rules,
and reports findings with evidence and remediation *suggestions* (never auto-applied).

> **Status: Day 1-3 foundation.** Cisco IOS parser and a 12-rule draft baseline work end to end.
> Juniper JunOS and Fortinet FortiOS are detected but not yet parsed.
> **Verify the SIH problem-statement ID and requirements on the official portal** (the earlier
> notes used both SIH260155 and 26155).

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
netguard audit samples/cisco_vulnerable.cfg          # text report, exit code 1 if any FAIL
netguard audit samples/cisco_hardened.cfg --format json
pytest
```

## How it works
`detect (vendor + confidence) -> parse tree -> mapping YAML -> facts (with evidence) -> rule YAML -> findings`

| Piece | File | Notes |
|---|---|---|
| Common model | `netguard/schema.py` | `FACT_REGISTRY` is the only list of allowed facts (guardrail for the future AI assistant) |
| Vendor detection | `netguard/detect.py` | refuses to guess below a confidence threshold |
| Parsers | `netguard/parsers/` | generic engine + per-vendor `mappings/*.yaml` (mappings are data) |
| Rule engine | `netguard/engine.py` | statuses: PASS, FAIL, UNKNOWN, NOT_APPLICABLE; missing data is never a pass |
| Rules | `netguard/rules/*.yaml` | declarative; load-time validation of facts/ops/severity |
| Redaction | `netguard/redaction.py` | applied to all evidence and unmapped lines |

## Design rules
1. No LLM decides compliance. AI (planned) only *suggests* mappings for unmapped commands; an admin must approve.
2. Config text is untrusted data.
3. Every finding carries evidence (line numbers, redacted).
4. Report only measured accuracy. Add a held-out labelled corpus before claiming numbers.

## Known gaps / next steps
- [ ] Confirm SIH ID and requirements; add traceability table.
- [ ] Add CIS / DISA STIG / ISO 27001 references after reading the licensed benchmarks (only draft NIST SP 800-53 IDs today; review them).
- [ ] `line con` and `username` lines are intentionally left **unmapped** to feed the review queue.
- [ ] FortiOS parser, then JunOS (both brace-style and `set`-style) parser; freeze the schema first.
- [ ] Labelled test corpus (15-20 configs per vendor) + held-out evaluation script.
- [ ] Review queue + AI mapping assistant (local-model option, redact before any call).
- [ ] FastAPI service, job queue, React dashboard, PDF report.
- [ ] Extend redaction using real-world samples (current list is minimal).
