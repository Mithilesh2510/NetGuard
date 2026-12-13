"""Deterministic rule engine. No LLM is involved in any verdict."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from netguard.schema import FACT_REGISTRY, Evidence, NormalizedConfig

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
OPS = {"eq", "ne", "in", "gt", "lt", "contains_any_word", "matches", "absent"}
STATUSES = ("FAIL", "UNKNOWN", "PASS", "NOT_APPLICABLE")


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    vendors: list[str]
    fact: str
    op: str
    value: object
    on_missing: object          # None | 'PASS'|'FAIL'|'UNKNOWN' | {vendor: status}
    rationale: str
    references: list[dict]
    remediation: dict[str, str]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str
    rationale: str
    evidence: list[Evidence] = field(default_factory=list)
    references: list[dict] = field(default_factory=list)
    remediation: str = ""


def load_rules(path: str | Path | None = None) -> list[Rule]:
    path = Path(path) if path else Path(__file__).parent / "rules" / "baseline.yaml"
    spec = yaml.safe_load(path.read_text())
    rules = []
    for r in spec["rules"]:
        cond = r["fail_if"]
        rule = Rule(
            id=r["id"], title=r["title"], severity=r["severity"], vendors=r["vendors"],
            fact=cond["fact"], op=cond["op"], value=cond.get("value"),
            on_missing=r.get("on_missing"), rationale=r.get("rationale", ""),
            references=r.get("references", []), remediation=r.get("remediation", {}),
        )
        _validate(rule)
        rules.append(rule)
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate rule ids")
    return rules


def _validate(r: Rule) -> None:
    if r.fact not in FACT_REGISTRY:
        raise ValueError(f"{r.id}: unknown fact '{r.fact}'")
    if r.op not in OPS:
        raise ValueError(f"{r.id}: unknown op '{r.op}'")
    if r.severity not in SEVERITY_ORDER:
        raise ValueError(f"{r.id}: bad severity '{r.severity}'")
    values = r.on_missing.values() if isinstance(r.on_missing, dict) else [r.on_missing]
    for v in values:
        if v not in (None, "PASS", "FAIL", "UNKNOWN"):
            raise ValueError(f"{r.id}: bad on_missing '{v}'")


def _norm(v):
    return v.strip().lower() if isinstance(v, str) else v


def _matches(op: str, observed, expected) -> bool:
    v = _norm(observed)
    if op == "eq":
        return v == _norm(expected)
    if op == "ne":
        return v != _norm(expected)
    if op == "in":
        return v in [_norm(e) for e in expected]
    if op in ("gt", "lt"):
        try:
            a, b = float(observed), float(expected)
        except (TypeError, ValueError):
            return False                      # unparsable number: never counted as a violation
        return a > b if op == "gt" else a < b
    if op == "contains_any_word":
        words = str(v).split()
        return any(_norm(e) in words for e in expected)
    if op == "matches":
        return re.search(expected, str(observed)) is not None
    raise ValueError(op)


def _missing(rule: Rule, vendor: str, default: str) -> str:
    om = rule.on_missing
    if om is None:
        return default
    return om.get(vendor, default) if isinstance(om, dict) else om


def evaluate(cfg: NormalizedConfig, rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    for r in rules:
        base = dict(rule_id=r.id, title=r.title, severity=r.severity,
                    rationale=r.rationale, references=r.references,
                    remediation=r.remediation.get(cfg.vendor, ""))
        if cfg.vendor not in r.vendors:
            findings.append(Finding(status="NOT_APPLICABLE", **base))
            continue
        obs = cfg.get(r.fact)
        if r.op == "absent":
            status = "PASS" if obs else _missing(r, cfg.vendor, "FAIL")
            ev = [o.evidence for o in obs]
        elif not obs:
            status, ev = _missing(r, cfg.vendor, "UNKNOWN"), []
        else:
            hits = [o for o in obs if _matches(r.op, o.value, r.value)]
            status = "FAIL" if hits else "PASS"
            ev = [o.evidence for o in (hits or obs)]
        findings.append(Finding(status=status, evidence=ev, **base))
    findings.sort(key=lambda f: (STATUSES.index(f.status), SEVERITY_ORDER[f.severity], f.rule_id))
    return findings


def summarize(findings: list[Finding]) -> dict:
    counts = {s: sum(1 for f in findings if f.status == s) for s in STATUSES}
    decided = counts["PASS"] + counts["FAIL"]
    counts["compliance_pct"] = round(100 * counts["PASS"] / decided, 1) if decided else None
    return counts
