"""Command line: netguard audit <config> [--format text|json] [--vendor cisco_ios]"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from netguard import __version__
from netguard.detect import detect_vendor
from netguard.engine import evaluate, load_rules, summarize
from netguard.parsers import PARSERS
from netguard.schema import FACT_REGISTRY


def run_audit(text: str, name: str, vendor: str | None = None) -> dict:
    detection = detect_vendor(text)
    vendor = vendor or detection.vendor
    if vendor is None:
        raise ValueError("Vendor could not be determined confidently; pass --vendor. "
                         f"Scores: {detection.scores}")
    if vendor not in PARSERS:
        raise ValueError(f"No parser for '{vendor}' yet. Supported: {sorted(PARSERS)}")
    cfg = PARSERS[vendor]().parse(text, name)
    findings = evaluate(cfg, load_rules())
    return {
        "netguard_version": __version__,
        "source": {"name": name, "sha256": cfg.source_sha256},
        "detection": {"vendor": vendor, "confidence": round(detection.confidence, 2)},
        "parsing": {
            "total_lines": cfg.total_lines, "mapped": cfg.mapped_lines,
            "ignored": cfg.ignored_lines, "unmapped": len(cfg.unmapped),
            "coverage_pct": round(100 * cfg.coverage, 1),
            "unmapped_lines": [str(e) for e in cfg.unmapped],
        },
        "summary": summarize(findings),
        "findings": [
            {**asdict(f), "evidence": [str(e) for e in f.evidence]} for f in findings
        ],
    }


def render_text(rep: dict) -> str:
    s, p = rep["summary"], rep["parsing"]
    out = [
        f"NetGuard {rep['netguard_version']}  |  {rep['source']['name']}",
        f"Vendor: {rep['detection']['vendor']} (confidence {rep['detection']['confidence']})",
        f"Parsing coverage: {p['coverage_pct']}%  ({p['unmapped']} unmapped lines)",
        f"FAIL {s['FAIL']}  UNKNOWN {s['UNKNOWN']}  PASS {s['PASS']}  "
        f"| compliance of decided checks: {s['compliance_pct']}%",
        "",
    ]
    for f in rep["findings"]:
        if f["status"] in ("NOT_APPLICABLE",):
            continue
        out.append(f"[{f['status']:<7}] {f['severity'].upper():<8} {f['rule_id']}  {f['title']}")
        if f["status"] != "PASS":
            for e in f["evidence"][:3]:
                out.append(f"            evidence: {e}")
            if f["remediation"] and f["status"] == "FAIL":
                out.append("            suggested fix (validate before applying):")
                out.extend("              " + ln for ln in f["remediation"].splitlines())
    if p["unmapped_lines"]:
        out += ["", "Unmapped lines (candidates for the review queue):"]
        out += [f"  {ln}" for ln in p["unmapped_lines"][:15]]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netguard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit one device configuration file")
    a.add_argument("config")
    a.add_argument("--format", choices=["text", "json"], default="text")
    a.add_argument("--vendor", choices=sorted(PARSERS))
    args = ap.parse_args(argv)
    try:
        text = Path(args.config).read_text(encoding="utf-8", errors="replace")
        rep = run_audit(text, Path(args.config).name, args.vendor)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(rep, indent=2) if args.format == "json" else render_text(rep))
    return 1 if rep["summary"]["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
