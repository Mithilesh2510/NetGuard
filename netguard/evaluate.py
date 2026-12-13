"""Measure rule accuracy against a hand-labelled corpus.

Layout:  corpus/<split>/<vendor>/<name>.cfg  +  <name>.labels.yaml
Labels:  vendor: <id>; FAIL: [rule ids]; UNKNOWN: [rule ids]
         Every other APPLICABLE rule is expected to PASS.

FAIL is the positive class. A true violation that is not reported FAIL is a
false negative; a true violation reported PASS is a *false pass* (the dangerous
case) and is counted separately. UNKNOWN on a decidable check counts as a miss.

Do NOT tune rules against the 'heldout' split; use it only to report results.

Usage:  python -m netguard.evaluate [corpus_dir] [--split dev|heldout|all] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from netguard.cli import run_audit


def _ratio(n: int, d: int):
    return None if d == 0 else round(n / d, 4)


def metrics(rows: list[dict]) -> dict:
    n = len(rows)
    tp = sum(r["expected"] == "FAIL" and r["got"] == "FAIL" for r in rows)
    fp = sum(r["expected"] != "FAIL" and r["got"] == "FAIL" for r in rows)
    fn = sum(r["expected"] == "FAIL" and r["got"] != "FAIL" for r in rows)
    false_pass = sum(r["expected"] == "FAIL" and r["got"] == "PASS" for r in rows)
    benign = sum(r["expected"] != "FAIL" for r in rows)
    return {
        "checks": n, "tp": tp, "fp": fp, "fn": fn, "false_pass": false_pass,
        "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
        "false_positive_rate": _ratio(fp, benign),
        "false_negative_rate": _ratio(fn, tp + fn),
        "exact_match": _ratio(sum(r["expected"] == r["got"] for r in rows), n),
        "unknown_rate": _ratio(sum(r["got"] == "UNKNOWN" for r in rows), n),
    }


def evaluate_corpus(root: str | Path, splits=("dev", "heldout")) -> dict:
    root = Path(root)
    rows, files, mismatches, errors = [], [], [], []
    for split in splits:
        for cfg_path in sorted((root / split).rglob("*.cfg")):
            label_path = cfg_path.with_suffix(".labels.yaml")
            if not label_path.exists():
                errors.append(f"{cfg_path}: missing labels file")
                continue
            labels = yaml.safe_load(label_path.read_text()) or {}
            rep = run_audit(cfg_path.read_text(encoding="utf-8"), cfg_path.name)
            applicable = {f["rule_id"]: f for f in rep["findings"] if f["status"] != "NOT_APPLICABLE"}
            fail, unknown = set(labels.get("FAIL") or []), set(labels.get("UNKNOWN") or [])
            for rid in fail | unknown:
                if rid not in applicable:
                    errors.append(f"{label_path.name}: label names '{rid}' which is not an applicable rule")
            if rep["detection"]["vendor"] != labels.get("vendor"):
                errors.append(f"{cfg_path.name}: detected {rep['detection']['vendor']}, labelled {labels.get('vendor')}")
            files.append({"split": split, "vendor": labels.get("vendor"), "file": cfg_path.name,
                          "coverage_pct": rep["parsing"]["coverage_pct"]})
            for rid, f in applicable.items():
                expected = "FAIL" if rid in fail else "UNKNOWN" if rid in unknown else "PASS"
                row = {"split": split, "vendor": labels.get("vendor"), "file": cfg_path.name,
                       "rule": rid, "expected": expected, "got": f["status"]}
                rows.append(row)
                if expected != f["status"]:
                    mismatches.append(row)
    groups = {"ALL": rows}
    for r in rows:
        groups.setdefault(f"split:{r['split']}", []).append(r)
        groups.setdefault(f"vendor:{r['vendor']}", []).append(r)
    cov: dict[str, list[float]] = {}
    for f in files:
        cov.setdefault(f["vendor"], []).append(f["coverage_pct"])
    return {
        "files": len(files),
        "metrics": {k: metrics(v) for k, v in sorted(groups.items())},
        "mean_parsing_coverage_pct": {k: round(sum(v) / len(v), 1) for k, v in cov.items()},
        "mismatches": mismatches,
        "errors": errors,
    }


def render(res: dict) -> str:
    out = [f"Evaluated {res['files']} configs", ""]
    out.append(f"{'group':<18}{'checks':>7}{'prec':>8}{'recall':>8}{'FPR':>8}{'FNR':>8}{'falsePASS':>10}{'exact':>8}{'UNK%':>7}")
    pct = lambda v: "  n/a" if v is None else f"{100 * v:5.1f}%"
    for name, m in res["metrics"].items():
        out.append(f"{name:<18}{m['checks']:>7}{pct(m['precision']):>8}{pct(m['recall']):>8}"
                   f"{pct(m['false_positive_rate']):>8}{pct(m['false_negative_rate']):>8}"
                   f"{m['false_pass']:>10}{pct(m['exact_match']):>8}{pct(m['unknown_rate']):>7}")
    out += ["", "Mean parsing coverage: " + ", ".join(f"{k} {v}%" for k, v in res["mean_parsing_coverage_pct"].items())]
    if res["errors"]:
        out += ["", "ERRORS:"] + [f"  {e}" for e in res["errors"]]
    if res["mismatches"]:
        out += ["", f"MISMATCHES ({len(res['mismatches'])}):"]
        out += [f"  {m['split']}/{m['file']}  {m['rule']}: expected {m['expected']}, got {m['got']}" for m in res["mismatches"]]
    else:
        out += ["", "No mismatches."]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="netguard.evaluate")
    ap.add_argument("corpus", nargs="?", default="corpus")
    ap.add_argument("--split", choices=["dev", "heldout", "all"], default="all")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    splits = ("dev", "heldout") if args.split == "all" else (args.split,)
    res = evaluate_corpus(args.corpus, splits)
    print(json.dumps(res, indent=2) if args.json else render(res))
    return 1 if (res["mismatches"] or res["errors"]) else 0


if __name__ == "__main__":
    sys.exit(main())
