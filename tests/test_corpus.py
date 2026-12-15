"""Accuracy regression gate over the labelled corpus.

dev:     must match the labels exactly (use it while developing).
heldout: report only; fails if it drops below the provisional project targets.
         Never tune rules against it.
"""
from pathlib import Path

import pytest

from netguard.evaluate import evaluate_corpus

CORPUS = Path(__file__).resolve().parent.parent / "corpus"


def test_dev_split_matches_labels_exactly():
    res = evaluate_corpus(CORPUS, ("dev",))
    assert res["files"] >= 12
    assert not res["errors"], res["errors"]
    assert not res["mismatches"], res["mismatches"]


def test_heldout_meets_provisional_targets():
    res = evaluate_corpus(CORPUS, ("heldout",))
    m = res["metrics"]["ALL"]
    assert not res["errors"], res["errors"]
    assert m["recall"] >= 0.95 and m["precision"] >= 0.95
    assert m["false_pass"] == 0


def test_no_false_passes_anywhere():
    # A violation reported as PASS is the worst failure mode for an auditor.
    assert evaluate_corpus(CORPUS)["metrics"]["ALL"]["false_pass"] == 0


def test_evaluator_detects_a_wrong_label(tmp_path):
    import shutil
    shutil.copytree(CORPUS / "dev" / "cisco_ios", tmp_path / "dev" / "cisco_ios")
    lab = tmp_path / "dev" / "cisco_ios" / "02_hardened.labels.yaml"
    lab.write_text("vendor: cisco_ios\nFAIL: [NG-MGMT-001]\n")   # deliberately wrong
    res = evaluate_corpus(tmp_path, ("dev",))
    assert any(m["rule"] == "NG-MGMT-001" for m in res["mismatches"])


def test_evaluator_rejects_labels_for_inapplicable_rules(tmp_path):
    import shutil
    shutil.copytree(CORPUS / "dev" / "cisco_ios", tmp_path / "dev" / "cisco_ios")
    (tmp_path / "dev" / "cisco_ios" / "02_hardened.labels.yaml").write_text("vendor: cisco_ios\nFAIL: [NG-FW-001]\n")
    assert evaluate_corpus(tmp_path, ("dev",))["errors"]
