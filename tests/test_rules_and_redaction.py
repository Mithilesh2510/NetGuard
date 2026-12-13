import pytest

from netguard.engine import load_rules
from netguard.redaction import redact
from netguard.schema import FACT_REGISTRY, Evidence, NormalizedConfig


def test_rule_pack_loads_and_ids_unique():
    rules = load_rules()
    assert len(rules) >= 20 and len({r.id for r in rules}) == len(rules)


def test_every_rule_has_remediation_and_reference():
    for r in load_rules():
        assert r.remediation and r.references, r.id


def test_unknown_fact_is_rejected():
    cfg = NormalizedConfig("cisco_ios", "x", "0")
    with pytest.raises(KeyError):
        cfg.add("made.up.fact", 1, Evidence(1, "x"))


@pytest.mark.parametrize("line,secret", [
    ("enable password cisco123", "cisco123"),
    ("enable secret 9 $9$abc$def", "$9$abc$def"),
    ("username a privilege 15 secret 5 $1$hash", "$1$hash"),
    ("username a password 0 hunter2", "hunter2"),
    ("snmp-server community S3cr3t RW", "S3cr3t"),
    ("snmp-server host 10.9.9.9 traps MyComm", "MyComm"),
    ("snmp-server host 10.9.9.9 version 2c MyComm", "MyComm"),
    ("set password ENC SH2abcdef", "SH2abcdef"),
    ("set psksecret ENC abc123xyz", "abc123xyz"),
    ('set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----', "BEGIN ENCRYPTED"),
    ("crypto isakmp key 0 MYKEY address 1.1.1.1", "MYKEY"),
])
def test_redaction(line, secret):
    out = redact(line)
    assert secret not in out and "***" in out


def test_mapping_values_only_reference_registered_facts():
    import yaml
    from pathlib import Path
    spec = yaml.safe_load((Path(__file__).parent.parent / "netguard/parsers/mappings/cisco_ios.yaml").read_text())
    assert all(m["fact"] in FACT_REGISTRY for m in spec["mappings"])
