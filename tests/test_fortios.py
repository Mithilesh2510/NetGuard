import json
from pathlib import Path

from netguard.cli import run_audit
from netguard.detect import detect_vendor
from netguard.parsers.fortios import FortiOSParser

CORPUS = Path(__file__).resolve().parent.parent / "corpus"


def load(name):
    return (CORPUS / "dev" / "fortios" / name).read_text()


def parse(text):
    return FortiOSParser().parse(text, "t.cfg")


def facts(cfg, name):
    return [o.value for o in cfg.get(name)]


def test_detects_fortios_corpus_files():
    for p in (CORPUS / "dev" / "fortios").glob("*.cfg"):
        assert detect_vendor(p.read_text()).vendor == "fortios", p.name


def test_core_facts():
    cfg = parse(load("01_vulnerable.cfg"))
    assert facts(cfg, "device.hostname") == ["FW-EDGE-01"]
    assert facts(cfg, "device.os_version") == ["7.2.4"]
    assert True in facts(cfg, "mgmt.telnet_enabled")
    assert facts(cfg, "mgmt.admin_timeout_minutes") == ["480"]


def test_vdom_and_global_prefixes_are_stripped():
    cfg = parse(load("03_multi_vdom.cfg"))
    assert facts(cfg, "device.hostname") == ["FW-VDOM-03"]
    assert len(cfg.get("firewall.policy_permit_any")) == 3   # all three policies seen inside 'config vdom'


def test_policy_without_action_defaults_to_deny():
    cfg = parse(load("03_multi_vdom.cfg"))
    assert facts(cfg, "firewall.policy_permit_any") == [True, False, False]
    assert facts(cfg, "firewall.policy_logging_disabled") == [False, True, False]


def test_policy_without_logtraffic_is_not_logging_disabled():
    cfg = parse('config firewall policy\n edit 1\n  set action accept\n  set srcaddr "all"\n  set dstaddr "all"\n  set service "ALL"\n next\nend\n')
    assert facts(cfg, "firewall.policy_logging_disabled") == [False]


def test_disabled_syslog_is_not_a_destination():
    assert parse(load("03_multi_vdom.cfg")).get("logging.remote_host") == []
    assert facts(parse(load("02_hardened.cfg")), "logging.remote_host") == ["10.10.10.6"]


def test_syslog_defaults_to_disabled_when_status_absent():
    assert parse('config log syslogd setting\n    set server "1.2.3.4"\nend\n').get("logging.remote_host") == []


def test_admin_trusthost_logic():
    cfg = parse(load("03_multi_vdom.cfg"))
    assert facts(cfg, "auth.admin_without_trusthost") == [False, True]
    open_to_world = parse('config system admin\n edit "a"\n  set trusthost1 0.0.0.0 0.0.0.0\n next\nend\n')
    assert facts(open_to_world, "auth.admin_without_trusthost") == [True]   # 0.0.0.0/0 is no restriction


def test_http_vs_https_allowaccess():
    cfg = parse('config system interface\n edit "a"\n  set allowaccess ping https ssh\n next\nend\n')
    assert facts(cfg, "services.http_server") == [False]
    cfg = parse('config system interface\n edit "a"\n  set allowaccess ping http\n next\nend\n')
    assert facts(cfg, "services.http_server") == [True]


def test_multiline_quoted_values_are_one_node_and_hidden():
    cfg = parse(load("06_robustness.cfg"))
    texts = " ".join(str(e) for e in cfg.unmapped)
    assert "MIIFHDBO" not in texts and "MIIDdzCC" not in texts and "abcdefg123456" not in texts
    assert not any("END" in e.text for e in cfg.unmapped)     # continuation lines never become separate nodes


def test_unknown_sections_are_flagged_not_dropped():
    cfg = parse(load("06_robustness.cfg"))
    assert any("proposal" in e.text for e in cfg.unmapped)


def test_secrets_never_in_forti_reports():
    for name in ("01_vulnerable.cfg", "06_robustness.cfg"):
        blob = json.dumps(run_audit(load(name), name))
        for secret in ("SH2abcdefgh12345", "MIIFHDBO", "abcdefg123456"):
            assert secret not in blob
    assert '"public"' not in json.dumps(run_audit(load("01_vulnerable.cfg"), "x"))


def test_snmp_name_masked_in_evidence_but_still_detected():
    rep = run_audit(load("01_vulnerable.cfg"), "x")
    f = next(f for f in rep["findings"] if f["rule_id"] == "NG-SNMP-001")
    assert f["status"] == "FAIL" and "***" in f["evidence"][0] and "public" not in f["evidence"][0]


def test_hardened_forti_passes_everything_applicable():
    rep = run_audit(load("02_hardened.cfg"), "x")
    assert {f["status"] for f in rep["findings"] if f["status"] != "NOT_APPLICABLE"} == {"PASS"}


def test_vendor_rules_do_not_leak_across_vendors():
    ios = run_audit("version 15.2\nhostname R\nline vty 0 4\n login local\n", "x")
    assert next(f for f in ios["findings"] if f["rule_id"] == "NG-FW-001")["status"] == "NOT_APPLICABLE"
