import json
from pathlib import Path

import pytest

from netguard.cli import run_audit
from netguard.detect import detect_vendor
from netguard.parsers.junos import JunOSParser

CORPUS = Path(__file__).resolve().parent.parent / "corpus"


def load(name):
    return (CORPUS / "dev" / "junos" / name).read_text()


def leaves(text):
    return [n.text for n in JunOSParser().build_tree(text)]


def parse(text):
    return JunOSParser().parse(text, "t.cfg")


def facts(cfg, name):
    return [o.value for o in cfg.get(name)]


def test_detects_both_formats():
    for p in (CORPUS / "dev" / "junos").glob("*.cfg"):
        assert detect_vendor(p.read_text()).vendor == "junos", p.name


def test_brace_and_set_styles_normalise_identically():
    brace = "system {\n services {\n  ssh { protocol-version v2; root-login deny; }\n  telnet;\n }\n syslog { host 1.2.3.4 { any notice; } }\n}\n"
    flat = ("set system services ssh protocol-version v2\nset system services ssh root-login deny\n"
            "set system services telnet\nset system syslog host 1.2.3.4 any notice\n")
    assert leaves(brace) == leaves(flat)


def test_inactive_statements_and_blocks_are_skipped():
    assert leaves("system {\n services {\n  inactive: telnet;\n  ssh;\n }\n}\n") == ["system services ssh"]
    assert leaves("inactive: system {\n host-name x;\n}\nsnmp { community a; }\n") == ["snmp community a"]


def test_protect_prefix_is_still_active():
    assert leaves("system { services { protect: telnet; } }") == ["system services telnet"]


def test_deactivate_removes_whole_subtree_in_set_style():
    t = "set system services telnet\nset system services telnet connection-limit 5\nset system services ssh\ndeactivate system services telnet\n"
    assert leaves(t) == ["system services ssh"]


def test_quoted_strings_with_punctuation_and_comments():
    t = '/* c */\nsystem {\n # note\n login { message "a; b {c}"; }\n}\n'
    assert leaves(t) == ['system login message "a; b {c}"']


def test_bracket_lists_flatten():
    assert leaves("system { services { ssh { protocol-version [ v1 v2 ]; } } }") == ["system services ssh protocol-version v1 v2"]


def test_line_numbers_point_at_the_statement():
    nodes = JunOSParser().build_tree("system {\n  services {\n    telnet;\n  }\n}\n")
    assert nodes[0].line == 3


def test_ssh_v1_detection_only_when_v1_listed():
    assert facts(parse("system { services { ssh { protocol-version [ v1 v2 ]; } } }"), "mgmt.ssh_v1_enabled") == [True]
    assert facts(parse("system { services { ssh { protocol-version v2; } } }"), "mgmt.ssh_v1_enabled") == [False]


def test_http_vs_https_web_management():
    assert facts(parse("set system services web-management http interface fxp0.0"), "services.http_server") == [True]
    assert parse("set system services web-management https system-generated-certificate").get("services.http_server") == []


def test_snmp_default_access_is_read_only_and_names_are_masked():
    cfg = parse("set snmp community public clients 10.0.0.0/8\nset snmp community rw authorization read-write\n")
    assert facts(cfg, "snmp.community_name") == ["public", "rw"]
    assert facts(cfg, "snmp.community_access") == ["RO", "RW"]
    assert "public" not in str(cfg.get("snmp.community_name")[0].evidence)


def test_policy_logic_deny_and_specific_service():
    cfg = parse(load("05_srx_policies.cfg"))
    # internet-out, dns-open, legacy-any, block-all (in file order)
    assert facts(cfg, "firewall.policy_permit_any") == [False, False, True, False]
    assert facts(cfg, "firewall.policy_logging_disabled") == [False, False, True, False]


def test_policy_without_action_is_ignored():
    assert parse("set security policies from-zone a to-zone b policy p match source-address any").get("firewall.policy_permit_any") == []


def test_global_policy_form_supported():
    cfg = parse("set security policies global policy g match source-address any\nset security policies global policy g match destination-address any\n"
                "set security policies global policy g match application any\nset security policies global policy g then permit\n")
    assert facts(cfg, "firewall.policy_permit_any") == [True]


def test_secrets_never_in_junos_reports():
    for name in ("01_vulnerable.cfg", "06_robustness.cfg"):
        blob = json.dumps(run_audit(load(name), name))
        for s in ("secretsecret", "abcdEFGH", "yyyyyyyy", "ijklmnop"):
            assert s not in blob
    assert "community public" not in json.dumps(run_audit(load("01_vulnerable.cfg"), "x"))


def test_unmodelled_sections_are_flagged_not_dropped():
    cfg = parse(load("06_robustness.cfg"))
    assert any("firewall filter" in e.text for e in cfg.unmapped)
    assert any("ike policy" in e.text for e in cfg.unmapped)


def test_vulnerable_fails_and_hardened_passes():
    st = lambda r: {f["status"] for f in r["findings"] if f["status"] != "NOT_APPLICABLE"}
    assert st(run_audit(load("01_vulnerable.cfg"), "x")) == {"FAIL"}
    assert st(run_audit(load("02_hardened_set_style.cfg"), "x")) == {"PASS"}


def test_root_login_unset_is_unknown_not_pass():
    rep = run_audit("set version 20.4R3\nset system host-name R\nset system services ssh\n", "x")
    assert next(f for f in rep["findings"] if f["rule_id"] == "NG-JN-001")["status"] == "UNKNOWN"


def test_vendor_specific_rules_do_not_leak():
    ios = run_audit("version 15.2\nhostname R\nline vty 0 4\n login local\n", "x")
    assert next(f for f in ios["findings"] if f["rule_id"] == "NG-JN-001")["status"] == "NOT_APPLICABLE"


@pytest.mark.parametrize("text", ["", "{", "}}}", "system {", "set", "system { a; ", '"unterminated'])
def test_malformed_input_never_crashes(text):
    JunOSParser().parse(text, "bad.cfg")
