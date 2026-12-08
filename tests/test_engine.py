import pytest

from netguard.cli import run_audit
from netguard.engine import load_rules
from netguard.parsers.cisco_ios import CiscoIOSParser
from netguard.engine import evaluate


def status_map(rep):
    return {f["rule_id"]: f["status"] for f in rep["findings"]}


def test_vulnerable_config_fails_every_check(vulnerable):
    st = status_map(run_audit(vulnerable, "v.cfg"))
    assert all(s == "FAIL" for s in st.values()), st


def test_hardened_config_passes_every_check(hardened):
    st = status_map(run_audit(hardened, "h.cfg"))
    assert all(s == "PASS" for s in st.values()), st


def test_missing_data_is_unknown_not_pass():
    # no 'transport input' and no http setting: default is OS-dependent
    st = status_map(run_audit("version 15.2\nhostname R1\nline vty 0 4\n login local\n", "x.cfg"))
    assert st["NG-MGMT-001"] == "UNKNOWN"
    assert st["NG-MGMT-003"] == "UNKNOWN"


def test_telnet_among_several_protocols_fails():
    cfg = "version 15.2\nline vty 0 4\n transport input telnet ssh\n"
    assert status_map(run_audit(cfg, "x.cfg"))["NG-MGMT-001"] == "FAIL"


def test_transport_all_fails():
    cfg = "version 15.2\nline vty 0 4\n transport input all\n"
    assert status_map(run_audit(cfg, "x.cfg"))["NG-MGMT-001"] == "FAIL"


def test_any_bad_vty_block_fails_even_if_another_is_good():
    cfg = "version 15.2\nline vty 0 4\n transport input ssh\nline vty 5 15\n transport input telnet\n"
    assert status_map(run_audit(cfg, "x.cfg"))["NG-MGMT-001"] == "FAIL"


def test_secrets_never_appear_in_report(vulnerable):
    import json
    blob = json.dumps(run_audit(vulnerable, "v.cfg"))
    for secret in ("cisco123", "admin123", "public", "private"):
        if secret in ("public", "private"):
            assert "community public" not in blob and "community private" not in blob
        else:
            assert secret not in blob


def test_not_applicable_for_other_vendor():
    cfg = CiscoIOSParser().parse("hostname R1\n", "x")
    cfg.vendor = "junos"
    assert all(f.status == "NOT_APPLICABLE" for f in evaluate(cfg, load_rules()))


def test_unknown_vendor_raises():
    with pytest.raises(ValueError):
        run_audit("nothing useful here\n", "x.cfg")


def test_unsupported_vendor_raises_clear_error():
    junos = "## Last commit: x\nversion 20.4R3;\nsystem {\n host-name r1;\n}\ninterfaces {\n}\n"
    with pytest.raises(ValueError, match="No parser"):
        run_audit(junos, "j.cfg")
