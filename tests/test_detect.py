from netguard.detect import detect_vendor

JUNOS = "## Last commit: 2026-01-01\nversion 20.4R3;\nsystem {\n    host-name r1;\n}\ninterfaces {\n}\n"
FORTI = "#config-version=FGT60F-7.2.0\nconfig system global\n    set hostname fw1\nend\nconfig firewall policy\nend\n"


def test_detects_cisco(vulnerable):
    d = detect_vendor(vulnerable)
    assert d.vendor == "cisco_ios" and d.confidence >= 0.9


def test_detects_junos():
    assert detect_vendor(JUNOS).vendor == "junos"


def test_detects_fortios():
    assert detect_vendor(FORTI).vendor == "fortios"


def test_refuses_to_guess_on_garbage():
    d = detect_vendor("hello world\nthis is not a config\n")
    assert d.vendor is None
