from netguard.parsers.cisco_ios import CiscoIOSParser


def parse(text):
    return CiscoIOSParser().parse(text, "t.cfg")


def test_extracts_core_facts(vulnerable):
    cfg = parse(vulnerable)
    assert cfg.get("device.hostname")[0].value == "EDGE-RTR-01"
    assert cfg.get("mgmt.vty_transport")[0].value == "telnet"
    assert cfg.get("services.http_server")[0].value is True


def test_children_only_match_under_their_parent():
    # exec-timeout under 'line con' must NOT be treated as a vty timeout
    cfg = parse("line con 0\n exec-timeout 0 0\n")
    assert cfg.get("mgmt.vty_exec_timeout") == []
    assert len(cfg.unmapped) == 2  # visible for review, not silently dropped


def test_banner_body_is_not_parsed_as_commands(hardened):
    cfg = parse(hardened)
    assert cfg.get("hygiene.banner")
    assert not any("Authorised access" in e.text for e in cfg.unmapped)


def test_single_line_banner():
    cfg = parse("banner motd ^C Keep out ^C\nhostname R1\n")
    assert cfg.get("hygiene.banner") and cfg.get("device.hostname")


def test_comments_and_blanks_not_counted():
    cfg = parse("!\n\nhostname R1\n!\n")
    assert cfg.total_lines == 1


def test_coverage_reported(vulnerable):
    cfg = parse(vulnerable)
    assert 0 < cfg.coverage < 1 and cfg.unmapped


def test_hash_is_stable_and_content_based():
    assert parse("hostname A\n").source_sha256 == parse("hostname A\n").source_sha256
    assert parse("hostname A\n").source_sha256 != parse("hostname B\n").source_sha256
