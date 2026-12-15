"""Secret redaction.

Applied to every piece of text that leaves the parser (evidence, unmapped lines,
reports, and any future AI call). The pattern list is deliberately conservative
and MUST be extended with real-world samples; see tests/test_redaction.py.
"""
import re

_RULES = [
    # JunOS: SNMP community / trap-group names, IKE and NTP key material
    (re.compile(r"(?i)(\bsnmp\s+(?:community|trap-group)\s+)\S+"), r"\1***"),
    (re.compile(r"(?i)\b(ascii-text|hexadecimal|authentication-key|encrypted-password|plain-text-password-value)\s+\S+"), r"\1 ***"),
    # FortiOS: "set password ENC xxx", "set psksecret ENC xxx", etc.
    (re.compile(r"(?i)\b(set\s+(?:password|passwd|psksecret|secret|apikey))\s+(?:ENC\s+)?\S+"), r"\1 ***"),
    # FortiOS: keys/certs (the value may continue on following lines; only the first is ever shown)
    (re.compile(r"(?i)(set\s+(?:private-key|certificate|csr|passphrase))\s+.*"), r"\1 ***"),
    # IOS: snmp-server host <ip> [traps|informs] [version 1|2c] <community>
    (re.compile(r"(?i)(snmp-server\s+host\s+\S+\s+(?:(?:traps|informs)\s+)?(?:version\s+(?:1|2c)\s+)?)(?!version\b)\S+"), r"\1***"),
    # password / secret with optional encryption-type digit: "password 7 XXXX", "secret 9 XXXX"
    (re.compile(r"(?i)\b(password|secret)(\s+\d+)?\s+\S+"), r"\1\2 ***"),
    # SNMP community strings
    (re.compile(r"(?i)(snmp-server\s+community\s+)\S+"), r"\1***"),
    # keys and pre-shared keys
    (re.compile(r"(?i)\b(key-string|pre-shared-key|authentication-key)(\s+\d+)?\s+\S+"), r"\1\2 ***"),
    (re.compile(r"(?i)(isakmp\s+key\s+(?:\d+\s+)?)\S+"), r"\1***"),
    (re.compile(r"(?i)(message-digest-key\s+\d+\s+md5(?:\s+\d+)?\s+)\S+"), r"\1***"),
]


def redact(text: str) -> str:
    for pattern, repl in _RULES:
        text = pattern.sub(repl, text)
    return text
