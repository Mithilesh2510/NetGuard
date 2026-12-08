"""Secret redaction.

Applied to every piece of text that leaves the parser (evidence, unmapped lines,
reports, and any future AI call). The pattern list is deliberately conservative
and MUST be extended with real-world samples; see tests/test_redaction.py.
"""
import re

_RULES = [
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
