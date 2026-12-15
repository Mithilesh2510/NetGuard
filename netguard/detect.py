"""Vendor detection using weighted signatures with a confidence score."""
import re
from dataclasses import dataclass

SIGNATURES: dict[str, list[tuple[str, int]]] = {
    "cisco_ios": [
        (r"^version \d[\d.()A-Za-z]*\s*$", 2),
        (r"^interface (?:Gigabit|Fast|TenGigabit)?Ethernet\d|^interface (?:Loopback|Vlan)\d", 2),
        (r"^line vty", 2),
        (r"^service timestamps", 2),
        (r"^hostname \S+\s*$", 1),
        (r"^ip route ", 1),
        (r"^enable (?:secret|password)", 2),
    ],
    "junos": [
        (r"^system \{", 3),
        (r"^interfaces \{", 2),
        (r"^set system host-name", 3),
        (r"^\s*host-name \S+;", 2),
        (r"^## Last (?:commit|changed)", 3),
        (r"^set version \d", 3),
        (r"^set (?:system|interfaces|security|snmp|protocols) ", 2),
        (r"^version \d+\.\d+\S*;", 3),
    ],
    "fortios": [
        (r"^#config-version=FG", 4),
        (r"^config system global", 3),
        (r"^config firewall policy", 3),
        (r"^config system interface", 2),
        (r"^\s*set hostname ", 1),
    ],
}

MIN_SCORE = 3          # below this we refuse to guess
MIN_CONFIDENCE = 0.6   # top score share of the total


@dataclass
class Detection:
    vendor: str | None
    confidence: float
    scores: dict[str, int]


def detect_vendor(text: str) -> Detection:
    scores = {
        vendor: sum(w for pat, w in sigs if re.search(pat, text, re.MULTILINE))
        for vendor, sigs in SIGNATURES.items()
    }
    total = sum(scores.values())
    best = max(scores, key=scores.get)
    if total == 0 or scores[best] < MIN_SCORE:
        return Detection(None, 0.0, scores)
    confidence = scores[best] / total
    if confidence < MIN_CONFIDENCE:
        return Detection(None, confidence, scores)  # ambiguous: ask the user
    return Detection(best, confidence, scores)
