"""Normalised Configuration Model (NCM).

Facts are named observations extracted from a device config, each with evidence
(source line). Only fact names registered in FACT_REGISTRY are allowed. This is
the guardrail for the AI mapping assistant: it may suggest a mapping onto an
existing fact, never invent new schema.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# name -> (description, sensitive). Sensitive values are never printed in reports.
FACT_REGISTRY: dict[str, tuple[str, bool]] = {
    "device.hostname": ("Device hostname", False),
    "device.os_version": ("OS version string", False),
    "mgmt.vty_transport": ("Protocols allowed on remote-login lines", False),
    "mgmt.vty_exec_timeout": ("Idle timeout on remote-login lines", False),
    "mgmt.ssh_version": ("Configured SSH protocol version", False),
    "services.http_server": ("Plain HTTP management server enabled", False),
    "services.https_server": ("HTTPS management server enabled", False),
    "auth.password_encryption": ("Password obfuscation service enabled", False),
    "auth.enable_password_plain": ("Privileged password set without strong hashing", True),
    "auth.enable_secret": ("Privileged secret configured", True),
    "auth.aaa_enabled": ("AAA new-model enabled", False),
    "snmp.community_name": ("SNMP community string", True),
    "snmp.community_access": ("SNMP community access level (RO/RW)", False),
    "logging.remote_host": ("Remote syslog destination", False),
    "ntp.server": ("Configured NTP server", False),
    "hygiene.banner": ("Login/MOTD banner configured", False),
    "interface.name": ("Interface present", False),
}


@dataclass(frozen=True)
class Evidence:
    line: int
    text: str          # already redacted
    context: str = ""  # parent line, redacted

    def __str__(self) -> str:
        ctx = f"{self.context} > " if self.context else ""
        return f"L{self.line}: {ctx}{self.text}"


@dataclass
class Observation:
    value: Any
    evidence: Evidence


@dataclass
class NormalizedConfig:
    vendor: str
    source_name: str
    source_sha256: str
    facts: dict[str, list[Observation]] = field(default_factory=dict)
    unmapped: list[Evidence] = field(default_factory=list)
    total_lines: int = 0
    mapped_lines: int = 0
    ignored_lines: int = 0

    def add(self, fact: str, value: Any, evidence: Evidence) -> None:
        if fact not in FACT_REGISTRY:
            raise KeyError(f"Unknown fact '{fact}'. Add it to FACT_REGISTRY first.")
        self.facts.setdefault(fact, []).append(Observation(value, evidence))

    def get(self, fact: str) -> list[Observation]:
        return self.facts.get(fact, [])

    @property
    def coverage(self) -> float:
        """Share of config lines mapped to a fact or knowingly ignored."""
        if self.total_lines == 0:
            return 0.0
        return (self.mapped_lines + self.ignored_lines) / self.total_lines
