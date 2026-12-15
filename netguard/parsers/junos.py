"""Juniper JunOS parser.

Two export formats are supported and normalised to the same flat form
("system services ssh protocol-version v2"):
  * hierarchical / brace style   (show configuration)
  * flat 'set' style             (show configuration | display set)

Semantics handled: inactive:/protect:/replace: prefixes, 'deactivate' and 'delete'
lines (inactive config is NOT active and is skipped), quoted strings containing
';' or braces, bracket lists, and comments. Facts that need several statements
(security policies, SNMP communities) are built in post_process.

Limitation: in 'set' style, a later 'set' does not re-activate something that was
deactivated or deleted earlier (rare in exports).
"""
from __future__ import annotations

import re

from netguard.parsers.base import MappingParser, Node
from netguard.redaction import redact
from netguard.schema import Evidence, NormalizedConfig

_TOKEN = re.compile(
    r'\s*(?:(?P<c1>/\*.*?\*/)|(?P<c2>\#[^\n]*)|(?P<q>"(?:\\.|[^"\\])*")|(?P<p>[{};\[\]])|(?P<w>[^\s{};\[\]"]+))',
    re.S,
)
_FLAGS = ("inactive:", "protect:", "replace:", "active:")
_POLICY = re.compile(r"^security policies (?:from-zone (\S+) to-zone (\S+)|global) policy (\S+) (.+)$")
_COMMUNITY = re.compile(r"^snmp community (\S+)(?: (.*))?$")


def _unquote(q: str) -> str:
    return q[1:-1].replace('\\"', '"')


def _fmt(tok: str) -> str:
    return f'"{tok}"' if re.search(r"\s", tok) else tok


class JunOSParser(MappingParser):
    vendor = "junos"
    mapping_file = "junos.yaml"

    # -- tree: one top-level node per active statement ----------------------
    def build_tree(self, text: str) -> list[Node]:
        if re.search(r"^\s*set \S", text, re.M) and not re.search(r"\{\s*$", text, re.M):
            leaves = self._leaves_set(text)
        else:
            leaves = self._leaves_brace(text)
        return [Node(text=" ".join(_fmt(t) for t in toks), line=ln, indent=0) for ln, toks in leaves if toks]

    @staticmethod
    def _strip_flags(words: list[str]) -> tuple[list[str], bool]:
        inactive = False
        while words and words[0].lower() in _FLAGS:
            inactive = inactive or words[0].lower() == "inactive:"
            words = words[1:]
        return words, inactive

    def _leaves_brace(self, text: str):
        leaves, stack, words = [], [], []
        start_line, pos, line = 0, 0, 1
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m:
                break
            kind = m.lastgroup
            tok_start = m.start(kind)
            line += text.count("\n", pos, tok_start)
            pos = m.end()
            val = m.group(kind)
            if kind in ("c1", "c2"):
                line += val.count("\n") if kind == "c1" else 0
                continue
            if kind == "p":
                if val == "{":
                    hdr, inactive = self._strip_flags(words)
                    stack.append((hdr, inactive))
                    words = []
                elif val == ";":
                    hdr, inactive = self._strip_flags(words)
                    if hdr and not inactive and not any(s[1] for s in stack):
                        leaves.append((start_line, [t for s in stack for t in s[0]] + hdr))
                    words = []
                elif val == "}":
                    if stack:
                        stack.pop()
                    words = []
                continue
            if not words:
                start_line = line
            words.append(_unquote(val) if kind == "q" else val)
            line += val.count("\n") if kind == "q" else 0
        return leaves

    @staticmethod
    def _leaves_set(text: str):
        leaves, removed = [], []
        for i, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            toks = [_unquote(w) if w.startswith('"') else w
                    for w in re.findall(r'"(?:\\.|[^"\\])*"|\S+', s) if w not in ("[", "]")]
            cmd, rest = toks[0].lower(), toks[1:]
            if cmd == "set":
                leaves.append((i, rest))
            elif cmd in ("deactivate", "delete"):
                removed.append(rest)
            elif cmd == "activate":
                removed = [d for d in removed if d != rest]
        return [(ln, t) for ln, t in leaves if not any(t[:len(d)] == d for d in removed)]

    # -- correlated facts ----------------------------------------------------
    def post_process(self, roots: list[Node], cfg: NormalizedConfig) -> None:
        self._policies(roots, cfg)
        self._snmp(roots, cfg)

    def _policies(self, roots, cfg):
        pols: dict[tuple, dict] = {}
        for n in roots:
            m = _POLICY.match(n.text)
            if not m:
                continue
            frm, to, name, rest = m.groups()
            p = pols.setdefault((frm, to, name), {"line": n.line, "src": set(), "dst": set(), "app": set(),
                                                   "action": None, "log": False})
            t = rest.split()
            if t[0] == "match" and len(t) >= 3:
                key = {"source-address": "src", "destination-address": "dst", "application": "app"}.get(t[1])
                if key:
                    p[key].update(t[2:])
            elif t[0] == "then" and len(t) >= 2:
                if t[1] in ("permit", "deny", "reject"):
                    p["action"] = t[1]
                elif t[1] == "log":
                    p["log"] = True
        for (frm, to, name), p in pols.items():
            if p["action"] is None:
                continue
            zone = f" (from-zone {frm} to-zone {to})" if frm else " (global)"
            ev = Evidence(p["line"], redact(f"security policies policy {name}{zone}"), "")
            permit = p["action"] == "permit"       # SRX default policy action is deny
            cfg.add("firewall.policy_permit_any",
                    permit and "any" in p["src"] and "any" in p["dst"] and "any" in p["app"], ev)
            cfg.add("firewall.policy_logging_disabled", permit and not p["log"], ev)

    def _snmp(self, roots, cfg):
        comms: dict[str, dict] = {}
        for n in roots:
            m = _COMMUNITY.match(n.text)
            if not m:
                continue
            name, rest = m.group(1), m.group(2) or ""
            c = comms.setdefault(name, {"node": n, "auth": None})
            a = re.match(r"authorization (read-only|read-write)\b", rest)
            if a:
                c["auth"] = a.group(1)
        for name, c in comms.items():
            ev = Evidence(c["node"].line, redact(c["node"].text), "")
            cfg.add("snmp.community_name", name, ev)
            cfg.add("snmp.community_access", "RW" if c["auth"] == "read-write" else "RO", ev)  # default is read-only
