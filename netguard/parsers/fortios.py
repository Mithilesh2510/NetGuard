"""Fortinet FortiOS parser.

Structure: 'config <path>' ... 'edit <id>' ... 'set k v' ... 'next' ... 'end'.
Block headers (config/edit) are structural; 'next'/'end' only close blocks.
Quoted values (certificates, private keys) can span several lines; they are
consumed as one node and never displayed.

NOTE: FortiOS 'show' omits default values, so an absent setting usually means
"default". Rules therefore declare per-vendor on_missing statuses; verify the
defaults against the firmware version in use.
"""
from __future__ import annotations

import re

from netguard.parsers.base import MappingParser, Node
from netguard.redaction import redact
from netguard.schema import Evidence, NormalizedConfig

_SYSLOG_BLOCK = re.compile(r"(?:^|> )config log (?:syslogd\d?|fortianalyzer\d?) setting$")


def _words(value: str) -> list[str]:
    return [w.strip('"') for w in re.findall(r'"[^"]*"|\S+', value)]


class FortiOSParser(MappingParser):
    vendor = "fortios"
    mapping_file = "fortios.yaml"

    # -- tree ---------------------------------------------------------------
    def build_tree(self, text: str) -> list[Node]:
        roots: list[Node] = []
        stack: list[Node] = []
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            raw = lines[i].rstrip()
            lineno = i + 1
            i += 1
            s = raw.strip()
            if not s:
                continue
            if s.startswith("#"):
                if s.startswith("#config-version"):
                    roots.append(Node(text=s, line=lineno, indent=0))
                continue
            kw = s.split(None, 1)[0].lower()
            parent = stack[-1] if stack else None
            if kw in ("config", "edit"):
                node = Node(text=s, line=lineno, indent=0, parent=parent, structural=True)
                (parent.children if parent else roots).append(node)
                stack.append(node)
            elif kw == "next":
                while stack:
                    if stack.pop().text.lower().startswith("edit"):
                        break
            elif kw == "end":
                while stack:
                    if stack.pop().text.lower().startswith("config"):
                        break
            else:
                node = Node(text=s[:300], line=lineno, indent=0, parent=parent)
                (parent.children if parent else roots).append(node)
                odd = s.replace('\\"', "").count('"') % 2 == 1
                while odd and i < len(lines):          # multi-line quoted value
                    node.span += 1
                    if lines[i].replace('\\"', "").count('"') % 2 == 1:
                        odd = False
                    i += 1
        return roots

    def path_of(self, node: Node) -> str:
        path = super().path_of(node)
        path = re.sub(r"^config global > ", "", path)
        return re.sub(r"^config vdom > edit \S+ > ", "", path)

    # -- correlated facts ---------------------------------------------------
    def post_process(self, roots: list[Node], cfg: NormalizedConfig) -> None:
        for node in self._walk(roots):
            if not node.structural:
                continue
            sets = self._sets(node)
            if node.text.lower().startswith("edit"):
                container = self.path_of(node)
                if container == "config firewall policy":
                    self._policy(node, sets, cfg)
                elif container == "config system admin":
                    self._admin(node, sets, cfg)
            elif _SYSLOG_BLOCK.search(self._full(node)):
                self._syslog(node, sets, cfg)

    def _walk(self, nodes):
        for n in nodes:
            yield n
            yield from self._walk(n.children)

    def _full(self, node: Node) -> str:
        p = self.path_of(node)
        return f"{p} > {node.text}" if p else node.text

    @staticmethod
    def _sets(block: Node) -> dict[str, tuple[str, Node]]:
        out = {}
        for c in block.children:
            parts = c.text.split(None, 2)
            if len(parts) >= 2 and parts[0].lower() == "set":
                out[parts[1].lower()] = (parts[2] if len(parts) > 2 else "", c)
        return out

    def _policy(self, node, sets, cfg):
        get = lambda k, d="": sets.get(k, (d, None))[0]
        action = get("action", "deny").strip().lower()      # FortiOS default action is deny
        src, dst, svc = _words(get("srcaddr")), _words(get("dstaddr")), _words(get("service"))
        accept = action == "accept"
        name = _words(get("name"))
        label = node.text + (f"  # {name[0]}" if name else "")
        ev = Evidence(node.line, redact(label), "config firewall policy")
        cfg.add("firewall.policy_permit_any", accept and "all" in src and "all" in dst and "ALL" in svc, ev)
        cfg.add("firewall.policy_logging_disabled", accept and get("logtraffic").strip().lower() == "disable", ev)

    def _admin(self, node, sets, cfg):
        restricted = False
        for key, (val, _) in sets.items():
            if key.startswith("trusthost") and val.split() != ["0.0.0.0", "0.0.0.0"]:
                restricted = True
            if key.startswith("ip6-trusthost") and val.strip() != "::/0":
                restricted = True
        cfg.add("auth.admin_without_trusthost", not restricted,
                Evidence(node.line, redact(node.text), "config system admin"))

    def _syslog(self, node, sets, cfg):
        status = sets.get("status", ("disable", None))[0].strip().lower()   # default: disabled
        server = sets.get("server")
        if status == "enable" and server and server[0].strip().strip('"'):
            cfg.add("logging.remote_host", server[0].strip().strip('"'),
                    Evidence(server[1].line, redact(server[1].text), self._full(node)))
