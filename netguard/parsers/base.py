"""Generic hierarchical parser + data-driven mapping engine.

Vendor parsers supply (a) a tree builder, (b) a mapping YAML file, and optionally
(c) post_process() for facts that need several lines of one block (correlation).
Mappings are DATA, so mappings approved through the AI review queue use the
same mechanism as the built-in ones.

Mapping keys:  match (regex), fact, value ('$1' groups or a literal), and ONE scope:
  (none)   top-level lines only
  parent   regex on the immediate parent line
  path     regex on the full ancestor chain joined with ' > '
  mask     true -> the first capture group is hidden in evidence
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from netguard.redaction import redact
from netguard.schema import Evidence, NormalizedConfig


@dataclass
class Node:
    text: str
    line: int
    indent: int
    span: int = 1                      # raw lines covered (multi-line values)
    parent: "Node | None" = None
    children: list["Node"] = field(default_factory=list)
    structural: bool = False           # block header (config/edit): not counted as a setting


class MappingParser:
    vendor = ""
    mapping_file = ""

    def __init__(self, extra_mappings: list[dict] | None = None):
        path = Path(__file__).parent / "mappings" / self.mapping_file
        spec = yaml.safe_load(path.read_text())
        self.mappings = [self._compile(m) for m in spec["mappings"] + (extra_mappings or [])]
        self.ignores = [self._compile_ignore(i) for i in spec.get("ignore", [])]

    @staticmethod
    def _compile(m: dict) -> dict:
        out = dict(m)
        out["_match"] = re.compile(m["match"])
        out["_parent"] = re.compile(m["parent"]) if "parent" in m else None
        out["_path"] = re.compile(m["path"]) if "path" in m else None
        return out

    @staticmethod
    def _compile_ignore(i):
        if isinstance(i, str):
            return (None, re.compile(i))
        return (re.compile(i["path"]), re.compile(i["match"]))

    # -- to be provided / optionally overridden by vendor subclass ---------
    def build_tree(self, text: str) -> list[Node]:
        raise NotImplementedError

    def post_process(self, roots: list[Node], cfg: NormalizedConfig) -> None:
        """Hook for facts that correlate several lines of one block."""

    def path_of(self, node: Node) -> str:
        parts, n = [], node.parent
        while n:
            parts.append(n.text)
            n = n.parent
        return " > ".join(reversed(parts))

    # -- shared -----------------------------------------------------------
    def parse(self, text: str, source_name: str = "<memory>") -> NormalizedConfig:
        cfg = NormalizedConfig(
            vendor=self.vendor,
            source_name=source_name,
            source_sha256=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
        )
        roots = self.build_tree(text)
        for node in roots:
            self._visit(node, cfg)
        self.post_process(roots, cfg)
        return cfg

    def _visit(self, node: Node, cfg: NormalizedConfig) -> None:
        if not node.structural:
            self._classify(node, cfg)
        for child in node.children:
            self._visit(child, cfg)

    def _classify(self, node: Node, cfg: NormalizedConfig) -> None:
        cfg.total_lines += node.span
        parent_text = node.parent.text if node.parent else None
        path = self.path_of(node)
        base_ev = Evidence(node.line, redact(node.text), redact(path))
        handled = False
        for m in self.mappings:
            if m["_path"] is not None:
                if not path or not m["_path"].search(path):
                    continue
            elif m["_parent"] is None:
                if node.parent is not None:
                    continue
            elif parent_text is None or not m["_parent"].search(parent_text):
                continue
            match = m["_match"].search(node.text)
            if not match:
                continue
            ev = base_ev
            if m.get("mask") and match.groups():
                ev = Evidence(node.line, redact(node.text.replace(match.group(1), "***")), base_ev.context)
            cfg.add(m["fact"], self._value(m.get("value"), match), ev)
            handled = True
        if handled:
            cfg.mapped_lines += node.span
        elif self._ignored(node, path):
            cfg.ignored_lines += node.span
        else:
            cfg.unmapped.append(base_ev)

    def _ignored(self, node: Node, path: str) -> bool:
        for ipath, imatch in self.ignores:
            if ipath is not None and (not path or not ipath.search(path)):
                continue
            if imatch.search(node.text):
                return True
        return False

    @staticmethod
    def _value(template, match):
        if isinstance(template, str):
            return re.sub(r"\$(\d)", lambda g: match.group(int(g.group(1))), template)
        return template
