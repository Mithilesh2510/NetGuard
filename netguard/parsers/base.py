"""Generic hierarchical parser + data-driven mapping engine.

Vendor parsers only supply (a) a tree builder and (b) a mapping YAML file.
Mappings are DATA, so mappings approved through the AI review queue use the
same mechanism as the built-in ones.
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
    span: int = 1                      # raw lines covered (multi-line banners)
    parent: "Node | None" = None
    children: list["Node"] = field(default_factory=list)


class MappingParser:
    vendor = ""
    mapping_file = ""

    def __init__(self, extra_mappings: list[dict] | None = None):
        path = Path(__file__).parent / "mappings" / self.mapping_file
        spec = yaml.safe_load(path.read_text())
        self.mappings = [self._compile(m) for m in spec["mappings"] + (extra_mappings or [])]
        self.ignores = [re.compile(p) for p in spec.get("ignore", [])]

    @staticmethod
    def _compile(m: dict) -> dict:
        out = dict(m)
        out["_match"] = re.compile(m["match"])
        out["_parent"] = re.compile(m["parent"]) if "parent" in m else None
        return out

    # -- to be provided by vendor subclass -------------------------------
    def build_tree(self, text: str) -> list[Node]:
        raise NotImplementedError

    # -- shared -----------------------------------------------------------
    def parse(self, text: str, source_name: str = "<memory>") -> NormalizedConfig:
        cfg = NormalizedConfig(
            vendor=self.vendor,
            source_name=source_name,
            source_sha256=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
        )
        for node in self.build_tree(text):
            self._visit(node, cfg)
        return cfg

    def _visit(self, node: Node, cfg: NormalizedConfig) -> None:
        cfg.total_lines += node.span
        handled = False
        parent_text = node.parent.text if node.parent else None
        ev = Evidence(
            line=node.line,
            text=redact(node.text),
            context=redact(parent_text) if parent_text else "",
        )
        for m in self.mappings:
            if m["_parent"] is None:
                if node.parent is not None:
                    continue
            elif parent_text is None or not m["_parent"].search(parent_text):
                continue
            match = m["_match"].search(node.text)
            if not match:
                continue
            cfg.add(m["fact"], self._value(m.get("value"), match), ev)
            handled = True
        if handled:
            cfg.mapped_lines += node.span
        elif any(p.search(node.text) for p in self.ignores):
            cfg.ignored_lines += node.span
        else:
            cfg.unmapped.append(ev)
        for child in node.children:
            self._visit(child, cfg)

    @staticmethod
    def _value(template, match):
        if isinstance(template, str):
            return re.sub(r"\$(\d)", lambda g: match.group(int(g.group(1))), template)
        return template
