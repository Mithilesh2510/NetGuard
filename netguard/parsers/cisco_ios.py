"""Cisco IOS / IOS-XE parser: indentation-based hierarchy, '!' comments, banners."""
from netguard.parsers.base import MappingParser, Node


class CiscoIOSParser(MappingParser):
    vendor = "cisco_ios"
    mapping_file = "cisco_ios.yaml"

    def build_tree(self, text: str) -> list[Node]:
        roots: list[Node] = []
        stack: list[Node] = []
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            raw = lines[i].rstrip()
            lineno = i + 1
            i += 1
            stripped = raw.strip()
            if not stripped or stripped.startswith("!"):
                continue  # blanks and comments are not counted as config lines
            indent = len(raw) - len(raw.lstrip(" "))
            while stack and stack[-1].indent >= indent:
                stack.pop()
            node = Node(text=stripped, line=lineno, indent=indent, parent=stack[-1] if stack else None)
            (node.parent.children if node.parent else roots).append(node)
            stack.append(node)

            if stripped.startswith("banner "):
                i = self._consume_banner(stripped, lines, i, node)
        return roots

    @staticmethod
    def _consume_banner(first: str, lines: list[str], i: int, node: Node) -> int:
        """Banner bodies are free text between delimiters; they must not be parsed as commands."""
        parts = first.split(None, 2)
        if len(parts) < 3:
            return i
        delim = "^C" if parts[2].startswith("^C") else parts[2][0]
        if parts[2].count(delim) >= 2:
            return i  # single-line banner
        while i < len(lines):
            node.span += 1
            if delim in lines[i]:
                return i + 1
            i += 1
        return i
