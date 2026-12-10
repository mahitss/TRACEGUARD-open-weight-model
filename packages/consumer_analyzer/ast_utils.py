"""Shared bounded Tree-sitter AST traversal and literal extraction helpers."""

from __future__ import annotations

from typing import Literal

import tree_sitter
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Node

LANG_PARSERS: dict[str, tree_sitter.Parser] = {
    "python": tree_sitter.Parser(tree_sitter.Language(tree_sitter_python.language())),
    "typescript": tree_sitter.Parser(
        tree_sitter.Language(tree_sitter_typescript.language_typescript())
    ),
    "tsx": tree_sitter.Parser(tree_sitter.Language(tree_sitter_typescript.language_tsx())),
    "javascript": tree_sitter.Parser(tree_sitter.Language(tree_sitter_javascript.language())),
}

LanguageName = Literal["python", "typescript", "javascript", "unknown"]


def node_text(node: Node | None, src: bytes) -> str:
    """Decode slice bytes for a Tree-sitter node safely."""
    if node is None:
        return ""
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def walk_bounded_nodes(
    root: Node,
    *,
    max_nodes: int = 25_000,
    max_depth: int = 128,
) -> tuple[list[Node], bool, str]:
    """Iteratively traverse AST within explicit node and depth bounds.

    Returns (visited_nodes, truncated, truncation_reason).
    """
    nodes: list[Node] = []
    stack: list[tuple[Node, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            return nodes, True, f"AST depth exceeded max_ast_depth={max_depth}"
        if len(nodes) >= max_nodes:
            return nodes, True, f"AST node count exceeded max_ast_nodes={max_nodes}"
        nodes.append(cur)
        next_depth = depth + 1
        for child in reversed(cur.children):
            stack.append((child, next_depth))
    return nodes, False, ""


def enclosing_scope(node: Node, scope_types: tuple[str, ...]) -> Node:
    """Walk upward from node to nearest enclosing scope node or root."""
    cur: Node | None = node
    last: Node = node
    while cur is not None:
        if cur.type in scope_types:
            return cur
        last = cur
        cur = cur.parent
    return last


def unquote_string_literal(raw: str) -> str:
    """Strip outer matching quotes or template backticks conservatively."""
    text = raw.strip()
    for prefix in ("r", "u", "b", "f", "rf", "fr", "rb", "br"):
        if (
            len(text) > len(prefix) + 1
            and text[: len(prefix)].lower() == prefix
            and text[len(prefix)] in ("'", '"')
        ):
            text = text[len(prefix) :]
            break
    if len(text) >= 6 and (text.startswith('"""') or text.startswith("'''")):
        return text[3:-3]
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"', "`"):
        return text[1:-1]
    return text
