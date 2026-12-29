"""Cheap structural limits for JSON before a full Python object is built.

The stdlib decoder has no node or nesting limit.  A small wire payload such as
an array of empty objects can therefore allocate many times its input size.
This scanner is deliberately not a second JSON parser: it only tracks JSON's
ASCII structural characters outside strings, which is enough to put a hard
ceiling on the number of containers/members and on nesting depth before
``json.loads`` materialises the tree.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

MAX_JSON_STRUCTURE_TOKENS = 2_200_000
MAX_JSON_DEPTH = 128
MAX_JSON_SCALAR_CHARS = 8 * 1024 * 1024
MAX_SAFE_JSON_BYTES = 16 * 1024 * 1024

# Outside a string: a short string whole, or the next character that matters.
_STRUCTURAL = re.compile(r'"[^"\\]{0,64}(?:\\.[^"\\]{0,64}){0,8}"|["{}\[\],:]', re.DOTALL)
_STRUCTURAL_BYTES = re.compile(rb'"[^"\\]{0,64}(?:\\.[^"\\]{0,64}){0,8}"|["{}\[\],:]', re.DOTALL)
# Inside a string: an escape, the closing quote, or a backslash that ends the chunk.
_IN_STRING, _IN_STRING_BYTES = re.compile(r'\\.|["\\]', re.DOTALL), re.compile(rb'\\.|["\\]', re.DOTALL)
# A chunk's item is a character of a text and a number of bytes.
_QUOTE = ('"', ord('"'))
_OPENING, _CLOSING = ("{", "[", ord("{"), ord("[")), ("}", "]", ord("}"), ord("]"))


class JSONStructureTooComplex(ValueError):
    """The input would create an object tree outside RailDash's safety bound."""


@dataclass
class JSONStructureGuard:
    """Stateful scanner so request chunks can be rejected as they arrive."""

    max_tokens: int = MAX_JSON_STRUCTURE_TOKENS
    max_depth: int = MAX_JSON_DEPTH
    tokens: int = 0
    depth: int = 0
    _in_string: bool = False
    _escaped: bool = False
    _scalar_chars: int = 0

    def feed(self, chunk: bytes | bytearray | memoryview | str) -> None:
        """Scan one chunk. Regular expressions find the next character that
        matters, so what a capture mostly is, text, costs next to nothing."""
        structural, in_string = (_STRUCTURAL, _IN_STRING) if isinstance(chunk, str) else (
            _STRUCTURAL_BYTES, _IN_STRING_BYTES)
        at, end = 0, len(chunk)
        tokens, depth, scalar = self.tokens, self.depth, self._scalar_chars
        while at < end:
            if self._in_string:
                start = at
                if self._escaped:
                    self._escaped = False
                    at += 1
                for found in in_string.finditer(chunk, at):
                    at = found.end()
                    if at - found.start() == 1:
                        self._in_string = chunk[at - 1] not in _QUOTE
                        self._escaped = self._in_string
                        break
                else:
                    at = end
                scalar += at - start
                if scalar > MAX_JSON_SCALAR_CHARS:
                    raise JSONStructureTooComplex(f"JSON scalar exceeds {MAX_JSON_SCALAR_CHARS} characters")
                continue
            for found in structural.finditer(chunk, at):
                stop = found.start()
                if scalar + stop - at > MAX_JSON_SCALAR_CHARS:
                    raise JSONStructureTooComplex(f"JSON scalar exceeds {MAX_JSON_SCALAR_CHARS} characters")
                at = found.end()
                scalar = at - stop - 1  # a short string's text and closing quote
                if scalar:
                    if scalar > MAX_JSON_SCALAR_CHARS:
                        raise JSONStructureTooComplex(f"JSON scalar exceeds {MAX_JSON_SCALAR_CHARS} characters")
                    continue
                unit = chunk[stop]
                if unit in _QUOTE:
                    self._in_string = True
                    break
                if unit in _OPENING:
                    depth += 1
                    if depth > self.max_depth:
                        raise JSONStructureTooComplex(f"JSON nesting exceeds {self.max_depth} levels")
                elif unit in _CLOSING:
                    depth -= 1
                tokens += 1
                if tokens > self.max_tokens:
                    raise JSONStructureTooComplex(f"JSON structure exceeds {self.max_tokens} tokens")
            else:
                scalar += end - at
                at = end
                if scalar > MAX_JSON_SCALAR_CHARS:
                    raise JSONStructureTooComplex(f"JSON scalar exceeds {MAX_JSON_SCALAR_CHARS} characters")
        self.tokens, self.depth, self._scalar_chars = tokens, depth, scalar


def check_json_structure(data: bytes | bytearray | memoryview | str) -> None:
    """Apply the default bounds to an already-buffered JSON document."""
    JSONStructureGuard().feed(data)


def _spelled(text: str) -> str:
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def loads(text: str, **options: Any) -> Any:
    """`json.loads`, with half a surrogate pair spelled out (`a\\ud800`).

    JSON can escape half a pair, and Python reads it into a string that can't
    be encoded: no database, API answer or contract can hold it, so one tool
    name or argument an agent wrote that way would fail whatever reads the
    capture later. Every key keeps its value: one whose spelling another key
    has already is told apart by a number, so nothing sent can hide behind it."""
    value = json.loads(text, **options)
    if "\\ud" not in text and "\\uD" not in text:
        return value
    root = [value]
    stack: list[Any] = [root]
    alike = 0  # never reset: many names spelled alike must not search again
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key in [key for key in node if _spelled(key) != key]:
                name = spelled = _spelled(key)
                while name in node:
                    alike += 1
                    name = f"{spelled}\ufffd{alike}"
                node[name] = node.pop(key)
            for key, child in node.items():
                if isinstance(child, str):
                    node[key] = _spelled(child)
            stack.extend(child for child in node.values() if isinstance(child, (dict, list)))
        else:
            node[:] = [_spelled(child) if isinstance(child, str) else child for child in node]
            stack.extend(child for child in node if isinstance(child, (dict, list)))
    return root[0]
