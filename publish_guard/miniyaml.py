"""A small, dependency-free parser for the YAML subset used by publish-guard.

Supported: block mappings, block sequences (including ``- key: value`` items),
flow sequences (``[a, 'b']``), single/double quoted and plain scalars,
booleans, null, integers and ``#`` comments. JSON documents are accepted too.

Errors only report line numbers, never line content, because rule files may
hold private terms and error messages can end up in public CI logs.
"""

import json
import re

__all__ = ["YAMLError", "loads"]


class YAMLError(ValueError):
    pass


_PLAIN_KEY = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_.\-]*)\s*:(?:\s+|$)")
_INT = re.compile(r"^[-+]?[0-9]+$")


def loads(text):
    """Parse ``text`` and return Python data (dict, list or scalar)."""
    if text.startswith("﻿"):
        text = text[1:]
    if text.lstrip().startswith(("{", "[")):
        try:
            return json.loads(text)
        except ValueError as error:
            raise YAMLError("invalid JSON document (line {})".format(getattr(error, "lineno", "?")))
    lines = []
    for number, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YAMLError("tab indentation is not supported (line {})".format(number))
        content = _strip_comment(raw, number).rstrip()
        if not content.strip() or content.strip() in ("---", "..."):
            continue
        indent = len(content) - len(content.lstrip(" "))
        lines.append((indent, content.strip(), number))
    if not lines:
        return {}
    value, position = _parse_block(lines, 0, lines[0][0])
    if position != len(lines):
        raise YAMLError("unexpected content (line {})".format(lines[position][2]))
    return value


def _strip_comment(line, number):
    quote = None
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                if quote == "'" and line[index + 1:index + 2] == "'":
                    index += 2
                    continue
                quote = None
        elif char in "'\"" and (index == 0 or line[index - 1] in " \t[,:-{"):
            quote = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t"):
            return line[:index]
        index += 1
    if quote:
        raise YAMLError("unterminated quoted string (line {})".format(number))
    return line


def _parse_block(lines, position, indent):
    if lines[position][1].startswith("- ") or lines[position][1] == "-":
        return _parse_sequence(lines, position, indent)
    return _parse_mapping(lines, position, indent)


def _parse_sequence(lines, position, indent):
    items = []
    while position < len(lines):
        line_indent, content, number = lines[position]
        if line_indent < indent:
            break
        if line_indent > indent:
            raise YAMLError("bad indentation (line {})".format(number))
        if not (content.startswith("- ") or content == "-"):
            break
        rest = content[1:].strip()
        if not rest:
            position += 1
            if position < len(lines) and lines[position][0] > indent:
                value, position = _parse_block(lines, position, lines[position][0])
            else:
                value = None
            items.append(value)
            continue
        if _PLAIN_KEY.match(rest) or _quoted_key(rest):
            # "- key: value" starts an inline mapping; following keys sit at the
            # column of "key".
            child_indent = indent + (len(content) - len(rest))
            sub = [(child_indent, rest, number)]
            position += 1
            while position < len(lines) and lines[position][0] >= child_indent:
                sub.append(lines[position])
                position += 1
            value, used = _parse_mapping(sub, 0, child_indent)
            if used != len(sub):
                raise YAMLError("bad indentation (line {})".format(sub[used][2]))
            items.append(value)
            continue
        items.append(_scalar(rest, number))
        position += 1
    return items, position


def _quoted_key(text):
    match = re.match(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')\s*:(?:\s+|$)""", text)
    return match


def _parse_mapping(lines, position, indent):
    result = {}
    while position < len(lines):
        line_indent, content, number = lines[position]
        if line_indent < indent:
            break
        if line_indent > indent:
            raise YAMLError("bad indentation (line {})".format(number))
        match = _PLAIN_KEY.match(content)
        if match:
            key = match.group(1)
        else:
            match = _quoted_key(content)
            if not match:
                raise YAMLError("expected 'key: value' (line {})".format(number))
            key = _scalar(match.group(1), number)
        if key in result:
            raise YAMLError("duplicate key (line {})".format(number))
        rest = content[match.end():].strip()
        position += 1
        if rest:
            if rest in ("|", ">", "|-", ">-"):
                raise YAMLError("block scalars are not supported (line {})".format(number))
            result[key] = _scalar(rest, number)
        elif position < len(lines) and (
            lines[position][0] > indent
            or (lines[position][0] == indent and lines[position][1].startswith("-"))
        ):
            result[key], position = _parse_block(lines, position, lines[position][0])
        else:
            result[key] = None
    return result, position


def _scalar(text, number):
    if text.startswith("[") or text.startswith("{"):
        if not text.endswith("]") or text.startswith("{"):
            raise YAMLError("only single-line flow sequences are supported (line {})".format(number))
        return [_scalar(item, number) for item in _split_flow(text[1:-1], number)]
    if text.startswith('"'):
        if len(text) < 2 or not text.endswith('"'):
            raise YAMLError("bad double-quoted string (line {})".format(number))
        try:
            return json.loads(text)
        except ValueError:
            raise YAMLError("bad escape in double-quoted string (line {})".format(number))
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'") or re.search(r"(?<!')'(?!')", text[1:-1].replace("''", "")):
            raise YAMLError("bad single-quoted string (line {})".format(number))
        return text[1:-1].replace("''", "'")
    if text.startswith(("&", "*", "!", "%", "@", "`")):
        raise YAMLError("unsupported YAML syntax (line {})".format(number))
    lowered = text.lower()
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if lowered in ("null", "~"):
        return None
    if _INT.match(text):
        return int(text)
    return text


def _split_flow(text, number):
    items = []
    current = []
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            current.append(char)
            if char == "\\" and quote == '"' and index + 1 < len(text):
                current.append(text[index + 1])
                index += 1
            elif char == quote:
                if quote == "'" and text[index + 1:index + 2] == "'":
                    current.append("'")
                    index += 1
                else:
                    quote = None
        elif char in "'\"":
            quote = char
            current.append(char)
        elif char == ",":
            items.append("".join(current).strip())
            current = []
        elif char in "[]{}":
            raise YAMLError("nested flow collections are not supported (line {})".format(number))
        else:
            current.append(char)
        index += 1
    if quote:
        raise YAMLError("unterminated quoted string (line {})".format(number))
    tail = "".join(current).strip()
    if tail or items:
        items.append(tail)
    if any(item == "" for item in items):
        raise YAMLError("empty item in flow sequence (line {})".format(number))
    return items
