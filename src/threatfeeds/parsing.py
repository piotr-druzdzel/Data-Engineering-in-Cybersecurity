"""Turn a raw feed snapshot into items: one per line (text formats) or record (csv, json).

The parsers only take the feed apart. They decide what a line *says*: a blocking rule, an
exception (allow) rule, a comment, or something this pipeline does not support. Whether the
token in a rule is a usable domain is decided afterwards, by :mod:`threatfeeds.quality`, the
same way for every format.

Supported formats
-----------------
``hosts``    ``0.0.0.0 ads.example.com [more names] [# comment]``: exact names.
``adblock``  ``||example.com^`` blocks the domain *and its subdomains*; ``@@||…^`` is an
             exception. Hosts-style and plain-domain lines are accepted too (AdGuard Home
             reads them). URL, regex and cosmetic rules are recorded as unsupported.
``domains``  one name per line; ``#`` comments.
``csv``      a header row; the indicator, an optional category and chosen extra columns.
``json``     a list of objects, optionally nested under ``records_path`` (``data.items``).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from threatfeeds.catalog import Scope, Source

Kind = Literal["entry", "blank", "comment", "unparsed"]
Rule = Literal["block", "allow"]


class ParseError(ValueError):
    """The snapshot as a whole cannot be read in the source's format."""


@dataclass(frozen=True, slots=True)
class Item:
    """What one line or record of a feed turned out to be."""

    line_number: int
    kind: Kind
    raw: str = ""
    token: str = ""
    rule: Rule = "block"
    scope: Scope = "exact"
    category: str = ""
    reason: str = ""
    attributes: str | None = None


def _is_address(token: str) -> bool:
    try:
        ipaddress.ip_address(token.split("%", 1)[0])  # fe80::1%lo0 carries an interface
    except ValueError:
        return False
    return True


def _hosts_line(number: int, raw: str, category: str) -> Iterator[Item]:
    body = raw.split("#", 1)[0].split()
    if len(body) >= 2 and _is_address(body[0]):
        for name in body[1:]:
            yield Item(number, "entry", raw, name, "block", "exact", category)
    else:
        yield Item(number, "unparsed", raw, reason="not_a_hosts_line")


def _text_items(source: Source, text: str) -> Iterator[Item]:
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            yield Item(number, "blank", raw)
        elif source.format == "adblock":
            yield from _adblock_line(number, raw, line, source)
        elif line.startswith("#"):
            yield Item(number, "comment", raw)
        elif source.format == "hosts":
            yield from _hosts_line(number, raw, source.category)
        else:  # domains
            yield Item(
                number,
                "entry",
                raw,
                line.split("#", 1)[0].strip(),
                "block",
                source.scope,
                source.category,
            )


_COSMETIC = re.compile(r"#[@?$%]?#")


def _adblock_line(number: int, raw: str, line: str, source: Source) -> Iterator[Item]:
    if line.startswith("!") or (line.startswith("[") and line.endswith("]")):
        yield Item(number, "comment", raw)
        return
    if _COSMETIC.search(line):
        yield Item(number, "unparsed", raw, reason="cosmetic_rule")
        return
    if line.startswith("#"):
        yield Item(number, "comment", raw)
        return

    rule: Rule = "block"
    body = line
    if body.startswith("@@"):
        rule, body = "allow", body[2:]
    body, _, modifiers = body.partition("$")
    attributes = json.dumps({"modifiers": modifiers}) if modifiers else None

    if body.startswith("||"):
        host = body[2:]
        host = host.removesuffix("|").removesuffix("^")
        if any(c in host for c in "/^|?="):
            # ||example.com/path blocks one URL, not the domain: reading it as a domain
            # block would block far more than the list's author meant.
            yield Item(number, "unparsed", raw, reason="url_rule")
            return
        yield Item(
            number, "entry", raw, host, rule, "subdomains", source.category, attributes=attributes
        )
    elif body.startswith("/") and body.endswith("/") and len(body) > 1:
        yield Item(number, "unparsed", raw, reason="regex_rule")
    elif body.startswith("|") or "/" in body:
        yield Item(number, "unparsed", raw, reason="url_rule")
    elif len(body.split()) >= 2:
        yield from _hosts_line(number, raw, source.category)
    else:
        yield Item(
            number,
            "entry",
            raw,
            body.strip(),
            rule,
            source.scope,
            source.category,
            attributes=attributes,
        )


def _record_items(source: Source, records: list[tuple[int, dict[str, Any]]]) -> Iterator[Item]:
    for number, record in records:
        raw = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
        token = record.get(source.indicator_field)
        if not isinstance(token, str) or not token.strip():
            yield Item(number, "unparsed", raw, reason="missing_indicator")
            continue
        category = source.category
        if source.category_field:
            value = record.get(source.category_field)
            if isinstance(value, str) and value.strip():
                category = value.strip().lower()
        kept = {k: record[k] for k in source.keep_fields if record.get(k) not in (None, "", [], {})}
        attributes = json.dumps(kept, ensure_ascii=False, sort_keys=True) if kept else None
        yield Item(
            number, "entry", raw, token, "block", source.scope, category, attributes=attributes
        )


def _csv_records(source: Source, text: str) -> list[tuple[int, dict[str, Any]]]:
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None or source.indicator_field not in reader.fieldnames:
        raise ParseError(f"{source.name}: CSV header has no column {source.indicator_field!r}")
    return [(reader.line_num, dict(row)) for row in reader]


def _json_records(source: Source, text: str) -> list[tuple[int, dict[str, Any]]]:
    try:
        document: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"{source.name}: not valid JSON ({exc})") from exc
    keys = source.records_path.split(".") if source.records_path else []
    for key in keys:
        if not isinstance(document, dict) or key not in document:
            raise ParseError(f"{source.name}: no {source.records_path!r} in the document")
        document = document[key]
    if not isinstance(document, list):
        raise ParseError(f"{source.name}: expected a list of records")
    return [(i, r if isinstance(r, dict) else {}) for i, r in enumerate(document, start=1)]


def parse(source: Source, data: bytes) -> Iterator[Item]:
    """Every item of a snapshot, in file order. Raises :class:`ParseError` for a bad file."""
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff")
    if source.format == "csv":
        yield from _record_items(source, _csv_records(source, text))
    elif source.format == "json":
        yield from _record_items(source, _json_records(source, text))
    else:
        yield from _text_items(source, text)


_DECLARED = re.compile(
    r"^[!#]\s*(?:last[ -]modified|updated|last updated|date|timeupdated)\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)


def _parse_when(value: str) -> datetime | None:
    value = value.removesuffix("(UTC)").strip()
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        moment = None
        for pattern in ("%d %B %Y %H:%M:%S", "%d %b %Y %H:%M:%S", "%a, %d %b %Y %H:%M:%S %Z"):
            try:
                moment = datetime.strptime(value, pattern)  # noqa: DTZ007 - UTC by convention
                break
            except ValueError:
                continue
    if moment is None:
        return None
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def declared_update(data: bytes, max_lines: int = 60) -> datetime | None:
    """When the feed says it was last updated, read from its header comment, if it says so.

    This is the feed's own claim about its content, independent of when we downloaded it. It
    is what reveals a list that is still served but no longer maintained.
    """
    head = data[:16384].decode("utf-8", errors="replace").splitlines()[:max_lines]
    for line in head:
        match = _DECLARED.match(line.strip())
        if match:
            moment = _parse_when(match.group(1))
            if moment is not None:
                return moment
    return None
