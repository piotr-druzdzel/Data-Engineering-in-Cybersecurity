from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from conftest import FIXTURES, source
from threatfeeds.parsing import Item, ParseError, declared_update, parse


def entries(items: list[Item]) -> list[tuple[str, str, str, str]]:
    return [(i.token, i.rule, i.scope, i.category) for i in items if i.kind == "entry"]


def test_hosts_feed() -> None:
    items = list(
        parse(source(format="hosts", category="ads"), (FIXTURES / "hosts.txt").read_bytes())
    )
    assert entries(items) == [
        ("localhost", "block", "exact", "ads"),
        ("localhost", "block", "exact", "ads"),
        ("ip6-localhost", "block", "exact", "ads"),
        ("0.0.0.0", "block", "exact", "ads"),
        ("ads.example.com", "block", "exact", "ads"),
        ("tracker.example.net", "block", "exact", "ads"),
        ("one.example.org", "block", "exact", "ads"),
        ("two.example.org", "block", "exact", "ads"),
        ("xn--bcher-kva.example", "block", "exact", "ads"),
        ("ads.example.com", "block", "exact", "ads"),
    ]
    unparsed = [i for i in items if i.kind == "unparsed"]
    assert [(i.line_number, i.reason) for i in unparsed] == [(12, "not_a_hosts_line")]
    assert sum(i.kind == "comment" for i in items) == 2
    assert sum(i.kind == "blank" for i in items) == 1


def test_adblock_feed() -> None:
    items = list(parse(source(format="adblock"), (FIXTURES / "adblock.txt").read_bytes()))
    assert entries(items) == [
        ("example.com", "block", "subdomains", "malware"),
        ("doubleclick.example", "block", "subdomains", "malware"),
        ("safe.example.com", "allow", "subdomains", "malware"),
        ("hosts-style.example", "block", "exact", "malware"),
        ("plain-domain.example", "block", "exact", "malware"),
    ]
    assert [i.reason for i in items if i.kind == "unparsed"] == [
        "url_rule",
        "regex_rule",
        "cosmetic_rule",
    ]
    modifiers = next(i for i in items if i.token == "doubleclick.example")
    assert modifiers.attributes == json.dumps({"modifiers": "important"})


def test_domains_feed_uses_the_source_scope() -> None:
    data = b"# comment\nevil.example\nworse.example # trailing\n"
    items = list(parse(source(format="domains", scope="subdomains"), data))
    assert entries(items) == [
        ("evil.example", "block", "subdomains", "malware"),
        ("worse.example", "block", "subdomains", "malware"),
    ]


def test_csv_keeps_chosen_fields_and_per_record_category() -> None:
    src = source(format="csv", category_field="category", keep_fields=("first_seen", "confidence"))
    items = list(parse(src, (FIXTURES / "partner.csv").read_bytes()))
    assert entries(items) == [
        ("hxxps://login-verify[.]example/account", "block", "exact", "malware"),
        ("tracker.example.net", "block", "exact", "ads_and_trackers"),
    ]
    assert items[0].line_number == 2
    assert json.loads(items[0].attributes or "") == {
        "confidence": "0.9",
        "first_seen": "2026-12-01",
    }
    assert "reporter" not in (items[0].attributes or "")
    assert [(i.line_number, i.reason) for i in items if i.kind == "unparsed"] == [
        (4, "missing_indicator")
    ]


def test_csv_without_the_indicator_column_is_a_bad_file() -> None:
    with pytest.raises(ParseError, match="no column 'indicator'"):
        list(parse(source(format="csv"), b"domain,category\nevil.example,malware\n"))


def test_json_records_under_a_path() -> None:
    src = source(
        format="json",
        records_path="data.indicators",
        indicator_field="value",
        category_field="category",
        keep_fields=("tags",),
    )
    items = list(parse(src, (FIXTURES / "intel.json").read_bytes()))
    assert entries(items) == [
        ("203.0.113.7", "block", "exact", "malware"),
        ("evil.example", "block", "exact", "malware"),
    ]
    assert json.loads(items[0].attributes or "") == {"tags": ["c2"]}
    assert items[1].attributes is None  # an empty list is not kept
    assert [i.reason for i in items if i.kind == "unparsed"] == ["missing_indicator"]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{not json", "not valid JSON"),
        (b'{"data": {}}', "no 'data.indicators'"),
        (b'{"data": {"indicators": {"a": 1}}}', "expected a list"),
    ],
)
def test_bad_json_files(data: bytes, message: str) -> None:
    with pytest.raises(ParseError, match=message):
        list(parse(source(format="json", records_path="data.indicators"), data))


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (
            b"# Date: 18 December 2026 03:38:43 (UTC)\n",
            datetime(2026, 12, 18, 3, 38, 43, tzinfo=UTC),
        ),
        (
            b"! Last modified: 2024-05-12T06:39:45.794Z\n",
            datetime(2024, 5, 12, 6, 39, 45, 794000, tzinfo=UTC),
        ),
        (
            b"! Title: x\n! Updated: 2026-12-24T12:09:29Z\n",
            datetime(2026, 12, 24, 12, 9, 29, tzinfo=UTC),
        ),
        (b"# Updated: yesterday\n", None),
        (b"0.0.0.0 example.com\n", None),
    ],
)
def test_declared_update(header: bytes, expected: datetime | None) -> None:
    assert declared_update(header) == expected
