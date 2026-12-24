from __future__ import annotations

import pytest

from threatfeeds.quality import assess, normalise, parent_domains


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  Ads.Example.COM.  ", "ads.example.com"),
        ("evil[.]example", "evil.example"),
        ("evil(.)example(dot)com", "evil.example.com"),
        ("hxxps://login.example/path?q=1", "login.example"),
        ("https://user@host.example:8443/x", "host.example"),
        ("Bücher.example", "xn--bcher-kva.example"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("", ""),
    ],
)
def test_normalise(raw: str, expected: str) -> None:
    assert normalise(raw) == expected


@pytest.mark.parametrize(
    ("raw", "status", "kind", "reasons"),
    [
        ("ads.example.com", "valid", "domain", ()),
        ("0.0.0.0.creative.example.com", "valid", "domain", ()),
        ("8.8.8.8", "valid", "ip", ()),
        ("2606:4700::1111", "valid", "ip", ()),
        ("xn--bcher-kva.example", "flagged", "domain", ("punycode",)),
        ("_dmarc.example.com", "flagged", "domain", ("underscore",)),
        ("10.1.2.3", "flagged", "ip", ("non_global_ip",)),
        ("198.51.100.23", "flagged", "ip", ("non_global_ip",)),
        ("0.0.0.0", "ignored", "ip", ("placeholder_ip",)),
        ("::1", "ignored", "ip", ("placeholder_ip",)),
        ("localhost", "ignored", "domain", ("local_name",)),
        ("ip6-allnodes", "ignored", "domain", ("local_name",)),
        ("intranet", "ignored", "domain", ("single_label",)),
        ("", "rejected", "domain", ("empty",)),
        ("*.example.com", "rejected", "domain", ("wildcard",)),
        ("bad domain.example", "rejected", "domain", ("malformed_domain",)),
        ("-lead.example", "rejected", "domain", ("malformed_domain",)),
        ("a..b.example", "rejected", "domain", ("malformed_domain",)),
        ("1.2.3", "rejected", "domain", ("numeric_tld",)),
        ("x" * 64 + ".example", "rejected", "domain", ("malformed_domain",)),
        (".".join(["a" * 60] * 5), "rejected", "domain", ("too_long",)),
        ("x" * 70 + "\u00fc.example", "rejected", "domain", ("invalid_idn",)),
    ],
)
def test_assess(raw: str, status: str, kind: str, reasons: tuple[str, ...]) -> None:
    verdict = assess(raw)
    assert (verdict.status, verdict.indicator_type, verdict.reasons) == (status, kind, reasons)


def test_ip_is_written_in_canonical_form() -> None:
    assert assess("2001:0DB8:0000::0001").indicator == "2001:db8::1"


def test_parent_domains() -> None:
    assert parent_domains("a.b.example.com") == [
        "a.b.example.com",
        "b.example.com",
        "example.com",
        "com",
    ]
