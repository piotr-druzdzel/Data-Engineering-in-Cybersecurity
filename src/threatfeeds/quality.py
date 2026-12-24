"""Normalisation and quality rules for a single indicator.

Every parser hands its raw token to :func:`assess`, so a domain is cleaned and judged the same
way whichever feed or format it came from. The verdict has four levels:

* ``valid``: a public domain or IP address with nothing unusual about it.
* ``flagged``: kept and blocked, but worth a look (punycode, an underscore, a non-global IP).
* ``ignored``: well-formed but not an indicator: hosts-file boilerplate such as ``localhost``
  or the sinkhole address ``0.0.0.0``. Blocking these would be meaningless or harmful.
* ``rejected``: not a usable domain or IP at all.

Only ``valid`` and ``flagged`` entries reach the blocklist.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

Status = Literal["valid", "flagged", "ignored", "rejected"]
IndicatorType = Literal["domain", "ip"]

BLOCKING_STATUSES: frozenset[str] = frozenset({"valid", "flagged"})

# Names that every hosts file maps to itself. They are configuration, not threats.
LOCAL_NAMES = frozenset(
    {"localhost", "localhost.localdomain", "local", "broadcasthost", "localdomain"}
)
# Addresses a hosts file points blocked names at, and the "all hosts" broadcast.
PLACEHOLDER_IPS = frozenset(
    ipaddress.ip_address(a)
    for a in ("0.0.0.0", "127.0.0.1", "::", "::1", "255.255.255.255")  # noqa: S104 - data, not a bind
)

# A label may hold letters, digits, hyphens and (tolerated, flagged) underscores.
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
# Defanged notation used in threat reports so that nobody clicks by accident.
_DEFANG = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Verdict:
    """The cleaned indicator and what the rules think of it."""

    indicator: str
    indicator_type: IndicatorType
    status: Status
    reasons: tuple[str, ...] = ()


def _strip_url(value: str) -> str:
    """Reduce a URL (also a defanged one, ``hxxp://``) to its host."""
    if "://" not in value:
        return value
    scheme, rest = value.split("://", 1)
    if scheme.lower() in {"hxxp", "hxxps", "http", "https", "ftp"}:
        host = urlsplit("http://" + rest).hostname
        return host or ""
    return value


def normalise(raw: str) -> str:
    """Bring a raw token to the canonical form that the whole pipeline compares on.

    Lower case, no surrounding whitespace or trailing dot, defanging undone, a URL reduced to
    its host, and an internationalised name converted to its ASCII (punycode) form, which is
    the form DNS resolvers see.
    """
    value = _DEFANG.sub(".", raw.strip())
    value = _strip_url(value)
    value = value.strip().strip("[]").rstrip(".").lower()
    if value and not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError:
            return value  # left non-ASCII on purpose: assess() rejects it as invalid_idn
    return value


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def assess(raw: str) -> Verdict:
    """Normalise one raw token and classify it."""
    value = normalise(raw)
    if not value:
        return Verdict("", "domain", "rejected", ("empty",))

    ip = _parse_ip(value)
    if ip is not None:
        text = ip.compressed
        if ip in PLACEHOLDER_IPS:
            return Verdict(text, "ip", "ignored", ("placeholder_ip",))
        if not ip.is_global:
            return Verdict(text, "ip", "flagged", ("non_global_ip",))
        return Verdict(text, "ip", "valid")

    if not value.isascii():
        return Verdict(value, "domain", "rejected", ("invalid_idn",))
    if "*" in value:
        return Verdict(value, "domain", "rejected", ("wildcard",))
    if value in LOCAL_NAMES or value.startswith("ip6-"):
        return Verdict(value, "domain", "ignored", ("local_name",))
    if len(value) > 253:
        return Verdict(value, "domain", "rejected", ("too_long",))

    labels = value.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        return Verdict(value, "domain", "rejected", ("malformed_domain",))
    if len(labels) == 1:
        return Verdict(value, "domain", "ignored", ("single_label",))
    if labels[-1].isdigit():
        # "10.0.0" or "1.2.3.4.5": numbers that are not an IP address are not a domain either.
        return Verdict(value, "domain", "rejected", ("numeric_tld",))

    reasons: list[str] = []
    if any(label.startswith("xn--") for label in labels):
        reasons.append("punycode")
    if "_" in value:
        reasons.append("underscore")
    if reasons:
        return Verdict(value, "domain", "flagged", tuple(reasons))
    return Verdict(value, "domain", "valid")


def parent_domains(domain: str) -> list[str]:
    """The domain itself followed by every parent: ``a.b.c`` gives ``a.b.c, b.c, c``."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]
