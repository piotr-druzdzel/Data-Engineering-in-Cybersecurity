"""The source catalog: which feeds exist, where they live, what format they are in.

The catalog is a TOML file (``config/sources.toml``) so that adding a feed in a format the
pipeline already understands is a configuration change, not a code change. Every threshold
the monitoring uses can be set once under ``[defaults]`` and overridden per source.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast, get_args

Format = Literal["hosts", "adblock", "domains", "csv", "json"]
Scope = Literal["exact", "subdomains"]

FORMATS: tuple[str, ...] = get_args(Format)
SCOPES: tuple[str, ...] = get_args(Scope)


class CatalogError(ValueError):
    """The catalog file is missing a field or contradicts itself."""


@dataclass(frozen=True, slots=True)
class Source:
    """One feed and everything the pipeline needs to know to fetch, parse and watch it."""

    name: str
    category: str
    format: Format
    url: str | None = None
    path: Path | None = None
    # How far a plain (non-rule) entry reaches. Adblock ``||domain^`` rules always cover
    # subdomains; for every other line the source's own convention applies.
    scope: Scope = "exact"
    # Structured formats (csv, json): where the indicator is and which extra fields to keep.
    indicator_field: str = "indicator"
    category_field: str | None = None
    keep_fields: tuple[str, ...] = ()
    records_path: str | None = None
    # Monitoring thresholds.
    freshness_hours: float = 24.0
    max_source_age_days: float = 30.0
    min_yield: float = 0.5
    max_drop: float = 0.5

    @property
    def location(self) -> str:
        """The URL or path, for messages."""
        return self.url if self.url is not None else str(self.path)

    @property
    def extension(self) -> str:
        """The file extension a raw snapshot of this source is stored with."""
        return {"csv": ".csv", "json": ".json"}.get(self.format, ".txt")


_SOURCE_KEYS = {
    "name",
    "category",
    "format",
    "url",
    "path",
    "scope",
    "indicator_field",
    "category_field",
    "keep_fields",
    "records_path",
    "freshness_hours",
    "max_source_age_days",
    "min_yield",
    "max_drop",
}
_DEFAULT_KEYS = {"freshness_hours", "max_source_age_days", "min_yield", "max_drop", "scope"}


def _build_source(raw: dict[str, Any], defaults: dict[str, Any], base: Path) -> Source:
    unknown = set(raw) - _SOURCE_KEYS
    name = raw.get("name")
    if not isinstance(name, str) or not name.isidentifier():
        raise CatalogError(f"every source needs a name made of letters, digits and _: {name!r}")
    if unknown:
        raise CatalogError(f"source {name}: unknown keys {sorted(unknown)}")
    merged = {**defaults, **raw}
    fmt = merged.get("format")
    if fmt not in FORMATS:
        raise CatalogError(f"source {name}: format must be one of {FORMATS}, not {fmt!r}")
    if merged.get("scope", "exact") not in SCOPES:
        raise CatalogError(f"source {name}: scope must be one of {SCOPES}")
    if not isinstance(merged.get("category"), str):
        raise CatalogError(f"source {name}: a default category is required")
    url, path = merged.get("url"), merged.get("path")
    if (url is None) == (path is None):
        raise CatalogError(f"source {name}: give exactly one of url and path")
    return Source(
        name=name,
        category=merged["category"],
        format=cast(Format, fmt),
        url=url,
        path=(base / path).resolve() if path is not None else None,
        scope=cast(Scope, merged.get("scope", "exact")),
        indicator_field=merged.get("indicator_field", "indicator"),
        category_field=merged.get("category_field"),
        keep_fields=tuple(merged.get("keep_fields", ())),
        records_path=merged.get("records_path"),
        freshness_hours=float(merged.get("freshness_hours", 24.0)),
        max_source_age_days=float(merged.get("max_source_age_days", 30.0)),
        min_yield=float(merged.get("min_yield", 0.5)),
        max_drop=float(merged.get("max_drop", 0.5)),
    )


def load_catalog(path: Path) -> list[Source]:
    """Read and validate a catalog file. Relative ``path`` entries are relative to it."""
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CatalogError(f"catalog not found: {path}") from exc
    defaults = document.get("defaults", {})
    unknown = set(defaults) - _DEFAULT_KEYS
    if unknown:
        raise CatalogError(f"[defaults]: unknown keys {sorted(unknown)}")
    sources = [
        _build_source(raw, defaults, path.parent.resolve()) for raw in document.get("source", [])
    ]
    if not sources:
        raise CatalogError(f"{path} defines no [[source]]")
    names = [s.name for s in sources]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise CatalogError(f"source names must be unique: {duplicates}")
    return sources
