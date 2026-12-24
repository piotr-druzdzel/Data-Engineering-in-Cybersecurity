from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from conftest import write_catalog
from threatfeeds.catalog import CatalogError, load_catalog

REPO = Path(__file__).resolve().parents[1]


def test_the_shipped_catalog_loads_and_its_files_exist() -> None:
    sources = load_catalog(REPO / "config" / "sources.toml")
    assert {s.name for s in sources} >= {
        "stevenblack",
        "urlhaus_filter",
        "onehosts_lite",
        "ad_wars",
    }
    for s in sources:
        assert s.url is not None or (s.path is not None and s.path.is_file())


def test_defaults_apply_and_sources_override(tmp_path: Path) -> None:
    path = write_catalog(
        tmp_path,
        [
            {"name": "a", "category": "malware", "format": "hosts", "url": "https://x.test/a"},
            {
                "name": "b",
                "category": "ads",
                "format": "csv",
                "path": "b.csv",
                "freshness_hours": 6,
            },
        ],
        defaults={"freshness_hours": 12, "max_drop": 0.3},
    )
    a, b = load_catalog(path)
    assert (a.freshness_hours, a.max_drop, b.freshness_hours, b.max_drop) == (12, 0.3, 6, 0.3)
    assert b.path == (tmp_path / "b.csv").resolve()
    assert b.extension == ".csv"


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"name": "bad name", "category": "c", "format": "hosts", "url": "u"}, "needs a name"),
        ({"name": "a", "category": "c", "format": "yaml", "url": "u"}, "format must be"),
        ({"name": "a", "category": "c", "format": "hosts"}, "exactly one of url and path"),
        ({"name": "a", "category": "c", "format": "hosts", "url": "u", "path": "p"}, "exactly one"),
        ({"name": "a", "format": "hosts", "url": "u"}, "category is required"),
        (
            {"name": "a", "category": "c", "format": "hosts", "url": "u", "colour": 1},
            "unknown keys",
        ),
        (
            {"name": "a", "category": "c", "format": "hosts", "url": "u", "scope": "all"},
            "scope must be",
        ),
    ],
)
def test_invalid_sources_are_refused(tmp_path: Path, fields: dict[str, Any], message: str) -> None:
    with pytest.raises(CatalogError, match=message):
        load_catalog(write_catalog(tmp_path, [fields]))


def test_duplicate_names_and_empty_catalogs_are_refused(tmp_path: Path) -> None:
    one = {"name": "a", "category": "c", "format": "hosts", "url": "u"}
    with pytest.raises(CatalogError, match="unique"):
        load_catalog(write_catalog(tmp_path, [one, one]))
    with pytest.raises(CatalogError, match="no \\[\\[source\\]\\]"):
        load_catalog(write_catalog(tmp_path, []))
    with pytest.raises(CatalogError, match="not found"):
        load_catalog(tmp_path / "missing.toml")
    with pytest.raises(CatalogError, match="defaults"):
        load_catalog(write_catalog(tmp_path, [one], defaults={"colour": "red"}))
