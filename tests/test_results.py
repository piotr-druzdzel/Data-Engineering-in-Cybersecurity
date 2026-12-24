"""The committed results, README and figures agree with each other."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from threatfeeds.report import render, sections

REPO = Path(__file__).resolve().parents[1]
PROFILE = REPO / "results" / "profile.json"


@pytest.fixture(scope="module")
def profile() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PROFILE.read_text(encoding="utf-8"))
    return data


def test_readme_shows_the_numbers_of_the_profile(profile: dict[str, Any]) -> None:
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert render(readme, sections(profile)) == readme, "run `uv run threatfeeds report`"


def test_profile_is_internally_consistent(profile: dict[str, Any]) -> None:
    block = profile["blocklist"]
    assert block["domains"] + block["ips"] == block["indicators"]
    assert sum(block["by_source_count"].values()) == block["indicators"]
    for s in profile["sources"]:
        assert s["domains"] + s["ips"] == s["blocking_indicators"]
        assert sum(s["statuses"].values()) == s["entries"] + s["unparsed"]
        if s["origin"] == "url":
            assert re.fullmatch(r"[0-9a-f]{64}", s["sha256"])
    redundancy = profile["redundancy"]
    assert redundancy["covered_by_another_source"] <= redundancy["indicators"] <= block["domains"]
    overlap = profile["overlap"]
    for i, total in enumerate(overlap["totals"]):
        assert overlap["exact"][i][i] == overlap["effective"][i][i] == total
        for j in range(len(overlap["sources"])):
            assert overlap["exact"][i][j] <= overlap["effective"][i][j] <= total


def test_figures_exist() -> None:
    for name in ("feeds.svg", "overlap.svg", "redundancy.svg"):
        assert (REPO / "figures" / name).stat().st_size > 1000
