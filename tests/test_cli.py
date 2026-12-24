"""The whole pipeline through the command line, offline, on the fixture catalog."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import FIXTURES
from threatfeeds.cli import app

runner = CliRunner()


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    monkeypatch.delenv("THREATFEEDS_WEBHOOK_URL", raising=False)
    return ["--data-dir", str(tmp_path / "data"), "--catalog", str(FIXTURES / "catalog.toml")]


def test_run_lookup_scan_status(env: list[str], tmp_path: Path) -> None:
    result = runner.invoke(app, [*env, "run"])
    assert result.exit_code == 0, result.output
    assert "blocklist:" in result.output
    assert "feed_dormant" not in result.output  # alerts go to stderr with their message
    assert "declares its last update on 2024-05-12" in result.stderr

    [report_file] = (tmp_path / "data" / "runs").glob("*.json")
    report = json.loads(report_file.read_text())
    assert [c["status"] for c in report["checks"]] == ["created"] * 5
    assert [a["event"] for a in report["alerts"]] == ["feed_dormant"]
    assert report["blocklist"]["indicators"] > 0

    strict = runner.invoke(app, [*env, "run", "--fail-on", "warn"])
    assert strict.exit_code == 1

    looked = runner.invoke(
        app, [*env, "lookup", "x.example.com", "safe.example.com", "nothing.test"]
    )
    assert looked.exit_code == 0
    assert "BLOCK x.example.com  [ads_and_trackers]" in looked.output
    assert "adblock_feed: ||example.com^" in looked.output
    assert "pass  safe.example.com (allowed by adblock_feed)" in looked.output
    assert "pass  nothing.test" in looked.output

    as_json = json.loads(runner.invoke(app, [*env, "lookup", "--json", "203.0.113.7"]).output)
    assert as_json[0]["blocked_by"] == ["intel"]

    names = tmp_path / "names.txt"
    names.write_text("ads.example.com\n# a comment\nclean.test\n\nevil.example\n")
    out = tmp_path / "verdicts.csv"
    scanned = runner.invoke(app, [*env, "scan", str(names), "--out", str(out)])
    assert scanned.exit_code == 0
    assert "2 of 3 names blocked" in scanned.stderr
    assert (
        out.read_text().splitlines()[0]
        == "query,normalised,blocked,categories,blocked_by,allowed_by"
    )

    status = runner.invoke(app, [*env, "status"])
    assert status.exit_code == 0
    assert "adblock_feed" in status.output and "warn" in status.output


def test_stages_one_by_one(env: list[str]) -> None:
    fetched = runner.invoke(app, [*env, "fetch"])
    assert fetched.exit_code == 0 and "created" in fetched.output
    transformed = runner.invoke(app, [*env, "transform"])
    assert transformed.exit_code == 0 and "hosts_feed" in transformed.output
    assert "nothing to transform" in runner.invoke(app, [*env, "transform"]).output
    assert runner.invoke(app, [*env, "build"]).exit_code == 0


def test_status_fails_before_anything_was_fetched(env: list[str]) -> None:
    result = runner.invoke(app, [*env, "status"])
    assert result.exit_code == 1
    assert "never been fetched" in result.stderr


def test_profile_report_and_figures(env: list[str], tmp_path: Path) -> None:
    assert runner.invoke(app, [*env, "run"]).exit_code == 0
    profile = tmp_path / "profile.json"
    assert runner.invoke(app, [*env, "profile", "--out", str(profile)]).exit_code == 0
    data = json.loads(profile.read_text())
    assert [s["name"] for s in data["sources"]] == [
        "hosts_feed",
        "adblock_feed",
        "partner",
        "intel",
        "domain_list",
    ]
    partner = data["sources"][2]
    assert (partner["category"], partner["categories"]) == (
        "malware",
        ["ads_and_trackers", "malware"],
    )
    assert data["overlap"]["sources"] == []  # only sources fetched from a URL are compared

    readme = tmp_path / "README.md"
    shutil.copy(Path(__file__).resolve().parents[1] / "README.md", readme)
    args = ["report", "--profile", str(profile), "--readme", str(readme)]
    assert runner.invoke(app, [*args, "--check"]).exit_code == 1
    assert "updated" in runner.invoke(app, args).output
    assert runner.invoke(app, [*args, "--check"]).exit_code == 0

    drawn = runner.invoke(
        app, ["figures", "--profile", str(profile), "--out", str(tmp_path / "fig")]
    )
    assert drawn.exit_code == 0
    assert sorted(p.name for p in (tmp_path / "fig").iterdir()) == [
        "feeds.svg",
        "overlap.svg",
        "redundancy.svg",
    ]


def test_an_error_fails_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("THREATFEEDS_WEBHOOK_URL", raising=False)
    catalog = tmp_path / "sources.toml"
    catalog.write_text(
        f'[[source]]\nname = "gone"\ncategory = "malware"\nformat = "domains"\npath = "{tmp_path / "missing.txt"}"\n'
    )
    result = runner.invoke(
        app, ["--data-dir", str(tmp_path / "data"), "--catalog", str(catalog), "run"]
    )
    assert result.exit_code == 1
    assert "gone: download failed" in result.stderr


def test_a_failed_transform_shows_in_status(env: list[str], tmp_path: Path) -> None:
    assert runner.invoke(app, [*env, "fetch"]).exit_code == 0
    broken = tmp_path / "data" / "bronze" / "partner" / "20200101T000000Z.csv"
    broken.write_text("domain,category\nevil.example,malware\n")  # no indicator column
    assert runner.invoke(app, [*env, "transform"]).exit_code == 1
    status = runner.invoke(app, [*env, "status"])
    assert status.exit_code == 1
    assert "partner: 1 accepted snapshot(s) have no silver partition" in status.stderr


def test_bad_option(env: list[str]) -> None:
    result = runner.invoke(app, [*env, "run", "--fail-on", "sometimes"])
    assert result.exit_code == 2
