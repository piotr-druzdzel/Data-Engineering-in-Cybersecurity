"""Command line: ``threatfeeds <command>``. Run ``threatfeeds --help`` for the list."""

from __future__ import annotations

import csv
import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from threatfeeds.events import EventLog, webhook_from_env
from threatfeeds.fetch import fetch_all, read_fetch_log
from threatfeeds.lookup import match
from threatfeeds.pipeline import FailOn, Settings, exit_code, health, new_run_id, report_alerts, run
from threatfeeds.profile import build_profile
from threatfeeds.report import draw_figures, update_readme
from threatfeeds.transform import transform_all
from threatfeeds.warehouse import build, connect

app = typer.Typer(
    help="Collect harmful-domain blocklists, normalise them and watch the feeds.",
    no_args_is_help=True,
    add_completion=False,
)

DataDir = Annotated[
    Path | None,
    typer.Option(help="Data directory (env THREATFEEDS_DATA_DIR, default ./data)."),
]
Catalog = Annotated[
    Path | None,
    typer.Option(help="Source catalog (env THREATFEEDS_CATALOG, default config/sources.toml)."),
]


@app.callback()
def main(ctx: typer.Context, data_dir: DataDir = None, catalog: Catalog = None) -> None:
    ctx.obj = Settings.resolve(data_dir, catalog)


def _settings(ctx: typer.Context) -> Settings:
    settings = ctx.obj
    if not isinstance(settings, Settings):  # pragma: no cover - set by main() for every command
        raise TypeError("the command line was not initialised")
    return settings


def _stage_events(settings: Settings, stage: str) -> EventLog:
    run_id = f"{new_run_id(datetime.now(UTC))}-{stage}"
    return EventLog.for_run(settings.layout.logs, run_id, webhook_from_env())


@app.command("run")
def run_command(
    ctx: typer.Context,
    fail_on: Annotated[
        str, typer.Option(help="Exit 1 on alerts of this level: error, warn, never.")
    ] = "error",
) -> None:
    """Fetch, transform, build and check health, then write runs/<run_id>.json."""
    if fail_on not in ("error", "warn", "never"):
        raise typer.BadParameter("choose error, warn or never", param_hint="--fail-on")
    level: FailOn = "error" if fail_on == "error" else "warn" if fail_on == "warn" else "never"
    report = run(_settings(ctx), fail_on=level)
    for check in report.checks:
        typer.echo(f"{check['source']:<16} {check['status']:<10} {check['reason'] or ''}")
    counts = report.blocklist
    typer.echo(
        f"\nblocklist: {counts['indicators']:,} indicators ({counts['domains']:,} domains, {counts['ips']:,} IPs)"
    )
    for alert in report.alerts:
        typer.echo(f"{alert['level']:<5} {alert['message']}", err=True)
    typer.echo(f"run report: {settings_runs(ctx) / (report.run_id + '.json')}")
    raise typer.Exit(report.exit_code)


def settings_runs(ctx: typer.Context) -> Path:
    return _settings(ctx).layout.runs


@app.command()
def fetch(ctx: typer.Context) -> None:
    """Check every source and store new snapshots in bronze."""
    settings = _settings(ctx)
    with _stage_events(settings, "fetch") as events:
        checks = fetch_all(settings.sources(), settings.layout, events)
    for check in checks:
        typer.echo(f"{check.source:<16} {check.status:<10} {check.reason or ''}")
    raise typer.Exit(exit_code(events.alerts, "error"))


@app.command()
def transform(ctx: typer.Context) -> None:
    """Write silver partitions for every bronze snapshot that lacks one."""
    settings = _settings(ctx)
    with _stage_events(settings, "transform") as events:
        done = transform_all(settings.sources(), settings.layout, events)
    for stats in done:
        typer.echo(f"{stats.source:<16} {stats.snapshot}  {stats.entries:,} entries")
    if not done:
        typer.echo("nothing to transform")
    raise typer.Exit(exit_code(events.alerts, "error"))


@app.command("build")
def build_command(ctx: typer.Context) -> None:
    """Rebuild the DuckDB warehouse from silver."""
    path = build(_settings(ctx).layout)
    typer.echo(f"warehouse: {path}")


@app.command()
def status(ctx: typer.Context) -> None:
    """Health of every source, from the fetch log. Exit 1 if any is in error."""
    healths, alerts = health(_settings(ctx))
    for h in healths:
        age = "-" if h.feed_age_days is None else f"{h.feed_age_days:.0f} d"
        copy = "-" if h.copy_age_hours is None else f"{h.copy_age_hours:.1f} h"
        typer.echo(f"{h.source:<16} {h.status:<6} copy {copy:>8}  feed {age:>7}")
    for alert in alerts:
        typer.echo(f"{alert.level:<5} {alert.source}: {alert.message}", err=True)
    with _stage_events(_settings(ctx), "status") as events:
        report_alerts(events, alerts)
    raise typer.Exit(1 if any(a.level == "ERROR" for a in alerts) else 0)


@app.command()
def lookup(
    ctx: typer.Context,
    names: Annotated[list[str], typer.Argument(help="Domains, IPs or URLs (defanged is fine).")],
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Is this blocked, by which feed and which rule?"""
    with connect(_settings(ctx).layout) as con:
        results = match(con, names)
    if as_json:
        typer.echo(json.dumps([asdict(r) for r in results], indent=2))
        return
    for r in results:
        if r.blocked:
            typer.echo(f"BLOCK {r.normalised}  [{', '.join(r.categories)}]")
            for rule in r.rules:
                typer.echo(f"      {rule}")
        else:
            note = f" (allowed by {', '.join(r.allowed_by)})" if r.allowed_by else ""
            typer.echo(f"pass  {r.normalised or r.query}{note}")


@app.command()
def scan(
    ctx: typer.Context,
    path: Annotated[Path, typer.Argument(help="A file with one name per line; - for stdin.")],
    out: Annotated[Path | None, typer.Option(help="Write CSV here instead of stdout.")] = None,
) -> None:
    """Check many names at once (one SQL join) and write a CSV of verdicts."""
    text = sys.stdin.read() if str(path) == "-" else path.read_text(encoding="utf-8")
    names = [line.split("#", 1)[0].strip() for line in text.splitlines()]
    with connect(_settings(ctx).layout) as con:
        results = match(con, [n for n in names if n])
    handle = out.open("w", encoding="utf-8", newline="") if out else sys.stdout
    writer = csv.writer(handle)
    writer.writerow(["query", "normalised", "blocked", "categories", "blocked_by", "allowed_by"])
    for r in results:
        writer.writerow(
            [
                r.query,
                r.normalised,
                r.blocked,
                ";".join(r.categories),
                ";".join(r.blocked_by),
                ";".join(r.allowed_by),
            ]
        )
    if out:
        handle.close()
        blocked = sum(r.blocked for r in results)
        typer.echo(f"{blocked:,} of {len(results):,} names blocked -> {out}", err=True)


@app.command()
def profile(
    ctx: typer.Context,
    out: Annotated[Path, typer.Option(help="Where to write the profile.")] = Path(
        "results/profile.json"
    ),
) -> None:
    """Profile the current snapshots into results/profile.json.

    Ages are measured at the time of the last check in the fetch log, so the same data always
    gives the same profile, however long after the run it is written.
    """
    settings = _settings(ctx)
    checks = read_fetch_log(settings.layout)
    now = (
        max(datetime.fromisoformat(c["checked_at"]) for c in checks)
        if checks
        else datetime.now(UTC)
    )
    healths, _ = health(settings, now)
    with connect(settings.layout) as con:
        result = build_profile(con, settings.sources(), healths, now)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    typer.echo(f"profile: {out}")


@app.command()
def report(
    profile_path: Annotated[Path, typer.Option("--profile", help="Profile to report.")] = Path(
        "results/profile.json"
    ),
    readme: Annotated[Path, typer.Option(help="README to update.")] = Path("README.md"),
    check: Annotated[
        bool, typer.Option(help="Only check; exit 1 if the README is out of date.")
    ] = False,
) -> None:
    """Write the README's generated tables and findings from the profile."""
    stale = update_readme(readme, json.loads(profile_path.read_text(encoding="utf-8")), check=check)
    if check and stale:
        typer.echo(f"{readme} does not match {profile_path}: run `threatfeeds report`", err=True)
        raise typer.Exit(1)
    typer.echo(f"{readme}: {'updated' if stale else 'up to date'}")


@app.command()
def figures(
    profile_path: Annotated[Path, typer.Option("--profile", help="Profile to draw.")] = Path(
        "results/profile.json"
    ),
    out: Annotated[Path, typer.Option(help="Directory for the SVG files.")] = Path("figures"),
) -> None:
    """Draw the README figures from the profile."""
    for path in draw_figures(json.loads(profile_path.read_text(encoding="utf-8")), out):
        typer.echo(f"figure: {path}")
