"""The README's tables, findings and figures, generated from ``results/profile.json``.

The tables and findings sit between ``<!-- BEGIN generated:… -->`` and
``<!-- END generated:… -->`` markers and are written by :func:`update_readme`. CI runs
``threatfeeds report --check``, so they cannot drift away from the results. The hand-written
prose around them states no numbers about the data; the few external dates it cites (when a
feed's repository last changed) were checked by hand.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

FEED_LABELS = {
    "stevenblack": "StevenBlack hosts",
    "urlhaus_filter": "URLhaus filter",
    "onehosts_lite": "1Hosts Lite",
    "ad_wars": "ad-wars",
    "partner_csv": "partner CSV (synthetic)",
    "intel_json": "intel JSON (synthetic)",
}

# Reference palette of the dataviz method (validated default slots), light surface.
SURFACE = "#ffffff"
INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
SERIES = ("#257de0", "#f47230")  # categorical slots 1 and 2
BLUE_RAMP = (
    "#cce3fd", "#b6d5f8", "#9dc8f7", "#84b9f3", "#6aabf1", "#519ced", "#338ced",
    "#257de0", "#2370cd", "#1b64be", "#1757ac", "#0f4a96", "#0e3d7e",
)  # fmt: skip
NEUTRAL = "#efefef"
PLANE = "#f9f9f9"


def label(name: str) -> str:
    return FEED_LABELS.get(name, name)


def _n(value: int | None) -> str:
    return "–" if value is None else f"{value:,}"


def _pct(part: int, whole: int) -> str:
    if whole == 0:
        return "–"
    share = 100 * part / whole
    if 0 < share < 0.1:
        return "<0.1%"
    return f"{share:.1f}%"


def _word(number: int) -> str:
    words = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")
    return words[number] if 0 <= number < len(words) else f"{number:,}"


def _date(value: str | None) -> str:
    return value[:10] if value else "not stated"


def _by_name(profile: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["name"]: s for s in profile["sources"]}


def _coverage(profile: dict[str, Any], row: str, col: str) -> tuple[int, int, int]:
    """(exact, effective, total) for the entries of feed ``row`` blocked by feed ``col``."""
    overlap = profile["overlap"]
    names = overlap["sources"]
    i, j = names.index(row), names.index(col)
    return overlap["exact"][i][j], overlap["effective"][i][j], overlap["totals"][i]


def findings(profile: dict[str, Any]) -> str:
    sources = _by_name(profile)
    block = profile["blocklist"]
    feeds = [s for s in profile["sources"] if s["origin"] == "url"]
    single = int(block["by_source_count"].get("1", 0))
    lines = [
        f"- **{_n(block['indicators'])} indicators are on the blocklist in this snapshot**:"
        f" {_n(block['domains'])} domains and {_n(block['ips'])} IP addresses, from"
        f" {_word(len(feeds))} public feeds and {_word(len(profile['sources']) - len(feeds))}"
        f" small synthetic structured sources. {_pct(single, block['indicators'])} of them are"
        f" listed, under the same normalised name, by one source only.",
    ]
    if {"stevenblack", "onehosts_lite"} <= set(profile["overlap"]["sources"]):
        exact, effective, total = _coverage(profile, "stevenblack", "onehosts_lite")
        lines.append(
            f"- **Comparing names understates the overlap with an adblock-style list.** Of the"
            f" {_n(total)} names in {label('stevenblack')}, {_n(exact)} ({_pct(exact, total)})"
            f" appear under the same name in {label('onehosts_lite')}, but {_n(effective)}"
            f" ({_pct(effective, total)}) are blocked by it, because a rule such as"
            f" `||example.com^` also covers `ads.example.com`."
        )
    if {"ad_wars", "onehosts_lite"} <= set(profile["overlap"]["sources"]):
        exact, effective, total = _coverage(profile, "ad_wars", "onehosts_lite")
        lines.append(
            f"- The same holds for {label('ad_wars')}: {_pct(exact, total)} of its names appear"
            f" under the same name in {label('onehosts_lite')}, {_pct(effective, total)} are"
            f" blocked by it."
        )
    if "urlhaus_filter" in sources:
        malware = sources["urlhaus_filter"]
        lines.append(
            f"- **The malware feed is mostly addresses, the ad feeds are names.**"
            f" {_pct(malware['ips'], malware['blocking_indicators'])} of the"
            f" {_n(malware['blocking_indicators'])} entries of {label('urlhaus_filter')} are IP"
            f" addresses."
        )
    lines.append(
        f"- {_n(block['multi_category'])} indicators are listed, under the same name, both as"
        f" malware and as ads or trackers."
    )
    redundancy = profile.get("redundancy")
    if redundancy and redundancy["indicators"]:
        biggest_source, from_biggest = next(iter(redundancy["by_source"].items()))
        parent, cluster = redundancy["top_parents"][0]
        lines.append(
            f"- **{_pct(redundancy['indicators'], block['indicators'])} of the combined list is"
            f" redundant**: {_n(redundancy['indicators'])} names sit under a rule that already"
            f" blocks one of their parents with every subdomain,"
            f" {_n(redundancy['covered_by_another_source'])} of them under another feed's rule."
            f" A list without them blocks exactly the same names. {_n(from_biggest)} come from"
            f' {label(biggest_source)}: a hosts file cannot say "and every subdomain", so it'
            f" lists them one by one. The largest cluster is {_n(cluster)} names under `{parent}`."
        )
    for s in feeds:
        if s["dormant"]:
            lines.append(
                f"- **{label(s['name'])} has not been updated for {s['feed_age_days']:.0f} days**:"
                f" its header says it was last modified on {_date(s['declared_update'])}. The"
                f" monitoring raises `feed_dormant` once its own date is more than"
                f" {s['max_source_age_days']:g} days old (the limit is set per source)."
            )
    undated = [s for s in feeds if s["declared_update"] is None]
    if undated:
        names = ", ".join(label(s["name"]) for s in undated)
        verb, pronoun = ("states", "it") if len(undated) == 1 else ("state", "them")
        lines.append(
            f"- {names} {verb} no update date, so the age check, which reads the feed's header,"
            f" cannot flag {pronoun}."
        )
    return "\n".join(lines)


def feeds_table(profile: dict[str, Any]) -> str:
    rows = [
        "| Source | Format | Categories | Lines or records | Unique blocked | Domains | IPs | Feed says updated |",
        "|---|---|---|--:|--:|--:|--:|---|",
    ]
    for s in profile["sources"]:
        rows.append(
            f"| {label(s['name'])} | {s['format']} | {', '.join(s['categories'])} | {_n(s['lines'])}"
            f" | {_n(s['blocking_indicators'])} | {_n(s['domains'])} | {_n(s['ips'])}"
            f" | {_date(s['declared_update']) if s['origin'] == 'url' else '–'} |"
        )
    return "\n".join(rows)


def quality_table(profile: dict[str, Any]) -> str:
    rows = [
        "| Source | Valid | Flagged | Ignored | Rejected | Duplicates | Reasons |",
        "|---|--:|--:|--:|--:|--:|---|",
    ]
    for s in profile["sources"]:
        st = s["statuses"]
        reasons = ", ".join(f"`{k}` {v:,}" for k, v in sorted(s["reasons"].items()))
        rows.append(
            f"| {label(s['name'])} | {_n(st['valid'])} | {_n(st['flagged'])} | {_n(st['ignored'])}"
            f" | {_n(st['rejected'])} | {_n(s['duplicates'])} | {reasons or '–'} |"
        )
    return "\n".join(rows)


def coverage_table(profile: dict[str, Any]) -> str:
    overlap = profile["overlap"]
    names = overlap["sources"]
    rows = [
        "| Entries of | Blocked by | Same name | Rule-aware |",
        "|---|---|--:|--:|",
    ]
    for i, a in enumerate(names):
        for j, b in enumerate(names):
            if i == j:
                continue
            exact, effective, total = (
                overlap["exact"][i][j],
                overlap["effective"][i][j],
                overlap["totals"][i],
            )
            if effective == 0:
                continue
            rows.append(
                f"| {label(a)} ({_n(total)}) | {label(b)} | {_n(exact)} ({_pct(exact, total)})"
                f" | {_n(effective)} ({_pct(effective, total)}) |"
            )
    return "\n".join(rows)


def health_table(profile: dict[str, Any]) -> str:
    rows = [
        "| Source | Health | Last check | Checked (UTC) | Feed age, days |",
        "|---|---|---|---|--:|",
    ]
    for h in profile["health"]:
        age = "–" if h["feed_age_days"] is None else f"{h['feed_age_days']:.0f}"
        when = h["last_check"][:16].replace("T", " ") if h["last_check"] else "–"
        rows.append(
            f"| {label(h['source'])} | {h['status']} | {h['last_check_status']} | {when} | {age} |"
        )
    return "\n".join(rows)


def snapshot_line(profile: dict[str, Any]) -> str:
    feeds = [s for s in profile["sources"] if s["origin"] == "url"] or profile["sources"]
    taken = [s["snapshot"] for s in feeds if s["snapshot"]]
    if not taken:
        return "No snapshot has been taken yet."
    first = min(taken)
    return (
        f"Snapshot of {first[:4]}-{first[4:6]}-{first[6:8]}; the SHA-256 of every file is in"
        f" [`results/profile.json`](results/profile.json)."
    )


def sections(profile: dict[str, Any]) -> dict[str, str]:
    return {
        "snapshot": snapshot_line(profile),
        "findings": findings(profile),
        "feeds": feeds_table(profile),
        "quality": quality_table(profile),
        "coverage": coverage_table(profile),
        "health": health_table(profile),
    }


_BLOCK = re.compile(
    r"(<!-- BEGIN generated:(?P<key>[a-z]+) -->)\n.*?(<!-- END generated:(?P=key) -->)", re.DOTALL
)


def render(readme: str, generated: dict[str, str]) -> str:
    seen: set[str] = set()

    def replace(match: re.Match[str]) -> str:
        key = match.group("key")
        if key not in generated:
            raise KeyError(f"README has a generated block {key!r} that the report does not know")
        seen.add(key)
        return f"{match.group(1)}\n{generated[key]}\n{match.group(3)}"

    result = _BLOCK.sub(replace, readme)
    missing = set(generated) - seen
    if missing:
        raise KeyError(f"README lacks generated blocks: {sorted(missing)}")
    return result


def update_readme(readme: Path, profile: dict[str, Any], *, check: bool = False) -> bool:
    """Rewrite the generated blocks. Returns whether they were out of date."""
    current = readme.read_text(encoding="utf-8")
    wanted = render(current, sections(profile))
    stale = wanted != current
    if stale and not check:
        readme.write_text(wanted, encoding="utf-8")
    return stale


def draw_figures(profile: dict[str, Any], out_dir: Path) -> list[Path]:
    """Draw the README figures as SVG; return their paths."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap
    from matplotlib.patches import Rectangle

    plt.rcParams.update(
        {
            "svg.hashsalt": "threatfeeds",
            "svg.fonttype": "path",
            "font.family": ["DejaVu Sans"],
            "font.size": 10,
            "text.color": INK,
            "axes.edgecolor": AXIS,
            "axes.labelcolor": INK_2,
            "xtick.color": INK_2,
            "ytick.color": INK,
            "figure.facecolor": SURFACE,
            "axes.facecolor": SURFACE,
        }
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    # The public feeds; a catalog of local files only (the test fixtures) shows those instead.
    feeds = [s for s in profile["sources"] if s["origin"] == "url"] or list(profile["sources"])
    feeds.sort(key=lambda s: s["blocking_indicators"])

    # 1. What each feed contributes, and how old it says it is.
    fig, ax = plt.subplots(figsize=(8.6, 3.6))
    ys = list(range(len(feeds)))
    domains = [s["domains"] for s in feeds]
    ips = [s["ips"] for s in feeds]
    ax.barh(
        ys, domains, height=0.42, color=SERIES[0], label="domains", edgecolor=SURFACE, linewidth=1.5
    )
    ax.barh(
        ys,
        ips,
        left=domains,
        height=0.42,
        color=SERIES[1],
        label="IP addresses",
        edgecolor=SURFACE,
        linewidth=1.5,
    )
    top = max((d + i for d, i in zip(domains, ips, strict=True)), default=0) or 1
    for y, s in zip(ys, feeds, strict=True):
        ax.text(
            s["blocking_indicators"] + top * 0.012,
            y,
            f"{s['blocking_indicators']:,}",
            va="center",
            color=INK,
        )
    ticks = []
    for s in feeds:
        when = _date(s["declared_update"])
        note = f"updated {when}" if s["declared_update"] else "no update date stated"
        if s["dormant"]:
            note += f" ({s['feed_age_days']:.0f} days ago)"
        ticks.append(f"{label(s['name'])}\n{note}")
    ax.set_yticks(ys, ticks)
    for tick in ax.get_yticklabels():
        tick.set_linespacing(1.5)
    ax.set_xlim(0, top * 1.14)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v / 1000:.0f}k"))
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("unique indicators blocked")
    ax.legend(loc="lower right", frameon=False, labelcolor=INK_2)
    fig.suptitle("What each public feed contributes", x=0.02, ha="left", fontsize=12, color=INK)
    fig.tight_layout()
    path = out_dir / "feeds.svg"
    fig.savefig(path, metadata={"Date": None})
    plt.close(fig)
    written.append(path)

    # 2. How much of each feed another feed already blocks: verbatim vs rule-aware.
    overlap = profile["overlap"]
    names = overlap["sources"]
    cmap = LinearSegmentedColormap.from_list("blue", BLUE_RAMP)
    fig, axes = plt.subplots(1, 2, figsize=(9.8, 4.4))
    for ax, key, title in (
        (axes[0], "exact", "same name: listed in both"),
        (axes[1], "effective", "rule-aware: blocked by the other feed's rules"),
    ):
        matrix = overlap[key]
        for i in range(len(names)):
            for j in range(len(names)):
                total = overlap["totals"][i]
                share = 100 * matrix[i][j] / total if total else 0.0
                color: str | tuple[float, float, float, float]
                if i == j:
                    color, text, ink = NEUTRAL, "–", INK_2
                elif matrix[i][j] == 0:
                    color, text, ink = PLANE, "0", INK_2
                else:
                    color = cmap(share / 100)
                    text = _pct(matrix[i][j], total)
                    ink = SURFACE if share > 45 else INK
                ax.add_patch(
                    Rectangle((j, i), 1, 1, facecolor=color, edgecolor=SURFACE, linewidth=2)
                )
                ax.text(j + 0.5, i + 0.5, text, ha="center", va="center", color=ink, fontsize=10)
        size = max(len(names), 1)  # an empty grid still needs a non-empty frame
        ax.set_xlim(0, size)
        ax.set_ylim(size, 0)
        ax.set_xticks(
            [k + 0.5 for k in range(len(names))], [label(n) for n in names], rotation=20, ha="right"
        )
        ax.set_yticks([k + 0.5 for k in range(len(names))], [label(n) for n in names])
        ax.tick_params(length=0)
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.set_title(title, fontsize=10, color=INK_2, loc="left")
        ax.set_aspect("equal")
    axes[0].set_ylabel("entries of this feed …")
    axes[0].yaxis.label.set_color(INK_2)
    axes[1].set_yticklabels([])
    fig.supxlabel("… blocked by this feed", color=INK_2, fontsize=10)
    fig.suptitle(
        "Share of each feed's entries that another feed already blocks",
        x=0.02,
        ha="left",
        fontsize=12,
    )
    fig.tight_layout()
    path = out_dir / "overlap.svg"
    fig.savefig(path, metadata={"Date": None})
    plt.close(fig)
    written.append(path)

    # 3. Where one subdomain rule makes the most listed names unnecessary.
    parents = list(reversed(profile.get("redundancy", {}).get("top_parents", [])))
    fig, ax = plt.subplots(figsize=(8.6, 3.9))
    ys = list(range(len(parents)))
    counts = [n for _, n in parents]
    ax.barh(ys, counts, height=0.5, color=SERIES[0], edgecolor=SURFACE, linewidth=1.5)
    widest = max(counts, default=0) or 1
    for y, n in zip(ys, counts, strict=True):
        ax.text(n + widest * 0.012, y, f"{n:,}", va="center", color=INK)
    ax.set_yticks(ys, [f"||{name}^" for name, _ in parents])
    ax.set_xlim(0, widest * 1.12)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    ax.set_xlabel("names listed separately that this one rule already blocks")
    fig.suptitle("One subdomain rule, many listed names", x=0.02, ha="left", fontsize=12, color=INK)
    fig.tight_layout()
    path = out_dir / "redundancy.svg"
    fig.savefig(path, metadata={"Date": None})
    plt.close(fig)
    written.append(path)
    return written
