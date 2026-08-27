#!/usr/bin/env python3
"""checklist_diff.py — rank and diff Evaluate-STIG .cklb checklist results.

Two independent things this script does, selected by mode:

1. **Rank** (`--rank-latest`): given a list of Evaluate-STIG output
   filenames or full paths (one per line on stdin — any leading directory
   component is ignored, matched only up to the first underscore, so
   piping in `find`-style full paths or bare basenames both work), pick
   the most recent entry per STIG product and print the winners back out
   verbatim (same form given), one per line. Used by
   `playbooks/stig/evaluate-stig-checklist-pull.yml` as a subprocess
   against ONE remote host's `find` output at a time (host identity is
   implicit there — whichever host Ansible is currently processing), and
   internally by diff mode below for each local host directory it scans.
   One implementation, not two, since the underlying problem (parse the
   embedded timestamp, group by product, take the max) is identical
   either way — see the "Why filename parsing" note below.

2. **Diff** (default mode, no flag): loads the latest checklist per
   `(host, STIG product)` pair under a results tree and reports every
   rule whose status differs across hosts that share the same product.
   Never compares across different products (an Oracle9 checklist and an
   RHEL9 checklist share no meaningful rule set) — see "Host identity"
   below for why this can't be done from the file's own content alone.

Why filename parsing, not the file's own JSON, for "which is newest":
no .cklb file (checked every field, top-level and per-stig) carries a
scan timestamp anywhere — the embedded filename timestamp
(`_YYYYMMDD-HHMMSS.cklb`) is the only signal that exists. File mtime is
not a substitute: it doesn't survive a backup/restore round-trip, while
the filename timestamp is Evaluate-STIG's own record of when the scan
actually ran.

Host identity, and why it can't come from inside the file: a real
Evaluate-STIG-populated `target_data.host_name` (and the filename's own
host segment) is literally the string "LOCALHOST" for every host in this
project's real scan data — Evaluate-STIG doesn't always resolve a real
hostname into that field. "Host" for this script is always the name of
the immediate parent directory a .cklb file lives under (matching how
`playbooks/stig/evaluate-stig-checklist-pull.yml` already segregates
fetched results into `evaluate-stig-results/<inventory_hostname>/`) —
never a field read from the file, never the filename.

Usage:
    tools/scripts/checklist_diff.py [--root DIR] [--output FILE]
    find /tmp/evaluate-stig-results -name '*.cklb' -printf '%f\\n' \\
        | tools/scripts/checklist_diff.py --rank-latest
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

# <HOSTTAG>_<Product>_<Version>_<YYYYMMDD-HHMMSS>.<ext> — confirmed against
# every real .cklb file on disk in this project (e.g.
# RHEL9_RHEL9_V2R9_20260815-221913.cklb, LOCALHOST_Firefox_V6R8_20260816-154738.cklb).
# HOSTTAG is deliberately unused (see "Host identity" above) — captured only
# so the regex stays anchored to the real four-segment shape instead of
# accidentally matching something shorter. Being greedy-but-backtracking,
# hosttag also happily absorbs a leading directory path with no separate
# handling needed (e.g. "/tmp/evaluate-stig-results/RHEL9" matches
# hosttag just as well as "RHEL9" alone) — confirmed against real
# find-style full paths, not just bare filenames.
FILENAME_RE = re.compile(
    r"^(?P<hosttag>[^_]+)_(?P<product>[^_]+)_(?P<version>[^_]+)_"
    r"(?P<timestamp>\d{8}-\d{6})\.\w+$"
)

DEFAULT_ROOT = Path(__file__).resolve().parent.parent.parent / "evaluate-stig-results"


def latest_per_product(filenames: list[str]) -> dict[str, str]:
    """Pick the newest filename per STIG product within one filename list.

    "One list" is always scoped to a single host already (a single
    remote `find` result for rank mode, a single local host-directory
    listing for diff mode) — this function has no host concept at all,
    matching that it's never given a mixed-host list to begin with.
    Filenames that don't match FILENAME_RE are skipped, not fatal: an
    Evaluate-STIG output directory can contain non-.cklb housekeeping
    files this script has no reason to know about.
    """
    best: dict[str, tuple[str, str]] = {}  # product -> (timestamp, filename)
    for name in filenames:
        m = FILENAME_RE.match(name.strip())
        if not m:
            continue
        product = m.group("product")
        timestamp = m.group("timestamp")
        current = best.get(product)
        if current is None or timestamp > current[0]:
            best[product] = (timestamp, name)
    return {product: name for product, (_, name) in best.items()}


def load_rules(path: Path) -> tuple[str, dict[str, tuple[str, str, str]]]:
    """Return (stig_id, {rule_version: (group_id, rule_title, status)}) for one .cklb file.

    Assumes exactly one entry in the top-level `stigs` list — true for
    every real file inspected in this project; a file with more would
    only have its first entry considered, not an error worth failing on.
    """
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    stig = data["stigs"][0]
    rules = {
        rule["rule_version"]: (rule["group_id"], rule["rule_title"], rule["status"])
        for rule in stig["rules"]
    }
    return stig["stig_id"], rules


def collect_latest(root: Path) -> dict[str, dict[str, Path]]:
    """Return {stig_id: {host: path}} — the latest .cklb per (host, stig_id) under root.

    Host is the immediate parent directory name of each file, per this
    module's docstring — never read from file content.
    """
    by_host: dict[str, dict[str, Path]] = defaultdict(dict)
    for host_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        filenames = [p.name for p in host_dir.glob("*.cklb")]
        winners = latest_per_product(filenames)
        for product, filename in winners.items():
            path = host_dir / filename
            stig_id, _ = load_rules(path)
            by_host[stig_id][host_dir.name] = path
    return by_host


def diff_rules(hosts: dict[str, Path]) -> tuple[dict[str, dict[str, str]], dict[str, tuple[str, str]]]:
    """Return (divergent, meta) for one stig_id's {host: path} mapping.

    divergent: {rule_version: {host: status}} for every rule whose status
    isn't identical across all hosts that have it.
    meta: {rule_version: (group_id, rule_title)} for report rendering.
    """
    per_host_rules = {host: load_rules(path)[1] for host, path in hosts.items()}
    all_rule_versions: set[str] = set()
    for rules in per_host_rules.values():
        all_rule_versions |= set(rules)

    divergent: dict[str, dict[str, str]] = {}
    meta: dict[str, tuple[str, str]] = {}
    for rule_version in sorted(all_rule_versions):
        statuses = {}
        for host, rules in per_host_rules.items():
            if rule_version in rules:
                statuses[host] = rules[rule_version][2]
        if len(set(statuses.values())) > 1:
            divergent[rule_version] = statuses
            group_id, title, _ = next(
                rules[rule_version]
                for rules in per_host_rules.values()
                if rule_version in rules
            )
            meta[rule_version] = (group_id, title)
    return divergent, meta


def render_markdown(by_stig: dict[str, dict[str, Path]]) -> str:
    lines = ["# Evaluate-STIG checklist divergence report", ""]
    any_divergence = False
    for stig_id in sorted(by_stig):
        hosts = by_stig[stig_id]
        if len(hosts) < 2:
            continue  # nothing to compare a single host's results against
        divergent, meta = diff_rules(hosts)
        if not divergent:
            continue
        any_divergence = True
        lines.append(f"## {stig_id} ({', '.join(sorted(hosts))})")
        lines.append("")
        for rule_version in sorted(divergent):
            group_id, title = meta[rule_version]
            lines.append(f"### {rule_version} ({group_id})")
            lines.append("")
            lines.append(title)
            lines.append("")
            lines.append("| Host | Status |")
            lines.append("| --- | --- |")
            for host in sorted(hosts):
                status = divergent[rule_version].get(host, "not scanned")
                lines.append(f"| {host} | {status} |")
            lines.append("")
    if not any_divergence:
        lines.append("No divergent findings across any STIG product scanned on 2+ hosts.")
    return "\n".join(lines) + "\n"


def cmd_rank_latest() -> int:
    filenames = [line for line in (l.strip() for l in sys.stdin) if line]
    winners = latest_per_product(filenames)
    for name in winners.values():
        print(name)
    return 0


def cmd_diff(root: Path, output: Path | None) -> int:
    if not root.is_dir():
        print(f"{root}: not a directory", file=sys.stderr)
        return 1
    by_stig = collect_latest(root)
    report = render_markdown(by_stig)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report, encoding="utf-8")
        divergent_sections = report.count("\n## ")
        print(f"Wrote {output} ({divergent_sections} STIG product(s) with divergent findings)")
    else:
        print(report, end="")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help=f"results directory, one subdir per host (default: {DEFAULT_ROOT})",
    )
    parser.add_argument("--output", type=Path, help="write the markdown report here")
    parser.add_argument(
        "--rank-latest",
        action="store_true",
        help="read filenames from stdin, print the latest-per-product winners",
    )
    args = parser.parse_args()

    if args.rank_latest:
        return cmd_rank_latest()
    return cmd_diff(args.root, args.output)


if __name__ == "__main__":
    sys.exit(main())
