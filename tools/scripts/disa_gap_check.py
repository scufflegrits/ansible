#!/usr/bin/env python3
"""disa_gap_check.py — cross-check a DISA official STIG Ansible package
against this repo's roles/rhel_stig build-out by control *substance*,
not V-ID.

Why substance matching: each OS's DISA package uses its own disjoint V-ID
scheme (confirmed empirically — RHEL 8, RHEL 9, and OL 8 share zero
overlapping V-IDs even where the numeric ranges look adjacent), so a
V-ID string match against roles/rhel_stig (built against RHEL 9's V-IDs)
finds nothing. Instead, each DISA rule's config-file path, directive/
option/package name is extracted and grepped for across the role — this
is the exact method used by hand for the RHEL 8 diff pass
(see TODO-DISA-RHEL8.md), generalized here into a reusable, reviewable
tool instead of a one-off scratchpad script, so the still-open RHEL 10
diff pass can reuse it unmodified.

Input assumption, verified against every vendored tools/stig/*_Ansible
package before writing this: each rule's task block is preceded by a
`# R-<digits> <STIG-ID>` comment line (duplicated verbatim immediately
above multi-task rules — deduplicated here), and each rule's STIG-ID
equals the <version> text inside the matching manual's <Rule>, letting
rule -> V-ID resolution reuse the same NS/parse approach as
xccdf_query.py instead of re-deriving it.

Two-pass matching, per rule:
  1. Loose pass — every literal (non-Jinja) value found under a
     substance-bearing key (path/dest/src/name/option/section/regexp)
     is grepped for, including generic file basenames.
  2. Specific pass — same, but generic basenames that flood false
     positives across unrelated rules sharing one config file (see
     GENERIC_TERMS) are dropped, so only directive/package/option names
     that actually discriminate this rule from its neighbors count.

A rule is reported MATCHED if its specific pass hits 2+ distinct files
(corroborated), NEEDS_REVIEW if exactly 1 (could be right, could be a
prose false-positive — TODO-DISA-RHEL8.md hit both), or GAP if 0. This
script only reports; it never edits the role. Every NEEDS_REVIEW/GAP
row still needs a human to actually read the matched (or candidate)
file, per the false-positive/false-negative lesson documented in
TODO-DISA-RHEL8.md's methodology section — this tool narrows where to
look, it doesn't replace looking.

Usage:
    tools/scripts/disa_gap_check.py \\
        --package tools/stig/<pkg>/roles/<name>/tasks/main.yml \\
        --manual tools/stig/<manual>.xml \\
        --role-dir roles/rhel_stig
"""

import argparse
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

NS = {"x": "http://checklists.nist.gov/xccdf/1.1"}

RULE_HEADER_RE = re.compile(r"^#\s*R-(\d+)\s+(\S+)\s*$")

# Keys whose value is worth treating as a substance term when matching.
SUBSTANCE_KEYS = {"path", "dest", "src", "name", "option", "section", "regexp"}

MODULE_KEYS = {
    "yum",
    "dnf",
    "lineinfile",
    "ini_file",
    "sysctl",
    "service",
    "systemd",
    "copy",
    "template",
    "replace",
    "blockinfile",
    "shell",
    "command",
    "mount",
}

# Generic basenames/values that appear in dozens of unrelated rules sharing
# one config file — including these in the "specific" pass would make every
# rule in the file look "matched" via any other rule's file reference. See
# the module docstring and TODO-DISA-RHEL8.md's methodology section for the
# false-positive this caused there (rsyslog.yml's prose comments).
GENERIC_TERMS = {
    "login.defs",
    "config",
    "sshd_config",
    "pwquality.conf",
    "auditd.conf",
    "system.conf",
    "issue",
    "main.yml",
}

JINJA_RE = re.compile(r"{{.*}}")

# Regex noise to strip from a `regexp:` field before treating what's left
# as a literal directive name — the raw regexp string (anchors, `\s*`,
# `(?i)`, alternation) never appears verbatim in the role, which silently
# turned every regexp-matched rule into a false "gap" until this was added.
# This is the exact "mangled regexp: field" failure TODO-DISA-RHEL8.md's
# hand pass had to catch manually; here it's handled structurally instead.
REGEX_NOISE_RE = re.compile(r"\(\?i\)|\\s\*|\\s\+|\\b|[$^]")
DIRECTIVE_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]{2,}")


def directive_tokens(regexp_value):
    """Pull literal directive-name tokens out of a lineinfile regexp value."""
    cleaned = REGEX_NOISE_RE.sub(" ", regexp_value)
    return set(DIRECTIVE_TOKEN_RE.findall(cleaned))


def parse_manual(manual_path):
    """Return {stig_id: (v_id, title)} for every Rule in an XCCDF manual."""
    tree = ET.parse(manual_path)
    result = {}
    for group in tree.getroot().findall(".//x:Group", NS):
        rule = group.find("x:Rule", NS)
        if rule is None:
            continue
        version = rule.find("x:version", NS)
        title = rule.find("x:title", NS)
        if version is None or not version.text:
            continue
        result[version.text.strip()] = (
            group.get("id", ""),
            (title.text or "").strip() if title is not None else "",
        )
    return result


def iter_value_lines(lines):
    """Yield (key, value) for simple 'key: value' lines, quotes stripped."""
    kv_re = re.compile(r'^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+?)\s*$')
    for line in lines:
        m = kv_re.match(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2)
        value = value.strip("\"'")
        yield key, value


def parse_package(tasks_path):
    """Parse a DISA package's tasks/main.yml into a list of rule dicts.

    Each rule dict: {rule_id, stig_id, modules: set, terms: set of every
    literal substance value, specific_terms: terms minus GENERIC_TERMS and
    minus any value that still contains unresolved Jinja (those are
    site-tunable values, not fixed substance to grep for).
    """
    with open(tasks_path, encoding="utf-8") as f:
        lines = f.readlines()

    rules = {}
    current = None
    for line in lines:
        header = RULE_HEADER_RE.match(line)
        if header:
            rule_id, stig_id = header.groups()
            current = rules.setdefault(
                rule_id, {"rule_id": rule_id, "stig_id": stig_id, "modules": set(), "terms": set()}
            )
            continue
        if current is None:
            continue
        stripped = line.strip()
        module = stripped.rstrip(":")
        if module in MODULE_KEYS and stripped.endswith(":"):
            current["modules"].add(module)
        for key, value in iter_value_lines([line]):
            if key not in SUBSTANCE_KEYS:
                continue
            if JINJA_RE.search(value):
                continue
            if not value or value in ("yes", "no", "true", "false"):
                continue
            if key == "regexp":
                current["terms"] |= directive_tokens(value)
            else:
                current["terms"].add(value)

    out = []
    for rule in rules.values():
        specific = {
            t
            for t in rule["terms"]
            if t.rsplit("/", 1)[-1] not in GENERIC_TERMS and t not in GENERIC_TERMS
        }
        rule["specific_terms"] = specific
        out.append(rule)
    return out


def rg_match_files(term, role_dir):
    """Return the set of files under role_dir where `term` appears literally."""
    try:
        proc = subprocess.run(
            ["rg", "-l", "-F", "--", term, role_dir],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError:
        sys.exit("error: ripgrep (rg) not found on PATH")
    if proc.returncode not in (0, 1):
        return set()
    return {line for line in proc.stdout.splitlines() if line}


def classify(rule, role_dir):
    terms = rule["specific_terms"] or rule["terms"]
    matched_files = set()
    for term in terms:
        matched_files |= rg_match_files(term, role_dir)
    if len(matched_files) >= 2:
        status = "MATCHED"
    elif len(matched_files) == 1:
        status = "NEEDS_REVIEW"
    else:
        status = "GAP"
    return status, matched_files


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--package", required=True, help="Path to a DISA package's tasks/main.yml")
    parser.add_argument("--manual", required=True, help="Path to the matching XCCDF manual")
    parser.add_argument("--role-dir", default="roles/rhel_stig", help="Role directory to search")
    args = parser.parse_args()

    manual_index = parse_manual(args.manual)
    rules = parse_package(args.package)

    buckets = {"GAP": [], "NEEDS_REVIEW": [], "MATCHED": []}
    for rule in rules:
        status, files = classify(rule, args.role_dir)
        v_id, title = manual_index.get(rule["stig_id"], ("V-UNKNOWN", ""))
        buckets[status].append((rule, v_id, title, files))

    total = len(rules)
    print(f"# disa_gap_check: {args.package}")
    print(f"# {total} rules parsed; {len(buckets['MATCHED'])} matched, "
          f"{len(buckets['NEEDS_REVIEW'])} need review, {len(buckets['GAP'])} candidate gaps\n")

    print(f"## GAP — candidate gaps ({len(buckets['GAP'])})\n")
    for rule, v_id, title, _files in sorted(buckets["GAP"], key=lambda r: r[0]["rule_id"]):
        print(f"- R-{rule['rule_id']} | {rule['stig_id']} | {v_id} | {title}")
        print(f"  modules: {sorted(rule['modules'])}")
        print(f"  terms: {sorted(rule['specific_terms'] or rule['terms'])}")
    print()

    print(f"## NEEDS_REVIEW — single-file match, verify by hand ({len(buckets['NEEDS_REVIEW'])})\n")
    for rule, v_id, title, files in sorted(buckets["NEEDS_REVIEW"], key=lambda r: r[0]["rule_id"]):
        print(f"- R-{rule['rule_id']} | {rule['stig_id']} | {v_id} | {title}")
        print(f"  matched file: {next(iter(files))}")
        print(f"  terms: {sorted(rule['specific_terms'] or rule['terms'])}")
    print()

    print(f"## MATCHED — 2+ file corroboration ({len(buckets['MATCHED'])})\n")
    for rule, v_id, title, files in sorted(buckets["MATCHED"], key=lambda r: r[0]["rule_id"]):
        print(f"- R-{rule['rule_id']} | {rule['stig_id']} | {v_id}: {len(files)} files")

    return 0


if __name__ == "__main__":
    sys.exit(main())
