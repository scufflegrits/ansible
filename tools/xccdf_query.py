#!/usr/bin/env python3
"""Query a DISA XCCDF STIG manual (tools/stig/*-Manual-xccdf.xml) for
controls by keyword or V-ID, without hand-rolling ElementTree parsing
every time a new control topic gets built out.

Examples:
  # Find candidate controls for a new topic by keyword
  xccdf_query.py tools/stig/U_RHEL_9_STIG_V2R9_Manual-xccdf.xml --grep 'password|pam'

  # Pull full remediation text for specific V-IDs already identified
  xccdf_query.py tools/stig/U_RHEL_8_STIG_V2R8_Manual-xccdf.xml --vid V-230225 V-230226 --fixtext
"""
import argparse
import re
import xml.etree.ElementTree as ET

NS = {"x": "http://checklists.nist.gov/xccdf/1.1"}


def load_groups(manual_path):
    tree = ET.parse(manual_path)
    root = tree.getroot()
    return {g.get("id"): g for g in root.findall(".//x:Group", NS)}


def rule_info(group):
    rule = group.find("x:Rule", NS)
    if rule is None:
        return None
    version = rule.find("x:version", NS)
    title = rule.find("x:title", NS)
    fixtext = rule.find("x:fixtext", NS)
    return {
        "stig_id": version.text if version is not None else "",
        "title": title.text if title is not None else "",
        "fixtext": (fixtext.text or "").strip() if fixtext is not None else "",
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("manual", help="Path to a DISA XCCDF *-Manual-xccdf.xml file")
    parser.add_argument("--grep", help="Case-insensitive regex matched against the rule title")
    parser.add_argument("--vid", nargs="+", help="One or more explicit V-IDs to look up")
    parser.add_argument(
        "--fixtext", action="store_true", help="Print full fixtext, not just the title line"
    )
    args = parser.parse_args()

    if not args.vid and not args.grep:
        parser.error("must pass --grep or --vid")

    groups = load_groups(args.manual)

    if args.vid:
        vids = args.vid
    else:
        pattern = re.compile(args.grep, re.I)
        vids = []
        for vid, g in groups.items():
            info = rule_info(g)
            if info and pattern.search(info["title"]):
                vids.append(vid)

    for vid in vids:
        g = groups.get(vid)
        if g is None:
            print(f"=== {vid} === NOT FOUND\n")
            continue
        info = rule_info(g)
        print(f"=== {vid} | {info['stig_id']} | {info['title']} ===")
        if args.fixtext:
            print(info["fixtext"])
            print()


if __name__ == "__main__":
    main()
