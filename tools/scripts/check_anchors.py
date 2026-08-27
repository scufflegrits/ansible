#!/usr/bin/env python3
"""check_anchors.py — internal Markdown anchor-link validator.

Checks that every internal [text](#anchor) link in one or more Markdown
files resolves to an actual heading, using the same slugification GitHub's
renderer applies: lowercase, strip backticks, drop anything outside
[a-z0-9 _-], spaces -> hyphens (runs of spaces become the same number of
hyphens — GitHub does NOT collapse them; see "Non-goals" below), and a
repeated heading gets -1, -2, ... appended to its slug in document order.

Written for the guides/ workspace: long Markdown reference docs with
numbered chapter/section schemes (`## 5. Foo`, `§N` cross-references) where
it's easy to rename or renumber a heading and miss a reference to it
elsewhere. Run this after any such edit instead of manually re-reading the
whole document.

Usage:
    tools/scripts/check_anchors.py path/to/file.md [more.md ...]

Exits 1 if any file has a broken anchor or couldn't be read, 0 otherwise.

Fenced code blocks are tracked (`iter_unfenced_lines`) so a shell comment
like `# ~/.ssh/config` inside a ```bash block isn't mistaken for a real
Markdown heading, for both heading and link scanning. An unclosed fence
(odd number of ``` lines) is reported as a warning on stderr rather than
silently treating the rest of the file as fenced. File-I/O errors
(missing/unreadable path, non-UTF-8 content) produce a clean message and
non-zero exit rather than a raw traceback. The link regex also accepts the
optional Markdown title attribute, `[text](#anchor "title")`.

Non-goals, and why:
  - Collapsing multiple spaces into a single hyphen in slugify(). This is
    actually WRONG for GitHub's real behavior: a heading with an em dash
    (e.g. "VS Code Remote SSH — Linux") strips the dash but keeps both
    surrounding spaces, producing a double hyphen in the correct, live
    anchor — collapsing runs of spaces/hyphens would silently break every
    em-dash heading. `slugify()` only trims leading/trailing whitespace,
    which doesn't conflict with this.
  - Setext headings (`Title` underlined with `===`/`---`), HTML
    `<a href="#anchor">` anchors, tilde (`~~~`) code fences, trailing
    closing hashes on ATX headings (`## Foo ##`), and single-quote/
    paren-wrapped link title attributes (`'title'` / `(title)`) — none of
    these appear anywhere in this workspace's guides, which use only ATX
    headings and plain `[text](#anchor)` links.
  - Duplicate-heading suffix collisions where a literal heading text
    happens to equal another heading's auto-generated `-N` suffix (e.g.
    `## Overview` twice plus a separate `## Overview 1`) — GitHub's real
    slugger checks the final anchor against a global occupancy set, not
    per-base-string, so this is a genuine gap in `collect_headings`'
    per-base counter, not a false alarm. Not worth a globally-aware
    uniquifier for a scenario this workspace has never hit.
  - Splitting I/O, parsing, and printing into separate functions for unit
    testability, and AST-based Markdown parsing instead of line-oriented
    regex matching. This is a ~100-line internal script run by hand
    against a handful of files a human just edited — there are no unit
    tests planned for it, and a real Markdown parser is a heavier
    dependency and more moving parts than the problem calls for.
  - Streaming instead of `readlines()` for memory pressure, and
    TOCTOU/race-condition handling for concurrent external modification.
    Neither applies at this scale (a few thousand lines of Markdown a
    single user edits by hand) or usage pattern (single-shot local CLI,
    not a service).
"""

import re
import sys

# Matches ATX headings only (# .. ######) — see "Setext headings" above for
# why the other Markdown heading form isn't handled.
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)")

# Matches a Markdown link whose target is an in-page anchor, with an
# optional "title" attribute after the anchor (rare, but cheap to allow).
LINK_RE = re.compile(r'\]\(#([a-z0-9_-]+)(?:\s+"[^"]*")?\)')

# Fenced code block delimiter. Toggled on/off as we scan line by line so
# headings/links inside a code sample are never mistaken for real structure.
FENCE_RE = re.compile(r"^\s*```")


def slugify(text: str) -> str:
    """Reproduce GitHub's heading-to-anchor slug for a single heading's text.

    Trims leading/trailing whitespace, lowercases, strips backticks, drops
    every character outside [a-z0-9 _-], then turns each remaining space
    into a hyphen — deliberately NOT collapsing runs of spaces/hyphens (see
    the NOT-FIXED note in the module docstring for why that would be wrong
    here). Does not apply the -1/-2 duplicate-heading suffix; that's
    layered on separately in collect_headings(), since it depends on
    every other heading in the document, not just this one's text.
    """
    text = text.strip().lower().replace("`", "")
    text = re.sub(r"[^a-z0-9 _-]", "", text)
    return text.replace(" ", "-")


def iter_unfenced_lines(lines: list[str]):
    """Yield (lineno, line) for every line NOT inside a fenced code block.

    lineno is 1-indexed to match how editors/error messages report line
    numbers. This is the fix for the code-fence-blindness bug: both heading
    detection and link detection iterate through this instead of raw
    `lines`, so a `# comment` or example `[text](#anchor)` inside a
    ```bash/```ini/etc. block is invisible to both, exactly as it would be
    to a real Markdown renderer.
    """
    in_fence = False
    for lineno, line in enumerate(lines, start=1):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            yield lineno, line


def collect_headings(lines: list[str]) -> dict[str, tuple[int, str]]:
    """Build the set of every anchor a link could legitimately resolve to.

    Returns a dict mapping each resolvable anchor string -> (lineno, title)
    of the heading that produced it, for use both as a membership check and
    as debugging context if needed later. This is where the duplicate-
    heading fix lives: a per-base-slug counter (seen_counts) means the
    first heading with a given text gets the bare slug, and the second,
    third, etc. get -1, -2, ... appended — matching GitHub's actual
    behavior instead of silently colliding (and thus validating a link
    that would actually 404 on the real rendered page).
    """
    seen_counts: dict[str, int] = {}
    anchors: dict[str, tuple[int, str]] = {}
    for lineno, line in iter_unfenced_lines(lines):
        m = HEADING_RE.match(line)
        if not m:
            continue
        title = m.group(2).strip()
        base = slugify(title)
        n = seen_counts.get(base, 0)
        anchor = base if n == 0 else f"{base}-{n}"
        seen_counts[base] = n + 1
        anchors[anchor] = (lineno, title)
    return anchors


def check_file(path: str) -> bool:
    """Validate one file's internal anchor links; print findings as we go.

    Returns True if the file was readable and every link resolved, False
    otherwise (unreadable file, or one or more broken anchors — either way
    something was already printed explaining why). The try/except here is
    the fix for the old version's raw-traceback-on-bad-path behavior: a
    missing file, a directory passed by mistake, or a permissions problem
    now produces one clear line on stderr and a normal non-zero exit
    instead of a stack trace.
    """
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except (OSError, UnicodeDecodeError) as e:
        # UnicodeDecodeError isn't an OSError (it's a ValueError subclass) —
        # a binary file or non-UTF-8 text passed by mistake needs its own
        # catch here, or it raises past this and prints a raw traceback.
        print(f"{path}: error reading file: {e}", file=sys.stderr)
        return False

    fence_count = sum(1 for line in lines if FENCE_RE.match(line))
    if fence_count % 2 != 0:
        # An odd number of ``` markers means the last fence never closes,
        # so iter_unfenced_lines() treats every line after it as "still
        # fenced" and silently skips it for both headings and links. Warn
        # rather than fail outright — the file may still be worth checking
        # up to that point.
        print(
            f"{path}: warning: unclosed code fence (odd number of ``` "
            "lines) — headings/links after the last fence were not checked",
            file=sys.stderr,
        )

    anchors = collect_headings(lines)

    ok = True
    for lineno, line in iter_unfenced_lines(lines):
        for m in LINK_RE.finditer(line):
            anchor = m.group(1)
            if anchor not in anchors:
                ok = False
                print(f"{path}:{lineno}: broken anchor '#{anchor}'")

    if ok:
        print(f"{path}: OK ({len(anchors)} headings, all links resolve)")
    return ok


def main() -> int:
    """CLI entry point: check every path given on argv, report, exit."""
    if len(sys.argv) < 2:
        print(__doc__)
        return 1

    all_ok = True
    for path in sys.argv[1:]:
        if not check_file(path):
            all_ok = False

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
