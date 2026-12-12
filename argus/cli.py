"""Command line interface: `argus`."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .code import review_code
from .compare import compare, latest_previous
from .findings import Finding
from .report import overall_status, write_html, write_json, write_markdown
from .site import SiteChecker

FAIL_LEVELS = {"critical": ("critical",), "warning": ("critical", "warning"), "never": ()}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="argus", description="Passive website security check and static code "
                                "security review, with a comparison against the last run.")
    p.add_argument("--url", help="Website to check (only sites you own or may test).")
    p.add_argument("--code", help="Folder with the site's source code to review (read-only).")
    p.add_argument("--out", default="argus-reports", help="Report folder (default: argus-reports).")
    p.add_argument("--format", default="html,md,json", help="html,md,json")
    p.add_argument("--fail-on", choices=list(FAIL_LEVELS), default="never",
                   help="Exit 1 if any finding is at this level or worse (for CI).")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)

    if not args.url and not args.code:
        p.error("give --url, --code or both")

    findings: list[Finding] = []
    raw: dict = {}
    stats: dict = {}
    if args.url:
        print(f"Checking {args.url} (passive) ...")
        checker = SiteChecker(args.url)
        findings += checker.run()
        raw = checker.raw
    if args.code:
        root = Path(args.code)
        if not root.is_dir():
            p.error(f"--code folder not found: {root}")
        print(f"Reviewing code in {root} (read-only) ...")
        code_findings, stats = review_code(root)
        findings += code_findings

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%d_%H%M%S")
    n = 2
    while (out / f"argus-{stamp}.json").exists():  # two runs in the same second
        stamp = f"{now:%Y-%m-%d_%H%M%S}-{n}"
        n += 1
    json_path = out / f"argus-{stamp}.json"

    data = {
        "tool": f"argus {__version__}",
        "date": now.strftime("%Y-%m-%d %H:%M UTC"),
        "target": args.url or "",
        "code_root": args.code or "",
        "status": overall_status(findings),
        "findings": [f.to_dict() for f in findings],
        "raw": raw,
        "code_stats": stats,
    }
    data["comparison"] = compare(findings, latest_previous(out, exclude=json_path))

    formats = {f.strip() for f in args.format.split(",")}
    written = [write_json(data, json_path)]  # always kept: the next run compares against it
    if "html" in formats:
        written.append(write_html(data, out / f"argus-{stamp}.html"))
    if "md" in formats:
        written.append(write_markdown(data, out / f"argus-{stamp}.md"))

    counts = {s: sum(f.severity == s for f in findings) for s in ("critical", "warning", "info", "pass")}
    print(f"\nStatus: {data['status']} | {counts['critical']} critical, {counts['warning']} warning, "
          f"{counts['info']} info, {counts['pass']} passed")
    cmp = data["comparison"]
    if not cmp["first_run"]:
        print(f"Since {cmp['previous_date']}: {len(cmp['new'])} new, {len(cmp['fixed'])} fixed, "
              f"{len(cmp['still_open'])} still open")
    for f in sorted((f for f in findings if f.severity == "critical"), key=lambda f: f.location):
        print(f"  CRITICAL  {f.title}  [{f.location}]")
    for w in written:
        print(f"Report: {w}")

    return 1 if any(f.severity in FAIL_LEVELS[args.fail_on] for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
