"""Compare this run with the previous one."""

from __future__ import annotations

import json
from pathlib import Path

from .findings import Finding


def latest_previous(out_dir: Path, exclude: Path | None = None) -> dict | None:
    runs = sorted((p for p in out_dir.glob("argus-*.json") if p != exclude), key=lambda p: p.stat().st_mtime_ns)
    if not runs:
        return None
    try:
        return json.loads(runs[-1].read_text(encoding="utf-8"))
    except ValueError:
        return None


def compare(current: list[Finding], previous: dict | None) -> dict:
    if not previous:
        return {"first_run": True, "new": [], "fixed": [], "still_open": []}
    prev = {f"{f['check']}|{f['location']}": f for f in previous.get("findings", []) if f["severity"] in ("critical", "warning")}
    cur = {f.key: f for f in current if f.severity in ("critical", "warning")}
    return {
        "first_run": False,
        "previous_date": previous.get("date", ""),
        "previous_status": previous.get("status", ""),
        "new": [cur[k].to_dict() for k in cur.keys() - prev.keys()],
        "fixed": [prev[k] for k in prev.keys() - cur.keys()],
        "still_open": [cur[k].to_dict() for k in cur.keys() & prev.keys()],
    }
