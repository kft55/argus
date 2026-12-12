import json
from pathlib import Path

from argus.cli import main

SAMPLE = str(Path(__file__).parent / "fixtures" / "sample-app")


def test_full_run_and_comparison(tmp_path, weak_site):
    assert main(["--url", weak_site, "--code", SAMPLE, "--out", str(tmp_path)]) == 0
    assert {p.suffix for p in tmp_path.iterdir()} == {".json", ".html", ".md"}
    assert main(["--code", SAMPLE, "--out", str(tmp_path), "--format", "json"]) == 0
    latest = max(tmp_path.glob("argus-*.json"), key=lambda p: p.stat().st_mtime_ns)
    cmp = json.loads(latest.read_text())["comparison"]
    assert cmp["first_run"] is False
    assert any(f["check"] == "path.exposed" for f in cmp["fixed"])  # site not checked the 2nd time


def test_fail_on(tmp_path):
    assert main(["--code", SAMPLE, "--out", str(tmp_path), "--fail-on", "critical"]) == 1
