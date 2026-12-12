from pathlib import Path

from argus.code import review_code

SAMPLE = Path(__file__).parent / "fixtures" / "sample-app"


def by_check(findings):
    out = {}
    for f in findings:
        out.setdefault(f.check, []).append(f.location)
    return out


def test_sample_app_findings():
    findings, stats = review_code(SAMPLE)
    found = by_check(findings)
    assert stats["files_scanned"] > 5
    assert any(loc.endswith("OrderController.php:18") for loc in found["code.sqli"])
    assert any(loc.endswith("OrderController.php:23") for loc in found["code.sqli"])
    assert not any(loc.endswith(":28") for loc in found["code.sqli"]), "bound query must not be flagged"
    assert ".env" in found["code.leftover"] and "backup.sql" in found["code.leftover"]
    assert "config/services.php:5" in found["code.secret.generic"]
    assert "config/services.php:6" not in found["code.secret.generic"], "env() is not a secret"
    for check in ("code.mass-assignment", "code.mass-assignment.guarded", "code.csrf-except", "code.config.debug",
                  "code.config.cors", "code.config.session-insecure", "code.xss.blade", "code.xss.js",
                  "code.ssrf", "code.open-redirect", "code.log-secret"):
        assert check in found, check


def test_routes_without_auth():
    findings, _ = review_code(SAMPLE)
    routes = [f for f in findings if f.check == "code.route-no-auth"]
    assert [f.location for f in routes] == ["routes/web.php:10"]  # only the unprotected DELETE


def test_secrets_are_masked():
    findings, _ = review_code(SAMPLE)
    blob = " ".join(f.evidence for f in findings)
    for real in ("Summer2026!FakePass", "FAKE-demo-key-0000-not-real"):
        assert real not in blob


def test_specific_secret_patterns(tmp_path):
    aws = "AKIA" + "Z" * 16            # built at runtime so no key-shaped string sits in the repo
    gh = "ghp_" + "a1" * 18
    (tmp_path / "deploy.py").write_text(f'KEY = "{aws}"\nTOKEN = "{gh}"\npassword = os.environ["PW"]\n')
    found = by_check(review_code(tmp_path)[0])
    assert "deploy.py:1" in found["code.secret.aws"]
    assert "deploy.py:2" in found["code.secret.github"]
    assert "deploy.py:3" not in found.get("code.secret.generic", [])


def test_vendor_is_skipped(tmp_path):
    (tmp_path / "vendor" / "pkg").mkdir(parents=True)
    (tmp_path / "vendor" / "pkg" / "x.php").write_text('<?php eval($_GET["c"]);')
    assert not [f for f in review_code(tmp_path)[0] if f.check == "code.eval"]
