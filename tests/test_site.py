from argus.site import SiteChecker, _looks_like_soft_404


def checks(findings, severity=None):
    return {f.check for f in findings if severity is None or f.severity == severity}


def test_weak_site(weak_site):
    findings = SiteChecker(weak_site, timeout=5).run()
    crit = checks(findings, "critical")
    assert "site.https" in crit                     # served over plain HTTP
    assert "path.exposed" in crit                   # /.env readable
    exposed = [f.location for f in findings if f.check == "path.exposed"]
    assert exposed == ["/.env"]
    assert "header.content-security-policy" in checks(findings, "warning")
    assert "cookie.flags" in checks(findings, "warning")   # session cookie without HttpOnly/Secure
    assert "header.leak.server" in checks(findings)
    assert "path.forbidden" in checks(findings)            # .git/HEAD 403


def test_better_site(better_site):
    findings = SiteChecker(better_site, timeout=5).run()
    assert "path.exposed" not in checks(findings)
    assert "header.content-security-policy" in checks(findings, "pass")
    assert "header.x-frame-options" in checks(findings, "pass")  # via CSP frame-ancestors


def test_soft_404_detection():
    page = b"<!DOCTYPE html><html><title>Page not found</title>"
    assert _looks_like_soft_404(page)
    assert _looks_like_soft_404(b"<html>app shell</html>", baseline=b"<html>app shell</html>")
    assert not _looks_like_soft_404(b"APP_KEY=base64:abc")


def test_unreachable():
    findings = SiteChecker("http://127.0.0.1:9", timeout=2).run()
    assert findings[0].check == "site.unreachable"
