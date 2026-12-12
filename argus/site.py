"""Passive website checks.

Only normal GET requests a browser would make. No fuzzing, no logins, no form
submissions. Run it only against sites you own or are allowed to test.
"""

from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests

from .findings import Finding

USER_AGENT = "argus-websec/0.1 (+passive security check)"

SENSITIVE_PATHS = [
    "/.env", "/.env.backup", "/.git/HEAD", "/.git/config", "/.svn/entries", "/.DS_Store",
    "/storage/logs/laravel.log", "/phpinfo.php", "/info.php", "/server-status",
    "/composer.json", "/composer.lock", "/package.json", "/package-lock.json",
    "/backup.zip", "/backup.sql", "/db.sql", "/dump.sql", "/config.php", "/wp-config.php.bak",
    "/telescope", "/_debugbar", "/horizon", "/vendor/", "/.vscode/settings.json",
    "/docker-compose.yml", "/web.config", "/.htpasswd", "/admin/",
]

HEADER_CHECKS = [
    ("strict-transport-security", "HSTS", "warning",
     "Browsers may connect over plain HTTP before redirecting, which allows downgrade attacks.",
     "Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", "Content-Security-Policy", "warning",
     "Without a CSP, any injected script runs with full access to the page.",
     "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
    ("x-content-type-options", "X-Content-Type-Options", "warning",
     "Browsers may guess file types and run uploaded files as scripts.",
     "X-Content-Type-Options: nosniff"),
    ("x-frame-options", "Clickjacking protection", "warning",
     "The site can be framed by another site to trick users into clicking.",
     "X-Frame-Options: DENY (or CSP frame-ancestors 'none')"),
    ("referrer-policy", "Referrer-Policy", "info",
     "Full URLs, including tokens in query strings, may be sent to other sites.",
     "Referrer-Policy: strict-origin-when-cross-origin"),
    ("permissions-policy", "Permissions-Policy", "info",
     "Embedded content can ask for camera, microphone or location.",
     "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
    ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy", "info",
     "Other windows can keep a reference to this page (cross-window attacks).",
     "Cross-Origin-Opener-Policy: same-origin"),
]

LEAKY_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]


class SiteChecker:
    def __init__(self, url: str, timeout: int = 15, session: requests.Session | None = None):
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        self.url = url.rstrip("/") + "/"
        self.host = urlparse(self.url).hostname or ""
        self.timeout = timeout
        self.http = session or requests.Session()
        self.http.headers["User-Agent"] = USER_AGENT
        self.raw: dict = {"url": self.url, "headers": {}, "paths": {}, "tls": {}}

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            resp = self.http.get(self.url, timeout=self.timeout, allow_redirects=True)
        except requests.RequestException as exc:
            return [Finding("site.unreachable", "Site unreachable", "critical",
                            f"Could not load {self.url}: {exc}", "Check the URL and that the site is up.")]

        headers = {k.lower(): v for k, v in resp.headers.items()}
        self.raw["headers"] = headers
        self.raw["final_url"] = resp.url
        findings += self.check_https(resp)
        findings += self.check_headers(headers)
        findings += self.check_cookies(resp)
        findings += self.check_mixed_content(resp)
        findings += self.check_paths()
        findings += self.check_security_txt()
        if urlparse(self.url).scheme == "https":
            findings += self.check_tls()
        return findings

    # -- checks ------------------------------------------------------------
    def check_https(self, resp: requests.Response) -> list[Finding]:
        if urlparse(resp.url).scheme != "https":
            return [Finding("site.https", "Site not served over HTTPS", "critical",
                            "Traffic, including logins and cookies, can be read or changed in transit.",
                            "Get a TLS certificate (e.g. Let's Encrypt) and redirect all HTTP to HTTPS.", "/")]
        if urlparse(self.url).scheme == "https":
            try:
                plain = self.http.get("http://" + self.host + "/", timeout=self.timeout, allow_redirects=False)
                loc = plain.headers.get("location", "")
                if plain.status_code not in (301, 302, 307, 308) or not loc.startswith("https://"):
                    return [Finding("site.http-redirect", "HTTP does not redirect to HTTPS", "warning",
                                    "Visitors who type the address without https stay on an unencrypted page.",
                                    "Redirect every http:// request to https:// with a 301.", "http://")]
            except requests.RequestException:
                pass
        return [Finding("site.https", "HTTPS in use", "pass", "The site loads over HTTPS.")]

    def check_headers(self, headers: dict[str, str]) -> list[Finding]:
        out = []
        for name, title, sev, why, fix in HEADER_CHECKS:
            value = headers.get(name, "")
            if name == "x-frame-options" and not value and "frame-ancestors" in headers.get("content-security-policy", ""):
                value = "(via CSP frame-ancestors)"
            if not value:
                out.append(Finding(f"header.{name}", f"Missing {title}", sev, why, fix, "/"))
                continue
            out.append(Finding(f"header.{name}", f"{title} present", "pass", "Header is set.", "", "/", value[:200]))

        hsts = headers.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        if hsts and (not m or int(m.group(1)) < 31536000):
            out.append(Finding("header.hsts-short", "HSTS max-age is short", "info",
                               "Protection expires quickly if the user doesn't come back.",
                               "Use max-age=31536000 (one year) or more.", "/", hsts))

        csp = headers.get("content-security-policy", "")
        if csp:
            weak = [w for w in ("'unsafe-inline'", "'unsafe-eval'", " * ", "data:") if w in f" {csp} " and "script-src" in csp]
            if weak:
                out.append(Finding("header.csp-weak", "CSP allows unsafe script sources", "warning",
                                   f"The policy allows {', '.join(w.strip() for w in weak)}, which weakens XSS protection.",
                                   "Move inline scripts to files or use nonces/hashes, then drop 'unsafe-inline'.",
                                   "/", csp[:200]))

        for name in LEAKY_HEADERS:
            v = headers.get(name, "")
            if re.search(r"\d", v):
                out.append(Finding(f"header.leak.{name}", f"{name} header reveals a version", "info",
                                   "Exact software versions help attackers look up known holes.",
                                   f"Remove or shorten the {name} header.", "/", v))
        return out

    def check_cookies(self, resp: requests.Response) -> list[Finding]:
        out = []
        raw_cookies = resp.raw.headers.get_all("Set-Cookie") if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "get_all") else []
        if not raw_cookies and resp.headers.get("set-cookie"):
            raw_cookies = [resp.headers["set-cookie"]]
        for c in raw_cookies or []:
            name = c.split("=", 1)[0].strip()
            low = c.lower()
            missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                       if token not in low]
            sessionish = any(k in name.lower() for k in ("sess", "auth", "token", "sid"))
            if missing:
                sev = "warning" if sessionish and ("HttpOnly" in missing or "Secure" in missing) else "info"
                out.append(Finding("cookie.flags", f"Cookie '{name}' missing {', '.join(missing)}", sev,
                                   "Cookies without these flags can be read by scripts, sent over HTTP or sent cross-site.",
                                   "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.", name))
        return out

    def check_mixed_content(self, resp: requests.Response) -> list[Finding]:
        if urlparse(resp.url).scheme != "https" or "html" not in resp.headers.get("content-type", ""):
            return []
        found = sorted(set(re.findall(r"""(?:src|href|action)\s*=\s*["'](http://[^"']+)""", resp.text, re.I)))
        if found:
            return [Finding("site.mixed-content", "Page loads resources over plain HTTP", "warning",
                            f"{len(found)} link(s) or resource(s) use http://, which can be changed in transit.",
                            "Change these URLs to https:// or protocol-relative paths.", "/", ", ".join(found[:5]))]
        return []

    def check_paths(self) -> list[Finding]:
        out = []
        baseline = self._baseline_body()
        for path in SENSITIVE_PATHS:
            url = urljoin(self.url, path.lstrip("/"))
            try:
                r = self.http.get(url, timeout=self.timeout, allow_redirects=False, stream=True)
                status = r.status_code
                body = next(r.iter_content(512), b"") if status == 200 else b""
                r.close()
            except requests.RequestException as exc:
                self.raw["paths"][path] = f"error: {type(exc).__name__}"
                continue
            self.raw["paths"][path] = status
            if status == 200 and not _looks_like_soft_404(body, baseline):
                out.append(Finding("path.exposed", f"Sensitive file reachable: {path}", "critical",
                                   "Anyone can download this file, which may contain secrets, source code or user data.",
                                   "Block it in the web server config and move it outside the public web root.", path))
            elif status == 403 and path in ("/.env", "/.git/HEAD", "/.git/config"):
                out.append(Finding("path.forbidden", f"{path} returns 403 instead of 404", "info",
                                   "A 403 confirms the file exists on the server.",
                                   "Return 404 for these paths, or remove the files from the server.", path))
        return out

    def _baseline_body(self) -> bytes | None:
        """What the server returns for a path that surely doesn't exist."""
        try:
            r = self.http.get(urljoin(self.url, "argus-404-check-7f3a9c.txt"), timeout=self.timeout,
                              allow_redirects=False, stream=True)
            body = next(r.iter_content(512), b"") if r.status_code == 200 else None
            r.close()
            return body
        except requests.RequestException:
            return None

    def check_security_txt(self) -> list[Finding]:
        try:
            r = self.http.get(urljoin(self.url, ".well-known/security.txt"), timeout=self.timeout)
            if r.status_code == 200 and "contact:" in r.text.lower():
                return [Finding("site.security-txt", "security.txt present", "pass", "Researchers know how to report issues.")]
        except requests.RequestException:
            pass
        return [Finding("site.security-txt", "No security.txt", "info",
                        "Security researchers have no official way to report a problem.",
                        "Add /.well-known/security.txt with a Contact: and Expires: line (see securitytxt.org).",
                        "/.well-known/security.txt")]

    def check_tls(self) -> list[Finding]:
        out = []
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.host, 443), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as tls:
                    cert = tls.getpeercert()
                    version = tls.version()
        except ssl.SSLCertVerificationError as exc:
            return [Finding("tls.invalid", "TLS certificate is not valid", "critical", str(exc),
                            "Renew or reissue the certificate for this hostname.")]
        except (OSError, ssl.SSLError) as exc:
            return [Finding("tls.error", "Could not check TLS", "info", str(exc))]

        expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        self.raw["tls"] = {"version": version, "expires": expires.date().isoformat(), "days_left": days,
                           "issuer": dict(x[0] for x in cert.get("issuer", ()))}
        if days < 14:
            out.append(Finding("tls.expiry", f"Certificate expires in {days} days", "critical" if days < 3 else "warning",
                               "When it expires, browsers block the site.", "Renew the certificate (or fix auto-renewal)."))
        else:
            out.append(Finding("tls.expiry", f"Certificate valid for {days} more days", "pass", f"Expires {expires.date()}."))
        if version in ("TLSv1", "TLSv1.1"):
            out.append(Finding("tls.version", f"Old TLS version negotiated ({version})", "warning",
                               "Old TLS versions have known weaknesses.", "Allow only TLS 1.2 and 1.3."))
        return out


def _looks_like_soft_404(body: bytes, baseline: bytes | None = None) -> bool:
    """Many sites (and single-page apps) answer 200 with an HTML page for any path."""
    low = body[:512].lower().lstrip()
    if baseline is not None and low[:200] == baseline[:512].lower().lstrip()[:200]:
        return True
    return low.startswith((b"<!doctype html", b"<html")) and (b"not found" in low or b"404" in low)
