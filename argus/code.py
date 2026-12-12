"""Static code security review.

Reads files only. Never runs, installs or imports anything from the code
being reviewed. Secrets are always masked in findings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .findings import Finding, mask

SKIP_DIRS = {"vendor", "node_modules", ".git", "storage", "dist", "build", "__pycache__", ".venv", "venv", ".idea"}
CODE_EXT = {".php", ".js", ".ts", ".jsx", ".tsx", ".vue", ".py", ".rb", ".go", ".java", ".env", ".yml", ".yaml",
            ".json", ".ini", ".conf", ".xml", ".html", ".twig"}
MAX_FILE_BYTES = 1_000_000

LEFTOVER_PATTERNS = [
    (re.compile(r"(^|/)\.env$"), "Real .env file in the code", "critical",
     "The environment file usually holds database passwords and API keys.",
     "Remove it from the repository/package, add .env to .gitignore and rotate every key it contained."),
    (re.compile(r"\.(sql|sqlite|db)$"), "Database dump in the code", "critical",
     "Database dumps can contain user data and password hashes.", "Delete it and keep backups outside the code."),
    (re.compile(r"\.(log)$"), "Log file in the code", "warning",
     "Logs can contain tokens, emails and stack traces.", "Delete it and ignore *.log."),
    (re.compile(r"\.(zip|tar|gz|bak|old|orig)$"), "Backup/archive file in the code", "warning",
     "Backups often contain old source or config with secrets.", "Delete it from the code package."),
    (re.compile(r"(^|/)id_(rsa|ed25519|ecdsa)$|\.pem$|\.key$"), "Private key file in the code", "critical",
     "A private key lets anyone impersonate the server or service.", "Remove it and replace the key pair."),
]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    pattern: re.Pattern
    detail: str
    fix: str
    exts: frozenset[str] = frozenset()
    path_hint: str = ""


def _r(pattern: str, flags: int = re.I) -> re.Pattern:
    return re.compile(pattern, flags)


RULES = [
    # -- secrets ----------------------------------------------------------------
    Rule("code.secret.aws", "AWS access key", "critical", _r(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", 0),
         "An AWS key in code gives access to the cloud account.", "Remove it, rotate the key in AWS IAM, load it from the environment."),
    Rule("code.secret.private-key", "Private key in code", "critical", _r(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),
         "A private key is embedded in source code.", "Remove it, generate a new key pair, store keys in a secret manager."),
    Rule("code.secret.stripe", "Live payment API key", "critical", _r(r"\b[sr]k_live_[0-9a-zA-Z]{16,}", 0),
         "A live payment key can charge cards and read customer data.", "Rotate the key in the provider dashboard and load it from the environment."),
    Rule("code.secret.openai", "AI API key", "critical", _r(r"\bsk-(proj-)?[A-Za-z0-9_-]{32,}", 0),
         "An AI provider key lets anyone run up your bill.", "Rotate the key and load it from the environment."),
    Rule("code.secret.github", "GitHub token", "critical", _r(r"\bgh[pousr]_[A-Za-z0-9]{36,}", 0),
         "A GitHub token gives access to repositories.", "Revoke it in GitHub settings and use repository secrets."),
    Rule("code.secret.generic", "Hardcoded secret", "critical",
         _r(r"""(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret)['"]?\s*(?:=>|=|:)\s*['"]([^'"\s]{8,})['"]"""),
         "A password or key is written directly in the code.", "Move it to environment variables (e.g. env('API_KEY')) and rotate it."),

    # -- config -------------------------------------------------------------------
    Rule("code.config.debug", "Debug mode on by default", "warning", _r(r"""APP_DEBUG['"]?\s*(?:,\s*|=\s*)(true|1)\b"""),
         "Debug pages show stack traces, config values and sometimes secrets to visitors.",
         "Default APP_DEBUG to false and only enable it locally.", path_hint="config/app.php|.env.example"),
    Rule("code.config.cors", "CORS allows every origin", "warning", _r(r"""allowed_origins['"]?\s*=>\s*\[\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*"""),
         "Any website can call your API from a visitor's browser.", "List only your own domains in allowed origins."),
    Rule("code.config.session-insecure", "Session cookie not secure", "warning",
         _r(r"""['"](secure|http_only)['"]\s*=>\s*(false|env\([^)]*,\s*false\))"""),
         "Session cookies can be sent over HTTP or read by JavaScript.", "Set 'secure' => true and 'http_only' => true in config/session.php.",
         path_hint="config/session.php"),

    # -- injection ---------------------------------------------------------------
    Rule("code.sqli", "Possible SQL injection", "critical",
         _r(r"""(DB::(raw|select|statement|unprepared)|(?:->|::)(whereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw))\s*\(\s*(?P<q>["']).*?(?P=q)\s*\.\s*\$|(DB::(raw|select|statement|unprepared)|(?:->|::)(whereRaw|selectRaw|orderByRaw|havingRaw))\s*\(\s*"[^"]*\$\w+"""),
         "User input is joined into a SQL string instead of being passed as a binding.",
         "Use bindings: whereRaw('name = ?', [$name]) or the query builder.", frozenset({".php"})),
    Rule("code.sqli.py", "Possible SQL injection", "critical",
         _r(r"""\.execute\(\s*(f["']|["'][^"']*["']\s*(%|\.format|\+))"""),
         "A SQL query is built with string formatting.", "Use parameters: cursor.execute('... = %s', (value,)).", frozenset({".py"})),
    Rule("code.xss.blade", "Unescaped output in template", "warning", _r(r"\{!!\s*\$(?!slot\b)[^!]*!!\}"),
         "{!! !!} prints raw HTML; if the value comes from a user it's an XSS hole.",
         "Use {{ }} (escaped) or clean the HTML with a sanitizer first.", frozenset({".php"})),
    Rule("code.xss.js", "Raw HTML inserted in the page", "warning", _r(r"\.(innerHTML|outerHTML)\s*=(?!=)|v-html\s*=|dangerouslySetInnerHTML|document\.write\("),
         "Inserting HTML from data can run attacker scripts.", "Use textContent, or sanitize with DOMPurify first.",
         frozenset({".js", ".ts", ".jsx", ".tsx", ".vue", ".html"})),

    # -- access control ----------------------------------------------------------------
    Rule("code.mass-assignment", "Mass assignment of all request data", "warning",
         _r(r"""(::create|->update|->fill|->forceFill)\(\s*\$request->all\(\)"""),
         "Users can set any column, including fields like is_admin or price.",
         "Use $request->validated() or $request->only([...]) with $fillable.", frozenset({".php"})),
    Rule("code.mass-assignment.guarded", "Model allows every field to be mass assigned", "warning",
         _r(r"""\$guarded\s*=\s*\[\s*\]"""), "Combined with $request->all(), users can change any column.",
         "Replace $guarded = [] with an explicit $fillable list.", frozenset({".php"})),
    Rule("code.csrf-except", "Routes excluded from CSRF protection", "warning",
         _r(r"""(protected\s+\$except\s*=\s*\[\s*['"]|validateCsrfTokens\(\s*except:)"""),
         "Requests to these routes can be forged from another site.",
         "Keep the list empty unless it's a webhook with its own signature check.", frozenset({".php"})),

    # -- dangerous code ------------------------------------------------------------------
    Rule("code.exec", "Command execution", "warning",
         _r(r"""\b(shell_exec|passthru|proc_open|popen|system|exec)\s*\(\s*[^)]*\$|subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\("""),
         "Running shell commands with variables can let users run their own commands.",
         "Avoid the shell; pass arguments as a list and validate input strictly."),
    Rule("code.eval", "eval() on dynamic input", "critical", _r(r"""\beval\s*\(\s*[^)'"]*(\$|request|input|params|req\.)"""),
         "eval runs text as code; with user input that's remote code execution.", "Remove eval and parse the data instead."),
    Rule("code.unserialize", "Unsafe deserialization", "critical",
         _r(r"""\bunserialize\s*\(\s*\$_(GET|POST|COOKIE|REQUEST)|unserialize\s*\(\s*\$request|pickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)"""),
         "Deserializing untrusted data can run attacker code.", "Use JSON, or json_decode / yaml.safe_load."),
    Rule("code.ssrf", "Server-side request with a user URL", "warning",
         _r(r"""(Http::(get|post)|file_get_contents|curl_init|requests\.(get|post))\(\s*\$?(request|_GET|_POST|req\.|input)"""),
         "The server fetches a URL the user controls, which can reach internal services.",
         "Allow-list the hosts the server may fetch."),
    Rule("code.open-redirect", "Open redirect", "warning", _r(r"""redirect\(\s*\$request->(input|get|query)\(|redirect\(\s*request\(\)->"""),
         "Attackers can use your domain to send users to phishing pages.", "Only redirect to relative paths or an allow-list."),
    Rule("code.log-secret", "Secret written to logs", "warning",
         _r(r"""(Log::\w+|logger\(|console\.log|logging\.\w+)\([^)]*(password|token|secret|api_?key)"""),
         "Logs are read by many people and tools; secrets in them leak.", "Never log credentials; log an id instead."),
    Rule("code.weak-hash", "Weak password hashing", "warning", _r(r"""\b(md5|sha1)\s*\(\s*\$?(password|pass|pwd)"""),
         "MD5/SHA1 password hashes are cracked in seconds.", "Use password_hash() / bcrypt / argon2."),
]

ROUTE_WRITE = re.compile(r"""Route::(post|put|patch|delete)\s*\(\s*['"]([^'"]+)""", re.I)


def review_code(root: str | Path) -> tuple[list[Finding], dict]:
    root = Path(root)
    findings: list[Finding] = []
    stats = {"files_scanned": 0, "root": str(root)}

    for path in _walk(root):
        rel = path.relative_to(root).as_posix()
        for pattern, title, sev, detail, fix in LEFTOVER_PATTERNS:
            if pattern.search(rel) and not rel.endswith(".env.example"):
                findings.append(Finding("code.leftover", title, sev, detail, fix, rel))
                break

        if path.suffix.lower() not in CODE_EXT and path.name not in (".env", ".env.example"):
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        stats["files_scanned"] += 1
        findings += _scan_text(rel, path.suffix.lower(), text)
        if rel.startswith("routes/") and path.suffix == ".php":
            findings += _scan_routes(rel, text)

    findings += _dependencies(root, stats)
    return _dedupe(findings), stats


def _walk(root: Path):
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        if p.is_file() and not p.is_symlink():
            yield p


def _scan_text(rel: str, ext: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    for rule in RULES:
        if rule.exts and ext not in rule.exts:
            continue
        if rule.path_hint and not any(h in rel for h in rule.path_hint.split("|")):
            continue
        for no, line in enumerate(lines, 1):
            m = rule.pattern.search(line)
            if not m:
                continue
            if rule.id.startswith("code.secret") and _is_placeholder(line):
                continue
            evidence = _evidence(rule, line, m)
            out.append(Finding(rule.id, rule.title, rule.severity, rule.detail, rule.fix, f"{rel}:{no}", evidence))
    return out


def _scan_routes(rel: str, text: str) -> list[Finding]:
    """Data-changing routes that aren't inside an auth middleware group."""
    out = []
    depth_auth = 0
    stack: list[bool] = []
    for no, line in enumerate(text.splitlines(), 1):
        opens = line.count("{")
        closes = line.count("}")
        is_auth_group = "middleware" in line and re.search(r"""['"](auth|auth:\w+|admin|can:)""", line) is not None
        for _ in range(opens):
            stack.append(is_auth_group)
            if is_auth_group:
                depth_auth += 1
        m = ROUTE_WRITE.search(line)
        if m and depth_auth == 0 and "middleware" not in line and not re.search(r"(login|register|password|webhook|logout)", m.group(2), re.I):
            out.append(Finding("code.route-no-auth", "Data-changing route without auth", "warning",
                               f"{m.group(1).upper()} {m.group(2)} can be called without logging in.",
                               "Put it inside Route::middleware('auth')->group(...) or add ->middleware('auth').",
                               f"{rel}:{no}", line.strip()[:160]))
        for _ in range(closes):
            if stack and stack.pop():
                depth_auth -= 1
    return out


def _dependencies(root: Path, stats: dict) -> list[Finding]:
    """Record key package versions so they can be checked against advisories."""
    deps: dict[str, str] = {}
    lock = root / "composer.lock"
    if lock.exists():
        try:
            for pkg in json.loads(lock.read_text(encoding="utf-8")).get("packages", []):
                deps[pkg["name"]] = pkg.get("version", "")
        except (ValueError, KeyError):
            pass
    for manifest in ("composer.json", "package.json"):
        f = root / manifest
        if f.exists():
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                for section in ("require", "dependencies"):
                    for name, ver in (data.get(section) or {}).items():
                        deps.setdefault(name, ver)
            except ValueError:
                pass
    stats["dependencies"] = deps
    out = []
    if (root / "composer.json").exists() and not lock.exists():
        out.append(Finding("code.no-lockfile", "No composer.lock", "info",
                           "Without a lock file, deploys can pull different (possibly vulnerable) versions.",
                           "Commit composer.lock."))
    if deps:
        out.append(Finding("code.dependencies", f"{len(deps)} dependencies recorded", "info",
                           "Check these versions against security advisories.",
                           "Run `composer audit` / `npm audit` in CI, or enable Dependabot alerts."))
    return out


def _is_placeholder(line: str) -> bool:
    low = line.lower()
    return any(p in low for p in ("env(", "getenv", "os.environ", "process.env", "example", "changeme", "your_",
                                  "xxxx", "<", "placeholder", "dummy", "${", "config("))


def _evidence(rule: Rule, line: str, m: re.Match) -> str:
    if rule.id.startswith("code.secret"):
        secret = m.group(m.lastindex) if m.lastindex else m.group(0)
        return line.strip()[:160].replace(secret, mask(secret))
    return line.strip()[:160]


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        k = (f.check, f.location)
        if k not in seen:
            seen.add(k)
            out.append(f)
    # A generic secret finding on a line already caught by a specific one is noise.
    specific = {f.location for f in out if f.check.startswith("code.secret.") and f.check != "code.secret.generic"}
    return [f for f in out if not (f.check == "code.secret.generic" and f.location in specific)]
