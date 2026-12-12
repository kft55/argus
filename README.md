# Argus

**Argus is a security check for a website and its code.** It checks the live site from the outside the way a browser sees it, reviews the source code from the inside, and compares each run with the last one so you can see what got fixed and what's new after every deploy.

Named after Argus Panoptes, the hundred-eyed watchman of Greek myth.

![Sample report](docs/report-screenshot.png)

## What it checks

**Live site (passive, normal GET requests only)**

| Check | Flags |
|---|---|
| HTTPS | Site not on HTTPS; HTTP not redirecting to HTTPS |
| Security headers | Missing HSTS, CSP, X-Content-Type-Options, clickjacking protection, Referrer-Policy, Permissions-Policy, COOP; CSP with `unsafe-inline`/`unsafe-eval`; short HSTS |
| Exposed files | 29 paths that should never be public: `.env`, `.git/`, logs, SQL dumps, backups, `phpinfo.php`, debug tools (Telescope, Debugbar, Horizon)… with soft-404 detection to avoid false alarms |
| Cookies | Session cookies missing `Secure`, `HttpOnly` or `SameSite` |
| Mixed content | `http://` scripts, styles and links on an HTTPS page |
| TLS | Certificate validity, days until expiry, old TLS versions |
| Info leaks | `Server` / `X-Powered-By` headers revealing versions; missing `security.txt` |

**Code review (static, read-only: never runs the code)**

| Check | Flags |
|---|---|
| Secrets | AWS keys, private keys, live payment keys, AI API keys, GitHub tokens, hardcoded passwords/keys (always **masked** in reports) |
| Leftovers | Real `.env` files, SQL dumps, logs, backups, private keys inside the code |
| Injection | SQL built by string joins (`DB::raw`, `whereRaw`, `cursor.execute(f"...")`), `eval`, shell commands with variables, unsafe deserialization |
| XSS | `{!! !!}` in Blade, `innerHTML`, `v-html`, `dangerouslySetInnerHTML` |
| Access control | Data-changing routes outside `auth` middleware, mass assignment (`$request->all()`, `$guarded = []`), CSRF exclusions |
| Config | Debug mode on by default, CORS `*`, insecure session cookies |
| Other | SSRF, open redirects, secrets written to logs, MD5/SHA1 password hashing |
| Dependencies | Records package versions from `composer.lock` / `composer.json` / `package.json` for advisory checks |

Rules cover **Laravel/PHP** in depth and the common patterns in **JavaScript/TypeScript and Python**.

## Quick start

```bash
git clone https://github.com/kft55/argus.git
cd argus
pip install -e .

# Live site only
argus --url https://your-site.example

# Code only
argus --code ./path/to/your/app

# Both, the normal post-deploy check
argus --url https://your-site.example --code ./path/to/your/app
```

Try it on the bundled, deliberately vulnerable sample app:

```bash
argus --code tests/fixtures/sample-app
```

Reports go to `argus-reports/` as HTML, Markdown and JSON. Every run keeps its JSON so the **next run shows what's new, fixed and still open**.

## Use it in CI

`--fail-on critical` (or `warning`) makes the job fail when something serious shows up. See [`examples/github-action.yml`](examples/github-action.yml) for a ready-to-copy workflow that runs Argus after every push and uploads the report.

```bash
argus --url https://your-site.example --code . --fail-on critical
```

## Design rules

- **Passive only.** No fuzzing, no brute force, no form submissions, no logins: just the requests a normal browser would make, plus a fixed list of well-known file paths.
- **Code is untrusted data.** Argus reads files; it never runs, installs or imports anything from them. `vendor/` and `node_modules/` are skipped.
- **Secrets never appear in full.** Reports show the file, line and the first 4 characters (`Summ****`).
- **Every finding says what it means and how to fix it**, in plain language.

## Project layout

```
argus/
  site.py      live site checks
  code.py      static code review rules
  compare.py   run-to-run comparison
  report.py    HTML / Markdown / JSON reports
  cli.py       the argus command
tests/         pytest suite with a local test web server and a vulnerable sample app
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Responsible use

Only scan sites and code you own or have written permission to test.

## Roadmap

- Look up dependency versions against the OSV advisory database
- SARIF output for GitHub code scanning
- PDF report export
- More framework rule packs (Django, Express, Rails)

## License

MIT
