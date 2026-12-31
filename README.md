# APIGuard CLI

[[Tests](https://github.com/hopedev199/apiguard/actions/workflows/tests.yml/badge.svg)](https://github.com/hopedev199/apiguard/actions/workflows/tests.yml)
[[License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Zero-config offline API security and IDOR static auditor for Python APIs.

APIGuard uses Python AST analysis. It does not import or execute the code being scanned, so it is safe to run against untrusted projects and in CI.


## Sister tools

- **webguard** - Scan a live website for XSS, SQLi, IDOR, exposed .env: https://github.com/hopedev199/webguard
- **sec7** - Scope-guarded mobile security toolkit for Termux: https://github.com/hopedev199/sec7

APIGuard scans your Python API code. Webguard scans the running website.

If APIGuard helps you, please star the repo.

## Quick demo

    git clone https://github.com/hopedev199/apiguard.git
    cd apiguard
    pip install -e .
    apiguard examples/vulnerable_app.py
    apiguard examples/safe_app.py

The vulnerable example intentionally triggers every current rule. The safe example passes with no findings.

## Install

Install the latest release wheel:

    pip install https://github.com/hopedev199/apiguard/releases/download/v0.1.2/apiguard_py-0.1.2-py3-none-any.whl

Or install directly from GitHub:

    pip install git+https://github.com/hopedev199/apiguard.git

For local development:

    git clone https://github.com/hopedev199/apiguard.git
    cd apiguard
    pip install -e .

## Usage

    apiguard path/to/app.py
    apiguard path/to/project
    apiguard path/to/project --json
    apiguard --no-fail path/to/project
    apiguard path/to/project --include-tests

Exit codes:

- `0`: No findings, or `--no-fail` was used
- `1`: High or Critical findings were detected
- `2`: The target path does not exist

## Rules

| Rule | Severity | Description |
| --- | --- | --- |
| AG001 | Critical / High | Endpoint accepts an object ID without a detectable ownership check |
| AG002 | High / Medium | State-changing endpoint has no detectable authentication dependency |
| AG003 | Medium | Hardcoded debug=True |
| AG004 | Medium / High | Wildcard CORS origin, High when credentials are allowed |
| AG005 | High | Hardcoded secret, password, token, or API key |
| AG006 | High | Possible SQL injection from dynamic SQL passed to a database execution method |

Test files are skipped by default; use `--include-tests` to scan them. Secret values are redacted in reports. Parameterized SQL queries are not flagged by AG006.

## Use in CI

    - name: Run APIGuard
      run: |
        pip install git+https://github.com/hopedev199/apiguard.git
        apiguard .

APIGuard exits with code 1 when it finds High or Critical issues, so the CI job fails until they are fixed or reviewed.

## Tests

    python -m unittest discover -s tests -v

## Limitations

APIGuard is a heuristic static auditor, not a replacement for manual security review or penetration testing. Authentication alone does not prove ownership. Ownership checks hidden in services, middleware, decorators, or complex authorization layers may need manual review.

## License

MIT


## Validation

APIGuard was tested against three real FastAPI projects: the FastAPI full-stack template, FastAPI RealWorld example app, and Full Stack FastAPI PostgreSQL. After false-positive fixes in v0.1.2, the first two pass cleanly and the third reports one Medium finding for its intentional public contact endpoint.
