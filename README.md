# APIGuard CLI

[![Tests](https://github.com/hopedev199/apiguard/actions/workflows/tests.yml/badge.svg)](https://github.com/hopedev199/apiguard/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Zero-config offline API security and IDOR static auditor for Python APIs.

APIGuard uses Python AST analysis. It does not import or execute the code being scanned.

## Rules

- AG001: Endpoint accepts an object ID without a detectable ownership check. Critical without authentication, High with authentication.
- AG002: State-changing endpoint has no detectable authentication dependency.
- AG003: Hardcoded debug=True.
- AG004: Wildcard CORS origin. Medium alone, High when credentials are allowed.
- AG005: Hardcoded secret, password, token, or API key. Secret values are redacted in reports.
- AG006: Possible SQL injection from dynamic SQL strings passed to database execution methods. Parameterized queries are not flagged.

## Install

```bash
cd ~/apiguard
pip install -e .
```

Usage:

    apiguard path/to/app.py
    apiguard path/to/project
    apiguard --no-fail path/to/project
    apiguard path/to/project --json

Exit codes: 0 means no findings or --no-fail, 1 means High or Critical findings, 2 means path does not exist.

Tests:

    python -m unittest discover -s tests -v

Limitations: APIGuard is a heuristic static auditor. Authentication alone does not prove ownership. Ownership checks hidden in services, middleware, decorators, or complex authorization layers may need manual review.
