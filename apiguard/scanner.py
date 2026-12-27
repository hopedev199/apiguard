import ast
from pathlib import Path
from apiguard.rules import APISecurityVisitor, Finding

IGNORED_DIRS = {".venv", "venv", "__pycache__", ".git", "node_modules"}

def scan_directory(target_path: Path, include_tests: bool = False):
    files_scanned = 0
    all_findings = []

    py_files = [target_path] if target_path.is_file() else target_path.rglob("*.py")

    for py_file in py_files:
        if any(part in IGNORED_DIRS for part in py_file.parts):
            continue
        if not include_tests and target_path.is_dir():
            parts = {part.lower() for part in py_file.parts}
            if parts.intersection({"tests", "test", "fixtures"}) or py_file.name.startswith("test_") or py_file.name == "conftest.py":
                continue
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
        except (SyntaxError, UnicodeDecodeError):
            continue

        files_scanned += 1
        visitor = APISecurityVisitor(py_file)
        visitor.visit(tree)
        all_findings.extend(visitor.findings)

    return files_scanned, all_findings
