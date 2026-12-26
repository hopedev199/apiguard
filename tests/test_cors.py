import ast
import unittest
from pathlib import Path

from apiguard.rules import APISecurityVisitor

def scan(source):
    visitor = APISecurityVisitor(Path("sample.py"))
    visitor.visit(ast.parse(source))
    return visitor.findings

class CorsTests(unittest.TestCase):
    def test_wildcard_is_medium(self):
        findings = scan('app.add_middleware(CORSMiddleware, allow_origins=["*"])\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "AG004")
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_wildcard_with_credentials_is_high(self):
        findings = scan(
            'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n'
        )
        self.assertEqual(findings[0].severity, "HIGH")

    def test_flask_resources_wildcard(self):
        findings = scan(
            'CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)\n'
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_specific_origin_passes(self):
        findings = scan(
            'app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)\n'
        )
        self.assertEqual(findings, [])

if __name__ == "__main__":
    unittest.main()
