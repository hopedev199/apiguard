import ast
import unittest
from pathlib import Path

from apiguard.rules import APISecurityVisitor

def scan(source):
    visitor = APISecurityVisitor(Path("sample.py"))
    visitor.visit(ast.parse(source))
    return visitor.findings

class HardcodedSecretTests(unittest.TestCase):
    def test_assignment_is_high_and_redacted(self):
        findings = scan('API_KEY = "sk-live-1234567890"\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "AG005")
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertNotIn("sk-live", findings[0].message)

    def test_dict_and_keyword_secrets(self):
        findings = scan(
            'config = {"client_secret": "super-secret-value"}\n'
            'connect(password="real-password-123")\n'
        )
        self.assertEqual([f.rule_id for f in findings], ["AG005", "AG005"])

    def test_env_and_placeholder_are_ignored(self):
        findings = scan(
            'import os\n'
            'API_KEY = os.getenv("API_KEY")\n'
            'password = "changeme-please"\n'
            'token_url = "https://example.com/token"\n'
        )
        self.assertEqual(findings, [])

if __name__ == "__main__":
    unittest.main()
