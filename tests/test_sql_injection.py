import ast
import unittest
from pathlib import Path

from apiguard.rules import APISecurityVisitor

def scan(source):
    visitor = APISecurityVisitor(Path("sample.py"))
    visitor.visit(ast.parse(source))
    return visitor.findings

class SqlInjectionTests(unittest.TestCase):
    def test_fstring_query_is_high(self):
        findings = scan('cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "AG006")
        self.assertEqual(findings[0].severity, "HIGH")

    def test_percent_format_query(self):
        findings = scan('cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)\n')
        self.assertEqual([f.rule_id for f in findings], ["AG006"])

    def test_format_method_query(self):
        findings = scan('cursor.execute("DELETE FROM users WHERE id = {}".format(user_id))\n')
        self.assertEqual([f.rule_id for f in findings], ["AG006"])

    def test_concatenated_query_variable(self):
        findings = scan(
            'query = "SELECT * FROM users WHERE name = \'" + name + "\'"\n'
            'cursor.execute(query)\n'
        )
        self.assertEqual([f.rule_id for f in findings], ["AG006"])

    def test_parameterized_query_passes(self):
        findings = scan('cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n')
        self.assertEqual(findings, [])

    def test_constant_query_passes(self):
        findings = scan('cursor.execute("SELECT * FROM users")\n')
        self.assertEqual(findings, [])

if __name__ == "__main__":
    unittest.main()
