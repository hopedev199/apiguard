import json
import tempfile
import unittest
from pathlib import Path

from typer.testing import CliRunner

from apiguard.cli import app

class JsonOutputTests(unittest.TestCase):
    def setUp(self):
        self.runner = CliRunner()
        self.tmp = tempfile.TemporaryDirectory()
        self.target = Path(self.tmp.name) / "app.py"
        self.target.write_text(
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/orders/{order_id}')\n"
            "def get_order(order_id: int):\n"
            "    return {'id': order_id}\n"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_json_report_and_exit_code(self):
        result = self.runner.invoke(app, [str(self.target), "--json"])
        self.assertEqual(result.exit_code, 1, result.output)
        report = json.loads(result.output)
        self.assertEqual(report["tool"], "apiguard")
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["summary"]["critical"], 1)
        self.assertEqual(report["findings"][0]["rule_id"], "AG001")

    def test_json_no_fail_exit_zero(self):
        result = self.runner.invoke(app, [str(self.target), "--json", "--no-fail"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.output)["summary"]["total"], 1)

    def test_json_missing_path(self):
        result = self.runner.invoke(app, ["/does/not/exist", "--json"])
        self.assertEqual(result.exit_code, 2, result.output)
        self.assertIn("error", json.loads(result.output))

if __name__ == "__main__":
    unittest.main()
