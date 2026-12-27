import tempfile
import unittest
from pathlib import Path
from apiguard.scanner import scan_directory

def scan_code(code):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "app.py"
        path.write_text(code, encoding="utf-8")
        _, findings = scan_directory(path)
        return [(f.rule_id, f.severity) for f in findings]

class TestFalsePositives(unittest.TestCase):
    def test_decorator_permission_dependency_counts_as_auth(self):
        code = '''
from fastapi import APIRouter, Depends
router = APIRouter()
@router.delete("/{comment_id}", dependencies=[Depends(check_comment_modification_permissions)])
def delete_comment(comment_id: int):
    return {}
'''
        self.assertNotIn(("AG002", "HIGH"), scan_code(code))

    def test_router_level_auth_counts(self):
        code = '''
from fastapi import APIRouter, Depends
router = APIRouter(dependencies=[Depends(get_current_active_superuser)])
@router.post("/send")
def send():
    return {}
'''
        self.assertEqual([], scan_code(code))

    def test_superuser_or_self_check_counts_as_ownership(self):
        code = '''
from fastapi import APIRouter
router = APIRouter()
@router.get("/{user_id}")
def read_user(user_id: int, current_user=None):
    user = get_user(user_id)
    if user == current_user:
        return user
    if not current_user.is_superuser:
        raise Exception("forbidden")
    return user
'''
        self.assertEqual([], scan_code(code))

    def test_tests_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests" / "test_login.py").write_text('password = "supersecret123"\n')
            (root / "app.py").write_text("x = 1\n")
            scanned, findings = scan_directory(root)
            self.assertEqual(1, scanned)
            self.assertEqual([], findings)
            scanned, findings = scan_directory(root, include_tests=True)
            self.assertEqual(2, scanned)
            self.assertEqual(1, len(findings))

    def test_public_contact_is_medium_not_high(self):
        code = """
from fastapi import APIRouter
router = APIRouter()
@router.post("/contact")
def send_email(data=None):
    return {}
"""
        self.assertIn(("AG002", "MEDIUM"), scan_code(code))

if __name__ == "__main__":
    unittest.main()
