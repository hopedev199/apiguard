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

class TestAPIGuardRules(unittest.TestCase):
    def test_unauthenticated_idor_is_critical(self):
        code = """
from fastapi import FastAPI
app = FastAPI()
@app.get("/orders/{order_id}")
def get_order(order_id: int):
    return {"order_id": order_id}
"""
        self.assertIn(("AG001", "CRITICAL"), scan_code(code))

    def test_auth_without_ownership_is_high(self):
        code = """
from fastapi import FastAPI, Depends
app = FastAPI()
@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, current_user=Depends(get_current_user)):
    return db.query(Invoice).filter(Invoice.id == invoice_id).first()
"""
        self.assertIn(("AG001", "HIGH"), scan_code(code))

    def test_ownership_filter_passes(self):
        code = """
from fastapi import FastAPI, Depends
app = FastAPI()
@app.get("/orders/{order_id}")
def get_order(order_id: int, current_user=Depends(get_current_user)):
    return db.query(Order).filter(Order.id == order_id, Order.owner_id == current_user.id).first()
"""
        self.assertEqual([], scan_code(code))

    def test_comment_does_not_count_as_ownership(self):
        code = """
from fastapi import FastAPI, Depends
app = FastAPI()
@app.get("/wallets/{wallet_id}")
def get_wallet(wallet_id: int, current_user=Depends(get_current_user)):
    # Wallet.owner_id == current_user.id
    return db.query(Wallet).filter(Wallet.id == wallet_id).first()
"""
        self.assertIn(("AG001", "HIGH"), scan_code(code))

    def test_debug_and_unauthenticated_delete(self):
        code = """
from fastapi import FastAPI
app = FastAPI(debug=True)
@app.delete("/users/{user_id}")
def delete_user(user_id: int):
    return {"deleted": user_id}
"""
        findings = scan_code(code)
        self.assertIn(("AG003", "MEDIUM"), findings)
        self.assertIn(("AG002", "HIGH"), findings)
        self.assertIn(("AG001", "CRITICAL"), findings)

if __name__ == "__main__":
    unittest.main()
