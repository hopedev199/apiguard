import ast
from dataclasses import dataclass
from pathlib import Path

@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    endpoint: str
    message: str
    fix_hint: str

HTTP_METHODS = {"get", "post", "put", "delete", "patch", "route"}
WRITE_METHODS = {"post", "put", "delete", "patch"}
AUTH_KEYWORDS = {
    "user", "current_user", "auth", "owner", "permissions",
    "role", "token", "jwt", "login_required", "permission_required",
    "get_current_user", "verify_token", "api_key"
}

class APISecurityVisitor(ast.NodeVisitor):
    def __init__(self, filepath: Path):
        self.filepath = str(filepath)
        self.findings: list[Finding] = []

    def _get_route_method(self, node):
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                method = dec.func.attr.lower()
                if method in HTTP_METHODS:
                    return method
        return None

    def _collect_identifiers(self, node):
        names = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                names.add(child.id.lower())
            elif isinstance(child, ast.Attribute):
                names.add(child.attr.lower())
        return names


    def _has_ownership_check(self, node, id_params):
        owner_markers = ("owner", "user_id", "created_by", "account_id", "tenant_id", "customer_id")
        auth_markers = ("current_user", "request.user", "user.id", "auth")
        for child in ast.walk(node):
            if isinstance(child, ast.Compare):
                text = ast.unparse(child).lower()
                if any(m in text for m in owner_markers) and (
                    any(m in text for m in auth_markers)
                    or any(param.lower() in text for param in id_params)
                ):
                    return True
            elif isinstance(child, ast.keyword) and child.arg:
                if child.arg.lower() in owner_markers:
                    value = ast.unparse(child.value).lower()
                    if any(m in value for m in auth_markers):
                        return True
            elif isinstance(child, ast.Call):
                text = ast.unparse(child.func).lower()
                if any(m in text for m in ("check_owner", "verify_owner", "ensure_owner", "check_permission", "has_permission")):
                    return True
        return False

    def _inspect_endpoint(self, node):
        method = self._get_route_method(node)
        if not method:
            return

        identifiers = self._collect_identifiers(node)
        has_auth = bool(identifiers.intersection(AUTH_KEYWORDS))

        if method in WRITE_METHODS and not has_auth:
            self.findings.append(
                Finding(
                    rule_id="AG002",
                    severity="HIGH",
                    file=self.filepath,
                    line=node.lineno,
                    endpoint=f"{method.upper()} {node.name}()",
                    message="State-changing endpoint has no detectable authentication dependency.",
                    fix_hint="Inject an auth dependency (e.g., user=Depends(get_current_user)).",
                )
            )

        arg_names = [arg.arg for arg in node.args.args]
        id_params = [a for a in arg_names if a == "id" or a.endswith("_id")]
        if id_params and not self._has_ownership_check(node, id_params):
            self.findings.append(
                Finding(
                    rule_id="AG001",
                    severity="CRITICAL" if not has_auth else "HIGH",
                    file=self.filepath,
                    line=node.lineno,
                    endpoint=f"{method.upper()} {node.name}({', '.join(id_params)})",
                    message=f"Accepts object ID ({', '.join(id_params)}) without verifying user ownership.",
                    fix_hint="Filter query by authenticated user: .filter(Model.id == id, Model.owner_id == user.id).",
                )
            )

    def visit_FunctionDef(self, node):
        self._inspect_endpoint(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node):
        self._inspect_endpoint(node)
        self.generic_visit(node)

    def visit_Call(self, node):
        for kw in node.keywords:
            if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self.findings.append(
                    Finding(
                        rule_id="AG003",
                        severity="MEDIUM",
                        file=self.filepath,
                        line=node.lineno,
                        endpoint="App Config",
                        message="Hardcoded debug=True exposes stack traces.",
                        fix_hint="Load from environment: debug=os.getenv('DEBUG', 'false').lower() == 'true'.",
                    )
                )
        self.generic_visit(node)
