import ast
import re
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

    SECRET_NAME = re.compile(
        r"(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)",
        re.IGNORECASE,
    )
    PLACEHOLDERS = (
        "changeme", "change-me", "example", "placeholder", "your-", "your_",
        "dummy", "fake", "test-", "test_", "xxxx", "<", "${",
    )

    def _check_secret(self, name, value_node, line):
        if not name or not self.SECRET_NAME.search(name):
            return
        lowered_name = name.lower()
        if lowered_name.endswith("_hash") or "public" in lowered_name:
            return
        if not isinstance(value_node, ast.Constant) or not isinstance(value_node.value, str):
            return
        value = value_node.value.strip()
        if len(value) < 8:
            return
        if value.lower().startswith(self.PLACEHOLDERS):
            return
        self.findings.append(
            Finding(
                rule_id="AG005",
                severity="HIGH",
                file=self.filepath,
                line=line,
                endpoint="Hardcoded Secret",
                message=f"Hardcoded secret assigned to '{name}'. Value redacted.",
                fix_hint="Load it from an environment variable or secret manager, then rotate the exposed secret.",
            )
        )

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._check_secret(target.id, node.value, node.lineno)
            elif isinstance(target, ast.Attribute):
                self._check_secret(target.attr, node.value, node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if isinstance(node.target, ast.Name):
            self._check_secret(node.target.id, node.value, node.lineno)
        elif isinstance(node.target, ast.Attribute):
            self._check_secret(node.target.attr, node.value, node.lineno)
        self.generic_visit(node)

    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                self._check_secret(key.value, value, getattr(value, "lineno", node.lineno))
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self._inspect_endpoint(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node):
        self._inspect_endpoint(node)
        self.generic_visit(node)

    def _contains_wildcard_origin(self, node):
        if isinstance(node, ast.Constant):
            return node.value == "*"
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._contains_wildcard_origin(item) for item in node.elts)
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value in {"origins", "origin", "allow_origins"}:
                    if self._contains_wildcard_origin(value):
                        return True
                elif self._contains_wildcard_origin(value):
                    return True
        return False

    def _check_cors(self, node):
        keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        origin_nodes = [
            keywords[name]
            for name in ("allow_origins", "origins", "origin", "resources")
            if name in keywords
        ]
        if not any(self._contains_wildcard_origin(item) for item in origin_nodes):
            return

        credentials = False
        for name in ("allow_credentials", "supports_credentials"):
            value = keywords.get(name)
            if isinstance(value, ast.Constant) and value.value is True:
                credentials = True

        self.findings.append(
            Finding(
                rule_id="AG004",
                severity="HIGH" if credentials else "MEDIUM",
                file=self.filepath,
                line=node.lineno,
                endpoint="CORS Config",
                message=(
                    "Wildcard CORS origin '*' allows any website to call this API"
                    + (" with credentials." if credentials else ".")
                ),
                fix_hint="Restrict origins to trusted frontends, for example allow_origins=['https://app.example.com'].",
            )
        )

    def visit_Call(self, node):
        self._check_cors(node)
        for kw in node.keywords:
            if kw.arg:
                self._check_secret(kw.arg, kw.value, getattr(kw.value, "lineno", node.lineno))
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
