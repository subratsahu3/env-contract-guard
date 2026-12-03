"""AST and config parser for environment variable contracts and drift detection."""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".pytest_cache"}
_JS_ENV_RE = re.compile(r"(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{1,63})")
_DOCKER_ENV_RE = re.compile(r"^\s*(?:ENV|ARG)\s+([A-Z][A-Z0-9_]{1,63})(?:\s*=\s*(.*)|\s+(.*))?$")
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")


@dataclass(frozen=True)
class EnvRef:
    """A single environment variable reference extracted from source code."""

    name: str
    file: str
    line: int
    inferred_type: str
    required: bool
    default_value: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ContractFinding:
    """A drift, missing key, unused key, or silent type coercion trap."""

    severity: str
    kind: str
    var_name: str
    message: str
    location: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ContractReport:
    """Complete repository environment contract audit report."""

    root_path: str
    files_scanned: int
    code_vars: list[str]
    env_example_vars: list[str]
    dockerfile_vars: list[str]
    references: list[EnvRef]
    findings: list[ContractFinding]
    error_count: int
    warning_count: int

    def to_dict(self) -> dict:
        return {
            "root_path": self.root_path,
            "files_scanned": self.files_scanned,
            "code_vars": self.code_vars,
            "env_example_vars": self.env_example_vars,
            "dockerfile_vars": self.dockerfile_vars,
            "references": [r.to_dict() for r in self.references],
            "findings": [f.to_dict() for f in self.findings],
            "error_count": self.error_count,
            "warning_count": self.warning_count,
        }


def _infer_type_from_wrapper(wrapper_name: str, var_name: str) -> str:
    w = wrapper_name.lower()
    if w in {"int"}:
        return "int"
    if w in {"float"}:
        return "float"
    if w in {"bool"}:
        return "bool"
    upper = var_name.upper()
    if upper.endswith("_PORT") or upper == "PORT" or upper.endswith("_TIMEOUT") or upper.endswith("_LIMIT"):
        return "int"
    if upper.endswith("_URL") or upper.endswith("_URI") or upper.endswith("_ENDPOINT"):
        return "url"
    if upper.startswith(("ENABLE_", "DISABLE_", "IS_", "USE_")) or upper.endswith("_ENABLED"):
        return "bool"
    return "str"


class _PyEnvVisitor(ast.NodeVisitor):
    """AST visitor extracting os.getenv / os.environ accesses and type casts."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.refs: list[EnvRef] = []
        self._wrap_stack: list[str] = []

    def _current_wrapper(self) -> str:
        return self._wrap_stack[-1] if self._wrap_stack else ""

    def visit_Call(self, node: ast.Call) -> None:
        func_name = self._dotted_name(node.func)
        if func_name in {"int", "float", "bool"}:
            self._wrap_stack.append(func_name)
            self.generic_visit(node)
            self._wrap_stack.pop()
            return

        if func_name in {"os.getenv", "os.environ.get"} and node.args:
            var_name = self._str_literal(node.args[0])
            if var_name:
                default_val = self._str_literal(node.args[1]) if len(node.args) >= 2 else None
                if default_val is None:
                    for kw in node.keywords:
                        if kw.arg == "default":
                            default_val = self._str_literal(kw.value)
                required = len(node.args) < 2 and not any(kw.arg == "default" for kw in node.keywords)
                self.refs.append(
                    EnvRef(
                        name=var_name,
                        file=self.rel_path,
                        line=node.lineno,
                        inferred_type=_infer_type_from_wrapper(self._current_wrapper(), var_name),
                        required=required,
                        default_value=default_val,
                    )
                )
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        target = self._dotted_name(node.value)
        if target == "os.environ":
            var_name = self._str_literal(node.slice)
            if var_name:
                self.refs.append(
                    EnvRef(
                        name=var_name,
                        file=self.rel_path,
                        line=node.lineno,
                        inferred_type=_infer_type_from_wrapper(self._current_wrapper(), var_name),
                        required=True,
                        default_value=None,
                    )
                )
        self.generic_visit(node)

    @staticmethod
    def _str_literal(node: ast.AST) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        return None

    @staticmethod
    def _dotted_name(node: ast.AST) -> str:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""


def parse_env_file(path: Path) -> dict[str, tuple[str, int]]:
    """Parse KEY=VALUE pairs preserving raw value (for whitespace/type checks, never printed)."""
    out: dict[str, tuple[str, int]] = {}
    if not path.exists():
        return out
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _ENV_LINE_RE.match(line)
        if m:
            out[m.group(1)] = (m.group(2), idx)
    return out


def parse_dockerfile(path: Path) -> dict[str, tuple[str, int]]:
    """Parse ENV/ARG declarations in a Dockerfile."""
    out: dict[str, tuple[str, int]] = {}
    if not path.exists():
        return out
    for idx, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        m = _DOCKER_ENV_RE.match(line)
        if m:
            val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
            out[m.group(1)] = (val.strip(), idx)
    return out


def _unquote_env_value(raw: str) -> tuple[str, bool]:
    s = raw.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        inner = s[1:-1]
        return inner, (inner != inner.strip())
    return s, (raw.rstrip("\r\n") != raw.strip())


def _validate_value_type(var_name: str, raw_val: str, expected_type: str, location: str) -> list[ContractFinding]:
    findings: list[ContractFinding] = []
    val, has_ws = _unquote_env_value(raw_val)
    if has_ws and val:
        findings.append(
            ContractFinding(
                severity="ERROR",
                kind="TRAILING_WHITESPACE",
                var_name=var_name,
                message=f"Value for {var_name} has leading/trailing whitespace (silent parse trap).",
                location=location,
            )
        )
    cleaned = val.strip()
    if not cleaned:
        return findings

    if expected_type == "int":
        try:
            int(cleaned)
        except ValueError:
            findings.append(
                ContractFinding(
                    severity="ERROR",
                    kind="TYPE_MISMATCH",
                    var_name=var_name,
                    message=f"{var_name} expects an integer, but configured value is non-numeric.",
                    location=location,
                )
            )
    elif expected_type == "float":
        try:
            float(cleaned)
        except ValueError:
            findings.append(
                ContractFinding(
                    severity="ERROR",
                    kind="TYPE_MISMATCH",
                    var_name=var_name,
                    message=f"{var_name} expects a float, but configured value is non-numeric.",
                    location=location,
                )
            )
    elif expected_type == "bool":
        if cleaned.lower() in {"false", "0", "no", "off"}:
            findings.append(
                ContractFinding(
                    severity="WARNING",
                    kind="BOOL_TRUTHINESS_TRAP",
                    var_name=var_name,
                    message=f"{var_name} is set to '{cleaned}'; Python bool(os.getenv(...)) evaluates non-empty strings as True.",
                    location=location,
                )
            )
    elif expected_type == "url" and not cleaned.startswith(("http://", "https://", "postgres://", "postgresql://", "redis://", "sqlite://")):
        findings.append(
            ContractFinding(
                severity="WARNING",
                kind="INVALID_URL_SCHEME",
                var_name=var_name,
                message=f"{var_name} looks like a URL contract without a recognized scheme.",
                location=location,
            )
        )
    return findings


def _iter_source_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs"}:
            yield path


def scan_repository(root_path: str | Path) -> ContractReport:
    """Scan a repository for env variable usage and compare against .env / Dockerfile contracts."""
    root = Path(root_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {root}")

    refs: list[EnvRef] = []
    files_scanned = 0

    for src in sorted(_iter_source_files(root)):
        files_scanned += 1
        rel = src.relative_to(root).as_posix()
        text = src.read_text(encoding="utf-8", errors="replace")
        if src.suffix.lower() == ".py":
            try:
                tree = ast.parse(text, filename=rel)
                visitor = _PyEnvVisitor(rel)
                visitor.visit(tree)
                refs.extend(visitor.refs)
            except SyntaxError:
                pass
        else:
            for lineno, line in enumerate(text.splitlines(), start=1):
                for m in _JS_ENV_RE.finditer(line):
                    vname = m.group(1)
                    refs.append(
                        EnvRef(
                            name=vname,
                            file=rel,
                            line=lineno,
                            inferred_type=_infer_type_from_wrapper("", vname),
                            required=True,
                        )
                    )

    env_example = parse_env_file(root / ".env.example")
    env_live = parse_env_file(root / ".env")
    dockerfile = parse_dockerfile(root / "Dockerfile")

    code_var_types: dict[str, str] = {}
    code_var_required: dict[str, bool] = {}
    code_var_loc: dict[str, str] = {}
    for r in refs:
        if r.name not in code_var_types or r.inferred_type != "str":
            code_var_types[r.name] = r.inferred_type
        code_var_required[r.name] = code_var_required.get(r.name, False) or r.required
        code_var_loc.setdefault(r.name, f"{r.file}:{r.line}")

    findings: list[ContractFinding] = []
    has_contract_files = bool(env_example or env_live or dockerfile)

    for vname in sorted(code_var_types):
        expected_type = code_var_types[vname]
        req = code_var_required[vname]
        if (root / ".env.example").exists() and vname not in env_example:
            findings.append(
                ContractFinding(
                    severity="ERROR" if req else "WARNING",
                    kind="MISSING_FROM_ENV_EXAMPLE",
                    var_name=vname,
                    message=f"{vname} ({expected_type}) is read in code ({code_var_loc[vname]}) but missing from .env.example.",
                    location=".env.example",
                )
            )
        if not has_contract_files and req:
            findings.append(
                ContractFinding(
                    severity="WARNING",
                    kind="UNDOCUMENTED_REQUIRED_VAR",
                    var_name=vname,
                    message=f"Required env var {vname} ({expected_type}) has no .env.example or Dockerfile contract.",
                    location=code_var_loc[vname],
                )
            )

        if vname in env_example:
            val, line = env_example[vname]
            findings.extend(_validate_value_type(vname, val, expected_type, f".env.example:{line}"))
        if vname in env_live:
            val, line = env_live[vname]
            findings.extend(_validate_value_type(vname, val, expected_type, f".env:{line}"))
        if vname in dockerfile:
            val, line = dockerfile[vname]
            if val:
                findings.extend(_validate_value_type(vname, val, expected_type, f"Dockerfile:{line}"))

    for vname, (_, line) in sorted(env_example.items()):
        if vname not in code_var_types:
            findings.append(
                ContractFinding(
                    severity="WARNING",
                    kind="UNUSED_ENV_EXAMPLE_VAR",
                    var_name=vname,
                    message=f"{vname} is declared in .env.example but never referenced in scanned source files.",
                    location=f".env.example:{line}",
                )
            )

    err_count = sum(1 for f in findings if f.severity == "ERROR")
    warn_count = sum(1 for f in findings if f.severity == "WARNING")

    return ContractReport(
        root_path=str(root),
        files_scanned=files_scanned,
        code_vars=sorted(code_var_types),
        env_example_vars=sorted(env_example),
        dockerfile_vars=sorted(dockerfile),
        references=refs,
        findings=findings,
        error_count=err_count,
        warning_count=warn_count,
    )


def generate_env_example(report: ContractReport) -> str:
    """Generate a clean annotated .env.example from discovered code references."""
    by_name: dict[str, EnvRef] = {}
    for ref in report.references:
        if ref.name not in by_name or ref.inferred_type != "str":
            by_name[ref.name] = ref
    lines = ["# Generated by env-contract-guard"]
    for name in sorted(by_name):
        ref = by_name[name]
        default = ref.default_value if ref.default_value is not None else ""
        req_tag = "required" if ref.required else "optional"
        lines.append(f"# type={ref.inferred_type} ({req_tag}) @ {ref.file}:{ref.line}")
        lines.append(f"{name}={default}")
    return "\n".join(lines) + "\n"
