"""Tests for env-contract-guard AST extractor and drift checks."""

from __future__ import annotations

import json
from pathlib import Path

from env_contract_guard.cli import main
from env_contract_guard.scanner import generate_env_example, scan_repository


def test_detects_missing_vars_type_traps_and_unused_keys(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import os\n"
        "PORT = int(os.getenv('APP_PORT', '8000'))\n"
        "DB_URL = os.environ['DATABASE_URL']\n"
        "DEBUG = bool(os.getenv('ENABLE_DEBUG'))\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "APP_PORT=not_a_number\n"
        "ENABLE_DEBUG=false\n"
        "LEGACY_FLAG=1\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "APP_PORT=\"8080 \"\n",
        encoding="utf-8",
    )

    report = scan_repository(tmp_path)
    kinds = {(f.kind, f.var_name) for f in report.findings}
    assert ("MISSING_FROM_ENV_EXAMPLE", "DATABASE_URL") in kinds
    assert ("TYPE_MISMATCH", "APP_PORT") in kinds
    assert ("TRAILING_WHITESPACE", "APP_PORT") in kinds
    assert ("BOOL_TRUTHINESS_TRAP", "ENABLE_DEBUG") in kinds
    assert ("UNUSED_ENV_EXAMPLE_VAR", "LEGACY_FLAG") in kinds
    assert report.error_count >= 3

    generated = generate_env_example(report)
    assert "DATABASE_URL=" in generated
    assert "APP_PORT=8000" in generated


def test_cli_strict_gate_returns_2_on_errors(tmp_path: Path, capsys) -> None:
    (tmp_path / "srv.py").write_text("import os\nKEY = os.environ['API_KEY']\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("OTHER=1\n", encoding="utf-8")
    rc = main(["scan", str(tmp_path), "--format", "json", "--strict"])
    assert rc == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error_count"] == 1


def test_clean_repo_dockerfile_js_and_cli_missing_path(tmp_path: Path) -> None:
    (tmp_path / "frontend.ts").write_text(
        "const api = import.meta.env.VITE_API_URL;\nconst key = process.env.SERVICE_TOKEN;\n",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12\nENV SERVICE_PORT=8080\nARG BUILD_ENV\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "VITE_API_URL=https://example.com\nSERVICE_TOKEN=demo\nSERVICE_PORT=8080\nBUILD_ENV=prod\n",
        encoding="utf-8",
    )
    rep = scan_repository(tmp_path)
    assert rep.error_count == 0
    assert {"VITE_API_URL", "SERVICE_TOKEN"}.issubset(set(rep.code_vars))
    assert "SERVICE_PORT" in rep.dockerfile_vars

    emitted = tmp_path / "out.env"
    assert main(["scan", str(tmp_path), "--strict", "--emit-env-example", str(emitted)]) == 0
    assert emitted.exists()
    assert main(["scan", str(tmp_path / "missing_dir")]) == 1
