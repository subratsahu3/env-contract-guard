# Env Contract Guard

**Live Interactive Website (24/7):** [https://subratsahu3.github.io/env-contract-guard/](https://subratsahu3.github.io/env-contract-guard/)

AST-driven environment variable contract extractor and `.env` / `Dockerfile` drift verifier.

## Features
- **Python AST & JS/TS Extraction:** Discovers `os.environ[...]`, `os.getenv(...)`, `os.environ.get(...)`, `process.env.*`, and `import.meta.env.*` directly from source code.
- **Silent Trap Detection:** Catches trailing whitespace (`"3000 "`), non-numeric integer ports, invalid URL schemes, and Python `bool(os.getenv(...))` truthiness traps when `.env` contains `false`.
- **Zero-Secret Leakage:** Never prints secret values in CLI or JSON outputs.
- **Auto-Generate `.env.example`:** Emits a typed, documented `.env.example` contract directly from AST references.

## Quick Start

```bash
pip install -e .
env-contract-guard scan . --strict --emit-env-example .env.example.generated
```

## Run Tests

```bash
python -m pytest -v
```

## Author
Subrat Sahu ([@subratsahu3](https://github.com/subratsahu3)) — `subratsahu195@gmail.com`
