# audit-trail-ledger

[English](README.md) · [Українська](README.uk.md)

[![CI](https://github.com/txltedxgod/audit-trail-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/txltedxgod/audit-trail-ledger/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-3DA639.svg)

In-memory hash-chained audit ledger with an RFC 6962 domain-separated Merkle tree (`0x00` / `0x01`), inclusion proofs, and integrity verification over **FastAPI**.

## Highlights

- **Focused Python codebase** — structured around `.ruff_cache/ (0.17.5, CACHEDIR.TAG)`.
- **Automated verification** — includes local checks and GitHub Actions CI.
- **HTTP API** — exposes `7` documented route(s) including `GET /health`.

---

## Architecture

```mermaid
flowchart LR
    CLI[Client / HTTP] --> API[FastAPI / App Entrypoint]
    API --> SVC[Core Logic & Storage]
```

## Project layout

```text
.ruff_cache/ (0.17.5, CACHEDIR.TAG)
Dockerfile
assets/ (demo.gif, demo.mp4)
docker-compose.yml
ledger/ (__init__.py, api.py, merkle.py)
pyproject.toml
requirements.txt
tests/ (test_ledger.py)
```

## Quick start

```bash
pip install -r requirements.txt
uvicorn ledger.api:app --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## API endpoints

- `GET /health`
- `POST /api/v1/events`
- `GET /api/v1/events`
- `GET /api/v1/merkle/root`
- `GET /api/v1/merkle/proof/{index}`
- `POST /api/v1/merkle/verify`
- `GET /api/v1/integrity`

## Testing

```bash
ruff check .
pytest -v tests/
```

## License

[MIT](LICENSE)
