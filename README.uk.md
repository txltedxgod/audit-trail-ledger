# audit-trail-ledger

[English](README.md) · [Українська](README.uk.md)

[![CI](https://github.com/txltedxgod/audit-trail-ledger/actions/workflows/ci.yml/badge.svg)](https://github.com/txltedxgod/audit-trail-ledger/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-3DA639.svg)

Журнал аудиту в пам’яті з геш-ланцюжком, деревом Меркла за RFC 6962 (`0x00` / `0x01`), доказами включення та перевіркою цілісності на **FastAPI**.

## Ключові особливості

- **Чітка структура на Python** — основні компоненти зосереджені в `.ruff_cache/ (0.17.5, CACHEDIR.TAG)`.
- **Автоматична перевірка** — локальні тести та GitHub Actions CI.
- **HTTP API** — надає `7` маршрутів, зокрема `GET /health`.

---

## Архітектура

```mermaid
flowchart LR
    CLI[Клієнт / HTTP] --> API[FastAPI / Точка входу]
    API --> SVC[Основна логіка та сховище]
```

## Структура проєкту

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

## Швидкий старт

```bash
pip install -r requirements.txt
uvicorn ledger.api:app --host 0.0.0.0 --port 8000
```

### Docker Compose

```bash
docker compose up --build
```

## Ендпоїнти API

- `GET /health`
- `POST /api/v1/events`
- `GET /api/v1/events`
- `GET /api/v1/merkle/root`
- `GET /api/v1/merkle/proof/{index}`
- `POST /api/v1/merkle/verify`
- `GET /api/v1/integrity`

## Тестування

```bash
ruff check .
pytest -v tests/
```

## Ліцензія

[MIT](LICENSE)
