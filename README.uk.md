# audit-trail-ledger

[English](README.md) · [Українська](README.uk.md)

Журнал аудиту в пам’яті з геш-ланцюжком, деревом Меркла за RFC 6962 (`0x00` / `0x01`), доказами включення та перевіркою цілісності на **FastAPI**.

---

## Ендпоїнти

- `GET /health` — Перевірка стану сервісу
- `POST /api/v1/events` — Додати подію аудиту
- `GET /api/v1/merkle/root` — Поточний корінь дерева Меркла
- `GET /api/v1/merkle/proof/{index}` — Доказ включення для індексу події
- `POST /api/v1/merkle/verify` — Перевірити доказ включення
- `GET /api/v1/integrity` — Перевірити цілісність геш-ланцюжка та дерева

> **Примітка**: Стан журналу зберігається в пам’яті (`MerkleAuditLedger`).

## Швидкий старт

```bash
pip install -r requirements.txt
uvicorn ledger.api:app --host 0.0.0.0 --port 8000
```

## Тестування та лінтинг

```bash
pip install -r requirements.txt pytest ruff httpx
ruff check .
pytest -v tests/
```

## Ліцензія

[MIT](LICENSE)
