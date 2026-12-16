# audit-trail-ledger

[English](README.md) · [Українська](README.uk.md)

In-memory hash-chained audit ledger with an RFC 6962 domain-separated Merkle tree (`0x00` / `0x01`), inclusion proofs, and integrity verification over **FastAPI**.

---

## Endpoints

- `GET /health` — Service health check
- `POST /api/v1/events` — Append a new audit event
- `GET /api/v1/merkle/root` — Current Merkle tree root hash
- `GET /api/v1/merkle/proof/{index}` — Inclusion proof for event index
- `POST /api/v1/merkle/verify` — Verify an inclusion proof against a root
- `GET /api/v1/integrity` — Verify hash chain and Merkle consistency

> **Note**: Ledger state is stored in memory (`MerkleAuditLedger`).

## Quick Start

```bash
pip install -r requirements.txt
uvicorn ledger.api:app --host 0.0.0.0 --port 8000
```

## Testing & Linting

```bash
pip install -r requirements.txt pytest ruff httpx
ruff check .
pytest -v tests/
```

## License

[MIT](LICENSE)
