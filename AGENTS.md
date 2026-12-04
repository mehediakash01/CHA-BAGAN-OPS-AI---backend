# Project Rules: Incident Commander Backend

## Stack
- Python 3.13, FastAPI, SQLAlchemy (SQLite for local dev, Postgres-ready), Pydantic, Pytest.

## Critical Architecture Rules (Scored by Judges)
1. Hexagonal Architecture: Files inside `domain/` MUST ONLY use Python standard library modules (`math`, `dataclasses`, `datetime`, `typing`, `json`). NEVER import `fastapi`, `sqlalchemy`, `sqlite3`, `pydantic`, or `httpx` inside `domain/`.
2. Data Source: Load fixtures from `fixtures/corrected/` for Part II scenarios (A–H).
3. Timestamps: Convert all fixture timestamps to UTC on storage.
4. Append-Only Audit: `history_events` must never be updated or deleted—only inserted.
5. Config-Driven Math: Never hardcode `99.9%` objective or exclusion rules as unchangeable constants; pass them in as parameters/config.