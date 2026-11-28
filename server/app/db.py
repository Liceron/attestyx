"""Postgres connection pool and schema setup."""

from __future__ import annotations

import os
from pathlib import Path

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

_pool: ConnectionPool | None = None


def dsn() -> str:
    if url := os.environ.get("ATTESTYX_DATABASE_URL"):
        return url
    password = os.environ["POSTGRES_PASSWORD"]
    host = os.environ.get("ATTESTYX_DB_HOST", "127.0.0.1")
    port = os.environ.get("ATTESTYX_DB_PORT", "55432")
    return f"postgresql://attestyx:{password}@{host}:{port}/attestyx"


def pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(dsn(), min_size=1, max_size=10, kwargs={"row_factory": dict_row}, open=True)
    return _pool


def init_schema() -> None:
    sql = (Path(__file__).parent / "schema.sql").read_text()
    with pool().connection() as conn:
        conn.execute(sql)


def close() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None
