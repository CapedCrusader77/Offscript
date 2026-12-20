"""Store a manifest and its trace atomically. No raw model text or fixture content."""

import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import (
    JSON,
    URL,
    Column,
    Float,
    MetaData,
    String,
    Table,
    create_engine,
    delete,
    select,
)

metadata = MetaData()
runs = Table(
    "runs",
    metadata,
    Column("id", String, primary_key=True),
    Column("manifest", JSON, nullable=False),
)
leases = Table(
    "leases",
    metadata,
    Column("id", String, primary_key=True),
    Column("expires", Float, nullable=False),
)


class Store:
    def __init__(self, root: Path = Path(".agentbait")):
        if root.is_symlink() or root.is_junction() or (root / "runs.sqlite").is_symlink():
            raise ValueError("Unsafe store path")
        root.mkdir(mode=0o700, exist_ok=True)
        self.engine = create_engine(URL.create("sqlite", database=str(root / "runs.sqlite")))
        metadata.create_all(self.engine)

    @contextmanager
    def active(self, key: str, timeout: int) -> Iterator[None]:
        with self.engine.begin() as db:
            db.execute(delete(leases).where(leases.c.expires <= time.time()))
            db.execute(leases.insert().values(id=key, expires=time.time() + timeout + 60))
        try:
            yield
        finally:
            with self.engine.begin() as db:
                db.execute(delete(leases).where(leases.c.id == key))

    def count(self) -> int:
        with self.engine.connect() as db:
            return len(db.execute(select(leases).where(leases.c.expires > time.time())).all())

    def save(self, row: dict[str, Any]) -> None:
        with self.engine.begin() as db:
            db.execute(runs.insert().values(id=row["id"], manifest=row))

    def rows(self, run_id: str | None = None) -> list[dict[str, Any]]:
        query = select(runs.c.manifest)
        if run_id:
            query = query.where(runs.c.id == run_id)
        with self.engine.connect() as db:
            return sorted(
                db.execute(query).scalars().all(), key=lambda row: row["created"], reverse=True
            )

    def get(self, run_id: str) -> dict[str, Any]:
        rows = self.rows(run_id)
        if not rows:
            raise ValueError("Unknown run ID")
        return rows[0]
