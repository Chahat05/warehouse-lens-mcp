"""Database backends. Each opens its engine in the strictest read-only mode it has.

* DuckDB file  -> ``read_only=True``, external access off, configuration locked.
* DuckDB lake  -> Parquet/CSV/JSON files in one folder exposed as views on an in-memory
                  database; file access limited to that folder, configuration locked.
* PostgreSQL   -> ``default_transaction_read_only=on``, every query in a READ ONLY
                  transaction with ``statement_timeout``, always rolled back.
"""

from __future__ import annotations

import json
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

LAKE_SUFFIXES = {
    ".parquet": "read_parquet",
    ".csv": "read_csv_auto",
    ".tsv": "read_csv_auto",
    ".json": "read_json_auto",
    ".jsonl": "read_json_auto",
    ".ndjson": "read_json_auto",
}


@dataclass
class TableInfo:
    schema: str
    name: str
    kind: str  # "table" | "view"
    estimated_rows: int | None = None
    source: str | None = None  # file path for lake views

    @property
    def qualified(self) -> str:
        return f"{self.schema}.{self.name}"


@dataclass
class ColumnInfo:
    name: str
    type: str
    nullable: bool | None = None


@dataclass
class CostEstimate:
    estimated_rows_scanned: int | None = None
    estimated_result_rows: int | None = None
    estimated_cost: float | None = None  # planner cost units (PostgreSQL only)
    plan_summary: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class ExecResult:
    columns: list[str]
    rows: list[list[Any]]
    truncated: bool
    elapsed_ms: int


class QueryTimeout(Exception):
    pass


class Backend(Protocol):
    kind: str
    dialect: str

    def tables(self) -> list[TableInfo]: ...
    def columns(self, table: TableInfo) -> list[ColumnInfo]: ...
    def explain(self, sql: str) -> CostEstimate: ...
    def execute(self, sql: str, max_rows: int, timeout_s: float) -> ExecResult: ...
    def close(self) -> None: ...


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _wrap_limit(sql: str, n: int) -> str:
    body = sql.strip().rstrip(";")
    return f"SELECT * FROM (\n{body}\n) AS _wl_q LIMIT {int(n)}"


def _jsonable(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return f"<{len(bytes(v))} bytes>"
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    return str(v)  # Decimal, date, datetime, UUID, ...


_SAFE_CONFIG = {
    "enable_external_access": False,
    "autoinstall_known_extensions": False,
    "autoload_known_extensions": False,
}

_DIR_SUFFIX = {"read_parquet": ".parquet", "read_csv_auto": ".csv", "read_json_auto": ".json"}


def _view_name(stem: str, used: set[str]) -> str:
    base = re.sub(r"[^a-z0-9_]+", "_", stem.lower()).strip("_") or "t"
    if base[0].isdigit():
        base = "t_" + base
    name, i = base, 2
    while name in used:
        name, i = f"{base}_{i}", i + 1
    used.add(name)
    return name


def _discover_lake(root: Path) -> tuple[list[tuple[Path, str]], list[tuple[Path, str]]]:
    """Top-level files become one view each; a sub-folder of same-type files (for example
    a hive-partitioned Parquet dataset) becomes one view over all of them."""
    files: list[tuple[Path, str]] = []
    dirs: list[tuple[Path, str]] = []
    for entry in sorted(root.iterdir()):
        if entry.name.startswith("."):
            continue
        if entry.is_file():
            reader = LAKE_SUFFIXES.get(entry.suffix.lower())
            if reader:
                files.append((entry, reader))
        elif entry.is_dir():
            for reader, suffix in _DIR_SUFFIX.items():
                if any(entry.rglob(f"*{suffix}")):
                    dirs.append((entry, reader))
                    break
    return files, dirs


# --------------------------------------------------------------------------- DuckDB


class DuckDBBackend:
    dialect = "duckdb"

    def __init__(self, path: str | None = None, data_dir: str | None = None):
        import duckdb

        self._lock = threading.Lock()
        self._sources: dict[str, str] = {}
        if path and data_dir:
            raise ValueError("Use either a DuckDB file or a data directory, not both.")
        if path:
            p = Path(path).expanduser().resolve()
            if not p.exists():
                raise FileNotFoundError(f"DuckDB file not found: {p}")
            self.kind = "duckdb"
            self.con = duckdb.connect(str(p), read_only=True, config=dict(_SAFE_CONFIG))
        elif data_dir:
            d = Path(data_dir).expanduser().resolve()
            if not d.is_dir():
                raise NotADirectoryError(f"Data directory not found: {d}")
            self.kind = "duckdb-lake"
            # Build the view catalog in a throwaway file, then reopen it read-only, so the
            # engine itself refuses CREATE/INSERT even if the SQL guard were bypassed.
            self._tmpdir = tempfile.TemporaryDirectory(prefix="warehouse-lens-")
            cat_path = Path(self._tmpdir.name) / "lake_catalog.duckdb"
            build = duckdb.connect(str(cat_path))
            files, dirs = _discover_lake(d)
            used: set[str] = set()
            for target, reader, is_dir in [(f, r, False) for f, r in files] + [(x, r, True) for x, r in dirs]:
                name = _view_name(target.stem if not is_dir else target.name, used)
                if is_dir:
                    pattern = str(target / "**" / f"*{_DIR_SUFFIX[reader]}").replace("'", "''")
                    src = f"{reader}('{pattern}', hive_partitioning = true)"
                else:
                    src = f"{reader}('{str(target).replace(chr(39), chr(39) * 2)}')"
                build.execute(f"CREATE VIEW {_quote_ident(name)} AS SELECT * FROM {src}")
                self._sources[name] = str(target.relative_to(d)) + ("/" if is_dir else "")
            build.close()
            self.con = duckdb.connect(str(cat_path), read_only=True)
            # Reads are limited to exactly the discovered files (and partitioned folders).
            if files:
                lits = ", ".join("'" + str(f).replace("'", "''") + "'" for f, _ in files)
                self.con.execute(f"SET allowed_paths = [{lits}]")
            if dirs:
                lits = ", ".join("'" + str(x).replace("'", "''") + "'" for x, _ in dirs)
                self.con.execute(f"SET allowed_directories = [{lits}]")
            self.con.execute("SET enable_external_access = false")
        else:
            raise ValueError("DuckDBBackend needs a file path or a data directory.")
        for stmt in (
            "SET autoinstall_known_extensions = false",
            "SET autoload_known_extensions = false",
            "SET lock_configuration = true",
        ):
            try:
                self.con.execute(stmt)
            except duckdb.InvalidInputException as e:
                # Another connection in this process already locked the same database
                # instance, which means it is already secured the same way.
                if "locked" not in str(e):
                    raise

    def tables(self) -> list[TableInfo]:
        with self._lock:
            rows = self.con.execute(
                """
                SELECT t.table_schema, t.table_name, t.table_type, d.estimated_size
                FROM information_schema.tables t
                LEFT JOIN duckdb_tables() d
                  ON d.database_name = t.table_catalog AND d.schema_name = t.table_schema
                 AND d.table_name = t.table_name
                WHERE t.table_catalog NOT IN ('system', 'temp')
                  AND t.table_schema NOT IN ('information_schema', 'pg_catalog')
                ORDER BY 1, 2
                """
            ).fetchall()
        out = []
        for schema, name, ttype, est in rows:
            kind = "view" if "VIEW" in (ttype or "").upper() else "table"
            out.append(TableInfo(schema, name, kind, int(est) if est is not None else None, self._sources.get(name)))
        return out

    def columns(self, table: TableInfo) -> list[ColumnInfo]:
        with self._lock:
            rows = self.con.execute(
                """
                SELECT column_name, data_type, is_nullable FROM information_schema.columns
                WHERE table_schema = ? AND table_name = ? ORDER BY ordinal_position
                """,
                [table.schema, table.name],
            ).fetchall()
        return [ColumnInfo(n, t, (nl or "").upper() == "YES") for n, t, nl in rows]

    def explain(self, sql: str) -> CostEstimate:
        with self._lock:
            rows = self.con.execute("EXPLAIN (FORMAT JSON) " + sql.strip().rstrip(";")).fetchall()
        raw = rows[0][1] if rows and len(rows[0]) > 1 else "[]"
        plan = json.loads(raw)
        est = CostEstimate(notes=["DuckDB estimates come from the optimizer's cardinality estimates."])
        scanned = 0
        saw_scan = False
        root_card: int | None = None

        def card(node: dict) -> int | None:
            v = (node.get("extra_info") or {}).get("Estimated Cardinality")
            try:
                return int(str(v).replace("~", "").strip()) if v is not None else None
            except ValueError:
                return None

        def walk(node: dict, depth: int) -> None:
            nonlocal scanned, saw_scan
            name = str(node.get("name", "?")).strip()
            c = card(node)
            if "SCAN" in name.upper() and c is not None:
                scanned += c
                saw_scan = True
            if len(est.plan_summary) < 25:
                est.plan_summary.append(f"{'  ' * depth}{name}" + (f" (~{c} rows)" if c is not None else ""))
            for ch in node.get("children", []) or []:
                walk(ch, depth + 1)

        nodes = plan if isinstance(plan, list) else [plan]
        for n in nodes:
            if root_card is None:
                root_card = card(n)
            walk(n, 0)
        est.estimated_rows_scanned = scanned if saw_scan else None
        est.estimated_result_rows = root_card
        return est

    def execute(self, sql: str, max_rows: int, timeout_s: float) -> ExecResult:
        wrapped = _wrap_limit(sql, max_rows + 1)
        timed_out = threading.Event()

        def _interrupt() -> None:
            timed_out.set()
            self.con.interrupt()

        with self._lock:
            timer = threading.Timer(timeout_s, _interrupt)
            t0 = time.monotonic()
            timer.start()
            try:
                cur = self.con.execute(wrapped)
                cols = [d[0] for d in cur.description]
                data = cur.fetchmany(max_rows + 1)
            except Exception as e:
                if timed_out.is_set():
                    raise QueryTimeout(f"Query exceeded {timeout_s:g}s and was cancelled.") from e
                raise
            finally:
                timer.cancel()
        elapsed = int((time.monotonic() - t0) * 1000)
        truncated = len(data) > max_rows
        rows = [[_jsonable(v) for v in r] for r in data[:max_rows]]
        return ExecResult(cols, rows, truncated, elapsed)

    def close(self) -> None:
        self.con.close()
        tmp = getattr(self, "_tmpdir", None)
        if tmp is not None:
            tmp.cleanup()


# ------------------------------------------------------------------------ PostgreSQL


class PostgresBackend:
    kind = "postgres"
    dialect = "postgres"

    def __init__(self, dsn: str, schemas: list[str] | None = None, timeout_s: float = 30):
        import psycopg

        self._lock = threading.Lock()
        self.conn = psycopg.connect(
            dsn,
            autocommit=False,
            options=f"-c default_transaction_read_only=on -c statement_timeout={int(timeout_s * 1000)}",
            application_name="warehouse-lens-mcp",
        )
        self.conn.read_only = True
        self.schemas = schemas

    def _run(self, sql: str, params: Any = None, timeout_s: float | None = None, fetch: int | None = None):
        with self._lock:
            try:
                with self.conn.cursor() as cur:
                    if timeout_s is not None:
                        cur.execute(f"SET LOCAL statement_timeout = {int(timeout_s * 1000)}")
                    cur.execute(sql, params)
                    cols = [d.name for d in cur.description] if cur.description else []
                    data = cur.fetchmany(fetch) if fetch is not None else cur.fetchall()
                    return cols, data
            finally:
                self.conn.rollback()  # never commit anything

    def tables(self) -> list[TableInfo]:
        q = """
            SELECT t.table_schema, t.table_name, t.table_type, c.reltuples::bigint
            FROM information_schema.tables t
            LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = t.table_schema
            LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name
            WHERE t.table_schema NOT IN ('pg_catalog', 'information_schema')
              AND t.table_schema NOT LIKE 'pg_toast%%' AND t.table_schema NOT LIKE 'pg_temp%%'
        """
        params: list[Any] = []
        if self.schemas:
            q += " AND t.table_schema = ANY(%s)"
            params.append(self.schemas)
        q += " ORDER BY 1, 2"
        _, rows = self._run(q, params)
        out = []
        for schema, name, ttype, est in rows:
            kind = "view" if "VIEW" in (ttype or "").upper() else "table"
            out.append(TableInfo(schema, name, kind, int(est) if est is not None and est >= 0 else None))
        return out

    def columns(self, table: TableInfo) -> list[ColumnInfo]:
        _, rows = self._run(
            """SELECT column_name, data_type, is_nullable FROM information_schema.columns
               WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position""",
            [table.schema, table.name],
        )
        return [ColumnInfo(n, t, (nl or "").upper() == "YES") for n, t, nl in rows]

    def explain(self, sql: str) -> CostEstimate:
        _, rows = self._run("EXPLAIN (FORMAT JSON) " + sql.strip().rstrip(";"), timeout_s=10)
        doc = rows[0][0]
        if isinstance(doc, str):
            doc = json.loads(doc)
        plan = doc[0]["Plan"]
        est = CostEstimate(
            estimated_cost=float(plan.get("Total Cost", 0.0)),
            estimated_result_rows=int(plan.get("Plan Rows", 0)),
            notes=["PostgreSQL planner estimates; refresh with ANALYZE if they look stale."],
        )
        rels: dict[str, int] = {}
        scanned = 0

        def walk(node: dict, depth: int) -> None:
            nonlocal scanned
            nt = node.get("Node Type", "?")
            rel = node.get("Relation Name")
            if "Scan" in nt:
                scanned += int(node.get("Plan Rows", 0))
                if rel:
                    rels[f"{node.get('Schema', '')}.{rel}"] = 1
            if len(est.plan_summary) < 25:
                est.plan_summary.append(
                    f"{'  ' * depth}{nt}" + (f" on {rel}" if rel else "")
                    + f" (cost {node.get('Total Cost')}, ~{node.get('Plan Rows')} rows)"
                )
            for ch in node.get("Plans", []) or []:
                walk(ch, depth + 1)

        walk(plan, 0)
        est.estimated_rows_scanned = scanned
        return est

    def execute(self, sql: str, max_rows: int, timeout_s: float) -> ExecResult:
        import psycopg

        t0 = time.monotonic()
        try:
            cols, data = self._run(_wrap_limit(sql, max_rows + 1), timeout_s=timeout_s, fetch=max_rows + 1)
        except psycopg.errors.QueryCanceled as e:
            raise QueryTimeout(f"Query exceeded {timeout_s:g}s and was cancelled.") from e
        elapsed = int((time.monotonic() - t0) * 1000)
        truncated = len(data) > max_rows
        return ExecResult(cols, [[_jsonable(v) for v in r] for r in data[:max_rows]], truncated, elapsed)

    def close(self) -> None:
        self.conn.close()
