"""warehouse-lens MCP server: read-only, guard-railed SQL exploration over stdio."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__
from .backends import Backend, DuckDBBackend, PostgresBackend
from .core import Blocked, Lens, Policy

INSTRUCTIONS = """\
warehouse-lens gives read-only access to one analytical database.
Suggested flow: list_tables -> describe_table (columns, types, PII flags, a masked sample)
-> estimate_query for anything that may scan a lot -> run_query.
Rules the server enforces: one SELECT per call (CTEs and UNION are fine), only tables from
list_tables, no writes/DDL/SET/COPY/ATTACH/file readers, a row cap, a time limit, a scan
budget, and PII masking on results. A refusal explains why; rewrite the query rather than
retrying it unchanged. Prefer aggregates over pulling raw rows.
"""

_RO = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)


def build_server(lens: Lens) -> MCPServer:
    mcp = MCPServer(
        name="warehouse-lens",
        title="Warehouse Lens (read-only SQL)",
        instructions=INSTRUCTIONS,
        version=__version__,
    )

    def _call(fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except Blocked as e:
            raise ToolError(f"Blocked by warehouse-lens: {e}") from e

    @mcp.tool(annotations=_RO)
    def list_tables() -> dict[str, Any]:
        """List every table and view this server exposes, with kind, estimated row count,
        column count and which columns look like PII (those are masked in results).
        Start here before writing SQL."""
        return {"backend": lens.backend.kind, "dialect": lens.backend.dialect, "tables": _call(lens.list_tables)}

    @mcp.tool(annotations=_RO)
    def describe_table(
        table: Annotated[str, Field(description="Table or view name from list_tables, e.g. 'orders' or 'sales.orders'.")],
        sample_rows: Annotated[int, Field(ge=0, le=20, description="How many masked sample rows to include.")] = 3,
    ) -> dict[str, Any]:
        """Columns (name, type, nullable, PII category) of one table or view, plus a few
        sample rows with PII masked. Use before querying an unfamiliar table."""
        return _call(lens.describe_table, table, sample_rows)

    @mcp.tool(annotations=_RO)
    def preview_table(
        table: Annotated[str, Field(description="Table or view name from list_tables.")],
        limit: Annotated[int, Field(ge=1, le=200, description="Rows to return.")] = 10,
    ) -> dict[str, Any]:
        """First rows of a table or view (PII masked). Cheaper than writing SELECT *."""
        return _call(lens.preview_table, table, limit)

    @mcp.tool(annotations=_RO)
    def estimate_query(
        sql: Annotated[str, Field(description="One SELECT statement in the database's dialect.")],
    ) -> dict[str, Any]:
        """Check a query without running it: whether the guardrails allow it, which tables it
        reads, and the planner's estimate of rows scanned / result rows / cost, compared with
        the server's scan budget. Use for joins or scans over large tables."""
        return _call(lens.estimate_query, sql)

    @mcp.tool(annotations=_RO)
    def run_query(
        sql: Annotated[str, Field(description="One SELECT statement (CTEs, joins, UNION allowed) in the database's dialect.")],
        limit: Annotated[int | None, Field(ge=1, description="Max rows to return; capped by the server's max_rows.")] = None,
    ) -> dict[str, Any]:
        """Run one read-only SELECT and return columns and rows. The server refuses writes,
        DDL, multiple statements, file/network functions and tables not in list_tables; it
        checks the planner's scan estimate against a budget first, caps rows, enforces a
        time limit and masks PII (by column name and by value). Read `notes` and
        `masked_columns` in the result."""
        return _call(lens.run_query, sql, limit)

    @mcp.tool(annotations=_RO)
    def get_policy() -> dict[str, Any]:
        """The guardrail settings in force: row caps, timeout, scan/cost budget, PII mode."""
        return {"backend": lens.backend.kind, "dialect": lens.backend.dialect, **lens.policy.public()}

    return mcp


def _parser() -> argparse.ArgumentParser:
    env = os.environ.get
    p = argparse.ArgumentParser(
        prog="warehouse-lens-mcp",
        description="Read-only, guard-railed SQL explorer for DuckDB, Parquet/CSV folders and PostgreSQL (MCP, stdio).",
    )
    src = p.add_argument_group("data source (pick one)")
    src.add_argument("--duckdb", default=env("WAREHOUSE_LENS_DUCKDB"), help="Path to a .duckdb file (opened read-only).")
    src.add_argument("--data-dir", default=env("WAREHOUSE_LENS_DATA_DIR"), help="Folder of Parquet/CSV/JSON files; each file becomes a view.")
    src.add_argument("--postgres", default=env("WAREHOUSE_LENS_POSTGRES_DSN"), help="PostgreSQL DSN (prefer the env var WAREHOUSE_LENS_POSTGRES_DSN).")
    src.add_argument("--schemas", default=env("WAREHOUSE_LENS_SCHEMAS"), help="PostgreSQL: comma-separated schemas to expose (default: all non-system).")
    src.add_argument("--demo", action="store_true", help="Start on a built-in synthetic shop database (fake PII) to try it out.")
    g = p.add_argument_group("guardrails")
    g.add_argument("--max-rows", type=int, default=int(env("WAREHOUSE_LENS_MAX_ROWS", 500)))
    g.add_argument("--default-rows", type=int, default=int(env("WAREHOUSE_LENS_DEFAULT_ROWS", 50)))
    g.add_argument("--timeout", type=float, default=float(env("WAREHOUSE_LENS_TIMEOUT", 30)), help="Seconds per query.")
    g.add_argument("--max-scan-rows", type=int, default=int(env("WAREHOUSE_LENS_MAX_SCAN_ROWS", 100_000_000)), help="Refuse queries the planner expects to scan more rows than this (0 = off).")
    g.add_argument("--max-cost", type=float, default=float(env("WAREHOUSE_LENS_MAX_COST", 0)), help="PostgreSQL: refuse queries above this planner cost (0 = off).")
    g.add_argument("--pii-mode", choices=["partial", "hash", "redact", "off"], default=env("WAREHOUSE_LENS_PII_MODE", "partial"))
    g.add_argument("--pii-allow", default=env("WAREHOUSE_LENS_PII_ALLOW", ""), help="Comma-separated column names to leave unmasked.")
    g.add_argument("--no-value-scan", action="store_true", help="Only mask by column name; skip regex scanning of text cells.")
    g.add_argument("--audit-log", default=env("WAREHOUSE_LENS_AUDIT_LOG"), help="Append a JSONL audit record per query (SQL and decision, never row data).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def make_lens(args: argparse.Namespace) -> Lens:
    chosen = [x for x in (args.duckdb, args.data_dir, args.postgres) if x] + (["demo"] if args.demo else [])
    if len(chosen) != 1:
        raise SystemExit("warehouse-lens-mcp: choose exactly one of --duckdb, --data-dir, --postgres or --demo.")
    backend: Backend
    if args.demo:
        from .demo import build_demo_db

        backend = DuckDBBackend(path=str(build_demo_db()))
    elif args.duckdb:
        backend = DuckDBBackend(path=args.duckdb)
    elif args.data_dir:
        backend = DuckDBBackend(data_dir=args.data_dir)
    else:
        schemas = [s.strip() for s in (args.schemas or "").split(",") if s.strip()] or None
        backend = PostgresBackend(args.postgres, schemas=schemas, timeout_s=args.timeout)
    policy = Policy(
        default_rows=args.default_rows,
        max_rows=args.max_rows,
        timeout_s=args.timeout,
        max_scan_rows=args.max_scan_rows or None,
        max_cost=args.max_cost or None,
        pii_mode=args.pii_mode,
        pii_allow={c.strip().lower() for c in args.pii_allow.split(",") if c.strip()},
        scan_values_for_pii=not args.no_value_scan,
        audit_log=args.audit_log,
    )
    return Lens(backend, policy)


def main(argv: list[str] | None = None) -> None:
    args = _parser().parse_args(argv)
    try:
        lens = make_lens(args)
    except (FileNotFoundError, NotADirectoryError, ValueError) as e:
        print(f"warehouse-lens-mcp: {e}", file=sys.stderr)
        raise SystemExit(2) from e
    build_server(lens).run("stdio")


if __name__ == "__main__":  # pragma: no cover
    main()
