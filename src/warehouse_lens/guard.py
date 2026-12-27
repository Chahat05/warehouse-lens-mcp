"""SQL guard: the parse-level layer of warehouse-lens' read-only defense.

A query is allowed only when ALL of these hold:

1. It parses, and it is exactly one statement.
2. Its root is a SELECT or a set operation (UNION / INTERSECT / EXCEPT), optionally with CTEs.
3. No node anywhere in the tree is a write, DDL, session, transaction or file operation
   (INSERT, UPDATE, DELETE, MERGE, CREATE, DROP, ALTER, COPY, SET, PRAGMA, ATTACH,
   SELECT ... INTO, SELECT ... FOR UPDATE, ...).
4. It calls no function on the deny list (file readers such as ``read_csv``,
   ``pg_read_file``, ``dblink``, sleep/lock functions, sequence mutators, ...).
5. Every table it reads is a real table or view from the catalog the server exposes
   (CTE names excepted). This blocks ``FROM '/etc/passwd'``, table functions and
   system catalogs in one rule.

This layer is backed by engine-level read-only modes (see ``backends.py``); neither
is meant to be the only line of defense.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

# Node types that must never appear anywhere in an allowed query.
_FORBIDDEN_NODE_NAMES = [
    "Insert", "Update", "Delete", "Merge", "Create", "Drop", "Alter", "TruncateTable",
    "Command", "Copy", "Set", "Pragma", "Attach", "Detach", "Transaction", "Commit",
    "Rollback", "Grant", "Revoke", "Into", "Use", "LoadData", "Lock", "Install", "Kill",
    "Analyze", "Refresh", "Cache", "Uncache", "Comment", "Export", "Describe", "Show",
    "Summarize",
]
FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = tuple(
    getattr(exp, n) for n in _FORBIDDEN_NODE_NAMES if hasattr(exp, n)
)

ALLOWED_ROOTS: tuple[type[exp.Expression], ...] = (exp.Select, exp.SetOperation)

# Functions that touch the filesystem, the network, other databases, session state,
# or that can be used to stall or lock the server. Matched case-insensitively.
DENIED_FUNCTIONS: frozenset[str] = frozenset(
    {
        # DuckDB file / remote readers and introspection of files
        "read_csv", "read_csv_auto", "read_parquet", "parquet_scan", "read_json",
        "read_json_auto", "read_json_objects", "read_ndjson", "read_ndjson_auto",
        "read_ndjson_objects", "read_text", "read_blob", "read_xlsx", "glob",
        "sniff_csv", "parquet_metadata", "parquet_schema", "parquet_file_metadata",
        "parquet_kv_metadata", "iceberg_scan", "iceberg_metadata", "delta_scan",
        "sqlite_scan", "sqlite_attach", "postgres_scan", "postgres_query",
        "postgres_execute", "mysql_scan", "mysql_query", "query", "query_table",
        "getenv", "load_extension", "duckdb_secrets", "which_secret",
        # PostgreSQL server-side file, network and admin functions
        "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file",
        "pg_ls_logdir", "pg_ls_waldir", "pg_ls_tmpdir", "lo_import", "lo_export",
        "lo_get", "lo_put", "dblink", "dblink_exec", "dblink_connect", "dblink_send_query",
        "pg_sleep", "pg_sleep_for", "pg_sleep_until", "pg_terminate_backend",
        "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile", "set_config",
        "pg_advisory_lock", "pg_advisory_xact_lock", "pg_try_advisory_lock",
        "nextval", "setval", "currval", "lastval", "pg_notify", "txid_current",
        "pg_switch_wal", "pg_create_restore_point",
        # Snowflake-style
        "system$wait", "system$cancel_all_queries",
    }
)


@dataclass
class GuardResult:
    allowed: bool
    reason: str | None = None
    statement_type: str | None = None
    tables: list[str] = field(default_factory=list)
    referenced_columns: list[str] = field(default_factory=list)
    tree: exp.Expression | None = None


def _func_name(node: exp.Func) -> str:
    if isinstance(node, exp.Anonymous):
        return str(node.name).lower()
    try:
        return node.sql_name().lower()
    except Exception:  # pragma: no cover - defensive
        return type(node).__name__.lower()


def _table_key(t: exp.Table) -> str:
    parts = [p for p in (t.catalog, t.db, t.name) if p]
    return ".".join(parts).lower()


def check_sql(sql: str, catalog_tables: set[str], dialect: str = "duckdb") -> GuardResult:
    """Decide whether ``sql`` may run.

    ``catalog_tables`` holds lowercase names the server exposes, both bare (``orders``)
    and schema-qualified (``main.orders``).
    """
    if not sql or not sql.strip():
        return GuardResult(False, "Empty query.")
    try:
        statements = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    except ParseError as e:
        return GuardResult(False, f"Could not parse SQL ({dialect}): {str(e).splitlines()[0]}")
    except Exception as e:  # sqlglot can raise TokenError etc.
        return GuardResult(False, f"Could not parse SQL ({dialect}): {e}")

    if len(statements) != 1:
        return GuardResult(False, f"Exactly one statement is allowed; got {len(statements)}.")
    tree = statements[0]
    stype = type(tree).__name__.upper()

    if not isinstance(tree, ALLOWED_ROOTS):
        return GuardResult(False, f"Only SELECT queries are allowed; got {stype}.", stype)

    for node in tree.walk():
        if isinstance(node, FORBIDDEN_NODES):
            kind = type(node).__name__.upper()
            label = {"INTO": "SELECT ... INTO", "LOCK": "SELECT ... FOR UPDATE/SHARE"}.get(kind, kind)
            return GuardResult(False, f"{label} is not allowed in a read-only session.", stype)
        if isinstance(node, exp.Func):
            name = _func_name(node)
            if name in DENIED_FUNCTIONS:
                return GuardResult(False, f"Function {name}() is blocked (file, network, session or lock access).", stype)

    cte_names = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}
    tables: list[str] = []
    for t in tree.find_all(exp.Table):
        if not isinstance(t.this, exp.Identifier):
            return GuardResult(
                False,
                "Only catalog tables and views may be queried (no table functions or file paths).",
                stype,
            )
        key = _table_key(t)
        if not t.db and key in cte_names:
            continue
        if key not in catalog_tables:
            return GuardResult(
                False,
                f"Unknown or non-exposed table '{key}'. Use list_tables to see what is available.",
                stype,
            )
        if key not in tables:
            tables.append(key)

    cols = sorted({c.name.lower() for c in tree.find_all(exp.Column) if c.name})
    return GuardResult(True, None, stype, tables, cols, tree)


def output_lineage(tree: exp.Expression) -> dict[str, set[str]]:
    """For a SELECT, map each named output column to the source column names it reads.

    Stars are skipped (the caller resolves them by output column name). Set operations
    use the left-most SELECT. CTE bodies are folded in: if an output reads a CTE column
    that itself reads ``email``, ``email`` is included. Best-effort; used only to widen
    masking, never to narrow it.
    """
    # Source columns referenced anywhere inside each CTE, keyed by CTE output name.
    cte_cols: dict[str, set[str]] = {}
    for cte in tree.find_all(exp.CTE):
        body = cte.this
        while isinstance(body, exp.SetOperation):
            body = body.left
        if isinstance(body, exp.Select):
            for e in body.expressions:
                if not isinstance(e, exp.Star):
                    cte_cols.setdefault(e.alias_or_name.lower(), set()).update(
                        c.name.lower() for c in e.find_all(exp.Column) if c.name
                    )

    node = tree
    while isinstance(node, exp.SetOperation):
        node = node.left
    if not isinstance(node, exp.Select):
        return {}
    out: dict[str, set[str]] = {}
    for e in node.expressions:
        if isinstance(e, exp.Star) or (isinstance(e, exp.Column) and isinstance(e.this, exp.Star)):
            continue
        srcs = {c.name.lower() for c in e.find_all(exp.Column) if c.name}
        for s in list(srcs):
            srcs |= cte_cols.get(s, set())
        out[e.alias_or_name.lower()] = srcs
    return out
