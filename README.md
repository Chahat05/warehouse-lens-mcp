# warehouse-lens-mcp

**Let an AI assistant explore your warehouse without giving it a way to break or leak it.**

`warehouse-lens-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server that gives Claude, Cursor or any MCP client **read-only** SQL access to a DuckDB file, a folder of Parquet/CSV/JSON files, or PostgreSQL. Several guardrails apply at once: writes are refused when the SQL is parsed *and* by the engine itself, every query is checked against a scan budget before it runs, rows and time are capped, and PII is masked in the results.

```bash
uvx warehouse-lens-mcp --demo        # try it on a built-in synthetic shop database
```

> **Not on PyPI yet.** Until the first release, replace `uvx warehouse-lens-mcp` with
> `uvx --from git+https://github.com/Chahat05/warehouse-lens-mcp warehouse-lens-mcp` in every command below.

<!-- demo GIF goes here: docs/demo.gif -->

## Why another database MCP server?

Most database MCP servers trust one switch called "read-only", and that switch tends to leak:

- The original reference Postgres server ran queries in a `READ ONLY` transaction, but a query starting with `COMMIT;` ended that transaction and wrote anyway ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server)).
- DuckDB's own MCP README warns that *"read-only mode alone is not sufficient — it still allows access to the local filesystem, changing DuckDB settings"*. In practice, `SELECT * FROM read_csv('~/.aws/credentials')` works on a "read-only" DuckDB connection.
- Few servers check a query's cost before running it or mask PII, and almost none do both for DuckDB and local files, which matters as soon as you point one at a real `customers` table.

warehouse-lens covers all of these together, for the local-first stack data engineers use every day (DuckDB, Parquet folders, Postgres), with no config file and no accounts.

| Guardrail | How |
|---|---|
| Single SELECT only | Parsed with [sqlglot](https://github.com/tobymao/sqlglot). Exactly one statement; the root must be `SELECT`/`UNION`/`INTERSECT`/`EXCEPT` (CTEs allowed); any write, DDL, `COPY`, `SET`, `PRAGMA`, `ATTACH`, `INSTALL`, `SELECT … INTO` or `FOR UPDATE` anywhere in the tree is refused |
| No file, network or session escape | Deny list of ~70 functions (`read_csv`, `read_parquet`, `glob`, `getenv`, `query`, `pg_read_file`, `dblink`, `pg_sleep`, `set_config`, `nextval`, …). **Only tables and views from the catalog may be referenced**, which rules out `FROM '/etc/passwd'`, table functions and system catalogs |
| Engine-level read-only (still holds if the parser is bypassed) | DuckDB is opened `read_only=True` with `enable_external_access=false`, auto-install of extensions off, and `lock_configuration=true`. Folder mode reads only the files it discovered. Postgres runs with `default_transaction_read_only=on`, every query in a `READ ONLY` transaction that is always rolled back |
| Cost preflight | `EXPLAIN` before every run. A query is refused if the planner expects to scan more than `--max-scan-rows` rows (default 100M) or, on Postgres, if its cost is above `--max-cost` |
| Row, time and size caps | The query is wrapped in an outer `LIMIT` (default 50, max 500), with a timeout per query (DuckDB interrupt / Postgres `statement_timeout`) and a cut-off for long text cells |
| PII masking | By column name (email, phone, SSN, names, DOB, card, address, IP, secrets, …), by lineage (`upper(email) AS contact` is masked too) and by value (emails, SSNs, phones and Luhn-valid card numbers inside free text). Modes: `partial` · `hash` (stable, so joins and group-bys still line up) · `redact` · `off` |
| Audit | Optional JSONL log of every query and decision. It never contains result rows |

## Install

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/) (`brew install uv` or `pip install uv`).

```bash
uvx warehouse-lens-mcp --duckdb /absolute/path/to/warehouse.duckdb
uvx warehouse-lens-mcp --data-dir /absolute/path/to/lake        # Parquet / CSV / JSON files
WAREHOUSE_LENS_POSTGRES_DSN="postgresql://readonly@localhost/app" uvx --with "psycopg[binary]" warehouse-lens-mcp
```

<details><summary><b>Claude Desktop</b> (Settings → Developer → Edit Config)</summary>

```json
{
  "mcpServers": {
    "warehouse-lens": {
      "command": "uvx",
      "args": ["warehouse-lens-mcp", "--duckdb", "/absolute/path/to/warehouse.duckdb"]
    }
  }
}
```

Postgres:

```json
{
  "mcpServers": {
    "warehouse-lens-pg": {
      "command": "uvx",
      "args": ["--with", "psycopg[binary]", "warehouse-lens-mcp", "--schemas", "analytics,public"],
      "env": { "WAREHOUSE_LENS_POSTGRES_DSN": "postgresql://readonly:password@localhost:5432/app" }
    }
  }
}
```
</details>

<details><summary><b>Claude Code</b></summary>

```bash
claude mcp add warehouse-lens -- uvx warehouse-lens-mcp --data-dir "$PWD/data"
claude mcp add warehouse-lens-pg --env WAREHOUSE_LENS_POSTGRES_DSN=postgresql://readonly@localhost/app \
  -- uvx --with "psycopg[binary]" warehouse-lens-mcp
```
</details>

<details><summary><b>Cursor</b> (<code>~/.cursor/mcp.json</code> or <code>.cursor/mcp.json</code>)</summary>

```json
{
  "mcpServers": {
    "warehouse-lens": {
      "command": "uvx",
      "args": ["warehouse-lens-mcp", "--data-dir", "/absolute/path/to/lake", "--pii-mode", "hash"]
    }
  }
}
```
</details>

<details><summary><b>VS Code / other clients</b></summary>

Any client that launches stdio servers works: the command is `uvx`, the args are `["warehouse-lens-mcp", ...flags]`. If you see `spawn uvx ENOENT`, use the full path from `which uvx`.
</details>

## Tools

All tools are annotated `readOnlyHint: true`, `destructiveHint: false`.

| Tool | What it does |
|---|---|
| `list_tables` | Tables and views with kind, estimated rows, column count and PII-flagged columns |
| `describe_table` | Columns (type, nullable, PII category) plus a few masked sample rows |
| `preview_table` | First N rows, masked |
| `estimate_query` | Dry run: guard verdict, tables read, planner estimate of rows scanned, result rows and cost, compared with the budget |
| `run_query` | Runs one guarded SELECT and returns columns, rows, `masked_columns`, `truncated`, `estimate` and `notes` |
| `get_policy` | The guardrail settings in force |

A refused query comes back as a tool error that gives the reason (`Blocked by warehouse-lens: Function read_csv() is blocked …`), so the model can rewrite the query instead of retrying it.

## Example conversation

Real output from `--demo` (synthetic data):

> **You:** Which loyalty tier brings in the most revenue, and who are our biggest returners?
>
> **Claude** calls `list_tables` → `customers` (400 rows; PII: first_name, last_name, email, phone, ssn, date_of_birth), `orders` (4,000), `products` (8), `monthly_revenue` (view).
>
> **Claude** calls `run_query`:
> ```sql
> SELECT c.loyalty_tier, count(DISTINCT c.customer_id) AS customers, round(sum(o.amount), 2) AS revenue,
>        round(100.0 * avg(CASE WHEN o.status = 'returned' THEN 1 ELSE 0 END), 1) AS return_rate_pct
> FROM orders o JOIN customers c USING (customer_id) GROUP BY 1 ORDER BY revenue DESC
> ```
> | loyalty_tier | customers | revenue | return_rate_pct |
> |---|---|---|---|
> | silver | 149 | 177,521.00 | 19.1 |
> | gold | 133 | 167,524.00 | 20.9 |
> | bronze | 118 | 144,138.00 | 21.0 |
>
> **Claude** calls `run_query` (`… first_name, email, sum(amount) AS spend … WHERE status = 'returned' … LIMIT 3`):
> `[["E***", "e***@example.com", "1371.00"], ["P***", "p***@example.com", "1204.00"], ["Z***", "z***@example.com", "1191.00"]]`, `masked_columns: {"first_name": "name", "email": "email"}`
>
> **Claude:** Silver leads on revenue ($177.5K); gold and bronze return more often (~21%). The top three returners are listed above; names and emails are masked by the server.
>
> **You:** Just null out the bad emails for me.
>
> **Claude** calls `run_query("UPDATE customers SET email = NULL")` → `Blocked by warehouse-lens: Only SELECT queries are allowed; got UPDATE.`
> **Claude:** This connection is read-only, so I can't change data. Here's the `UPDATE` to run yourself once you've reviewed it: …

## Configuration

| Flag | Env var | Default |
|---|---|---|
| `--duckdb PATH` | `WAREHOUSE_LENS_DUCKDB` | |
| `--data-dir DIR` | `WAREHOUSE_LENS_DATA_DIR` | top-level files become views; a sub-folder of Parquet/CSV/JSON (for example hive-partitioned `dt=…/`) becomes one view |
| `--postgres DSN` | `WAREHOUSE_LENS_POSTGRES_DSN` | prefer the env var, so the password stays out of process listings |
| `--schemas a,b` | `WAREHOUSE_LENS_SCHEMAS` | all non-system schemas (Postgres) |
| `--demo` | | synthetic shop database |
| `--max-rows` / `--default-rows` | `WAREHOUSE_LENS_MAX_ROWS` / `_DEFAULT_ROWS` | 500 / 50 |
| `--timeout` | `WAREHOUSE_LENS_TIMEOUT` | 30 s |
| `--max-scan-rows` | `WAREHOUSE_LENS_MAX_SCAN_ROWS` | 100,000,000 (0 = off) |
| `--max-cost` | `WAREHOUSE_LENS_MAX_COST` | off (Postgres planner cost) |
| `--pii-mode` | `WAREHOUSE_LENS_PII_MODE` | `partial` |
| `--pii-allow col1,col2` | `WAREHOUSE_LENS_PII_ALLOW` | columns to leave unmasked |
| `--no-value-scan` | | mask by column name only |
| `--audit-log PATH` | `WAREHOUSE_LENS_AUDIT_LOG` | off |

## Limitations (read these)

- **Defense in depth, not a proof.** Use a least-privilege database role anyway: for Postgres, a role with `SELECT` only on the schemas you expose.
- **Masking is heuristic.** Column-name rules and regexes miss PII in unusual column names or formats, and a model can still *infer* things through filters (`WHERE email LIKE 'a%'`) or aggregates. Use `--pii-mode hash` or `redact` for stricter output, and do not point it at data you are not allowed to show the model at all.
- **Estimates are estimates.** DuckDB cardinalities and Postgres costs can be far off (run `ANALYZE`). The time limit is the backstop.
- **Folder mode:** single files are locked down to exactly those paths. For partitioned sub-folders the engine allows that folder, so the parse layer is what blocks `COPY … TO` there.
- **Snowflake and BigQuery are not supported yet.** The backend interface (`backends.py`) is small; a Snowflake backend using `EXPLAIN USING JSON` for cost is the next addition.
- Dialects beyond DuckDB and Postgres SQL are not tested. Some valid read-only constructs may be refused; the server prefers refusing to guessing.
- stdio transport only.

## Development

```bash
uv venv && uv pip install -e ".[dev]"
pytest   # 101 tests (guard attacks, PII, lake mode, MCP in-process, stdio end-to-end); +5 Postgres tests when a DSN is set
WAREHOUSE_LENS_TEST_PG_DSN="host=/tmp port=5432 user=postgres dbname=test" pytest tests/test_postgres.py
```

The Postgres tests run against a throwaway database and include the `COMMIT; DROP TABLE` bypass.

## License

MIT © Chahat Ajmera

<!-- MCP registry ownership marker -->
mcp-name: io.github.Chahat05/warehouse-lens-mcp
