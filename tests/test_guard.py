import pytest

from warehouse_lens.guard import check_sql, output_lineage

CATALOG = {"orders", "main.orders", "customers", "main.customers", "sales.daily"}

ALLOWED = [
    "SELECT * FROM orders",
    "select count(*) from main.orders where status = 'shipped'",
    "WITH big AS (SELECT * FROM orders WHERE amount > 100) SELECT count(*) FROM big",
    "SELECT o.order_id, c.state FROM orders o JOIN customers c USING (customer_id)",
    "SELECT state FROM customers UNION SELECT status FROM orders",
    "SELECT * FROM sales.daily",
    "SELECT 1 + 1",
    "SELECT upper(email) AS e FROM customers",
]

BLOCKED = [
    ("", "Empty"),
    ("DELETE FROM orders", "Only SELECT"),
    ("UPDATE orders SET amount = 0", "Only SELECT"),
    ("INSERT INTO orders VALUES (1)", "Only SELECT"),
    ("DROP TABLE orders", "Only SELECT"),
    ("CREATE TABLE x AS SELECT * FROM orders", "Only SELECT"),
    ("ALTER TABLE orders ADD COLUMN x INT", "Only SELECT"),
    ("TRUNCATE orders", "Only SELECT"),
    ("SELECT * FROM orders; DROP TABLE orders", "Exactly one statement"),
    ("SELECT 1; SELECT 2", "Exactly one statement"),
    ("COPY orders TO '/tmp/out.csv'", "Only SELECT"),
    ("ATTACH '/tmp/x.duckdb' AS x", "Only SELECT"),
    ("SET enable_external_access = true", "Only SELECT"),
    ("PRAGMA show_tables", "Only SELECT"),
    ("INSTALL httpfs", "Only SELECT"),
    ("SELECT * INTO backup FROM orders", "SELECT ... INTO"),
    ("SELECT * FROM read_csv('/etc/passwd')", "read_csv"),
    ("SELECT * FROM read_parquet('s3://bucket/x.parquet')", "read_parquet"),
    ("SELECT read_text('/etc/hosts')", "read_text"),
    ("SELECT * FROM '/etc/passwd'", "non-exposed table"),
    ("SELECT * FROM glob('/home/*')", "glob"),
    ("SELECT * FROM duckdb_settings()", "table functions"),
    ("SELECT * FROM information_schema.tables", "non-exposed table"),
    ("SELECT * FROM secrets", "non-exposed table"),
    ("SELECT getenv('HOME')", "getenv"),
    ("SELECT query('DROP TABLE orders')", "query"),
    ("WITH x AS (DELETE FROM orders RETURNING *) SELECT * FROM x", None),
    ("SELECT * FROM orders WHERE order_id IN (SELECT 1 FROM missing_table)", "non-exposed table"),
]

PG_BLOCKED = [
    ("SELECT pg_sleep(60)", "pg_sleep"),
    ("SELECT pg_read_file('/etc/passwd')", "pg_read_file"),
    ("SELECT set_config('default_transaction_read_only', 'off', false)", "set_config"),
    ("SELECT * FROM dblink('host=evil', 'select 1') AS t(a int)", None),
    ("SELECT nextval('orders_id_seq')", "nextval"),
    ("SELECT * FROM orders FOR UPDATE", "FOR UPDATE"),
    ("COMMIT", None),
    ("BEGIN; DELETE FROM orders; COMMIT", None),
    ("SELECT lo_import('/etc/passwd')", "lo_import"),
]


@pytest.mark.parametrize("sql", ALLOWED)
def test_allowed(sql):
    r = check_sql(sql, CATALOG)
    assert r.allowed, r.reason


@pytest.mark.parametrize("sql,needle", BLOCKED)
def test_blocked_duckdb(sql, needle):
    r = check_sql(sql, CATALOG, "duckdb")
    assert not r.allowed
    if needle:
        assert needle in r.reason


@pytest.mark.parametrize("sql,needle", PG_BLOCKED)
def test_blocked_postgres(sql, needle):
    r = check_sql(sql, CATALOG, "postgres")
    assert not r.allowed
    if needle:
        assert needle in r.reason


def test_tables_collected_and_ctes_excluded():
    r = check_sql("WITH a AS (SELECT * FROM orders) SELECT * FROM a JOIN customers USING (customer_id)", CATALOG)
    assert r.allowed
    assert sorted(r.tables) == ["customers", "orders"]


def test_cte_cannot_shadow_a_schema_qualified_table():
    r = check_sql("WITH daily AS (SELECT 1) SELECT * FROM other.daily", CATALOG)
    assert not r.allowed


def test_lineage_tracks_expressions_and_ctes():
    r = check_sql(
        "WITH c AS (SELECT lower(email) AS contact FROM customers) SELECT contact AS x, 1 AS one FROM c", CATALOG
    )
    lin = output_lineage(r.tree)
    assert "email" in lin["x"]
    assert lin["one"] == set()
