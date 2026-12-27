import json

import pytest

from warehouse_lens.backends import DuckDBBackend
from warehouse_lens.core import Blocked, Lens, Policy


def test_list_tables_flags_pii(lens):
    tables = {t["name"]: t for t in lens.list_tables()}
    assert set(tables) == {"customers", "orders", "products", "monthly_revenue"}
    assert tables["customers"]["pii_columns"]["email"] == "email"
    assert tables["orders"]["estimated_rows"] == 4000
    assert tables["monthly_revenue"]["kind"] == "view"


def test_describe_table_has_masked_sample(lens):
    d = lens.describe_table("customers", sample_rows=2)
    cols = {c["name"]: c for c in d["columns"]}
    assert cols["ssn"]["pii"] == "ssn" and cols["state"]["pii"] is None
    idx = d["sample"]["columns"].index("email")
    assert all("***@" in r[idx] for r in d["sample"]["rows"])


def test_run_query_masks_direct_and_derived_columns(lens):
    r = lens.run_query("SELECT customer_id, email, upper(email) AS shout, state FROM customers ORDER BY 1", limit=3)
    assert r["masked_columns"] == {"email": "email", "shout": "email"}
    assert r["rows"][0][1].endswith("@example.com") and "***" in r["rows"][0][1]
    assert "***" in r["rows"][0][2]
    assert r["truncated"] is True and r["row_count"] == 3


def test_value_scan_masks_pii_hidden_in_notes(lens):
    r = lens.run_query("SELECT notes FROM customers WHERE notes LIKE '%@%' OR notes LIKE 'call back%'", limit=50)
    joined = json.dumps(r["rows"])
    assert "@example.com" in joined and ".alt" not in joined  # local part hidden
    assert any("PII patterns" in n for n in r["notes"])


def test_aggregates_are_untouched(lens):
    r = lens.run_query("SELECT state, count(*) AS n, sum(amount) AS revenue FROM orders JOIN customers USING (customer_id) GROUP BY 1 ORDER BY 1")
    assert r["masked_columns"] == {}
    assert sum(row[1] for row in r["rows"]) == 4000


def test_row_cap_is_enforced(lens):
    lens.policy.max_rows = 7
    r = lens.run_query("SELECT * FROM orders", limit=1000)
    assert r["row_count"] == 7 and r["truncated"]


def test_scan_budget_refuses_big_scans(lens):
    lens.policy.max_scan_rows = 1000
    with pytest.raises(Blocked, match="rows scanned exceeds"):
        lens.run_query("SELECT * FROM orders")
    est = lens.estimate_query("SELECT * FROM orders")
    assert est["allowed"] is False and est["estimate"]["estimated_rows_scanned"] >= 4000
    assert lens.run_query("SELECT * FROM products")["row_count"] == 8  # small table still fine


def test_writes_blocked_with_helpful_reason(lens):
    with pytest.raises(Blocked, match="Only SELECT"):
        lens.run_query("DELETE FROM orders")


def test_engine_layer_refuses_writes_even_if_guard_is_bypassed(lens):
    with pytest.raises(Exception, match="read-only|read only|attached in read-only mode"):
        lens.backend.con.execute("DELETE FROM orders")
    with pytest.raises(Exception, match="disabled|Permission"):
        lens.backend.con.execute("SELECT * FROM read_csv('/etc/passwd')")
    with pytest.raises(Exception, match="lock|Cannot change"):
        lens.backend.con.execute("SET enable_external_access = true")


def test_timeout_interrupts_long_queries(demo_path):
    lens = Lens(DuckDBBackend(path=str(demo_path)), Policy(timeout_s=0.5, max_scan_rows=None))
    with pytest.raises(Blocked, match="exceeded"):
        lens.run_query(
            "SELECT count(*) FROM orders a, orders b "
            "WHERE md5(a.order_id::varchar || '-' || b.order_id::varchar) LIKE 'zzz%'",
            skip_estimate=True,
        )


def test_pii_allow_and_off(demo_path):
    lens = Lens(DuckDBBackend(path=str(demo_path)), Policy(pii_allow={"first_name"}))
    r = lens.run_query("SELECT first_name, email FROM customers", limit=1)
    assert "***" not in r["rows"][0][0] and "***" in r["rows"][0][1]
    off = Lens(DuckDBBackend(path=str(demo_path)), Policy(pii_mode="off"))
    assert "***" not in off.run_query("SELECT email FROM customers", limit=1)["rows"][0][0]


def test_audit_log_records_decisions_without_rows(demo_path, tmp_path):
    log = tmp_path / "audit.jsonl"
    lens = Lens(DuckDBBackend(path=str(demo_path)), Policy(audit_log=str(log)))
    lens.run_query("SELECT email FROM customers", limit=2)
    with pytest.raises(Blocked):
        lens.run_query("DROP TABLE orders")
    recs = [json.loads(l) for l in log.read_text().splitlines()]
    assert [r["decision"] for r in recs] == ["ok", "blocked"]
    assert "example.com" not in log.read_text()
