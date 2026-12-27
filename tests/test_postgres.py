"""PostgreSQL backend. Runs only when WAREHOUSE_LENS_TEST_PG_DSN points at a disposable database."""

import os

import pytest

DSN = os.environ.get("WAREHOUSE_LENS_TEST_PG_DSN")
pytestmark = [pytest.mark.live, pytest.mark.skipif(not DSN, reason="set WAREHOUSE_LENS_TEST_PG_DSN to run")]


@pytest.fixture()
def pg_lens():
    import psycopg

    from warehouse_lens.backends import PostgresBackend
    from warehouse_lens.core import Lens, Policy

    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS wl_people")
        c.execute("CREATE TABLE wl_people (id int primary key, email text, city text)")
        c.execute("INSERT INTO wl_people SELECT g, 'u' || g || '@example.com', 'Austin' FROM generate_series(1, 50) g")
        c.execute("ANALYZE wl_people")
    lens = Lens(PostgresBackend(DSN), Policy())
    yield lens
    lens.backend.close()


def test_pg_query_masks_and_caps(pg_lens):
    r = pg_lens.run_query("SELECT email, city FROM wl_people ORDER BY id", limit=5)
    assert r["row_count"] == 5 and r["masked_columns"] == {"email": "email"}
    assert r["estimate"]["estimated_cost"] is not None


def test_pg_session_is_read_only_even_without_guard(pg_lens):
    with pytest.raises(Exception, match="read-only"):
        pg_lens.backend._run("DELETE FROM wl_people")


def test_pg_commit_injection_cannot_escape_read_only(pg_lens):
    # The classic bypass of naive "read-only" Postgres MCP servers: end the read-only
    # transaction, then write. The guard refuses it, and so does the session itself.
    from warehouse_lens.core import Blocked

    with pytest.raises(Blocked, match="Exactly one statement"):
        pg_lens.run_query("COMMIT; DROP TABLE wl_people")
    with pytest.raises(Exception, match="read-only"):
        pg_lens.backend._run("COMMIT; DROP TABLE wl_people")
    assert pg_lens.run_query("SELECT count(*) FROM wl_people")["rows"][0][0] == 50


def test_pg_blocked_functions_and_cost_gate(pg_lens):
    from warehouse_lens.core import Blocked

    with pytest.raises(Blocked, match="pg_sleep"):
        pg_lens.run_query("SELECT pg_sleep(10)")
    pg_lens.policy.max_cost = 1.0
    with pytest.raises(Blocked, match="planner cost"):
        pg_lens.run_query("SELECT a.id FROM wl_people a, wl_people b, wl_people c")
    est = pg_lens.estimate_query("SELECT * FROM wl_people")
    assert est["estimate"]["estimated_cost"] > 0 and est["tables"] == ["wl_people"]


def test_pg_statement_timeout(pg_lens):
    from warehouse_lens.core import Blocked

    pg_lens.policy.timeout_s = 0.5
    with pytest.raises(Blocked, match="exceeded"):
        pg_lens.run_query(
            "SELECT count(*) FROM wl_people a, wl_people b, wl_people c, wl_people d, wl_people e",
            skip_estimate=True,
        )
