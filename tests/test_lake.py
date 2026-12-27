import duckdb
import pytest

from warehouse_lens.backends import DuckDBBackend
from warehouse_lens.core import Blocked, Lens, Policy


@pytest.fixture()
def lake(tmp_path):
    root = tmp_path / "lake"
    (root / "events" / "dt=2025-01-01").mkdir(parents=True)
    (root / "events" / "dt=2025-01-02").mkdir(parents=True)
    c = duckdb.connect()
    c.execute(f"COPY (SELECT 1 AS user_id, 'a@example.com' AS email, 10.5 AS spend) TO '{root}/users.parquet' (FORMAT parquet)")
    c.execute(f"COPY (SELECT 'TX' AS state, 3 AS stores) TO '{root}/2025 Stores.csv' (HEADER)")
    for d in ("2025-01-01", "2025-01-02"):
        c.execute(f"COPY (SELECT 1 AS user_id, 'click' AS kind) TO '{root}/events/dt={d}/part0.parquet' (FORMAT parquet)")
    c.close()
    (tmp_path / "outside.csv").write_text("secret\n42\n")
    lens = Lens(DuckDBBackend(data_dir=str(root)), Policy())
    yield lens, root, tmp_path
    lens.backend.close()


def test_files_and_partitioned_folders_become_views(lake):
    lens, _, _ = lake
    names = {t["name"]: t for t in lens.list_tables()}
    assert set(names) == {"users", "t_2025_stores", "events"}
    assert names["events"]["source_file"] == "events/"
    r = lens.run_query("SELECT dt, count(*) FROM events GROUP BY 1 ORDER BY 1")
    assert [row[1] for row in r["rows"]] == [1, 1]
    r = lens.run_query("SELECT * FROM users")
    assert r["masked_columns"] == {"email": "email"}


def test_lake_cannot_read_outside_files(lake):
    lens, root, tmp = lake
    with pytest.raises(Blocked):
        lens.run_query(f"SELECT * FROM '{tmp}/outside.csv'")
    with pytest.raises(Exception, match="disabled|Permission"):
        lens.backend.con.execute(f"SELECT * FROM read_csv('{tmp}/outside.csv')")


def test_lake_engine_is_read_only_and_cannot_write_files(lake):
    lens, root, _ = lake
    with pytest.raises(Exception):
        lens.backend.con.execute("CREATE TABLE x AS SELECT 1")
    with pytest.raises(Exception):
        lens.backend.con.execute(f"COPY users TO '{root}/users.parquet'")
    with pytest.raises(Exception):
        lens.backend.con.execute(f"COPY users TO '{root}/new.csv'")
    assert not (root / "new.csv").exists()
