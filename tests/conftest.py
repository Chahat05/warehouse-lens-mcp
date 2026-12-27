import pytest

from warehouse_lens.backends import DuckDBBackend
from warehouse_lens.core import Lens, Policy
from warehouse_lens.demo import build_demo_db


@pytest.fixture(scope="session")
def demo_path(tmp_path_factory):
    return build_demo_db(tmp_path_factory.mktemp("demo") / "shop.duckdb")


@pytest.fixture()
def lens(demo_path):
    lens = Lens(DuckDBBackend(path=str(demo_path)), Policy())
    yield lens
    lens.backend.close()


@pytest.fixture()
def anyio_backend():
    return "asyncio"
