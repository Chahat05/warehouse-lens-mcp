"""Exercise the MCP surface in-process with the SDK's own client."""

import json

import pytest
from mcp import Client

from warehouse_lens.server import build_server

pytestmark = pytest.mark.anyio


def _payload(result):
    if result.structured_content:
        sc = result.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(result.content[0].text)


async def test_tools_are_listed_with_read_only_annotations(lens):
    async with Client(build_server(lens)) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert set(tools) == {"list_tables", "describe_table", "preview_table", "estimate_query", "run_query", "get_policy"}
        for t in tools.values():
            assert t.annotations.read_only_hint is True
            assert t.annotations.destructive_hint is False
            assert len(t.description) > 40


async def test_run_query_roundtrip(lens):
    async with Client(build_server(lens)) as client:
        res = await client.call_tool("run_query", {"sql": "SELECT email, state FROM customers ORDER BY customer_id", "limit": 2})
        assert not res.is_error
        data = _payload(res)
        assert data["row_count"] == 2 and data["masked_columns"] == {"email": "email"}


async def test_blocked_query_is_a_tool_error_with_reason(lens):
    async with Client(build_server(lens)) as client:
        res = await client.call_tool("run_query", {"sql": "DROP TABLE orders"})
        assert res.is_error
        assert "Blocked by warehouse-lens" in res.content[0].text and "Only SELECT" in res.content[0].text


async def test_policy_tool(lens):
    async with Client(build_server(lens)) as client:
        data = _payload(await client.call_tool("get_policy", {}))
        assert data["pii_mode"] == "partial" and data["backend"] == "duckdb"
