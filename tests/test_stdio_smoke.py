"""End-to-end: launch the real console entry point over stdio, like Claude Desktop would."""

import json
import sys

import pytest
from mcp import Client, StdioServerParameters

pytestmark = pytest.mark.anyio


async def test_stdio_demo_server_end_to_end():
    params = StdioServerParameters(command=sys.executable, args=["-m", "warehouse_lens.server", "--demo"])
    async with Client(params) as client:
        tools = {t.name for t in (await client.list_tools()).tools}
        assert "run_query" in tools
        res = await client.call_tool("run_query", {"sql": "SELECT count(*) AS n FROM orders"})
        assert not res.is_error
        text = res.content[0].text
        assert "4000" in text
        bad = await client.call_tool("run_query", {"sql": "COPY orders TO '/tmp/x.csv'"})
        assert bad.is_error
