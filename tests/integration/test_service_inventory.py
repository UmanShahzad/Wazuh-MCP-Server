"""
search_service_inventory (#221): one Indexer query over the service inventory of every agent,
on the 4.14 and 5.x layouts, sharing scope and coverage with the package search.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import service_inventory as sv  # noqa: E402
from wazuh_mcp_server import software_inventory as si  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.toolsets import TOOLSETS  # noqa: E402

W3SVC_V4 = {
    "agent": {"id": "002", "name": "WIN-A", "host": {"ip": "10.0.0.2"}},
    "service": {
        "id": "W3SVC",
        "name": "World Wide Web Publishing Service",
        "state": "STOPPED",
        "start_type": "AUTO_START",
        "description": "",
    },
    "process": {"pid": 0, "executable": "C:\\Windows\\system32\\svchost.exe", "user": {"name": "LocalSystem"}},
}
W3SVC_V5 = {
    "wazuh": {
        "agent": {
            "id": "002",
            "name": "WIN-A",
            "host": {"ip": "10.0.0.2", "os": {"name": "Microsoft Windows Server 2019", "version": "10.0.17763"}},
        }
    },
    "service": W3SVC_V4["service"],
    "file": {"path": "C:\\Windows\\system32\\inetsrv\\w3svc.dll"},
    "state": {"modified_at": "2026-12-28T06:00:00Z"},
}
AGENTS = [
    {"id": "002", "name": "WIN-A", "status": "active", "os": {"platform": "windows"}},
    {"id": "004", "name": "WIN-C", "status": "active", "os": {"platform": "windows", "name": "Windows 11"}},
]


def _response(sources=(), total=None, with_inventory=("002",), **aggs):
    return {
        "_shards": {"total": 1, "failed": 0},
        "hits": {
            "total": {"value": len(sources) if total is None else total},
            "hits": [{"_source": s} for s in sources],
        },
        "aggregations": {
            "agents": {"value": 1 if sources else 0},
            "scope": {"in_scope": {"agents": {"buckets": [{"key": a} for a in with_inventory]}}},
            **aggs,
        },
    }


class _Indexer:
    _total_hits = staticmethod(WazuhIndexerClient._total_hits)

    def __init__(self, answers, v5):
        self.answers, self.v5, self.calls = answers, v5, []

    async def _is_v5(self):
        return self.v5

    async def search_state_index(self, index, body):
        self.calls.append((index, body))
        return self.answers.get(index)


class _Client:
    def __init__(self, answers, v5=False, agents=AGENTS):
        self._indexer_client = _Indexer(answers, v5)
        self.agents = agents

    async def _agent_select(self, fields):
        return fields

    async def _request(self, method, endpoint, params=None):
        items = [a for a in self.agents if params.get("agents_list") in (None, a["id"])]
        return {"data": {"affected_items": items[params["offset"] :], "total_affected_items": len(items)}}


class TestQuery:
    @pytest.mark.asyncio
    async def test_4x(self):
        client = _Client({sv.V4_SERVICES_INDEX: _response([W3SVC_V4])})
        data = (
            await sv.search_services(
                client, service_id="w3svc", name_contains="Web", state="stopped", start_type="auto_start"
            )
        )["data"]
        index, body = client._indexer_client.calls[0]
        assert index == "wazuh-states-inventory-services-*" and data["wazuh_major_version"] == 4
        assert body["query"]["bool"]["filter"] == [
            {"term": {"service.id": {"value": "w3svc", "case_insensitive": True}}},
            {
                "bool": {
                    "should": [
                        {"wildcard": {"service.id": {"value": "*Web*", "case_insensitive": True}}},
                        {"wildcard": {"service.name": {"value": "*Web*", "case_insensitive": True}}},
                    ],
                    "minimum_should_match": 1,
                }
            },
            {"term": {"service.state": {"value": "stopped", "case_insensitive": True}}},
            {"term": {"service.start_type": {"value": "auto_start", "case_insensitive": True}}},
        ]
        assert body["sort"][:2] == [{"service.id": {"order": "asc", "missing": "_last"}}, {"agent.id": "asc"}]
        assert (body["from"], body["size"]) == (0, 100)
        assert data["services"] == [
            {
                "agent_id": "002",
                "agent_name": "WIN-A",
                "agent_ip": "10.0.0.2",
                "service_id": "W3SVC",
                "name": "World Wide Web Publishing Service",
                "state": "STOPPED",
                "start_type": "AUTO_START",
                "pid": 0,
                "executable": "C:\\Windows\\system32\\svchost.exe",
                "user": "LocalSystem",
            }
        ]
        assert data["total_matches"] == 1 and data["has_more"] is False

    @pytest.mark.asyncio
    async def test_5x(self):
        client = _Client({wcs.INVENTORY_INDEX["services"]: _response([W3SVC_V5])}, v5=True)
        data = (await sv.search_services(client, service_id="W3SVC", agent_id="002", os_platform="windows"))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == "wazuh-states-inventory-services" and data["wazuh_major_version"] == 5
        assert body["query"]["bool"]["filter"][0] == {"term": {"wazuh.agent.id": "002"}}
        assert "wazuh.agent.host.os.platform" in json.dumps(body["query"]["bool"]["filter"][1])
        row = data["services"][0]
        assert row["os"] == "Microsoft Windows Server 2019 10.0.17763"
        assert row["executable"].endswith("w3svc.dll")  # no process recorded, so the file path
        assert row["inventory_scan_time"] == "2026-12-28T06:00:00Z"

    @pytest.mark.asyncio
    async def test_4x_os_platform_goes_through_the_system_inventory(self):
        system = {"_shards": {"total": 1}, "aggregations": {"agents": {"buckets": [{"key": "002"}]}}}
        client = _Client({sv.V4_SERVICES_INDEX: _response([W3SVC_V4]), si.V4_SYSTEM_INDEX: system})
        await sv.search_services(client, os_platform="windows")
        (first, _), (_, body) = client._indexer_client.calls
        assert first == si.V4_SYSTEM_INDEX and body["query"]["bool"]["filter"] == [{"terms": {"agent.id": ["002"]}}]

    @pytest.mark.asyncio
    async def test_missing_index_says_services_need_4_14(self):
        with pytest.raises(ValueError, match="Wazuh collects services from 4.14.0"):
            await sv.search_services(_Client({}), service_id="W3SVC")


class TestGroups:
    @pytest.mark.asyncio
    async def test_by_service(self):
        buckets = [
            {
                "key": "W3SVC",
                "doc_count": 9,
                "agents": {"value": 9},
                "states": {"buckets": [{"key": "RUNNING", "doc_count": 7}, {"key": "STOPPED", "doc_count": 2}]},
                "agent_names": {"buckets": [{"key": "WIN-A"}, {"key": "WIN-B"}], "sum_other_doc_count": 7},
            },
            {"key": "WAS", "doc_count": 1, "agents": {"value": 1}, "agent_names": {"buckets": [{"key": "X"}]}},
        ]
        answer = _response(total=10, groups={"buckets": buckets}, group_count={"value": 2})
        client = _Client({sv.V4_SERVICES_INDEX: answer})
        data = (await sv.search_services(client, name_contains="w", group_by="service", limit=1))["data"]
        body = client._indexer_client.calls[0][1]
        assert body["size"] == 0 and body["aggs"]["groups"]["terms"] == {
            "field": "service.id",
            "size": 2,
            "order": [{"_count": "desc"}, {"_key": "asc"}],
        }
        assert data["groups"] == [
            {
                "service_id": "W3SVC",
                "records": 9,
                "agents": 9,
                "states": {"RUNNING": 7, "STOPPED": 2},
                "agent_names": ["WIN-A", "WIN-B"],
                "agent_names_not_listed": True,
            }
        ]
        assert data["has_more"] is True and data["total_groups"] == 2 and "services" not in data

    @pytest.mark.asyncio
    async def test_by_agent(self):
        buckets = [{"key": "002", "doc_count": 3, "name": {"buckets": [{"key": "WIN-A"}]}}]
        client = _Client({wcs.INVENTORY_INDEX["services"]: _response(total=3, groups={"buckets": buckets})}, v5=True)
        data = (await sv.search_services(client, state="RUNNING", group_by="agent"))["data"]
        assert client._indexer_client.calls[0][1]["aggs"]["groups"]["terms"]["field"] == "wazuh.agent.id"
        assert data["groups"] == [{"agent_id": "002", "agent_name": "WIN-A", "matches": 3}]


class TestCoverage:
    @pytest.mark.asyncio
    async def test_agents_without_a_service_inventory(self):
        client = _Client({sv.V4_SERVICES_INDEX: _response([W3SVC_V4])})
        data = (await sv.search_services(client, service_id="W3SVC"))["data"]
        assert data["coverage"]["agents_in_scope"] == 2 and data["coverage"]["without_inventory"][0]["id"] == "004"
        assert "have no service inventory" in data["interpretation"]
        assert "not found is not the same as not installed" in data["interpretation"]

    @pytest.mark.asyncio
    async def test_nothing_found_with_full_coverage(self):
        client = _Client({sv.V4_SERVICES_INDEX: _response()}, agents=AGENTS[:1])
        data = (await sv.search_services(client, service_id="TermService"))["data"]
        assert data["interpretation"] == (
            "Every agent in scope has a service inventory, and none of them has a matching service."
        )


async def _call(monkeypatch, client, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": "search_service_inventory", "arguments": arguments}, session)
    return result["isError"], result["content"][0]["text"]


class TestTool:
    @pytest.mark.asyncio
    async def test_call(self, monkeypatch):
        client = _Client({sv.V4_SERVICES_INDEX: _response([W3SVC_V4], with_inventory=("002", "004"))})
        error, text = await _call(monkeypatch, client, {"service_id": "W3SVC", "os_platform": "windows"})
        assert error and "os_platform needs the system inventory index" in text  # no system index in this fake
        error, text = await _call(monkeypatch, client, {"service_id": "W3SVC"})
        assert not error and text.startswith("Service Inventory:\n")
        data = json.loads(text.split("\n", 1)[1])["data"]
        assert data["services"][0]["service_id"] == "W3SVC" and data["coverage"]["agents_without_inventory"] == 0

    @pytest.mark.asyncio
    async def test_without_indexer_is_an_error(self, monkeypatch):
        client = _Client({})
        client._indexer_client = None
        error, text = await _call(monkeypatch, client, {"service_id": "W3SVC"})
        assert error and "WAZUH_INDEXER_HOST" in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "arguments",
        [
            {"service_id": "a\nb"},
            {"name_contains": "x" * 257},
            {"state": ["RUNNING"]},
            {"start_type": "x" * 257},
            {"os_platform": "windows*"},
            {"group_by": "process"},
            {"limit": 501},
            {"limit": 500, "offset": 9501},
            {"agent_id": "../1"},
            {"coverage": "maybe"},
            {"name": "W3SVC"},
        ],
    )
    async def test_bad_arguments_are_refused_before_any_query(self, monkeypatch, arguments):
        client = _Client({sv.V4_SERVICES_INDEX: _response()})
        error, _ = await _call(monkeypatch, client, arguments)
        assert error and client._indexer_client.calls == []

    def test_registered_read_only_in_the_agents_toolset(self):
        assert "search_service_inventory" in mcp_server.READ_SCOPE_TOOLS
        assert "search_service_inventory" not in mcp_server.WRITE_SCOPE_TOOLS
        assert "search_service_inventory" in TOOLSETS["agents"]
