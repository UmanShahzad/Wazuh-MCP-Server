"""
get_targeted_accounts: the two aggregation bodies on 4.x and 5.x, merging an account across its
fields, the assessment of each account, the source ranking, and the tool call.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import targeted_accounts as ta  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402

T = "2026-12-30T"


def _at(clock):
    stamp = f"{T}{clock}.000Z"
    moment = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return {"value": moment.timestamp() * 1000, "value_as_string": stamp}


def _account(name, count, first, last, sources=None, agents=None, ip_field="data.srcip"):
    sources, agents = sources or {}, agents or {"web01": count}
    return {
        "key": name,
        "doc_count": count,
        "first": _at(first),
        "last": _at(last),
        "agents": {"buckets": [{"key": k, "doc_count": v} for k, v in agents.items()]},
        "agent_count": {"value": len(agents)},
        f"src:{ip_field}": {"buckets": [{"key": k, "doc_count": v} for k, v in sources.items()]},
        f"src_count:{ip_field}": {"value": len(sources)},
    }


def _response(by_field, ips=None, total=0):
    aggs = {f"by:{field}": {"buckets": buckets} for field, buckets in by_field.items()}
    for field, buckets in (ips or {}).items():
        aggs[f"ip:{field}"] = {"buckets": buckets}
    return {"hits": {"total": {"value": total}}, "aggregations": aggs}


class _Client:
    """Answers the failure query, then the success query."""

    def __init__(self, failures, successes=None, v5=False):
        self.calls = []
        self._v5 = v5
        answers = [failures, successes or _response({})]
        indexer = WazuhIndexerClient(host="indexer.test", use_ssl=False)

        async def aggregate(index, body):
            self.calls.append((index, body))
            return answers[len(self.calls) - 1]

        indexer._aggregate = aggregate
        self._indexer_client = indexer

    async def data_is_v5(self):
        return self._v5


class TestBodies:
    def test_failures_4x(self):
        body = ta.failures_body(4, "now-24h", "now", "001", 50)
        assert body["size"] == 0 and body["track_total_hits"] is True
        assert body["query"]["bool"]["filter"] == [
            {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}},
            {"terms": {"rule.groups": ta.FAILURE_GROUPS}},
            {"term": {"agent.id": "001"}},
        ]
        assert set(body["aggs"]) == {
            "by:data.dstuser",
            "by:data.srcuser",
            "by:data.win.eventdata.targetUserName",
            "ip:data.srcip",
            "ip:data.win.eventdata.ipAddress",
        }
        account = body["aggs"]["by:data.dstuser"]
        assert account["terms"] == {"field": "data.dstuser", "size": 50}
        assert account["aggs"]["src:data.srcip"] == {"terms": {"field": "data.srcip", "size": 10}}
        assert account["aggs"]["src_count:data.srcip"] == {"cardinality": {"field": "data.srcip"}}
        assert account["aggs"]["first"] == {"min": {"field": "timestamp"}}
        source = body["aggs"]["ip:data.srcip"]
        assert source["aggs"]["users:data.dstuser"] == {"cardinality": {"field": "data.dstuser"}}

    def test_failures_5x(self):
        body = ta.failures_body(5, "now-1h", "now", None, 50)
        time, outcome = body["query"]["bool"]["filter"]
        assert time == {"range": {"@timestamp": {"gte": "now-1h", "lte": "now"}}}
        should = outcome["bool"]["should"]
        assert outcome["bool"]["minimum_should_match"] == 1
        assert {"terms": {"wazuh.rule.tags": ta.FAILURE_GROUPS}} in should
        assert {"terms": {"wazuh.rule.category": ta.FAILURE_GROUPS}} in should
        assert {
            "bool": {"filter": [{"term": {"event.category": "authentication"}}, {"term": {"event.outcome": "failure"}}]}
        } in should
        assert "by:user.name" in body["aggs"] and "ip:source.ip" in body["aggs"]

    def test_successes_ask_only_for_the_accounts_found(self):
        body = ta.successes_body(4, "now-24h", "now", None, ["alice", "root"])
        filters = body["query"]["bool"]["filter"]
        assert filters[1] == {"terms": {"rule.groups": ["authentication_success"]}}
        assert filters[2]["bool"]["minimum_should_match"] == 1
        assert {"terms": {"data.dstuser": ["alice", "root"]}} in filters[2]["bool"]["should"]
        terms = body["aggs"]["by:data.dstuser"]["terms"]
        assert terms == {"field": "data.dstuser", "size": 2, "include": ["alice", "root"]}
        assert body["aggs"]["by:data.dstuser"]["aggs"]["src:data.srcip"]["terms"]["size"] == 20

    def test_success_clause_5x(self):
        clause = ta.outcome_clause(5, success=True)
        assert {"terms": {"wazuh.rule.tags": ["authentication_success"]}} in clause["bool"]["should"]
        assert clause["bool"]["should"][2]["bool"]["filter"][1] == {"term": {"event.outcome": "success"}}


class TestMerge:
    def test_one_account_in_two_fields_is_not_counted_twice(self):
        response = _response(
            {
                "data.dstuser": [
                    _account("alice", 40, "09:00:00", "09:30:00", {"45.155.205.7": 30, "45.155.205.8": 10})
                ],
                "data.srcuser": [_account("alice", 25, "08:50:00", "09:10:00", {"45.155.205.7": 35}, {"db01": 25})],
            }
        )
        alice = ta._merge(response, 4)["alice"]
        assert alice["count"] == 40
        assert alice["first"][1] == f"{T}08:50:00.000Z" and alice["last"][1] == f"{T}09:30:00.000Z"
        assert alice["sources"] == {"45.155.205.7": 35, "45.155.205.8": 10} and alice["source_count"] == 2
        assert alice["agents"] == {"web01": 40, "db01": 25}

    def test_sources_in_different_fields_add_up(self):
        bucket = _account("alice", 9, "09:00:00", "09:30:00", {"45.155.205.7": 5})
        bucket["src:data.win.eventdata.ipAddress"] = {"buckets": [{"key": "45.155.205.9", "doc_count": 4}]}
        bucket["src_count:data.win.eventdata.ipAddress"] = {"value": 30}
        alice = ta._merge(_response({"data.dstuser": [bucket]}), 4)["alice"]
        assert alice["source_count"] == 31 and set(alice["sources"]) == {"45.155.205.7", "45.155.205.9"}

    def test_empty_names_and_sources_are_left_out(self):
        response = _response(
            {
                "data.dstuser": [
                    _account("-", 9, "09:00:00", "09:01:00"),
                    _account("bob", 3, "09:00:00", "09:01:00", {"-": 3}),
                ]
            }
        )
        merged = ta._merge(response, 4)
        assert list(merged) == ["bob"] and merged["bob"]["sources"] == {}

    def test_an_ip_typed_key_is_read_as_text(self):
        bucket = _account("alice", 2, "09:00:00", "09:01:00", ip_field="source.ip")
        bucket["src:source.ip"] = {"buckets": [{"key": 765155591, "key_as_string": "45.155.205.7", "doc_count": 2}]}
        assert ta._merge(_response({"user.name": [bucket]}), 5)["alice"]["sources"] == {"45.155.205.7": 2}


def _row(count=10, first="09:00:00", last="09:30:00", sources=None):
    return ta._merge(_response({"data.dstuser": [_account("alice", count, first, last, sources or {})]}), 4)["alice"]


class TestDescribe:
    def test_failures_only(self):
        row = ta.describe("alice", _row(sources={"45.155.205.7": 8, "45.155.205.8": 2}), None)
        assert row["assessment"] == "failures_only" and row["successes"] == 0 and "success_sources" not in row
        assert row["top_sources"] == [{"ip": "45.155.205.7", "failures": 8}, {"ip": "45.155.205.8", "failures": 2}]
        assert row["sources"] == 2 and row["agents"] == ["web01"] and row["agent_count"] == 1
        assert row["first_failure"] == f"{T}09:00:00.000Z" and row["last_failure"] == f"{T}09:30:00.000Z"

    def test_a_success_before_any_failure_is_not_a_guess_that_worked(self):
        earlier = _row(count=1, first="08:00:00", last="08:00:00", sources={"45.155.205.7": 1})
        row = ta.describe("alice", _row(sources={"45.155.205.7": 10}), earlier)
        assert row["assessment"] == "failures_only" and row["successes"] == 1
        assert "success_sources_that_also_failed" not in row and row["success_sources"]
        assert row["last_success"] == f"{T}08:00:00.000Z"

    def test_success_after_failures(self):
        success = _row(count=2, first="08:00:00", last="09:31:00", sources={"45.155.205.99": 2})
        row = ta.describe("alice", _row(sources={"45.155.205.7": 10}), success)
        assert row["assessment"] == "success_after_failures"
        assert row["success_sources"] == [{"ip": "45.155.205.99", "logins": 2}]
        assert "success_sources_that_also_failed" not in row

    def test_success_from_a_source_that_was_failing(self):
        success = _row(count=1, first="09:31:00", last="09:31:00", sources={"45.155.205.7": 1})
        row = ta.describe("alice", _row(sources={"45.155.205.7": 10, "45.155.205.8": 3}), success)
        assert row["assessment"] == "success_from_failing_source"
        assert row["success_sources_that_also_failed"] == ["45.155.205.7"]


def _ip(ip, failures, users):
    return {
        "key": ip,
        "doc_count": failures,
        "users:data.dstuser": {"value": users},
        "users:data.srcuser": {"value": 0},
    }


FAILURES = _response(
    {
        "data.dstuser": [
            _account("root", 900, "01:00:00", "23:00:00", {"45.155.205.7": 600, "45.155.205.8": 300}),
            _account("alice", 40, "09:00:00", "09:30:00", {"45.155.205.7": 40}),
            _account("svc-backup", 12, "10:00:00", "10:05:00", {"45.155.205.9": 12}),
            _account("carol", 3, "11:00:00", "11:00:30", {"45.155.205.9": 3}),
        ],
        "data.win.eventdata.targetUserName": [_account("WS01$", 50, "02:00:00", "03:00:00")],
    },
    ips={"data.srcip": [_ip("45.155.205.8", 300, 1), _ip("45.155.205.7", 640, 2), _ip("45.155.205.9", 15, 2)]},
    total=1005,
)
SUCCESSES = _response(
    {
        "data.dstuser": [
            _account("alice", 1, "09:31:00", "09:31:00", {"45.155.205.7": 1}),
            _account("svc-backup", 4, "00:30:00", "12:00:00", {"45.155.205.50": 4}),
        ]
    }
)


class TestFindTargets:
    @pytest.mark.asyncio
    async def test_ranking(self):
        client = _Client(FAILURES, SUCCESSES)
        data = (await ta.find_targets(client, "now-24h", "now"))["data"]
        assert [(a["user"], a["assessment"]) for a in data["accounts"]] == [
            ("alice", "success_from_failing_source"),
            ("svc-backup", "success_after_failures"),
            ("root", "failures_only"),
        ]  # carol is under min_failures, WS01$ is a machine account
        assert data["failed_logins"] == 1005 and data["accounts_found"] == 3 and data["accounts_with_success"] == 2
        assert data["window"] == {"start": "now-24h", "end": "now"} and "candidates_examined" not in data
        assert [s["ip"] for s in data["top_sources"]] == ["45.155.205.7", "45.155.205.9", "45.155.205.8"]
        assert data["top_sources"][0] == {"ip": "45.155.205.7", "failures": 640, "accounts": 2}
        (index, first), (_, second) = client.calls
        assert index == "wazuh-alerts-*" and first["aggs"]["by:data.dstuser"]["terms"]["size"] == 100
        assert second["aggs"]["by:data.dstuser"]["terms"]["include"] == ["alice", "root", "svc-backup"]

    @pytest.mark.asyncio
    async def test_filters(self):
        data = (await ta.find_targets(_Client(FAILURES, SUCCESSES), "now-24h", "now", min_failures=1, limit=2))["data"]
        assert data["accounts_found"] == 4 and len(data["accounts"]) == 2
        data = (await ta.find_targets(_Client(FAILURES, SUCCESSES), "now-24h", "now", only_with_success=True))["data"]
        assert [a["user"] for a in data["accounts"]] == ["alice", "svc-backup"]
        client = _Client(FAILURES, SUCCESSES)
        data = (await ta.find_targets(client, "now-24h", "now", include_machine_accounts=True, agent_id="001"))["data"]
        assert "WS01$" in [a["user"] for a in data["accounts"]] and data["agent_id"] == "001"
        assert all({"term": {"agent.id": "001"}} in body["query"]["bool"]["filter"] for _, body in client.calls)

    @pytest.mark.asyncio
    async def test_no_failures_means_one_query(self):
        client = _Client(_response({}))
        data = (await ta.find_targets(client, "now-1h", "now"))["data"]
        assert data["accounts"] == [] and data["top_sources"] == [] and len(client.calls) == 1

    @pytest.mark.asyncio
    async def test_candidate_cap_is_reported(self):
        many = [_account(f"user{i:03d}", 9, "09:00:00", "09:01:00") for i in range(50)]
        data = (await ta.find_targets(_Client(_response({"data.dstuser": many})), "now-1h", "now", limit=1))["data"]
        assert data["candidates_examined"] == 50 and "Only the 50 accounts" in data["note"]

    @pytest.mark.asyncio
    async def test_v5(self):
        failures = _response({"user.name": [_account("alice", 9, "09:00:00", "09:01:00", ip_field="source.ip")]})
        client = _Client(failures, v5=True)
        data = (await ta.find_targets(client, "now-1h", "now"))["data"]
        assert data["wazuh_major_version"] == 5 and data["accounts"][0]["user"] == "alice"
        for index, body in client.calls:
            assert index == wcs.FINDINGS_INDEX
            assert {"term": {"tags": wcs.AR_REQUEST_TAG}} in body["query"]["bool"]["must_not"]


# ---------------------------------------------------------------------- the tool


def _session(*scopes):
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=list(scopes)
    )
    return session


async def _call(monkeypatch, client, arguments, scopes=("wazuh:read",)):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    result = await mcp_server.handle_tools_call(
        {"name": "get_targeted_accounts", "arguments": arguments}, _session(*scopes)
    )
    text = result["content"][0]["text"]
    data = json.loads(text.split("\n", 1)[1].split("\n\n[")[0])["data"] if not result["isError"] else None
    return result, data


class TestTool:
    @pytest.mark.asyncio
    async def test_defaults(self, monkeypatch):
        result, data = await _call(monkeypatch, _Client(FAILURES, SUCCESSES), {})
        assert result["isError"] is False and result["content"][0]["text"].startswith("Targeted Accounts:")
        assert data["window"] == {"start": "now-24h", "end": "now"} and data["min_failures"] == 5
        assert data["accounts"][0]["user"] == "alice"

    @pytest.mark.asyncio
    async def test_arguments_reach_the_query(self, monkeypatch):
        client = _Client(FAILURES, SUCCESSES)
        arguments = {"start": "2026-12-29T00:00:00Z", "end": "2026-12-30T00:00:00Z", "agent_id": "007", "limit": 1}
        _, data = await _call(monkeypatch, client, {**arguments, "min_failures": 1, "only_with_success": True})
        filters = client.calls[0][1]["query"]["bool"]["filter"]
        assert filters[0] == {"range": {"timestamp": {"gte": "2026-12-29T00:00:00Z", "lte": "2026-12-30T00:00:00Z"}}}
        assert {"term": {"agent.id": "007"}} in filters and len(data["accounts"]) == 1

    @pytest.mark.asyncio
    async def test_bad_arguments(self, monkeypatch):
        for args in (
            {"min_failures": 0},
            {"limit": 101},
            {"time_range": "1y"},
            {"start": "last tuesday"},
            {"agent_id": "../1"},
            {"only_with_success": "maybe"},
            {"user": "alice"},
        ):
            result, _ = await _call(monkeypatch, _Client(FAILURES), args)
            assert result["isError"] is True, args

    @pytest.mark.asyncio
    async def test_without_indexer(self, monkeypatch):
        client = _Client(FAILURES)
        client._indexer_client = None
        result, _ = await _call(monkeypatch, client, {})
        assert result["isError"] is True

    @pytest.mark.asyncio
    async def test_read_scope_and_annotations(self):
        listed = {t["name"]: t for t in (await mcp_server.handle_tools_list({}, _session("wazuh:read")))["tools"]}
        tool = listed["get_targeted_accounts"]
        assert tool["annotations"]["readOnlyHint"] is True and tool["inputSchema"]["additionalProperties"] is False
