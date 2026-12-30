"""
Sigma rule drafts: parsing, validation, conversion to an Indexer query, running a rule over a
window, drafting from alerts, and staging. Nothing here may install a rule or write outside the
staging directory.
"""

import dataclasses
import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402
import yaml  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import sigma_rules as sr  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError, ServerConfig  # noqa: E402
from wazuh_mcp_server.toolsets import tool_annotations  # noqa: E402

UUID = "11111111-2222-3333-4444-555555555555"


def _rule(detection, **extra):
    return {
        "title": "T",
        "id": UUID,
        "level": "medium",
        "logsource": {"product": "wazuh"},
        "detection": detection,
        **extra,
    }


def _text(detection, **extra):
    return yaml.safe_dump(_rule(detection, **extra), sort_keys=False)


def _query(detection, major=4, caps=None):
    return sr.to_query(_rule(detection), major, caps)


def _one(field_line, value, major=4, caps=None):
    return _query({"s": {field_line: value}, "condition": "s"}, major, caps)[0]


def _term(field, value):
    return {"term": {field: {"value": value, "case_insensitive": True}}}


class TestParse:
    def test_a_rule(self):
        assert sr.parse(_text({"s": {"a": "b"}, "condition": "s"}))["title"] == "T"

    @pytest.mark.parametrize(
        "text,message",
        [
            ("", "empty"),
            (None, "empty"),
            ("- a\n- b\n", "mapping"),
            ("title: a\n---\ntitle: b\n", "one rule at a time"),
            ("title: [unclosed", "not valid YAML at line"),
            ("x" * (sr.MAX_RULE_CHARS + 1), "limit"),
            ("a: &x [1, 2]\nb: *x\n", "aliases"),
            ("a: !!python/object/apply:os.system ['id']\n", "not valid YAML"),
        ],
    )
    def test_what_is_refused(self, text, message):
        with pytest.raises(sr.SigmaError, match=message):
            sr.parse(text)

    def test_a_quoted_leading_wildcard_is_a_value_not_an_alias(self):
        rule = sr.parse(
            "title: T\nlogsource: {product: w}\ndetection:\n  s:\n    Image|endswith: '*\\cmd.exe'\n  condition: s\n"
        )
        assert rule["detection"]["s"]["Image|endswith"] == "*\\cmd.exe"


class TestValidate:
    def test_a_good_rule(self):
        assert sr.validate(_rule({"s": {"a": "b"}, "condition": "s"})) == ([], [])

    @pytest.mark.parametrize(
        "change,expected",
        [
            ({"title": ""}, "title"),
            ({"title": "x" * 300}, "title"),
            ({"id": "not-a-uuid"}, "id"),
            ({"level": "urgent"}, "level"),
            ({"logsource": {}}, "logsource"),
            ({"logsource": "windows"}, "logsource"),
            ({"tags": "attack.t1059"}, "tags"),
            ({"detection": None}, "detection"),
            ({"detection": {"s": {"a": 1}}}, "detection.condition"),
            ({"detection": {"condition": "s"}}, "no selection"),
            ({"detection": {"bad-name": {"a": 1}, "condition": "bad-name"}}, "selection names"),
            ({"detection": {"s": {"a": 1}, "condition": "s", "timeframe": "5m"}}, "timeframe"),
            ({"correlation": {"type": "event_count"}}, "correlation"),
        ],
    )
    def test_errors(self, change, expected):
        errors, _ = sr.validate({**_rule({"s": {"a": "b"}, "condition": "s"}), **change})
        assert any(expected in e for e in errors), errors

    def test_warnings_do_not_block(self):
        rule = _rule({"s": {"a": "b"}, "condition": "s"}, status="draft", tags=["T1059"], custom_note="x")
        del rule["id"], rule["level"]
        errors, warnings = sr.validate(rule)
        assert errors == [] and len(warnings) == 5


class TestValues:
    def test_equality_is_case_insensitive(self):
        assert _one("data.srcuser", "Admin") == _term("data.srcuser", "Admin")

    def test_numbers_and_booleans_are_exact(self):
        assert _one("rule.level", 12) == {"term": {"rule.level": 12}}
        assert _one("flag", True) == {"term": {"flag": True}}

    def test_null_and_exists(self):
        missing = {"bool": {"must_not": [{"exists": {"field": "a"}}]}}
        assert _one("a", None) == missing and _one("a|exists", False) == missing
        assert _one("a|exists", True) == {"exists": {"field": "a"}}

    def test_string_modifiers(self):
        assert _one("a|startswith", "45.155.") == {"prefix": {"a": {"value": "45.155.", "case_insensitive": True}}}
        assert _one("a|contains", "-enc") == {"wildcard": {"a": {"value": "*-enc*", "case_insensitive": True}}}
        assert _one("a|endswith", "\\cmd.exe") == {
            "wildcard": {"a": {"value": "*\\\\cmd.exe", "case_insensitive": True}}
        }

    def test_wildcards_and_their_escapes(self):
        assert _one("a", "cmd*who?mi") == {"wildcard": {"a": {"value": "cmd*who?mi", "case_insensitive": True}}}
        assert _one("a", "100\\*") == _term("a", "100*")
        assert _one("a|contains", "a\\*b") == {"wildcard": {"a": {"value": "*a\\*b*", "case_insensitive": True}}}
        assert _one("a", "C:\\Windows\\x") == _term("a", "C:\\Windows\\x")  # a lone backslash is itself
        assert _one("a", "*") == {"exists": {"field": "a"}}
        assert _one("a", "") == {"term": {"a": ""}}

    def test_lists_are_or_and_all_makes_them_and(self):
        either = _one("a", ["x", "y"])
        assert either == {"bool": {"should": [_term("a", "x"), _term("a", "y")], "minimum_should_match": 1}}
        every = _one("a|contains|all", ["x", "y"])
        assert list(every["bool"]) == ["filter"] and len(every["bool"]["filter"]) == 2

    def test_comparisons(self):
        assert _one("rule.level|gte", 12) == {"range": {"rule.level": {"gte": 12}}}
        with pytest.raises(sr.SigmaError, match="takes a number"):
            _one("rule.level|gt", "high")

    def test_regular_expressions(self):
        query, _, warnings = _query({"s": {"a|re": "ab+c"}, "condition": "s"})
        assert query == {"regexp": {"a": {"value": "ab+c", "case_insensitive": False}}}
        assert any("Lucene" in w for w in warnings)
        assert _one("a|re|i", "ab+c")["regexp"]["a"]["case_insensitive"] is True
        with pytest.raises(sr.SigmaError, match="at most"):
            _one("a|re", "x" * (sr.MAX_REGEX_CHARS + 1))

    @pytest.mark.parametrize(
        "network,expected",
        [
            ("10.0.0.0/8", {"prefix": {"data.srcip": "10."}}),
            ("192.168.0.0/16", {"prefix": {"data.srcip": "192.168."}}),
            ("45.155.205.0/24", {"prefix": {"data.srcip": "45.155.205."}}),
            ("45.155.205.9/32", {"term": {"data.srcip": "45.155.205.9"}}),
        ],
    )
    def test_cidr_on_a_keyword_field_is_an_octet_prefix(self, network, expected):
        caps = {"data.srcip": {"keyword": {}}}
        assert _one("data.srcip|cidr", network, caps=caps) == expected

    @pytest.mark.parametrize("network", ["45.155.204.0/23", "10.0.0.0/12", "2001:db8::/32"])
    def test_cidr_a_keyword_field_cannot_express_is_an_error_not_a_guess(self, network):
        with pytest.raises(sr.SigmaError, match="/8, /16, /24 or /32"):
            _one("data.srcip|cidr", network, caps={"data.srcip": {"keyword": {}}})

    def test_cidr_on_an_ip_field_is_native(self):
        caps = {"source.ip": {"ip": {}}}
        assert _one("source.ip|cidr", "45.155.204.0/23", 5, caps) == {"term": {"source.ip": "45.155.204.0/23"}}
        assert _one("source.ip|cidr", "2001:db8::/32", 5, caps) == {"term": {"source.ip": "2001:db8::/32"}}

    @pytest.mark.parametrize("types", [("ip",), ("ip", "keyword"), ("ip", "unmapped"), ("date",), ("long",)])
    def test_equality_is_exact_when_a_known_type_is_not_a_string_type(self, types):
        caps = {"f": {t: {} for t in types}}
        assert _one("f", "203.0.113.9", 5, caps) == {"term": {"f": "203.0.113.9"}}

    @pytest.mark.parametrize(
        "types",
        [
            ("keyword",),
            ("keyword", "unmapped"),
            ("keyword", "text"),
            ("constant_keyword",),
            ("wildcard",),
            ("flat_object",),
            (),
        ],
    )
    def test_equality_on_string_fields_stays_case_insensitive(self, types):
        caps = {"f": {t: {} for t in types}}
        assert _one("f", "Admin", 5, caps) == _term("f", "Admin")

    @pytest.mark.parametrize("types", [("ip",), ("ip", "keyword")])
    @pytest.mark.parametrize(
        "line,value",
        [
            ("source.ip|contains", "203.0"),
            ("source.ip|startswith", "203.0."),
            ("source.ip|endswith", ".9"),
            ("source.ip|re", "203\\..*"),
            ("source.ip", "203.0.113.*"),
        ],
    )
    def test_a_pattern_on_an_ip_field_is_an_error_that_names_cidr(self, line, value, types):
        with pytest.raises(sr.SigmaError, match=r"network with source\.ip\|cidr"):
            _one(line, value, 5, {"source.ip": {t: {} for t in types}})

    def test_any_value_of_an_ip_field_and_unknown_types_are_left_alone(self):
        assert _one("source.ip", "*", 5, {"source.ip": {"ip": {}}}) == {"exists": {"field": "source.ip"}}
        prefix = {"prefix": {"source.ip": {"value": "203.0.", "case_insensitive": True}}}
        assert _one("source.ip|startswith", "203.0.", 5) == prefix  # _field_caps could not be read

    def test_an_analysed_field_is_searched_as_a_phrase(self):
        caps = {"rule.description": {"text": {}}}
        query, _, warnings = _query(
            {"s": {"rule.description|contains": "non-existent user"}, "condition": "s"}, 4, caps
        )
        assert query == {"match_phrase": {"rule.description": "non-existent user"}} and warnings == []
        _, _, warnings = _query({"s": {"rule.description|endswith": "user"}, "condition": "s"}, 4, caps)
        assert any("analysed text field" in w for w in warnings)

    def test_a_field_missing_from_the_index_is_named(self):
        _, _, warnings = _query({"s": {"data.nosuch": "x"}, "condition": "s"}, 4, {"data.nosuch": {}})
        assert any("data.nosuch is not a field" in w for w in warnings)
        _, _, warnings = _query({"s": {"data.nosuch": "x"}, "condition": "s"}, 4, {"data.nosuch": {"unmapped": {}}})
        assert any("data.nosuch is not a field" in w for w in warnings)
        assert _query({"s": {"data.nosuch": "x"}, "condition": "s"}, 4, None)[2] == []  # unknown is not "missing"

    @pytest.mark.parametrize("major,log", [(4, "full_log"), (5, "message")])
    def test_keywords_search_the_log_line(self, major, log):
        query, fields, _ = _query({"keywords": ["Failed password", "*Invalid user*"], "condition": "keywords"}, major)
        phrases = [c["match_phrase"][log] for c in query["bool"]["should"]]
        assert phrases == ["Failed password", "Invalid user"] and fields == [log]

    @pytest.mark.parametrize(
        "line,value,message",
        [
            ("a|base64", "x", "modifier 'base64' is not supported"),
            ("a|windash", "x", "not supported"),
            ("a|i", "x", "goes with re"),
            ("a b", "x", "not a usable field name"),
            ("a", {"nested": 1}, "not dict"),
            ("a", [], "empty"),
            ("a|exists", "yes", "true or false"),
            ("a|cidr", "not-a-network", "not a network"),
        ],
    )
    def test_what_cannot_be_expressed_is_an_error(self, line, value, message):
        with pytest.raises(sr.SigmaError, match=message):
            _one(line, value)

    def test_a_rule_that_expands_too_far_is_refused(self):
        with pytest.raises(sr.SigmaError, match="more than"):
            _one("a", [f"v{n}" for n in range(sr.MAX_CLAUSES + 1)])


A, B, C = _term("f", "a"), _term("f", "b"), _term("f", "c")
SELECTIONS = {"sel_a": {"f": "a"}, "sel_b": {"f": "b"}, "other": {"f": "c"}}


def _condition(text, selections=None):
    return sr.to_query(_rule({**(selections or SELECTIONS), "condition": text}), 4)[0]


class TestCondition:
    def test_and_or_not_and_precedence(self):
        assert _condition("sel_a and sel_b") == {"bool": {"filter": [A, B]}}
        assert _condition("sel_a or sel_b and other") == {
            "bool": {"should": [A, {"bool": {"filter": [B, C]}}], "minimum_should_match": 1}
        }
        assert _condition("(sel_a or sel_b) and not other") == {
            "bool": {
                "filter": [
                    {"bool": {"should": [A, B], "minimum_should_match": 1}},
                    {"bool": {"must_not": [C]}},
                ]
            }
        }
        assert _condition("sel_a AND NOT sel_b") == {"bool": {"filter": [A, {"bool": {"must_not": [B]}}]}}

    def test_quantifiers(self):
        assert _condition("1 of sel_*") == {"bool": {"should": [A, B], "minimum_should_match": 1}}
        assert _condition("any of sel_*") == _condition("1 of sel_*")
        assert _condition("all of sel_*") == {"bool": {"filter": [A, B]}}
        assert _condition("2 of them") == {"bool": {"should": [A, B, C], "minimum_should_match": 2}}
        assert _condition("1 of other") == C
        assert _condition("all of them and not 1 of other*")["bool"]["filter"][1] == {"bool": {"must_not": [C]}}

    def test_them_leaves_out_underscore_selections(self):
        assert _condition("1 of them", {"a": {"f": "a"}, "_helper": {"f": "b"}}) == A

    def test_a_list_of_conditions_is_or(self):
        query = sr.to_query(_rule({**SELECTIONS, "condition": ["sel_a", "sel_b"]}), 4)[0]
        assert query == {"bool": {"should": [A, B], "minimum_should_match": 1}}

    def test_a_list_of_maps_is_or_and_a_map_is_and(self):
        query = _condition("s", {"s": [{"f": "a", "g": 1}, {"f": "b"}]})
        assert query == {
            "bool": {"should": [{"bool": {"filter": [A, {"term": {"g": 1}}]}}, B], "minimum_should_match": 1}
        }

    @pytest.mark.parametrize(
        "text,message",
        [
            ("sel_a and", "ends too early"),
            ("sel_a sel_b", "unexpected 'sel_b'"),
            ("(sel_a or sel_b", "ends too early|not closed"),
            ("sel_a)", "unexpected"),
            ("missing", "not a selection"),
            ("1 of nothing*", "matches no selection"),
            ("5 of them", "there are 3"),
            ("sel_a | count() > 5", "aggregations"),
            ("and sel_a", "unexpected 'and'"),
            ("not " * 30 + "sel_a", "nested too deeply"),
            ("not " * 4000 + "sel_a", "nested too deeply"),
            ("(" * 4000 + "sel_a" + ")" * 4000, "nested too deeply"),
        ],
    )
    def test_errors(self, text, message):
        with pytest.raises(sr.SigmaError, match=message):
            _condition(text)

    def test_unused_selections_are_reported(self):
        _, _, warnings = sr.to_query(_rule({**SELECTIONS, "condition": "sel_a"}), 4)
        assert any("not used by the condition: sel_b, other" in w for w in warnings)


class TestMonitor:
    def test_it_is_disabled_and_does_nothing_by_itself(self):
        rule = _rule({"s": {"a": "b"}, "condition": "s"}, title="Encoded PowerShell", level="high")
        query = sr.to_query(rule, 5)[0]
        monitor = sr.to_monitor(rule, query, "wazuh-findings-v5*", "@timestamp", 10)
        assert monitor["enabled"] is False and monitor["name"] == "Sigma: Encoded PowerShell"
        assert monitor["schedule"] == {"period": {"interval": 10, "unit": "MINUTES"}}
        search = monitor["inputs"][0]["search"]
        assert search["indices"] == ["wazuh-findings-v5*"] and search["query"]["size"] == 0
        window, wrapped = search["query"]["query"]["bool"]["filter"]
        assert window["range"]["@timestamp"]["gte"] == "{{period_end}}||-10m" and wrapped == query
        trigger = monitor["triggers"][0]["query_level_trigger"]
        assert trigger["actions"] == [] and trigger["severity"] == "2"


# ---------------------------------------------------------------------- with a client


class _Indexer:
    def __init__(self, hits=None, caps=None, indices=("wazuh-alerts-4.x-2026.12.28",), total=None):
        self.hits, self.caps, self.indices, self.total = hits or [], caps, list(indices), total
        self.searches = []
        self.caps_asked = []

    async def field_caps(self, index, fields):
        self.caps_asked.append((index, set(fields)))
        if self.caps is None:
            return None
        return self.indices, {f: self.caps.get(f, {}) for f in fields}

    async def _aggregate(self, index, body):
        self.searches.append((index, body))
        total = len(self.hits) if self.total is None else self.total
        return {
            "hits": {
                "total": {"value": total, "relation": "eq"},
                "hits": [{"_source": h} for h in self.hits[: body["size"]]],
            },
            "aggregations": {
                "agents": {"buckets": [{"key": "001", "doc_count": total, "name": {"buckets": [{"key": "web-1"}]}}]},
                "agent_count": {"value": 1},
                "over_time": {"buckets": [{"key_as_string": "2026-12-28T00:00:00.000Z", "doc_count": total}]},
            },
        }

    @staticmethod
    def _total_hits(hits):
        return hits["total"]["value"]

    @staticmethod
    def _without_ar_requests(query):
        return {"bool": {"must": [query], "must_not": [{"term": {"tags": "ar"}}]}}


class _Client:
    def __init__(self, indexer=None, v5=False):
        self._indexer_client, self.v5 = indexer, v5

    async def data_is_v5(self):
        return self.v5

    async def is_v5(self):
        return self.v5


GOOD = _text({"s": {"data.srcuser": "admin"}, "condition": "s"})
CAPS4 = {"data.srcuser": {"keyword": {}}, "full_log": {"text": {}}}


class TestCheck:
    @pytest.mark.asyncio
    async def test_valid_rule_run_on_4x(self):
        hit = {
            "timestamp": "2026-12-28T10:00:00.000+0000",
            "agent": {"id": "001"},
            "data": {"srcuser": "admin", "x": "y" * 500},
        }
        indexer = _Indexer([hit] * 7, CAPS4)
        data = (await sr.check_rule(_Client(indexer), GOOD, start="now-24h", limit=2))["data"]
        assert data["valid"] and data["warnings"] == [] and data["wazuh_major"] == 4
        assert data["index"] == "wazuh-alerts-*" and data["fields"] == ["data.srcuser"]
        index, body = indexer.searches[0]
        assert index == "wazuh-alerts-*" and body["size"] == 2 and body["track_total_hits"] is True
        window, query = body["query"]["bool"]["filter"]
        assert window == {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}} and query == data["query"]
        assert "data.srcuser" in body["_source"] and "agent.id" in body["_source"]
        run = data["run"]
        assert run["matches"] == 7 and run["agents"] == [{"agent_id": "001", "agent_name": "web-1", "matches": 7}]
        assert len(run["examples"]) == 2 and run["examples"][0]["data.srcuser"] == "admin"
        assert len(run["examples"][0]["data.x"]) == sr.VALUE_CHARS + 1  # long values are cut
        assert "monitor" not in data

    @pytest.mark.asyncio
    async def test_5x_reads_findings_without_response_requests_and_events_on_request(self):
        caps = {"process.command_line": {"keyword": {}}, "message": {"match_only_text": {}}}
        text = _text({"s": {"process.command_line|contains": "-enc"}, "condition": "s"})
        indexer = _Indexer([], caps, ["x"])
        data = (await sr.check_rule(_Client(indexer, v5=True), text, start="now-1h"))["data"]
        index, body = indexer.searches[0]
        assert index == data["index"] == "wazuh-findings-v5*" and "must_not" in body["query"]["bool"]
        assert body["sort"] == [{"@timestamp": {"order": "desc"}}]
        data = (await sr.check_rule(_Client(indexer, v5=True), text, start="now-1h", source="events"))["data"]
        index, body = indexer.searches[1]
        assert index == data["index"] == "wazuh-events-v5*" and "must_not" not in body["query"]["bool"]

    @pytest.mark.asyncio
    async def test_an_address_is_searched_and_monitored_without_case_insensitive_on_5x(self):
        caps = {"source.ip": {"ip": {}}, "message": {"match_only_text": {}}}
        text = _text({"s": {"source.ip": "203.0.113.9"}, "condition": "s"})
        indexer = _Indexer([], caps, ["x"])
        client = _Client(indexer, v5=True)
        data = (await sr.check_rule(client, text, start="now-1h", monitor_minutes=5))["data"]
        exact = {"term": {"source.ip": "203.0.113.9"}}
        assert data["valid"] and data["warnings"] == [] and data["query"] == exact
        assert indexer.searches[0][1]["query"]["bool"]["must"][0]["bool"]["filter"][1] == exact
        search = data["monitor"]["inputs"][0]["search"]
        assert search["query"]["query"]["bool"]["filter"][1] == exact

    @pytest.mark.asyncio
    async def test_events_need_5x(self):
        with pytest.raises(ValueError, match="needs Wazuh 5.x"):
            await sr.check_rule(_Client(_Indexer(caps=CAPS4)), GOOD, source="events")

    @pytest.mark.asyncio
    async def test_without_start_nothing_is_searched(self):
        indexer = _Indexer(caps=CAPS4)
        data = (await sr.check_rule(_Client(indexer), GOOD, monitor_minutes=5))["data"]
        assert data["valid"] and "run" not in data and indexer.searches == []
        assert data["monitor"]["enabled"] is False and "nothing was created" in data["monitor_note"]

    @pytest.mark.asyncio
    async def test_an_invalid_rule_is_not_converted_or_run(self):
        indexer = _Indexer(caps=CAPS4)
        bad = _text({"s": {"a": "b"}, "condition": "s"}, level="urgent")
        data = (await sr.check_rule(_Client(indexer), bad, start="now-1h"))["data"]
        assert data["valid"] is False and "level" in data["errors"][0] and "query" not in data
        assert indexer.searches == [] and indexer.caps_asked == []

    @pytest.mark.asyncio
    async def test_a_rule_that_cannot_be_converted_reports_why(self):
        text = _text({"s": {"data.srcip|cidr": "10.0.0.0/12"}, "condition": "s"})
        indexer = _Indexer(caps={"data.srcip": {"keyword": {}}})
        data = (await sr.check_rule(_Client(indexer), text, start="now-1h"))["data"]
        assert data["valid"] is False and "/8, /16, /24 or /32" in data["errors"][0] and indexer.searches == []

    @pytest.mark.asyncio
    async def test_unknown_field_types_and_missing_indices_are_said(self):
        data = (await sr.check_rule(_Client(_Indexer(caps=None)), GOOD))["data"]
        assert data["valid"] and any("field types could not be read" in w for w in data["warnings"])
        data = (await sr.check_rule(_Client(_Indexer(caps=CAPS4, indices=[])), GOOD))["data"]
        assert data["valid"] and any("no index matches" in w for w in data["warnings"])

    @pytest.mark.asyncio
    async def test_without_an_indexer_the_rule_is_still_checked(self):
        data = (await sr.check_rule(_Client(None), GOOD, start="now-1h"))["data"]
        assert data["valid"] and data["run"] is None and data["query"] == _term("data.srcuser", "admin")
        assert any("no Indexer is configured" in w for w in data["warnings"])


def _alert(n, srcuser="admin", srcip=None, level=5, **data):
    return {
        "timestamp": f"2026-12-28T10:{n:02d}:00.000+0000",
        "id": f"1.{n}",
        "agent": {"id": "001", "name": "web-1"},
        "manager": {"name": "mgr"},
        "rule": {"id": "5710", "level": level, "description": "sshd: non-existent user", "mitre": {"id": ["T1110"]}},
        "decoder": {"name": "sshd"},
        "location": "/var/log/auth.log",
        "full_log": f"line {n}",
        "data": {"srcuser": srcuser, "srcip": srcip or f"45.155.205.{n}", "proto": "ssh", **data},
    }


class TestDraft:
    @pytest.mark.asyncio
    async def test_the_selection_is_what_every_alert_shares(self):
        indexer = _Indexer([_alert(n, level=5 + n) for n in range(1, 31)], total=412)
        data = (await sr.draft_rule(_Client(indexer), "5710", "now-24h", agent_id="001"))["data"]
        rule = yaml.safe_load(data["rule"])
        assert rule["detection"] == {
            "selection": {"data.proto": "ssh", "data.srcuser": "admin"},
            "condition": "selection",
        }
        assert rule["title"] == "Draft: sshd: non-existent user" and rule["status"] == "experimental"
        assert rule["level"] == "critical" and rule["tags"] == ["attack.t1110"]
        assert rule["logsource"] == {"product": "wazuh", "service": "alerts"}
        assert sr.validate(rule) == ([], []) and sr.to_query(rule, 4)[0]
        assert data["based_on"]["alerts"] == 412 and data["based_on"]["sampled"] == 30
        assert set(data["fields"]["constant"]) == {"data.proto", "data.srcuser"}
        assert data["fields"]["varying"] == {}  # 30 different addresses are not a short list
        index, body = indexer.searches[0]
        filters = body["query"]["bool"]["filter"]
        assert index == "wazuh-alerts-*" and body["size"] == sr.SAMPLE_ALERTS
        assert {"term": {"rule.id": "5710"}} in filters and {"term": {"agent.id": "001"}} in filters

    @pytest.mark.asyncio
    async def test_the_same_alerts_give_the_same_rule_id(self):
        first = (await sr.draft_rule(_Client(_Indexer([_alert(1), _alert(2)])), "5710", "now-24h"))["data"]["rule"]
        again = (await sr.draft_rule(_Client(_Indexer([_alert(1), _alert(2)])), "5710", "now-24h"))["data"]["rule"]
        assert first == again

    @pytest.mark.asyncio
    async def test_who_and_when_never_enter_the_selection(self):
        data = (await sr.draft_rule(_Client(_Indexer([_alert(1, srcip="45.155.205.9")] * 3)), "5710", "now-24h"))[
            "data"
        ]
        selection = yaml.safe_load(data["rule"])["detection"]["selection"]
        assert set(selection) == {"data.proto", "data.srcuser", "data.srcip"}

    @pytest.mark.asyncio
    async def test_chosen_fields(self):
        alerts = [_alert(n, srcuser="admin" if n % 2 else "oracle") for n in range(1, 9)]
        data = (
            await sr.draft_rule(_Client(_Indexer(alerts)), "5710", "now-24h", fields=["data.srcuser", "agent.name"])
        )["data"]
        assert yaml.safe_load(data["rule"])["detection"]["selection"] == {"data.srcuser": ["admin", "oracle"]}
        assert any("agent.name left out" in note for note in data["notes"])
        assert data["fields"]["varying"]["data.srcuser"] == [
            {"value": "admin", "alerts": 4},
            {"value": "oracle", "alerts": 4},
        ]

    @pytest.mark.asyncio
    async def test_nothing_constant_falls_back_to_short_value_lists(self):
        alerts = [_alert(n, srcuser="admin" if n % 2 else "oracle", proto=f"p{n % 3}") for n in range(1, 9)]
        data = (await sr.draft_rule(_Client(_Indexer(alerts)), "5710", "now-24h"))["data"]
        selection = yaml.safe_load(data["rule"])["detection"]["selection"]
        assert selection == {"data.srcuser": ["admin", "oracle"], "data.proto": ["p0", "p1", "p2"]}
        assert any("looser than a constant match" in note for note in data["notes"])

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fields", [None, ["data.path"]])
    @pytest.mark.parametrize(
        "value", [r"\\fs01\share\tool.exe", "/index.php?id=1", "100*", r"C:\Windows\cmd.exe", r"C:\temp\*"]
    )
    async def test_a_drafted_value_matches_itself(self, value, fields):
        alerts = [_alert(1, path=value), _alert(2, path=value)]
        data = (await sr.draft_rule(_Client(_Indexer(alerts)), "5710", "now-24h", fields=fields))["data"]
        selection = yaml.safe_load(data["rule"])["detection"]["selection"]
        assert _one("data.path", selection["data.path"]) == _term("data.path", value)
        assert data["fields"]["constant"]["data.path"] == value  # what the alerts held, not the rule's spelling

    @pytest.mark.asyncio
    @pytest.mark.parametrize("fields", [None, ["data.path"]])
    async def test_a_drafted_value_list_matches_its_values_in_their_own_order(self, fields):
        values = ["/a?id=1", "/aB", r"\\fs01\share\tool.exe"]  # sorted as they are; escaped, /aB would come first
        alerts = [
            _alert(n, srcuser="admin" if n % 2 else "oracle", proto=f"p{n % 3}", path=values[n % 3])
            for n in range(1, 7)
        ]
        data = (await sr.draft_rule(_Client(_Indexer(alerts)), "5710", "now-24h", fields=fields))["data"]
        selection = yaml.safe_load(data["rule"])["detection"]["selection"]
        query = _one("data.path", selection["data.path"])
        assert query["bool"]["should"] == [_term("data.path", v) for v in values]
        assert {seen["value"] for seen in data["fields"]["varying"]["data.path"]} == set(values)

    @pytest.mark.asyncio
    async def test_no_alerts_or_nothing_shared_gives_no_rule(self):
        data = (await sr.draft_rule(_Client(_Indexer([])), "5710", "now-24h"))["data"]
        assert data["rule"] is None and "No alert" in data["note"]
        alerts = [{"timestamp": "t", "rule": {"id": "5710"}, "data": {"n": f"v{n}"}} for n in range(30)]
        data = (await sr.draft_rule(_Client(_Indexer(alerts)), "5710", "now-24h"))["data"]
        assert data["rule"] is None and "share no usable field" in data["note"]

    @pytest.mark.asyncio
    async def test_one_alert_is_flagged(self):
        data = (await sr.draft_rule(_Client(_Indexer([_alert(1)])), "5710", "now-24h"))["data"]
        assert any("single alert" in note for note in data["notes"])

    @pytest.mark.asyncio
    async def test_5x(self):
        finding = {
            "@timestamp": "2026-12-28T10:00:00Z",
            "agent": {"id": "001", "name": "web-1"},
            "wazuh": {
                "rule": {
                    "id": "r-1",
                    "title": "Encoded PowerShell",
                    "level": "high",
                    "mitre": {"technique": {"id": ["T1059.001"]}},
                }
            },
            "process": {"name": "powershell.exe", "command_line": "powershell -enc AAAA"},
            "message": "Process created",
            "host": {"name": "web-1"},
            "event": {"code": "1", "category": ["process"], "id": "abc"},
        }
        indexer = _Indexer(
            [finding, {**finding, "process": {"name": "powershell.exe", "command_line": "powershell -enc BBBB"}}]
        )
        data = (await sr.draft_rule(_Client(indexer, v5=True), "r-1", "now-24h"))["data"]
        rule = yaml.safe_load(data["rule"])
        assert rule["detection"]["selection"] == {
            "event.category": "process",
            "event.code": "1",
            "process.name": "powershell.exe",
        }
        assert rule["level"] == "high" and rule["tags"] == ["attack.t1059.001"]
        assert rule["logsource"]["service"] == "findings"
        index, body = indexer.searches[0]
        assert index == "wazuh-findings-v5*" and "must_not" in body["query"]["bool"]


class TestStaging:
    def test_unset_means_off(self):
        assert sr.staging_dir({}) is None and sr.staging_dir({"WAZUH_SIGMA_STAGING_DIR": "  "}) is None

    def test_a_usable_directory(self, tmp_path):
        assert sr.staging_dir({"WAZUH_SIGMA_STAGING_DIR": str(tmp_path)}) == os.path.realpath(tmp_path)

    def test_bad_values_stop_startup(self, tmp_path):
        for value in ("relative/dir", str(tmp_path / "missing"), str(tmp_path / "file.txt")):
            (tmp_path / "file.txt").write_text("x")
            with pytest.raises(ConfigurationError, match="WAZUH_SIGMA_STAGING_DIR"):
                sr.staging_dir({"WAZUH_SIGMA_STAGING_DIR": value})

    def test_save(self, tmp_path):
        text = _text({"s": {"a": "b"}, "condition": "s"}, title="Encoded PowerShell: -enc / hidden!")
        data = sr.save_rule(str(tmp_path), text, {"type": "monitor", "enabled": False})["data"]
        names = sorted(p.name for p in tmp_path.iterdir())
        assert names == [
            "encoded-powershell-enc-hidden-11111111.monitor.json",
            "encoded-powershell-enc-hidden-11111111.yml",
        ]
        assert [f["status"] for f in data["files"]] == ["written", "written"]
        saved = (tmp_path / names[1]).read_text()
        assert yaml.safe_load(saved) == yaml.safe_load(text) and saved.endswith("\n")
        assert json.loads((tmp_path / names[0]).read_text()) == {"type": "monitor", "enabled": False}
        assert oct((tmp_path / names[1]).stat().st_mode & 0o777) == "0o640"
        assert "Nothing was installed" in data["note"]

    def test_saving_again_is_harmless_and_never_overwrites(self, tmp_path):
        text = _text({"s": {"a": "b"}, "condition": "s"})
        sr.save_rule(str(tmp_path), text)
        assert sr.save_rule(str(tmp_path), text)["data"]["files"][0]["status"] == "unchanged"
        changed = _text({"s": {"a": "c"}, "condition": "s"})
        with pytest.raises(sr.SigmaError, match="not overwritten"):
            sr.save_rule(str(tmp_path), changed)
        assert yaml.safe_load(next(tmp_path.iterdir()).read_text())["detection"]["s"] == {"a": "b"}

    def test_the_file_name_cannot_leave_the_directory(self, tmp_path):
        staging = tmp_path / "staging"
        staging.mkdir()
        text = _text({"s": {"a": "b"}, "condition": "s"}, title="../../etc/cron.d/x")
        name = sr.save_rule(str(staging), text)["data"]["files"][0]["file"]
        assert name == "etc-cron-d-x-11111111.yml" and [p.name for p in tmp_path.iterdir()] == ["staging"]

    def test_a_symlink_planted_at_the_target_is_not_followed(self, tmp_path):
        staging, outside = tmp_path / "staging", tmp_path / "outside.txt"
        staging.mkdir()
        outside.write_text("keep")
        (staging / "t-11111111.yml").symlink_to(outside)
        with pytest.raises(sr.SigmaError, match="not overwritten"):
            sr.save_rule(str(staging), _text({"s": {"a": "b"}, "condition": "s"}))
        assert outside.read_text() == "keep"

    @pytest.mark.parametrize(
        "text,message",
        [
            (_text({"s": {"a|base64": "b"}, "condition": "s"}), "not supported"),
            (_text({"s": {"a": "b"}, "condition": "nope"}), "not a selection"),
            ("title: T\nlogsource: {product: w}\ndetection: {s: {a: b}, condition: s}\nlevel: low\n", "needs a UUID"),
        ],
    )
    def test_an_invalid_rule_is_not_saved(self, tmp_path, text, message):
        with pytest.raises(sr.SigmaError, match=message):
            sr.save_rule(str(tmp_path), text)
        assert list(tmp_path.iterdir()) == []

    def test_a_full_directory_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sr, "MAX_STAGED_FILES", 2)
        (tmp_path / "a.yml").write_text("x")
        (tmp_path / "b.json").write_text("x")
        with pytest.raises(sr.SigmaError, match="clear it"):
            sr.save_rule(str(tmp_path), _text({"s": {"a": "b"}, "condition": "s"}))


# ---------------------------------------------------------------------- the tools


def _session(*scopes):
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=list(scopes)
    )
    return session


async def _call(monkeypatch, tool, arguments, client, *scopes):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    tools = set(mcp_server.config.ENABLED_TOOLS) | {"save_sigma_rule"}
    monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
    session = _session(*(scopes or ("wazuh:read",)))
    result = await mcp_server.handle_tools_call({"name": tool, "arguments": arguments}, session)
    return result["isError"], result["content"][0]["text"]


def _body(text):
    return json.loads(text.split("\n", 1)[1].split("\n\n[Result completeness")[0])["data"]


class TestTools:
    @pytest.mark.asyncio
    async def test_test_sigma_rule(self, monkeypatch):
        indexer = _Indexer([_alert(1)], CAPS4)
        error, text = await _call(monkeypatch, "test_sigma_rule", {"rule": GOOD, "time_range": "7d"}, _Client(indexer))
        data = _body(text)
        assert not error and text.startswith("Sigma Rule Check:") and data["valid"] and data["run"]["matches"] == 1
        assert indexer.searches[0][1]["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"] == "now-7d"

    @pytest.mark.asyncio
    async def test_run_false_does_not_search(self, monkeypatch):
        indexer = _Indexer(caps=CAPS4)
        arguments = {"rule": GOOD, "run": False, "monitor_interval_minutes": 15}
        error, text = await _call(monkeypatch, "test_sigma_rule", arguments, _Client(indexer))
        data = _body(text)
        assert not error and indexer.searches == [] and "run" not in data
        assert data["monitor"]["schedule"]["period"]["interval"] == 15

    @pytest.mark.asyncio
    async def test_a_broken_rule_is_an_answer_the_model_can_act_on(self, monkeypatch):
        error, text = await _call(monkeypatch, "test_sigma_rule", {"rule": "title: [oops"}, _Client(_Indexer()))
        assert error and "not valid YAML at line 1" in text
        bad = _text({"s": {"a|base64": "x"}, "condition": "s"})
        error, text = await _call(monkeypatch, "test_sigma_rule", {"rule": bad}, _Client(_Indexer(caps={})))
        assert not error and _body(text)["valid"] is False and "base64" in _body(text)["errors"][0]

    @pytest.mark.parametrize(
        "arguments",
        [{"rule": GOOD, "source": "archives"}, {"rule": GOOD, "limit": 50}, {"rule": GOOD, "run": "yes"}]
        + [{"rule": GOOD, "monitor_interval_minutes": 0}, {"rule": GOOD, "nope": 1}, {}],
    )
    @pytest.mark.asyncio
    async def test_bad_arguments(self, monkeypatch, arguments):
        indexer = _Indexer(caps=CAPS4)
        error, _ = await _call(monkeypatch, "test_sigma_rule", arguments, _Client(indexer))
        assert error and indexer.searches == []

    @pytest.mark.asyncio
    async def test_draft_sigma_rule(self, monkeypatch):
        indexer = _Indexer([_alert(n) for n in range(1, 5)])
        arguments = {"rule_id": "5710", "fields": ["data.srcuser"], "time_range": "7d"}
        error, text = await _call(monkeypatch, "draft_sigma_rule", arguments, _Client(indexer))
        assert not error and text.startswith("Sigma Rule Draft:")
        assert yaml.safe_load(_body(text)["rule"])["detection"]["selection"] == {"data.srcuser": "admin"}

    @pytest.mark.parametrize(
        "arguments", [{}, {"rule_id": "5710", "fields": []}, {"rule_id": "5710", "fields": ["a b"]}]
    )
    @pytest.mark.asyncio
    async def test_draft_bad_arguments(self, monkeypatch, arguments):
        error, _ = await _call(monkeypatch, "draft_sigma_rule", arguments, _Client(_Indexer()))
        assert error

    @pytest.mark.asyncio
    async def test_draft_needs_the_indexer(self, monkeypatch):
        error, text = await _call(monkeypatch, "draft_sigma_rule", {"rule_id": "5710"}, _Client(None))
        assert error and "WAZUH_INDEXER_HOST" in text

    @pytest.mark.asyncio
    async def test_save_needs_the_write_scope(self, monkeypatch, tmp_path):
        monkeypatch.setattr(mcp_server, "sigma_staging", str(tmp_path))
        error, text = await _call(monkeypatch, "save_sigma_rule", {"rule": GOOD}, _Client(_Indexer(caps=CAPS4)))
        assert error and "Insufficient permissions" in text and list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_save_waits_for_confirmation_when_the_server_requires_it(self, monkeypatch, tmp_path):
        monkeypatch.setattr(mcp_server, "sigma_staging", str(tmp_path))
        monkeypatch.setattr(mcp_server, "_require_action_confirmation", lambda: True)
        client, scopes = _Client(_Indexer(caps=CAPS4)), ("wazuh:read", "wazuh:write")
        error, text = await _call(monkeypatch, "save_sigma_rule", {"rule": GOOD}, client, *scopes)
        assert error and "confirm" in text and list(tmp_path.iterdir()) == []
        error, _ = await _call(monkeypatch, "save_sigma_rule", {"rule": GOOD, "confirm": True}, client, *scopes)
        assert not error and [p.name for p in tmp_path.iterdir()] == ["t-11111111.yml"]

    @pytest.mark.asyncio
    async def test_save_is_listed_for_write_tokens_only_and_carries_confirm(self, monkeypatch):
        tools = set(mcp_server.config.ENABLED_TOOLS) | {"save_sigma_rule"}
        monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
        listed = {t["name"]: t for t in (await mcp_server.handle_tools_list({}, _session("wazuh:read")))["tools"]}
        assert "save_sigma_rule" not in listed and {"draft_sigma_rule", "test_sigma_rule"} <= set(listed)
        scopes = ("wazuh:read", "wazuh:write")
        listed = {t["name"]: t for t in (await mcp_server.handle_tools_list({}, _session(*scopes)))["tools"]}
        save = listed["save_sigma_rule"]
        assert save["inputSchema"]["properties"]["confirm"]["type"] == "boolean"
        assert save["annotations"]["destructiveHint"] is False and save["inputSchema"]["additionalProperties"] is False

    @pytest.mark.asyncio
    async def test_save_writes_only_to_the_staging_directory(self, monkeypatch, tmp_path):
        monkeypatch.setattr(mcp_server, "sigma_staging", str(tmp_path))
        monkeypatch.setattr(mcp_server, "_require_action_confirmation", lambda: False)
        indexer = _Indexer(caps=CAPS4)
        arguments = {"rule": GOOD, "monitor_interval_minutes": 5}
        error, text = await _call(
            monkeypatch, "save_sigma_rule", arguments, _Client(indexer), "wazuh:read", "wazuh:write"
        )
        assert not error and text.startswith("Sigma Rule Saved:"), text
        assert sorted(p.name for p in tmp_path.iterdir()) == ["t-11111111.monitor.json", "t-11111111.yml"]
        assert indexer.searches == []  # saving never runs the rule
        monitor = json.loads((tmp_path / "t-11111111.monitor.json").read_text())
        assert monitor["enabled"] is False and monitor["inputs"][0]["search"]["indices"] == ["wazuh-alerts-*"]

    @pytest.mark.asyncio
    async def test_save_is_refused_when_staging_is_off_or_the_rule_is_bad(self, monkeypatch, tmp_path):
        monkeypatch.setattr(mcp_server, "_require_action_confirmation", lambda: False)
        client, scopes = _Client(_Indexer(caps=CAPS4)), ("wazuh:read", "wazuh:write")
        monkeypatch.setattr(mcp_server, "sigma_staging", None)
        error, text = await _call(monkeypatch, "save_sigma_rule", {"rule": GOOD}, client, *scopes)
        assert error and "WAZUH_SIGMA_STAGING_DIR" in text
        monkeypatch.setattr(mcp_server, "sigma_staging", str(tmp_path))
        bad = _text({"s": {"a": "b"}, "condition": "s"}, level="urgent")
        error, text = await _call(monkeypatch, "save_sigma_rule", {"rule": bad}, client, *scopes)
        assert error and "was not saved" in text and list(tmp_path.iterdir()) == []


class TestExposure:
    def test_save_is_listed_only_with_a_staging_directory(self, monkeypatch, tmp_path):
        monkeypatch.delenv("WAZUH_SIGMA_STAGING_DIR", raising=False)
        tools = ServerConfig.from_env().ENABLED_TOOLS
        assert "save_sigma_rule" not in tools and {"draft_sigma_rule", "test_sigma_rule"} <= tools
        monkeypatch.setenv("WAZUH_SIGMA_STAGING_DIR", str(tmp_path))
        assert "save_sigma_rule" in ServerConfig.from_env().ENABLED_TOOLS

    def test_scopes_and_annotations(self):
        assert "save_sigma_rule" in mcp_server.WRITE_SCOPE_TOOLS
        assert {"draft_sigma_rule", "test_sigma_rule"} <= mcp_server.READ_SCOPE_TOOLS
        saved = tool_annotations("save_sigma_rule", mcp_server.WRITE_SCOPE_TOOLS)
        assert saved["readOnlyHint"] is False and saved["destructiveHint"] is False
        assert tool_annotations("test_sigma_rule", mcp_server.WRITE_SCOPE_TOOLS)["readOnlyHint"] is True
        assert tool_annotations("wazuh_block_ip", mcp_server.WRITE_SCOPE_TOOLS)["destructiveHint"] is True


class TestConditionCannotBeMadeExpensive:
    def test_a_pattern_with_many_stars_is_matched_in_linear_time(self):
        import time

        name = "a" * 60
        started = time.perf_counter()
        with pytest.raises(sr.SigmaError, match="matches no selection"):
            sr.to_query(_rule({name: {"data.x": "1"}, "condition": "1 of " + "a*" * 30 + "b"}), 4)
        assert time.perf_counter() - started < 1

    @pytest.mark.parametrize(
        "pattern,name,expected",
        [
            ("sel_*", "sel_a", True),
            ("*", "anything", True),
            ("*_a", "sel_a", True),
            ("s*_*a", "sel_a", True),
            ("sel_a", "sel_a", True),
            ("sel_*", "filter_a", False),
            ("sel_a*b", "sel_a", False),
            ("", "x", False),
            ("a**", "a", True),
        ],
    )
    def test_glob(self, pattern, name, expected):
        assert sr._glob(pattern, name) is expected

    def test_naming_a_big_selection_many_times_is_refused(self):
        big = {"data.x": [f"v{i}" for i in range(250)]}
        with pytest.raises(sr.SigmaError, match="expands to more than 600 clauses"):
            sr.to_query(_rule({"s": big, "condition": " or ".join(["s"] * 3500)}), 4)
        with pytest.raises(sr.SigmaError, match="expands to more than 600 clauses"):
            sr.to_query(_rule({"s": big, "condition": ["s", "s", "s"]}), 4)
        sr.to_query(_rule({"s": big, "condition": "s and not s"}), 4)  # twice is fine
