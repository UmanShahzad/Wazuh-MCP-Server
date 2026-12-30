"""Which accounts are being attacked, from where, and whether a login then succeeded.

Failed logins are the commonest alert there is, and one at a time they say nothing. This groups
every authentication failure in a window by the account it was aimed at, and puts next to each
account what an analyst asks next: how many sources, which ones, on which hosts, and whether the
same account logged in successfully afterwards, and from one of the addresses that was also
failing.

Two Indexer aggregations, no documents fetched:

1. failures, grouped by account, with sources, hosts, first and last seen; and grouped by
   source with the number of distinct accounts it tried (one address against many accounts is
   password spraying, many addresses against one account is a distributed guess);
2. successes for the accounts found in 1.

What counts as a failure or a success is the rule groups Wazuh puts on authentication alerts
(authentication_failed, authentication_failures, invalid_login, win_authentication_failed;
authentication_success). On 5.x the same names are looked for in the rule's tags and category,
together with the schema's own event.category "authentication" and event.outcome.

The result orders accounts for review. It is not a verdict: a person who mistypes a password
and then gets it right looks the same as a guess that worked.
"""

from typing import Any, Dict, List, Optional, Tuple

from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX

FAILURE_GROUPS = ["authentication_failed", "authentication_failures", "invalid_login", "win_authentication_failed"]
SUCCESS_GROUPS = ["authentication_success"]
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
DEFAULT_MIN_FAILURES = 5
SOURCES_PER_ACCOUNT = 10
SUCCESS_SOURCES = 20
AGENTS_PER_ACCOUNT = 5
TOP_SOURCES = 20

SCHEMA = {
    4: {
        "ts": "timestamp",
        "agent_id": "agent.id",
        "agent_name": "agent.name",
        # sshd and PAM name the account dstuser, "invalid user" lines srcuser, Windows targetUserName
        "users": ["data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName"],
        "ips": ["data.srcip", "data.win.eventdata.ipAddress"],
    },
    5: {
        "ts": wcs.TIMESTAMP,
        "agent_id": wcs.AGENT_ID,
        "agent_name": wcs.AGENT_NAME,
        "users": ["user.name", "user.target.name", "source.user.name", "destination.user.name"],
        "ips": ["source.ip", "client.ip"],
    },
}
EMPTY_VALUES = frozenset({"", "-", "N/A", "(unknown)"})
RANK = {"success_from_failing_source": 0, "success_after_failures": 1, "failures_only": 2}
NOTE = (
    "A ranking for review, not a verdict. Counts are alerts: a rule that fires once for several failures "
    "counts once. success_after_failures also describes a person who mistyped a password. Sources and "
    "account counts are lower bounds when an alert carries the value in more than one field. Use "
    "get_entity_timeline on an account or address to see the events in order."
)


def outcome_clause(major: int, success: bool) -> Dict[str, Any]:
    """The filter for authentication failures, or successes."""
    groups = SUCCESS_GROUPS if success else FAILURE_GROUPS
    if major < 5:
        return {"terms": {"rule.groups": groups}}
    return {
        "bool": {
            "should": [
                {"terms": {"wazuh.rule.tags": groups}},
                {"terms": {"wazuh.rule.category": groups}},
                {
                    "bool": {
                        "filter": [
                            {"term": {"event.category": "authentication"}},
                            {"term": {"event.outcome": "success" if success else "failure"}},
                        ]
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def _filters(major: int, start: str, end: str, agent_id: Optional[str], success: bool) -> List[Dict[str, Any]]:
    s = SCHEMA[major]
    filters = [{"range": {s["ts"]: {"gte": start, "lte": end}}}, outcome_clause(major, success)]
    if agent_id:
        filters.append({"term": {s["agent_id"]: agent_id}})
    return filters


def _per_account(major: int, sources: int) -> Dict[str, Any]:
    s = SCHEMA[major]
    aggs: Dict[str, Any] = {
        "first": {"min": {"field": s["ts"]}},
        "last": {"max": {"field": s["ts"]}},
        "agents": {"terms": {"field": s["agent_name"], "size": AGENTS_PER_ACCOUNT}},
        "agent_count": {"cardinality": {"field": s["agent_id"]}},
    }
    for field in s["ips"]:
        aggs[f"src:{field}"] = {"terms": {"field": field, "size": sources}}
        aggs[f"src_count:{field}"] = {"cardinality": {"field": field}}
    return aggs


def failures_body(major: int, start: str, end: str, agent_id: Optional[str], candidates: int) -> Dict[str, Any]:
    """Failures in the window by account, and by source with the accounts each tried."""
    s = SCHEMA[major]
    aggs: Dict[str, Any] = {
        f"by:{field}": {"terms": {"field": field, "size": candidates}, "aggs": _per_account(major, SOURCES_PER_ACCOUNT)}
        for field in s["users"]
    }
    for field in s["ips"]:
        aggs[f"ip:{field}"] = {
            "terms": {"field": field, "size": TOP_SOURCES},
            "aggs": {f"users:{user}": {"cardinality": {"field": user}} for user in s["users"]},
        }
    query = {"bool": {"filter": _filters(major, start, end, agent_id, success=False)}}
    return {"size": 0, "track_total_hits": True, "query": query, "aggs": aggs}


def successes_body(major: int, start: str, end: str, agent_id: Optional[str], accounts: List[str]) -> Dict[str, Any]:
    """Successful logins in the window for exactly these accounts."""
    s = SCHEMA[major]
    filters = _filters(major, start, end, agent_id, success=True)
    filters.append(
        {"bool": {"should": [{"terms": {field: accounts}} for field in s["users"]], "minimum_should_match": 1}}
    )
    aggs = {
        f"by:{field}": {
            "terms": {"field": field, "size": len(accounts), "include": accounts},
            "aggs": _per_account(major, SUCCESS_SOURCES),
        }
        for field in s["users"]
    }
    return {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": filters}}, "aggs": aggs}


def _key(bucket: Dict[str, Any]) -> str:
    return str(bucket.get("key_as_string") or bucket.get("key") or "").strip()


def _buckets(aggs: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    return (aggs.get(name) or {}).get("buckets") or []


def _moment(agg: Any) -> Optional[Tuple[float, str]]:
    """(epoch milliseconds, as written) of a min or max aggregation, or None when it had no value."""
    if not isinstance(agg, dict) or agg.get("value") is None:
        return None
    return float(agg["value"]), str(agg.get("value_as_string") or agg["value"])


def _merge(response: Dict[str, Any], major: int) -> Dict[str, Dict[str, Any]]:
    """account -> {count, first, last, agents, agent_count, sources, source_count} across its fields.

    An alert that names the account in two fields is in two buckets. Counts take the larger of
    the two, so they are lower bounds and never double counts.
    """
    s = SCHEMA[major]
    accounts: Dict[str, Dict[str, Any]] = {}
    aggs = response.get("aggregations") or {}
    for field in s["users"]:
        for bucket in _buckets(aggs, f"by:{field}"):
            name = _key(bucket)
            if name in EMPTY_VALUES:
                continue
            row = accounts.setdefault(
                name,
                {
                    "count": 0,
                    "first": None,
                    "last": None,
                    "agents": {},
                    "agent_count": 0,
                    "sources": {},
                    "source_count": 0,
                },
            )
            row["count"] = max(row["count"], bucket.get("doc_count", 0))
            first, last = _moment(bucket.get("first")), _moment(bucket.get("last"))
            if first and (row["first"] is None or first < row["first"]):
                row["first"] = first
            if last and (row["last"] is None or last > row["last"]):
                row["last"] = last
            for agent in _buckets(bucket, "agents"):
                key = _key(agent)
                row["agents"][key] = max(row["agents"].get(key, 0), agent.get("doc_count", 0))
            row["agent_count"] = max(row["agent_count"], int((bucket.get("agent_count") or {}).get("value") or 0))
            distinct = 0
            for ip_field in s["ips"]:
                for source in _buckets(bucket, f"src:{ip_field}"):
                    key = _key(source)
                    if key not in EMPTY_VALUES:
                        row["sources"][key] = max(row["sources"].get(key, 0), source.get("doc_count", 0))
                # Different fields hold different alerts (a Linux and a Windows logon), so they add up
                distinct += int((bucket.get(f"src_count:{ip_field}") or {}).get("value") or 0)
            row["source_count"] = max(row["source_count"], distinct, len(row["sources"]))
    return accounts


def _ranked(counts: Dict[str, int], label: str, size: int) -> List[Dict[str, Any]]:
    return [{"ip": ip, label: n} for ip, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:size]]


def _top_sources(response: Dict[str, Any], major: int) -> List[Dict[str, Any]]:
    """Sources by the number of distinct accounts they failed against."""
    s = SCHEMA[major]
    found: Dict[str, Dict[str, int]] = {}
    for field in s["ips"]:
        for bucket in _buckets(response.get("aggregations") or {}, f"ip:{field}"):
            ip = _key(bucket)
            if ip in EMPTY_VALUES:
                continue
            row = found.setdefault(ip, {"failures": 0, "accounts": 0})
            row["failures"] = max(row["failures"], bucket.get("doc_count", 0))
            accounts = max(int((bucket.get(f"users:{user}") or {}).get("value") or 0) for user in s["users"])
            row["accounts"] = max(row["accounts"], accounts)
    rows = [{"ip": ip, **row} for ip, row in found.items()]
    rows.sort(key=lambda r: (-r["accounts"], -r["failures"], r["ip"]))
    return rows[:TOP_SOURCES]


def describe(name: str, failed: Dict[str, Any], succeeded: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """One account's row."""
    row: Dict[str, Any] = {
        "user": name,
        "assessment": "failures_only",
        "failures": failed["count"],
        "first_failure": failed["first"][1] if failed["first"] else None,
        "last_failure": failed["last"][1] if failed["last"] else None,
        "sources": failed["source_count"],
        "top_sources": _ranked(failed["sources"], "failures", SOURCES_PER_ACCOUNT),
        "agents": [k for k, _ in sorted(failed["agents"].items(), key=lambda kv: (-kv[1], kv[0]))],
        "agent_count": max(failed["agent_count"], len(failed["agents"])),
        "successes": 0,
    }
    if not succeeded or not succeeded["count"]:
        return row
    row["successes"] = succeeded["count"]
    row["first_success"] = succeeded["first"][1] if succeeded["first"] else None
    row["last_success"] = succeeded["last"][1] if succeeded["last"] else None
    row["success_sources"] = _ranked(succeeded["sources"], "logins", SUCCESS_SOURCES)
    row["success_agents"] = [k for k, _ in sorted(succeeded["agents"].items(), key=lambda kv: (-kv[1], kv[0]))]
    after = bool(failed["first"] and succeeded["last"] and succeeded["last"][0] > failed["first"][0])
    both = sorted(set(failed["sources"]) & set(succeeded["sources"]))
    if not after:
        return row  # logged in, then the failures began: nothing was guessed
    row["assessment"] = "success_after_failures"
    if both:
        # Compared over the most active sources of each side, so an address can be missed, not invented
        row["assessment"] = "success_from_failing_source"
        row["success_sources_that_also_failed"] = both
    return row


async def find_targets(
    client,
    start: str,
    end: str,
    agent_id: Optional[str] = None,
    min_failures: int = DEFAULT_MIN_FAILURES,
    only_with_success: bool = False,
    include_machine_accounts: bool = False,
    limit: int = DEFAULT_LIMIT,
) -> Dict[str, Any]:
    """Accounts ranked for review. `client` is a WazuhClient with an Indexer configured."""
    major = 5 if await client.data_is_v5() else 4
    indexer = client._indexer_client
    index = wcs.FINDINGS_INDEX if major >= 5 else ALERTS_INDEX
    candidates = min(max(limit * 5, 50), 500)

    async def run(body: Dict[str, Any]) -> Dict[str, Any]:
        if major >= 5:
            body["query"] = indexer._without_ar_requests(body["query"])
        return await indexer._aggregate(index, body)

    response = await run(failures_body(major, start, end, agent_id, candidates))
    total = (response.get("hits") or {}).get("total")
    total = total.get("value", 0) if isinstance(total, dict) else (total or 0)

    failed = {
        name: row
        for name, row in _merge(response, major).items()
        if row["count"] >= min_failures and (include_machine_accounts or not name.endswith("$"))
    }
    succeeded: Dict[str, Dict[str, Any]] = {}
    if failed:
        succeeded = _merge(await run(successes_body(major, start, end, agent_id, sorted(failed))), major)

    rows = [describe(name, row, succeeded.get(name)) for name, row in failed.items()]
    if only_with_success:
        rows = [row for row in rows if row["successes"]]
    rows.sort(key=lambda r: (RANK[r["assessment"]], -r["failures"], r["user"]))

    data: Dict[str, Any] = {
        "window": {"start": start, "end": end},
        "wazuh_major_version": major,
        "failed_logins": total,
        "min_failures": min_failures,
        "accounts_found": len(rows),
        "accounts_with_success": sum(1 for row in rows if row["successes"]),
        "accounts": rows[:limit],
        "top_sources": _top_sources(response, major),
        "assessments": {
            "success_from_failing_source": "the account logged in from an address that also failed against it in the window",
            "success_after_failures": "the account logged in after its first failure in the window",
            "failures_only": "no successful login for the account in the window",
        },
        "note": NOTE,
    }
    if agent_id:
        data["agent_id"] = agent_id
    aggs = response.get("aggregations") or {}
    if any(len(_buckets(aggs, f"by:{field}")) >= candidates for field in SCHEMA[major]["users"]):
        data["candidates_examined"] = candidates
        data["note"] += (
            f" Only the {candidates} accounts with the most failures per field were examined; narrow the window "
            "or give agent_id to see the rest."
        )
    return {"data": data}
