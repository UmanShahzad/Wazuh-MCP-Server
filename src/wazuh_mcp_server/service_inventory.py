"""Fleet-wide search of the service inventory (#221).

`get_agent_services` lists the services of one agent. "Which hosts have IIS installed, running
or not?" asked that way costs one Manager request per agent. This asks the service inventory
index once, for all agents.

The data is the syscollector service inventory the Manager writes to the Indexer:
`wazuh-states-inventory-services-<cluster>` on Wazuh 4.14 and later, and the
`wazuh-states-inventory-services` alias on 5.x. The fields are the same on both except for the
agent's (`agent.*` on 4.x, `wazuh.agent.*` on 5.x). The scope, OS filter and coverage report
are shared with the package search (software_inventory).

On Windows `service.id` is the service's own name (W3SVC) and `service.name` is the display
name, which is in the language of the installation. On Linux and macOS the unit or job name is
in `service.id` as well, so the identifier is what groups and exact matches use.

It is an inventory, not a live view: a service stopped since the last scan still shows its old
state.

Sources: wazuh/wazuh v4.14.1 `inventory_harvester/indexer/template/wazuh-states-inventory-services.json`
and wazuh-indexer-plugins v5.0.0 `templates/states/inventory-services.json`.
"""

from typing import Any, Dict, List, Optional

from wazuh_mcp_server import software_inventory as inventory
from wazuh_mcp_server.api import wcs

V4_SERVICES_INDEX = "wazuh-states-inventory-services-*"
GROUPS = ("service", "agent")
MAX_WINDOW = inventory.MAX_WINDOW
# Agents and states listed per service when grouping by service
AGENTS_PER_SERVICE = 50
STATES_PER_SERVICE = 10


def build_body(
    v5: bool,
    scope: List[Dict[str, Any]],
    match: List[Dict[str, Any]],
    group_by: Optional[str],
    limit: int,
    offset: int,
    coverage: bool,
) -> Dict[str, Any]:
    """The search request. `scope` selects agents, `match` selects services on them."""
    f = inventory._fields(v5)
    agents = {"cardinality": {"field": f["id"], "precision_threshold": inventory.AGENT_PRECISION}}
    aggs: Dict[str, Any] = {"agents": agents}
    if coverage:
        aggs["scope"] = inventory.scope_aggregation(v5, scope)
    body: Dict[str, Any] = {"query": {"bool": {"filter": scope + match}}, "track_total_hits": True, "aggs": aggs}
    if group_by:
        body["size"] = 0
        order = [{"_count": "desc"}, {"_key": "asc"}]
        size = offset + limit + 1  # one more than the page, to know whether there are further groups
        if group_by == "service":
            aggs["groups"] = {
                "terms": {"field": "service.id", "size": size, "order": order},
                "aggs": {
                    "agents": agents,
                    "agent_names": {"terms": {"field": f["name"], "size": AGENTS_PER_SERVICE}},
                    "states": {"terms": {"field": "service.state", "size": STATES_PER_SERVICE}},
                },
            }
            aggs["group_count"] = {
                "cardinality": {"field": "service.id", "precision_threshold": inventory.AGENT_PRECISION}
            }
        else:
            aggs["groups"] = {
                "terms": {"field": f["id"], "size": size, "order": order},
                "aggs": {"name": {"terms": {"field": f["name"], "size": 1}}},
            }
    else:
        body["size"] = limit
        body["from"] = offset
        body["sort"] = [
            {"service.id": {"order": "asc", "missing": "_last"}},
            {f["id"]: "asc"},
            {"service.name": {"order": "asc", "missing": "_last"}},
        ]
        body["_source"] = [
            "service.id",
            "service.name",
            "service.description",
            "service.state",
            "service.sub_state",
            "service.start_type",
            "service.enabled",
            "service.type",
            "process.pid",
            "process.executable",
            "process.user.name",
            "file.path",
            "state.modified_at",
            f["id"],
            f["name"],
            f["ip"],
            f["os"],
        ]
    return body


def _row(source: Dict[str, Any], f: Dict[str, str]) -> Dict[str, Any]:
    service = source.get("service") or {}
    process = source.get("process") or {}
    row: Dict[str, Any] = {
        "agent_id": inventory._get(source, f["id"]),
        "agent_name": inventory._get(source, f["name"]),
        "agent_ip": inventory._get(source, f["ip"]),
        "service_id": service.get("id"),
        "name": service.get("name"),
        "description": service.get("description"),
        "state": service.get("state"),
        "sub_state": service.get("sub_state"),
        "start_type": service.get("start_type"),
        "enabled": service.get("enabled"),
        "type": service.get("type"),
        "pid": process.get("pid"),
        "executable": process.get("executable") or inventory._get(source, "file.path"),
        "user": inventory._get(process, "user.name"),
    }
    os_info = inventory._get(source, f["os"])
    if isinstance(os_info, dict) and (os_info.get("name") or os_info.get("platform")):
        parts = (os_info.get("name") or os_info.get("platform"), os_info.get("version"))
        row["os"] = " ".join(str(v) for v in parts if v)
    modified = inventory._get(source, "state.modified_at")
    if modified:
        row["inventory_scan_time"] = modified
    return {k: v for k, v in row.items() if v not in (None, "")}


def _groups(group_by: str, buckets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for bucket in buckets:
        if group_by == "service":
            names = bucket.get("agent_names") or {}
            states = (bucket.get("states") or {}).get("buckets") or []
            row = {
                "service_id": bucket.get("key"),
                "records": bucket.get("doc_count", 0),
                "agents": (bucket.get("agents") or {}).get("value"),
                "states": {str(b.get("key")): b.get("doc_count", 0) for b in states},
                "agent_names": [b.get("key") for b in names.get("buckets") or []],
            }
            if names.get("sum_other_doc_count"):
                row["agent_names_not_listed"] = True
        else:
            names = (bucket.get("name") or {}).get("buckets") or []
            row = {
                "agent_id": bucket.get("key"),
                "agent_name": names[0].get("key") if names else None,
                "matches": bucket.get("doc_count", 0),
            }
        rows.append(row)
    return rows


async def search_services(
    client,
    service_id: Optional[str] = None,
    name_contains: Optional[str] = None,
    state: Optional[str] = None,
    start_type: Optional[str] = None,
    os_platform: Optional[str] = None,
    agent_id: Optional[str] = None,
    group_by: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    coverage: bool = True,
) -> Dict[str, Any]:
    """Search the service inventory of every agent. `client` is a WazuhClient with an Indexer."""
    indexer = client._indexer_client
    v5 = await indexer._is_v5()  # asks the Manager, and the indices while the Manager can't tell
    f = inventory._fields(v5)
    index = wcs.INVENTORY_INDEX["services"] if v5 else V4_SERVICES_INDEX

    scope, platform_agents = await inventory.scope_filter(indexer, v5, agent_id, os_platform)
    match: List[Dict[str, Any]] = []
    if service_id:
        match.append(inventory._equals("service.id", service_id))
    if name_contains:
        # The identifier or the display name: an analyst knows one or the other
        either = [inventory._contains("service.id", name_contains), inventory._contains("service.name", name_contains)]
        match.append({"bool": {"should": either, "minimum_should_match": 1}})
    if state:
        match.append(inventory._equals("service.state", state))
    if start_type:
        match.append(inventory._equals("service.start_type", start_type))

    data = await indexer.search_state_index(index, build_body(v5, scope, match, group_by, limit, offset, coverage))
    if data is None:
        raise ValueError(
            f"No service inventory index ({index}) is visible to the Indexer account. Wazuh collects services "
            "from 4.14.0 on, and writes the index once an agent of that version has reported; older versions "
            "have no service inventory at all. If the index exists, the account lacks read access."
        )

    aggs = data.get("aggregations") or {}
    hits = data.get("hits") or {}
    total = indexer._total_hits(hits)
    filters = {
        "service_id": service_id,
        "name_contains": name_contains,
        "state": state,
        "start_type": start_type,
        "os_platform": os_platform,
        "agent_id": agent_id,
    }
    result: Dict[str, Any] = {
        "wazuh_major_version": 5 if v5 else 4,
        "index": index,
        "filters": {k: v for k, v in filters.items() if v},
        "total_matches": total,
        "affected_agents": (aggs.get("agents") or {}).get("value", 0),
        "offset": offset,
    }
    if group_by:
        groups = aggs.get("groups") or {}
        buckets = groups.get("buckets") or []
        page = _groups(group_by, buckets[offset : offset + limit])
        result.update(group_by=group_by, returned=len(page))
        result["has_more"] = len(buckets) > offset + limit
        if group_by == "service":
            result["total_groups"] = (aggs.get("group_count") or {}).get("value")
        else:
            result["total_groups"] = result["affected_agents"]
        result["groups"] = page
    else:
        rows = [_row(hit.get("_source") or {}, f) for hit in hits.get("hits") or []]
        result.update(returned=len(rows), has_more=offset + len(rows) < total, services=rows)

    if coverage:
        result.update(
            await inventory.coverage_report(
                client, aggs, total, agent_id, os_platform, platform_agents, what="service", absent="installed"
            )
        )
    return {"data": result}
