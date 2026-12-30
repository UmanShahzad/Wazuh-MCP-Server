"""Sigma rules as drafts: write one from a pattern of alerts, check it, try it, stage it.

Nothing here changes detection. A rule is text until an operator installs it:

- draft_rule reads alerts that already fired and proposes a rule from the fields they share;
- check_rule validates a rule, turns it into an Indexer query, optionally runs that query over a
  time window to show what it would have matched, and can return an Alerting monitor definition
  (disabled, without actions) for the operator to create;
- save_rule writes the rule, and the monitor definition if asked, to WAZUH_SIGMA_STAGING_DIR and
  nowhere else. It never overwrites a file and never touches the Manager or the Indexer.

Field names in a rule are index field names, used as written: wazuh-alerts-* fields on Wazuh 4.x
(data.srcip, syscheck.path, data.win.eventdata.image), WCS fields on 5.x (source.ip,
process.command_line). The supported part of the Sigma specification is the detection section
with the modifiers in MODIFIERS and boolean conditions; correlations, aggregations in conditions
and the other modifiers are rejected by name, never silently ignored.
"""

import hashlib
import ipaddress
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from wazuh_mcp_server.alert_trends import SCHEMA
from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX
from wazuh_mcp_server.config import env_directory

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("wazuh_mcp_server.audit")

MAX_RULE_CHARS = 20_000
MAX_CLAUSES = 300
MAX_CONDITION_CLAUSES = 600  # clauses the condition may reference, counting each use of a selection
MAX_DEPTH = 20
MAX_REGEX_CHARS = 200
MAX_STAGED_FILES = 1000
SOURCES = ("alerts", "events")
LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
MODIFIERS = ("contains", "startswith", "endswith", "all", "re", "i", "cidr", "exists", "gt", "gte", "lt", "lte")
KNOWN_KEYS = frozenset(
    "title id related name taxonomy status description license author references date modified logsource "
    "detection fields falsepositives level tags scope".split()
)
LOG_FIELD = {4: "full_log", 5: "message"}
TEXT_TYPES = frozenset({"text", "match_only_text"})
# The types that take case_insensitive. An ip, date or numeric field refuses a query that has it
STRING_TYPES = TEXT_TYPES | {"keyword", "constant_keyword", "wildcard", "flat_object"}
SAMPLE_ALERTS = 200
DRAFT_FIELDS = 8
DRAFT_FEW_VALUES = 5
VALUE_CHARS = 200
# Who and when, not what: these never belong in a rule drafted from alerts
DRAFT_SKIP = {
    4: (
        "agent.",
        "manager.",
        "cluster.",
        "rule.",
        "decoder.",
        "predecoder.",
        "input.",
        "GeoLocation.",
        "data.aws.log_info.",
    ),
    5: (
        "agent.",
        "wazuh.",
        "host.",
        "ecs.",
        "event.ingested",
        "event.created",
        "event.id",
        "event.original",
        "related.",
        "log.",
        "observer.",
        "tags",
    ),
}
DRAFT_SKIP_EXACT = {
    4: frozenset(
        {
            "id",
            "timestamp",
            "@timestamp",
            "location",
            "full_log",
            "previous_output",
            "previous_log",
            "data.timestamp",
            "syscheck.event",
            "syscheck.mode",
        }
    ),
    5: frozenset({"@timestamp", "message"}),
}
MONITOR_SEVERITY = {"critical": "1", "high": "2", "medium": "3", "low": "4", "informational": "5"}

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FIELD = re.compile(r"[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,199}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_TAG = re.compile(r"[a-z0-9_-]+\.[a-z0-9._-]+")
_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


class SigmaError(ValueError):
    """The rule cannot be used as written. The message says what to change."""


class _Loader(yaml.SafeLoader):
    """safe_load without aliases, which a small document can use to expand into a huge one."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise SigmaError("YAML aliases (*name) are not accepted; quote values that start with *")
        return super().compose_node(parent, index)


def parse(text: Any) -> Dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        raise SigmaError("the rule is empty; pass the rule as YAML text")
    if len(text) > MAX_RULE_CHARS:
        raise SigmaError(f"the rule is {len(text)} characters; the limit is {MAX_RULE_CHARS}")
    try:
        documents = list(yaml.load_all(text, Loader=_Loader))  # noqa: S506 - _Loader is a SafeLoader
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise SigmaError(f"not valid YAML{where}: {getattr(e, 'problem', None) or 'syntax error'}") from e
    documents = [d for d in documents if d is not None]
    if len(documents) != 1:
        raise SigmaError("one rule at a time: the text holds no document or several (--- separators)")
    if not isinstance(documents[0], dict):
        raise SigmaError("a rule is a YAML mapping with title, logsource and detection")
    return documents[0]


# ---------------------------------------------------------------------- validation


def validate(rule: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """(errors, warnings) for the parts of a rule that do not depend on the index."""
    errors: List[str] = []
    warnings: List[str] = []
    title = rule.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("title: required, a short string")
    elif len(title) > 256:
        errors.append("title: at most 256 characters")
    rule_id = rule.get("id")
    if rule_id is None:
        warnings.append("id: missing; add a UUID so the rule can be tracked")
    elif not isinstance(rule_id, str) or not _UUID.fullmatch(rule_id):
        errors.append("id: must be a UUID")
    if "status" in rule and rule["status"] not in STATUSES:
        warnings.append(f"status: '{rule['status']}' is not one of {', '.join(STATUSES)}")
    if "level" in rule and rule["level"] not in LEVELS:
        errors.append(f"level: must be one of {', '.join(LEVELS)}")
    elif "level" not in rule:
        warnings.append("level: missing")
    logsource = rule.get("logsource")
    if not isinstance(logsource, dict) or not any(
        isinstance(logsource.get(k), str) for k in ("category", "product", "service")
    ):
        errors.append("logsource: required, a mapping with category, product or service")
    tags = rule.get("tags")
    if tags is not None:
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            errors.append("tags: must be a list of strings")
        else:
            odd = [t for t in tags if not _TAG.fullmatch(t)]
            if odd:
                warnings.append(f"tags: not in namespace.value form: {', '.join(odd[:5])}")
    for key in ("correlation", "filter"):
        if key in rule:
            errors.append(f"{key}: Sigma {key} rules are not supported, only detection rules")
    unknown = sorted(
        k for k in rule if isinstance(k, str) and k not in KNOWN_KEYS and k not in ("correlation", "filter")
    )
    if unknown:
        warnings.append(f"custom fields kept as they are: {', '.join(unknown[:10])}")
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        errors.append("detection: required, a mapping of selections and a condition")
        return errors, warnings
    if "timeframe" in detection:
        errors.append("detection.timeframe: not supported; time-based correlation needs a correlation engine")
    condition = detection.get("condition")
    conditions = condition if isinstance(condition, list) else [condition]
    if not conditions or not all(isinstance(c, str) and c.strip() for c in conditions):
        errors.append("detection.condition: required, a string such as 'selection and not filter'")
    selections = [k for k in detection if k not in ("condition", "timeframe")]
    if not selections:
        errors.append("detection: no selection is defined")
    for name in selections:
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            errors.append(f"detection.{name}: selection names are letters, digits and _")
    return errors, warnings


# ---------------------------------------------------------------------- values


def _split_wildcards(value: str) -> List[Tuple[str, str]]:
    """A Sigma string as [("text", literal) | ("wild", "*" or "?")]; \\* \\? \\\\ are literals."""
    parts: List[Tuple[str, str]] = []
    literal = ""
    i = 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            literal += value[i + 1]
            i += 2
            continue
        if char in "*?":
            if literal:
                parts.append(("text", literal))
                literal = ""
            parts.append(("wild", char))
        else:
            literal += char
        i += 1
    if literal:
        parts.append(("text", literal))
    return parts


def _wildcard_pattern(parts: List[Tuple[str, str]]) -> str:
    return "".join(text if kind == "wild" else re.sub(r"([\\*?])", r"\\\1", text) for kind, text in parts)


def _plain(parts: List[Tuple[str, str]]) -> str:
    return "".join(text for kind, text in parts if kind == "text")


def _no_pattern_on_ip(name: str, what: str) -> SigmaError:
    return SigmaError(f"{name}: {what} cannot be used on an ip field; match an address, or a network with {name}|cidr")


def _octet_prefix(network: ipaddress.IPv4Network) -> Optional[str]:
    """10.1.0.0/16 -> "10.1."; None when the prefix does not end on an octet."""
    if network.prefixlen % 8:
        return None
    octets = str(network.network_address).split(".")[: network.prefixlen // 8]
    return ".".join(octets) + ("." if network.prefixlen < 32 else "")


@dataclass
class _Build:
    major: int
    caps: Optional[Dict[str, Any]] = None  # field -> {type: ...} from _field_caps, or None when unknown
    warnings: List[str] = field(default_factory=list)
    fields: Set[str] = field(default_factory=set)
    clauses: int = 0

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def types(self, name: str) -> Set[str]:
        if self.caps is None:
            return set()
        return {t for t in (self.caps.get(name) or {}) if t != "unmapped"}

    def leaf(self, clause: Dict[str, Any]) -> Dict[str, Any]:
        self.clauses += 1
        if self.clauses > MAX_CLAUSES:
            raise SigmaError(f"the rule expands to more than {MAX_CLAUSES} conditions; split it")
        return clause

    # One value of one field
    def value(self, name: str, modifiers: List[str], value: Any) -> Dict[str, Any]:
        types = self.types(name)
        text_field = bool(types) and types <= TEXT_TYPES
        insensitive = "re" not in modifiers or "i" in modifiers
        if "exists" in modifiers:
            if not isinstance(value, bool):
                raise SigmaError(f"{name}|exists takes true or false")
            exists = {"exists": {"field": name}}
            return self.leaf(exists if value else {"bool": {"must_not": [exists]}})
        if value is None:
            return self.leaf({"bool": {"must_not": [{"exists": {"field": name}}]}})
        compare = [m for m in modifiers if m in ("gt", "gte", "lt", "lte")]
        if compare:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise SigmaError(f"{name}|{compare[0]} takes a number")
            return self.leaf({"range": {name: {compare[0]: value}}})
        if "cidr" in modifiers:
            return self.leaf(self.cidr(name, value, types))
        patterns = [m for m in modifiers if m in ("contains", "startswith", "endswith", "re")]
        if patterns and "ip" in types:
            raise _no_pattern_on_ip(name, patterns[0])
        if "re" in modifiers:
            if not isinstance(value, str) or not value or len(value) > MAX_REGEX_CHARS:
                raise SigmaError(f"{name}|re takes a pattern of at most {MAX_REGEX_CHARS} characters")
            self.warn(
                f"{name}|re runs as a Lucene regular expression: it must match the whole value, and \\d, \\w, "
                "lookarounds and ^ $ are not available. Regular expressions are slow on large indices"
            )
            return self.leaf({"regexp": {name: {"value": value, "case_insensitive": insensitive}}})
        if isinstance(value, bool) or isinstance(value, (int, float)):
            if any(m in modifiers for m in ("contains", "startswith", "endswith")):
                value = str(value)
            else:
                return self.leaf({"term": {name: value}})
        if not isinstance(value, str):
            raise SigmaError(f"{name}: values are strings, numbers, booleans or null, not {type(value).__name__}")
        parts = _split_wildcards(value)
        if text_field:
            # An analysed field has no whole value to compare with: a phrase is the nearest thing
            if any(kind == "wild" for kind, _ in parts) or any(m in modifiers for m in ("startswith", "endswith")):
                self.warn(
                    f"{name} is an analysed text field: wildcards and startswith/endswith are read as a phrase search"
                )
            phrase = " ".join(text for kind, text in parts if kind == "text").strip()
            if not phrase:
                raise SigmaError(f"{name}: nothing to search for besides wildcards")
            return self.leaf({"match_phrase": {name: phrase}})
        if "contains" in modifiers:
            parts = [("wild", "*"), *parts, ("wild", "*")]
        elif "startswith" in modifiers:
            parts = [*parts, ("wild", "*")]
        elif "endswith" in modifiers:
            parts = [("wild", "*"), *parts]
        wild = [kind == "wild" for kind, _ in parts]
        if not any(wild):
            if value == "" or not types <= STRING_TYPES:
                return self.leaf({"term": {name: _plain(parts)}})
            return self.leaf({"term": {name: {"value": _plain(parts), "case_insensitive": True}}})
        if not any(kind == "text" for kind, _ in parts):
            return self.leaf({"exists": {"field": name}})
        if "ip" in types:
            raise _no_pattern_on_ip(name, "wildcards")
        if wild.count(True) == 1 and wild[-1] and parts[-1][1] == "*":
            return self.leaf({"prefix": {name: {"value": _plain(parts), "case_insensitive": True}}})
        if wild[0]:
            self.warn(
                f"{name}: a pattern that starts with a wildcard scans every value of the field; it is slow on large indices"
            )
        return self.leaf({"wildcard": {name: {"value": _wildcard_pattern(parts), "case_insensitive": True}}})

    def cidr(self, name: str, value: Any, types: Set[str]) -> Dict[str, Any]:
        try:
            network = ipaddress.ip_network(str(value), strict=False)
        except ValueError as e:
            raise SigmaError(f"{name}|cidr: '{value}' is not a network such as 10.0.0.0/8") from e
        if "ip" in types:
            return {"term": {name: str(network)}}
        # A keyword field holds the address as text. Whole octets can still be matched as a prefix.
        prefix = _octet_prefix(network) if network.version == 4 else None
        if prefix is None:
            kind = ", ".join(sorted(types)) or "not an ip field"
            raise SigmaError(
                f"{name}|cidr: {name} is {kind} in this index, where only IPv4 networks of /8, /16, /24 or /32 "
                f"can be matched; '{value}' cannot"
            )
        if not types:
            self.warn(f"{name}|cidr: the type of {name} is unknown; matched as the text prefix '{prefix}'")
        if network.prefixlen == 32:
            return {"term": {name: prefix}}
        return {"prefix": {name: prefix}}

    # One "field|modifier: value(s)" line
    def item(self, key: Any, value: Any) -> Dict[str, Any]:
        if not isinstance(key, str) or not key:
            raise SigmaError("a selection maps field names to values; found a key that is not a field name")
        name, *modifiers = key.split("|")
        if not _FIELD.fullmatch(name):
            raise SigmaError(f"'{name}' is not a usable field name")
        for modifier in modifiers:
            if modifier not in MODIFIERS:
                raise SigmaError(
                    f"{name}|{modifier}: the modifier '{modifier}' is not supported. Supported: {', '.join(MODIFIERS)}"
                )
        if "i" in modifiers and "re" not in modifiers:
            raise SigmaError(f"{name}|i: the i modifier goes with re (matching is case-insensitive without it)")
        self.fields.add(name)
        if self.caps is not None and not self.types(name):
            self.warn(f"{name} is not a field of any index searched: this part of the rule cannot match")
        values = value if isinstance(value, list) else [value]
        if not values:
            raise SigmaError(f"{name}: the list of values is empty")
        clauses = [self.value(name, modifiers, v) for v in values]
        if len(clauses) == 1:
            return clauses[0]
        if "all" in modifiers:
            return {"bool": {"filter": clauses}}
        return {"bool": {"should": clauses, "minimum_should_match": 1}}

    def keywords(self, words: List[Any]) -> Dict[str, Any]:
        log = LOG_FIELD[self.major]
        self.fields.add(log)
        clauses = []
        for word in words:
            if isinstance(word, bool) or not isinstance(word, (str, int, float)):
                raise SigmaError("a keyword list holds strings")
            phrase = " ".join(text for kind, text in _split_wildcards(str(word)) if kind == "text").strip()
            if not phrase:
                raise SigmaError("a keyword holds nothing besides wildcards")
            clauses.append(self.leaf({"match_phrase": {log: phrase}}))
        self.warn(f"keywords are searched as phrases in {log}, the only full-text field of the log line")
        return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}

    def selection(self, name: str, body: Any) -> Dict[str, Any]:
        if isinstance(body, dict):
            if not body:
                raise SigmaError(f"detection.{name} is empty")
            clauses = [self.item(key, value) for key, value in body.items()]
            return clauses[0] if len(clauses) == 1 else {"bool": {"filter": clauses}}
        if isinstance(body, list) and body:
            if all(isinstance(entry, dict) for entry in body):
                clauses = [self.selection(name, entry) for entry in body]
                return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}
            if not any(isinstance(entry, (dict, list)) for entry in body):
                return self.keywords(body)
        raise SigmaError(
            f"detection.{name} must be a mapping of fields, a list of such mappings, or a list of keywords"
        )


# ---------------------------------------------------------------------- condition


def _glob(pattern: str, name: str) -> bool:
    """Whether name matches pattern, where * stands for any run of characters. Linear in the
    lengths: a regular expression built from the pattern backtracks exponentially on a*a*a*b."""
    p = n = 0
    star, mark = -1, 0
    while n < len(name):
        if p < len(pattern) and pattern[p] == "*":
            star, mark = p, n
            p += 1
        elif p < len(pattern) and pattern[p] == name[n]:
            p += 1
            n += 1
        elif star >= 0:
            mark += 1
            p, n = star + 1, mark
        else:
            return False
    return all(c == "*" for c in pattern[p:])


def _clauses(query: Any) -> int:
    """The leaf clauses of a built query."""
    if isinstance(query, list):
        return sum(_clauses(q) for q in query)
    if isinstance(query, dict) and "bool" in query:
        return sum(_clauses(part) for part in query["bool"].values() if isinstance(part, (list, dict)))
    return 1


class _Budget:
    """What the conditions of one rule have referenced so far. A selection is built once and
    its size is limited then, but a condition can name it any number of times."""

    def __init__(self, selections: Dict[str, Dict[str, Any]]):
        self.sizes = {name: _clauses(query) for name, query in selections.items()}
        self.spent = 0

    def use(self, name: str) -> None:
        self.spent += self.sizes[name]
        if self.spent > MAX_CONDITION_CLAUSES:
            raise SigmaError(
                f"the condition expands to more than {MAX_CONDITION_CLAUSES} clauses; "
                "name each selection fewer times or split the rule"
            )


class _Condition:
    """and / or / not / parentheses / "1 of name*" / "all of them" over the selections."""

    def __init__(self, text: str, selections: Dict[str, Dict[str, Any]], budget: Optional[_Budget] = None):
        self.budget = budget or _Budget(selections)
        if "|" in text:
            raise SigmaError(
                "aggregations in a condition (| count() ...) are not supported; they need a correlation engine"
            )
        self.tokens = _TOKEN.findall(text)
        if "".join(self.tokens) != re.sub(r"\s+", "", text):
            raise SigmaError("the condition could not be read")
        self.position = 0
        self.selections = selections
        self.used: Set[str] = set()

    def peek(self) -> Optional[str]:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SigmaError("the condition ends too early")
        self.position += 1
        return token

    def parse(self) -> Dict[str, Any]:
        query = self.either(0)
        if self.peek() is not None:
            raise SigmaError(f"unexpected '{self.peek()}' in the condition")
        return query

    def either(self, depth: int) -> Dict[str, Any]:
        if depth > MAX_DEPTH:
            raise SigmaError("the condition is nested too deeply")
        parts = [self.both(depth)]
        while (self.peek() or "").lower() == "or":
            self.take()
            parts.append(self.both(depth))
        return parts[0] if len(parts) == 1 else {"bool": {"should": parts, "minimum_should_match": 1}}

    def both(self, depth: int) -> Dict[str, Any]:
        parts = [self.single(depth)]
        while (self.peek() or "").lower() == "and":
            self.take()
            parts.append(self.single(depth))
        return parts[0] if len(parts) == 1 else {"bool": {"filter": parts}}

    def single(self, depth: int) -> Dict[str, Any]:
        if depth > MAX_DEPTH:
            raise SigmaError("the condition is nested too deeply")
        token = self.take()
        lower = token.lower()
        if lower == "not":
            return {"bool": {"must_not": [self.single(depth + 1)]}}
        if token == "(":
            query = self.either(depth + 1)
            if self.take() != ")":
                raise SigmaError("a parenthesis in the condition is not closed")
            return query
        if (lower in ("all", "any") or token.isdigit()) and (self.peek() or "").lower() == "of":
            self.take()
            return self.quantified(lower, self.take())
        if token in (")",) or lower in ("and", "or", "of"):
            raise SigmaError(f"unexpected '{token}' in the condition")
        if token not in self.selections:
            raise SigmaError(
                f"the condition names '{token}', which is not a selection ({', '.join(self.selections) or 'none'})"
            )
        self.used.add(token)
        self.budget.use(token)
        return self.selections[token]

    def quantified(self, quantity: str, target: str) -> Dict[str, Any]:
        if target.lower() == "them":
            names = [n for n in self.selections if not n.startswith("_")]
        else:
            if not re.fullmatch(r"[A-Za-z0-9_*]+", target):
                raise SigmaError(f"'{target}' is not a selection name or pattern")
            names = [n for n in self.selections if _glob(target, n)]
        if not names:
            raise SigmaError(f"'{quantity} of {target}' matches no selection")
        self.used.update(names)
        for name in names:
            self.budget.use(name)
        queries = [self.selections[n] for n in names]
        if quantity == "all":
            return queries[0] if len(queries) == 1 else {"bool": {"filter": queries}}
        needed = 1 if quantity == "any" else int(quantity)
        if needed < 1 or needed > len(queries):
            raise SigmaError(f"'{quantity} of {target}': there are {len(queries)} matching selections")
        if len(queries) == 1:
            return queries[0]
        return {"bool": {"should": queries, "minimum_should_match": needed}}


def to_query(
    rule: Dict[str, Any], major: int, caps: Optional[Dict[str, Any]] = None
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """(query, fields used, warnings). Raises SigmaError for what cannot be expressed."""
    detection = rule["detection"]
    build = _Build(major, caps)
    selections = {
        name: build.selection(name, body) for name, body in detection.items() if name not in ("condition", "timeframe")
    }
    condition = detection["condition"]
    conditions = condition if isinstance(condition, list) else [condition]
    queries = []
    used: Set[str] = set()
    budget = _Budget(selections)
    for text in conditions:
        parser = _Condition(text, selections, budget)
        queries.append(parser.parse())
        used |= parser.used
    unused = [name for name in selections if name not in used]
    if unused:
        build.warn(f"defined but not used by the condition: {', '.join(unused)}")
    query = queries[0] if len(queries) == 1 else {"bool": {"should": queries, "minimum_should_match": 1}}
    return query, sorted(build.fields), build.warnings


def field_names(rule: Dict[str, Any]) -> Set[str]:
    """Every field a rule's selections name, without building anything."""
    names: Set[str] = set()

    def walk(body: Any) -> None:
        if isinstance(body, dict):
            for key in body:
                if isinstance(key, str) and _FIELD.fullmatch(key.split("|")[0]):
                    names.add(key.split("|")[0])
        elif isinstance(body, list):
            for entry in body:
                if isinstance(entry, dict):
                    walk(entry)

    detection = rule.get("detection")
    for name, body in (detection.items() if isinstance(detection, dict) else []):
        if name not in ("condition", "timeframe"):
            walk(body)
    return names


def to_monitor(rule: Dict[str, Any], query: Dict[str, Any], index: str, timestamp: str, minutes: int) -> Dict[str, Any]:
    """An Alerting monitor definition for the rule: disabled, with a trigger and no actions."""
    title = str(rule.get("title") or "Sigma rule")[:200]
    window = {
        "range": {
            timestamp: {"gte": f"{{{{period_end}}}}||-{minutes}m", "lte": "{{period_end}}", "format": "epoch_millis"}
        }
    }
    return {
        "type": "monitor",
        "name": f"Sigma: {title}",
        "monitor_type": "query_level_monitor",
        "enabled": False,
        "schedule": {"period": {"interval": minutes, "unit": "MINUTES"}},
        "inputs": [
            {"search": {"indices": [index], "query": {"size": 0, "query": {"bool": {"filter": [window, query]}}}}}
        ],
        "triggers": [
            {
                "query_level_trigger": {
                    "name": title,
                    "severity": MONITOR_SEVERITY.get(str(rule.get("level")), "3"),
                    "condition": {"script": {"source": "ctx.results[0].hits.total.value > 0", "lang": "painless"}},
                    "actions": [],
                }
            }
        ],
    }


# ---------------------------------------------------------------------- check and try


def _index(major: int, source: str) -> str:
    if major < 5:
        return ALERTS_INDEX
    return wcs.EVENTS_INDEX if source == "events" else wcs.FINDINGS_INDEX


def _cut(value: Any) -> Any:
    if isinstance(value, str) and len(value) > VALUE_CHARS:
        return value[:VALUE_CHARS] + "…"
    return value


async def check_rule(
    client,
    text: str,
    start: Optional[str] = None,
    end: str = "now",
    source: str = "alerts",
    limit: int = 3,
    monitor_minutes: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate a rule, convert it, and with `start` set run it over the window.

    `client` is a WazuhClient. Without an Indexer the rule is validated and converted for the
    Manager's version, field types are unknown, and it cannot be run.
    """
    rule = parse(text)
    errors, warnings = validate(rule)
    data: Dict[str, Any] = {"title": rule.get("title"), "id": rule.get("id"), "valid": False}
    if errors:
        data.update(errors=errors, warnings=warnings)
        return {"data": data}
    indexer = getattr(client, "_indexer_client", None)
    major = 5 if await (client.data_is_v5() if indexer is not None else client.is_v5()) else 4
    if source == "events" and major < 5:
        raise ValueError('source="events" needs Wazuh 5.x. Wazuh 4.x indexes alerts only')
    index = _index(major, source)
    schema = SCHEMA[major]
    caps = None
    if indexer is not None:
        answer = await indexer.field_caps(index, field_names(rule) | {LOG_FIELD[major]})
        if answer is None:
            warnings.append("field types could not be read (_field_caps); the query assumes keyword fields")
        elif not answer[0]:
            warnings.append(f"no index matches {index}; field names could not be checked")
        else:
            caps = answer[1]
    else:
        warnings.append("no Indexer is configured: field names were not checked and the rule cannot be run")
    try:
        query, fields, more = to_query(rule, major, caps)
    except SigmaError as e:
        data.update(errors=[str(e)], warnings=warnings)
        return {"data": data}
    warnings += more
    data.update(
        valid=True,
        warnings=warnings,
        level=rule.get("level"),
        wazuh_major=major,
        index=index,
        fields=fields,
        query=query,
    )
    if monitor_minutes:
        data["monitor"] = to_monitor(rule, query, index, schema["ts"], monitor_minutes)
        data["monitor_note"] = (
            "A definition only: nothing was created. It is disabled and has no actions; an operator creates it "
            "under Alerting (POST _plugins/_alerting/monitors) and adds a notification."
        )
    if start and indexer is not None:
        body = {
            "size": limit,
            "track_total_hits": True,
            "query": {"bool": {"filter": [{"range": {schema["ts"]: {"gte": start, "lte": end}}}, query]}},
            "sort": [{schema["ts"]: {"order": "desc"}}],
            "_source": sorted(
                {
                    schema["ts"],
                    schema["agent_id"],
                    schema["agent_name"],
                    schema["rule_id"],
                    schema["rule_name"],
                    *fields,
                }
            ),
            "aggs": {
                "agents": {
                    "terms": {"field": schema["agent_id"], "size": 10},
                    "aggs": {"name": {"terms": {"field": schema["agent_name"], "size": 1}}},
                },
                "agent_count": {"cardinality": {"field": schema["agent_id"]}},
                "over_time": {"auto_date_histogram": {"field": schema["ts"], "buckets": 12}},
            },
        }
        if major >= 5 and source != "events":
            body["query"] = indexer._without_ar_requests(body["query"])
        response = await indexer._aggregate(index, body)
        hits = response.get("hits") or {}
        aggs = response.get("aggregations") or {}
        data["run"] = {
            "window": {"start": start, "end": end},
            "matches": indexer._total_hits(hits),
            "agents_with_matches": (aggs.get("agent_count") or {}).get("value", 0),
            "agents": [
                {
                    "agent_id": b.get("key"),
                    "agent_name": next((n.get("key") for n in (b.get("name") or {}).get("buckets") or []), None),
                    "matches": b.get("doc_count", 0),
                }
                for b in (aggs.get("agents") or {}).get("buckets") or []
            ],
            "timeline": [
                {"start": b.get("key_as_string"), "matches": b.get("doc_count", 0)}
                for b in (aggs.get("over_time") or {}).get("buckets") or []
            ],
            "examples": [
                {name: _cut(value) for name, value in _flatten(hit.get("_source") or {}).items()}
                for hit in hits.get("hits") or []
            ],
        }
    elif start:
        data["run"] = None
    return {"data": data}


# ---------------------------------------------------------------------- draft


def _flatten(document: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
    flat: Dict[str, Any] = {}
    for key, value in document.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, name + "."))
        elif isinstance(value, list):
            if len(value) == 1 and not isinstance(value[0], (dict, list)):
                flat[name] = value[0]
        else:
            flat[name] = value
    return flat


def _literal(value: Any) -> Any:
    """An alert value as a Sigma value that matches exactly it: \\, * and ? are special in a rule."""
    return re.sub(r"([\\*?])", r"\\\1", value) if isinstance(value, str) else value


def _draftable(major: int, name: str, value: Any) -> bool:
    if name in DRAFT_SKIP_EXACT[major] or name.startswith(DRAFT_SKIP[major]):
        return False
    if value is None or isinstance(value, float):
        return False
    return not isinstance(value, str) or 0 < len(value) <= VALUE_CHARS


def _level(major: int, levels: List[Any]) -> str:
    if major >= 5:
        known = [str(v).lower() for v in levels if str(v).lower() in LEVELS]
        return max(known, key=LEVELS.index) if known else "medium"
    numbers = [v for v in levels if isinstance(v, int)]
    top = max(numbers) if numbers else 0
    return (
        "critical"
        if top >= 15
        else "high" if top >= 12 else "medium" if top >= 7 else "low" if top >= 4 else "informational"
    )


async def draft_rule(
    client,
    rule_id: str,
    start: str,
    end: str = "now",
    agent_id: Optional[str] = None,
    fields: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """A rule drafted from the alerts one Wazuh rule produced in the window.

    The selection holds the fields that had the same value in every sampled alert (or, with
    `fields`, exactly those fields with the values seen). It describes what the alerts had in
    common; whether that is what makes them worth detecting is for the analyst to decide.
    """
    major = 5 if await client.data_is_v5() else 4
    indexer = client._indexer_client
    schema = SCHEMA[major]
    filters: List[Dict[str, Any]] = [
        {"range": {schema["ts"]: {"gte": start, "lte": end}}},
        {"term": {schema["rule_id"]: rule_id}},
    ]
    if agent_id:
        filters.append({"term": {schema["agent_id"]: agent_id}})
    query: Dict[str, Any] = {"bool": {"filter": filters}}
    if major >= 5:
        query = indexer._without_ar_requests(query)
    index = _index(major, "alerts")
    response = await indexer._aggregate(
        index,
        {"size": SAMPLE_ALERTS, "track_total_hits": True, "query": query, "sort": [{schema["ts"]: {"order": "desc"}}]},
    )
    hits = (response.get("hits") or {}).get("hits") or []
    total = indexer._total_hits(response.get("hits") or {})
    based_on = {
        "rule_id": rule_id,
        "agent_id": agent_id,
        "window": {"start": start, "end": end},
        "alerts": total,
        "sampled": len(hits),
    }
    if not hits:
        return {
            "data": {
                "rule": None,
                "based_on": based_on,
                "note": "No alert of this rule in the window, so there is no pattern to draft from.",
            }
        }
    documents = [_flatten(hit.get("_source") or {}) for hit in hits]
    seen: Dict[str, Dict[Any, int]] = {}
    for document in documents:
        for name, value in document.items():
            if _draftable(major, name, value):
                counts = seen.setdefault(name, {})
                counts[value] = counts.get(value, 0) + 1
    present_in_all = {name: counts for name, counts in seen.items() if sum(counts.values()) == len(documents)}
    constant = {name: next(iter(counts)) for name, counts in present_in_all.items() if len(counts) == 1}
    varying = {name: counts for name, counts in present_in_all.items() if 1 < len(counts) <= 20}
    notes: List[str] = []
    selection: Dict[str, Any] = {}
    if fields:
        for name in fields:
            if name in constant:
                selection[name] = _literal(constant[name])
            elif name in varying:
                selection[name] = [_literal(v) for v in sorted(varying[name], key=str)]
            else:
                notes.append(
                    f"{name} left out: it is missing from some alerts, has more than 20 values, or is not a field a rule should match on"
                )
    else:
        if len(documents) == 1:
            notes.append(
                "Drafted from a single alert: every field looks constant. Widen the window or treat each field as a guess."
            )
        for name in sorted(constant, key=lambda n: (n.count("."), n))[:DRAFT_FIELDS]:
            selection[name] = _literal(constant[name])
        if len(constant) > DRAFT_FIELDS:
            notes.append(
                f"{len(constant)} fields were constant; the draft uses {DRAFT_FIELDS}. Pass fields to choose others."
            )
        if not selection:
            # Nothing was the same everywhere: fall back to the fields that took only a few values
            few = sorted(
                (n for n, counts in varying.items() if len(counts) <= DRAFT_FEW_VALUES),
                key=lambda n: (len(varying[n]), n),
            )
            for name in few[:DRAFT_FIELDS]:
                selection[name] = [_literal(v) for v in sorted(varying[name], key=str)]
            if selection:
                notes.append(
                    "No field had one value in every alert, so the selection lists the values of the fields that "
                    f"took at most {DRAFT_FEW_VALUES}. It is looser than a constant match."
                )
    based_on_fields = {
        "constant": {name: _cut(value) for name, value in sorted(constant.items())},
        "varying": {
            name: [{"value": _cut(v), "alerts": c} for v, c in sorted(counts.items(), key=lambda kv: -kv[1])[:10]]
            for name, counts in sorted(varying.items())
        },
    }
    if not selection:
        return {
            "data": {
                "rule": None,
                "based_on": based_on,
                "fields": based_on_fields,
                "note": "The sampled alerts share no usable field value. " + " ".join(notes),
            }
        }
    first = hits[0].get("_source") or {}
    name = wcs._get(first, schema["rule_name"]) or f"rule {rule_id}"
    technique_field = "rule.mitre.id" if major < 5 else "wazuh.rule.mitre.technique.id"
    techniques: List[str] = []
    for hit in hits:
        found = wcs._get(hit.get("_source") or {}, technique_field)
        for technique in found if isinstance(found, list) else [found]:
            if (
                isinstance(technique, str)
                and re.fullmatch(r"T\d{4}(\.\d{3})?", technique)
                and technique not in techniques
            ):
                techniques.append(technique)
    levels = [wcs._get(hit.get("_source") or {}, schema["level"]) for hit in hits]
    title = f"Draft: {str(name)[:200]}"
    detection = {"selection": selection, "condition": "selection"}
    rule: Dict[str, Any] = {
        "title": title,
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([title, detection], sort_keys=True, default=str))),
        "status": "experimental",
        "description": (
            f"Drafted from {len(hits)} alert(s) of Wazuh rule {rule_id}. The selection is what those alerts had in "
            "common. Review every field before use."
        ),
        "logsource": {"product": "wazuh", "service": "alerts" if major < 5 else "findings"},
        "detection": detection,
        "falsepositives": ["Not assessed"],
        "level": _level(major, levels),
    }
    if techniques:
        rule["tags"] = [f"attack.{t.lower()}" for t in techniques[:10]]
    notes.append(
        f"Field names are those of {index}. Try the rule with test_sigma_rule before relying on it; "
        "nothing has been installed or saved."
    )
    return {
        "data": {
            "rule": yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, default_flow_style=False, width=120),
            "based_on": based_on,
            "fields": based_on_fields,
            "notes": notes,
        }
    }


# ---------------------------------------------------------------------- staging


def staging_dir(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """WAZUH_SIGMA_STAGING_DIR as a checked absolute path, or None when unset."""
    return env_directory("WAZUH_SIGMA_STAGING_DIR", env)


def _slug(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "rule"


def _write_new(path: str, content: bytes) -> str:
    """Create the file; "unchanged" if it already holds this content. Never overwrites."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o640)
    except FileExistsError:
        try:
            with open(path, "rb") as existing:
                same = existing.read(len(content) + 1) == content
        except OSError:
            same = False
        if same:
            return "unchanged"
        raise SigmaError(
            f"{os.path.basename(path)} already exists with different content. Staged files are not overwritten: "
            "give the rule a new id, or have an operator remove the file"
        ) from None
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
    return "written"


def save_rule(directory: str, text: str, monitor: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Write a valid rule (and its monitor definition) into the staging directory."""
    rule = parse(text)
    errors, _ = validate(rule)
    if "id" not in rule:
        errors.append("id: a staged rule needs a UUID; it is part of the file name")
    if not errors:
        try:
            to_query(rule, 4)
        except SigmaError as e:
            errors.append(str(e))
    if errors:
        raise SigmaError("the rule is not valid, so it was not saved: " + "; ".join(errors))
    staged = [name for name in os.listdir(directory) if name.endswith((".yml", ".json"))]
    if len(staged) >= MAX_STAGED_FILES:
        raise SigmaError(f"the staging directory holds {len(staged)} files; an operator must clear it first")
    base = f"{_slug(rule['title'])}-{rule['id'][:8].lower()}"
    content = text.strip().encode("utf-8") + b"\n"
    files = []
    for name, data in [(f"{base}.yml", content)] + (
        [(f"{base}.monitor.json", json.dumps(monitor, indent=2, sort_keys=True).encode("utf-8") + b"\n")]
        if monitor
        else []
    ):
        status = _write_new(os.path.join(directory, name), data)
        files.append({"file": name, "status": status, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    audit_logger.info(f"Sigma rule staged: id={rule['id']} files={','.join(f['file'] for f in files)}")
    return {
        "data": {
            "title": rule["title"],
            "id": rule["id"],
            "directory": directory,
            "files": files,
            "note": "Staged for review only. Nothing was installed in Wazuh; an operator decides what happens to these files.",
        }
    }
