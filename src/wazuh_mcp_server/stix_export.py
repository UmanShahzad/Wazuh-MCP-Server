"""Write indicators as a STIX 2.1 bundle, to hand to another team or load into MISP or OpenCTI.

An investigation ends with a list of addresses, domains, URLs and file hashes that were hostile.
export_stix_indicators turns that list into one JSON file in WAZUH_EXPORT_DIR that any STIX 2.1
consumer reads: the producer's identity, a TLP marking, one indicator per value, optional ATT&CK
techniques the indicators point to, and a report that holds them together.

- Off unless WAZUH_EXPORT_DIR and WAZUH_STIX_IDENTITY_NAME are both set: a bundle without a
  producer is not something a peer can weigh.
- The file is the product. Nothing is sent anywhere; passing it on is a person's step.
- What is yours never goes in. Private, loopback and reserved addresses, single-label and
  internal names, URLs with credentials, and anything inside WAZUH_MASK_NETWORKS,
  WAZUH_MASK_DOMAINS or WAZUH_EXPOSURE_DOMAINS are left out of the bundle and listed in the result as dropped, by position
  and reason. A title or description that contains such a value stops the export.
- With output masking on, a name this server masks (a host, a user) is treated the same way:
  a model writes the token it was shown, the server would turn it back into the real name, and
  the real name would be in the file.
- The producer identity and the ATT&CK stubs are the same object in every export, with the
  same id. Indicators, relationships and the report get a new random id each time, as the
  specification asks; consumers such as MISP and OpenCTI match indicators by their pattern.
- Written under a temporary name and given its final name when complete; never overwrites.

Format: STIX 2.1 (OASIS Standard, 2021), sections 4.7 indicator, 4.14 report, 5.1 relationship,
7.2.1.4 TLP markings and 9 patterning.
"""

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from wazuh_mcp_server.alert_export import MIN_FREE_BYTES, _publish
from wazuh_mcp_server.config import ConfigurationError, env_directory
from wazuh_mcp_server.threat_intel import _embedded_ipv4

audit_logger = logging.getLogger("wazuh_mcp_server.audit")

SPEC_VERSION = "2.1"
MAX_INDICATORS = 500
MAX_TECHNIQUES = 10
MAX_FILES = 1000  # bundles kept in the directory; the server never deletes one
TITLE_MAX = 200
DESCRIPTION_MAX = 2000
NOTE_MAX = 300
IDENTITY_MAX = 200
URL_MAX = 2048
IDENTITY_CLASSES = ("organization", "group", "individual", "system", "class", "unknown")
TYPES = ("ip", "domain", "url", "hash")

# The four TLP markings are objects the specification defines, with these identifiers (7.2.1.4)
TLP: Dict[str, Dict[str, str]] = {
    "white": {"id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "name": "TLP:WHITE"},
    "green": {"id": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "name": "TLP:GREEN"},
    "amber": {"id": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "name": "TLP:AMBER"},
    "red": {"id": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "name": "TLP:RED"},
}
TLP_ALIASES = {"clear": "white"}  # TLP 2.0 renamed WHITE; STIX 2.1 defines the marking under the old name
TLP_CREATED = "2017-01-20T00:00:00.000Z"
# Objects that are the same in every export keep one creation time: an id whose `created` changed
# between two files would be two objects claiming to be one (STIX 2.1, 3.6)
FIXED_CREATED = "2026-01-01T00:00:00.000Z"

# Name space for identifiers this server derives. A constant, so two servers agree on the id of
# an ATT&CK technique, and one producer agrees with itself on the id of an indicator.
_NAMESPACE = uuid.UUID("6f0c2a7e-5d0b-4f3a-9a53-2b6f1f0e8c41")
_HASH_NAMES = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'", 128: "'SHA-512'"}
_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_SPACES = re.compile(r"\s+")
_DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
_IPV4_IN_TEXT = re.compile(r"(?<![0-9.])([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(?![0-9]|\.[0-9])")
_IPV6_IN_TEXT = re.compile(r"[0-9A-Fa-f:.]{2,}")
_NAME_IN_TEXT = re.compile(r"[A-Za-z0-9_.-]+")
_TLD = re.compile(r"[a-z][a-z0-9-]*\Z")
_DEFANGED_DOT = re.compile(r"[\[({]\s*(?:\.|dot)\s*[\])}]", re.IGNORECASE)
_DEFANGED_COLON = re.compile(r"[\[({]\s*:\s*[\])}]")
_URL_NETLOC = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?\Z")
_URL_CHARS = re.compile(r"[\x21-\x7e]+\Z")

Shareable = Callable[[str, str], Tuple[Optional[str], Optional[str]]]
Known = Optional[Callable[[str], bool]]


class StixError(ValueError):
    """An export that is refused, with a message for the caller."""


@dataclass(frozen=True)
class StixSettings:
    directory: str
    identity_name: str
    identity_class: str = "organization"
    own_networks: Tuple[Any, ...] = ()
    own_domains: Tuple[str, ...] = ()


def _list(env: Dict[str, str], name: str) -> List[str]:
    return [item.strip() for item in (env.get(name) or "").split(",") if item.strip()]


def settings(env: Optional[Dict[str, str]] = None) -> Optional[StixSettings]:
    """The export settings, or None when the tool is off. A bad value stops startup."""
    env = os.environ if env is None else env
    name = (env.get("WAZUH_STIX_IDENTITY_NAME") or "").strip()
    if not name:
        return None
    if len(name) > IDENTITY_MAX or _CONTROL.search(name):
        raise ConfigurationError(
            f"WAZUH_STIX_IDENTITY_NAME must be at most {IDENTITY_MAX} characters without control characters"
        )
    directory = env_directory("WAZUH_EXPORT_DIR", env)
    if directory is None:
        raise ConfigurationError(
            "WAZUH_STIX_IDENTITY_NAME is set but WAZUH_EXPORT_DIR is not: there is nowhere to write"
        )
    identity_class = (env.get("WAZUH_STIX_IDENTITY_CLASS") or "").strip().lower() or "organization"
    if identity_class not in IDENTITY_CLASSES:
        raise ConfigurationError(
            f"WAZUH_STIX_IDENTITY_CLASS: '{identity_class}' is not one of {', '.join(IDENTITY_CLASSES)}"
        )
    networks = []
    for item in _list(env, "WAZUH_MASK_NETWORKS"):
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ConfigurationError(
                f"WAZUH_MASK_NETWORKS: '{item}' is not a network such as 198.51.100.0/24"
            ) from None
    domains = []
    # WAZUH_EXPOSURE_DOMAINS too, whether or not exposure lookups are on: the operator named them as theirs
    for setting in ("WAZUH_MASK_DOMAINS", "WAZUH_EXPOSURE_DOMAINS"):
        for item in _list(env, setting):
            domain = item.lower().strip(".")
            if not _DOMAIN.match(domain):
                raise ConfigurationError(f"{setting}: '{item}' is not a domain such as corp.example")
            if domain not in domains:
                domains.append(domain)
    return StixSettings(directory, name, identity_class, tuple(networks), tuple(domains))


# ---------------------------------------------------------------------- what may leave


def _own_address(config: StixSettings, address) -> bool:
    """Inside WAZUH_MASK_NETWORKS, as itself or as the IPv4 address an IPv6 form stands for."""
    return any(
        candidate.version == network.version and candidate in network
        for candidate in (address, *_embedded_ipv4(address))
        for network in config.own_networks
    )


def _own_name(config: StixSettings, host: str) -> bool:
    host = host.lower().strip(".")
    return any(host == domain or host.endswith("." + domain) for domain in config.own_domains)


def _address_stays(config: StixSettings, shareable: Shareable, address) -> bool:
    return bool(shareable("ip", str(address))[1]) or _own_address(config, address)


def _why_not(reason: str) -> str:
    """A refusal without the value it was about: results name positions, not what was left out."""
    return reason.rsplit(" is ", 1)[1] if " is " in reason else reason


def _plain(text: str) -> str:
    """Text as a reader would resolve it: full-width forms, invisible characters and the usual
    defanging (10[.]0[.]0[.]5, hxxp://) undone, so the checks below see what a person sees."""
    text = unicodedata.normalize("NFKC", text).replace("\u3002", ".")
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    text = _DEFANGED_COLON.sub(":", _DEFANGED_DOT.sub(".", text))
    return re.sub(r"(?i)hxxp", "http", text)


def _text_problem(config: StixSettings, text: str, shareable: Shareable, known: Known = None) -> Optional[str]:
    """What in free text may not leave, or None. The text ends up in the file as written.

    Finds addresses and dotted host names, and with output masking on, the names the masker has
    learned. A bare host or user name the server has never masked is beyond it.
    """
    if known is not None and known(text):
        return "a name or address that this server masks"
    text = _plain(text)
    for match in _IPV4_IN_TEXT.finditer(text):
        octets = [int(part) for part in match.groups()]  # 010.0.0.5 is 10.0.0.5 to most resolvers
        if max(octets) <= 255 and _address_stays(config, shareable, ipaddress.IPv4Address(".".join(map(str, octets)))):
            return "an address that is private, reserved or yours"
    for match in _IPV6_IN_TEXT.finditer(text):
        candidate = match.group(0).strip(".")
        if candidate.count(":") < 2:
            continue
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if _address_stays(config, shareable, address):
            return "an address that is private, reserved or yours"
    for match in _NAME_IN_TEXT.finditer(text):
        name = match.group(0).strip("._-").lower()
        labels = name.split(".")
        if len(labels) < 2 or not _TLD.match(labels[-1]):
            continue
        if _own_name(config, name) or shareable("domain", name)[1]:
            return "a host name that is internal or yours"
    return None


def _url_problem(value: str) -> Optional[str]:
    """Why a URL is not written, before its host is looked at. Only forms every client reads the
    same way pass: a browser treats a backslash as a slash and maps full-width letters to ASCII,
    this server's URL parser does neither, and the host check must not be the one that is fooled."""
    if len(value) > URL_MAX:
        return f"x is longer than {URL_MAX} characters"
    if not _URL_CHARS.match(value) or "\\" in value:
        return "x is not plain ASCII without spaces or backslashes (percent-encode the URL)"
    try:
        netloc = urlsplit(value).netloc
    except ValueError:
        return "x is not a valid URL"
    if not _URL_NETLOC.match(netloc):
        return "x is a URL whose host is not a plain name or address"
    return None


def _indicator_problem(
    config: StixSettings, shareable: Shareable, known: Known, kind: str, raw: str
) -> Tuple[Optional[str], Optional[str]]:
    """(value to write, None) or (None, why it stays out)."""
    if kind == "url":
        problem = _url_problem(raw)
        if problem:
            return None, problem
    if kind == "ip" and "%" in raw:
        return None, "x is an address with a zone, which means nothing outside the host it was seen on"
    try:
        value, refusal = shareable(kind, raw)
    except ValueError:
        return None, f"x is not a valid {kind}"
    if refusal is not None or value is None:
        return None, refusal or f"x is not a valid {kind}"
    own = (
        "x is inside your own networks or domains " "(WAZUH_MASK_NETWORKS, WAZUH_MASK_DOMAINS, WAZUH_EXPOSURE_DOMAINS)"
    )
    if kind == "ip" and _own_address(config, ipaddress.ip_address(value)):
        return None, own
    if kind == "domain" and _own_name(config, value):
        return None, own
    if kind == "url":
        host = (urlsplit(value).hostname or "").rstrip(".")
        try:
            if _own_address(config, ipaddress.ip_address(host)):
                return None, own
        except ValueError:
            if _own_name(config, host):
                return None, own
        # The path and query travel with the URL: a phishing link often carries the victim's address
        rest = value.split("://", 1)[1].partition("/")[2]
        for text in (rest, unquote(rest), unquote(unquote(rest))):
            if text and _text_problem(config, text, shareable):
                return None, "x is a URL whose path or query holds an address or host name that is internal or yours"
    if known is not None and known(value):
        return None, "x is or contains a name or address that this server masks"
    return value, None


def clean_text(value: Any, field: str, limit: int, required: bool = False) -> Optional[str]:
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise StixError(f"{field} is required")
        return None
    if not isinstance(value, str):
        raise StixError(f"{field} must be a string")
    text = _SPACES.sub(" ", _CONTROL.sub(" ", value)).strip()
    if len(text) > limit:
        raise StixError(f"{field} is {len(text)} characters; the limit is {limit}")
    return text


# ---------------------------------------------------------------------- objects


def _quoted(value: str) -> str:
    """A string literal of the STIX patterning language (9.4): backslash and quote are escaped."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def pattern(kind: str, value: str) -> str:
    """The STIX pattern that matches exactly this value."""
    if kind == "ip":
        version = ipaddress.ip_address(value).version
        return f"[ipv{version}-addr:value = {_quoted(value)}]"
    if kind == "domain":
        return f"[domain-name:value = {_quoted(value)}]"
    if kind == "url":
        return f"[url:value = {_quoted(value)}]"
    name = _HASH_NAMES.get(len(value))
    if kind != "hash" or name is None:
        raise StixError(f"unsupported indicator type or hash length for '{kind}'")
    return f"[file:hashes.{name} = {_quoted(value)}]"


def _stamp(moment: datetime) -> str:
    moment = moment.astimezone(timezone.utc)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond // 1000:03d}Z"


def identity_id(config: StixSettings) -> str:
    return f"identity--{uuid.uuid5(_NAMESPACE, f'identity:{config.identity_class}:{config.identity_name}')}"


def build_bundle(
    config: StixSettings,
    shareable: Shareable,
    indicators: List[Dict[str, Any]],
    title: Any,
    description: Any = None,
    tlp: Any = "amber",
    confidence: Optional[int] = None,
    valid_days: Optional[int] = None,
    techniques: Optional[List[Any]] = None,
    now: Optional[datetime] = None,
    known: Known = None,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """(bundle or None when nothing may be shared, summary).

    `indicators` are {"type", "value", "description"?} with type and value already validated.
    `shareable` is ThreatIntel.prepare: the rules for what may be sent to an outside service
    are the rules for what may be written into a file meant for one. `known` says whether a
    text holds something the output masker hides; None when masking is off.
    """
    marking = TLP.get(TLP_ALIASES.get(tlp, tlp)) if isinstance(tlp, str) else None
    if marking is None or tlp == "white":
        raise StixError("tlp must be one of clear, green, amber, red")
    if not indicators:
        raise StixError("Give at least one indicator")
    if len(indicators) > MAX_INDICATORS:
        raise StixError(f"{len(indicators)} indicators; the limit is {MAX_INDICATORS} per export")
    techniques = techniques or []
    for technique in techniques:
        if not isinstance(technique, str) or not _TECHNIQUE.match(technique):
            raise StixError("attack_techniques takes ATT&CK technique IDs such as T1110 or T1110.001")
    techniques = list(dict.fromkeys(techniques))
    if len(techniques) > MAX_TECHNIQUES:
        raise StixError(f"{len(techniques)} techniques; the limit is {MAX_TECHNIQUES}")
    name = clean_text(title, "title", TITLE_MAX, required=True)
    summary_text = clean_text(description, "description", DESCRIPTION_MAX)
    for field, text in (("title", name), ("description", summary_text)):
        problem = _text_problem(config, text, shareable, known) if text else None
        if problem:
            raise StixError(f"{field} contains {problem}. It would be written into the file as it is: reword it.")

    now = now or datetime.now(timezone.utc)
    created = _stamp(now)
    producer = identity_id(config)
    marked = {"created_by_ref": producer, "object_marking_refs": [marking["id"]]}

    dropped: List[Dict[str, Any]] = []
    made: Dict[str, Dict[str, Any]] = {}  # pattern -> indicator
    duplicates = 0
    by_type: Dict[str, int] = {}
    for position, item in enumerate(indicators, start=1):
        kind = item["type"]
        value, refusal = _indicator_problem(config, shareable, known, kind, item["value"])
        note = None
        if refusal is None:
            note = clean_text(item.get("description"), f"indicators[{position}].description", NOTE_MAX)
            if note and _text_problem(config, note, shareable, known):
                refusal = "x is described with a name or address that is internal, yours or masked"
        if refusal is not None:
            dropped.append({"position": position, "type": kind, "reason": _why_not(refusal)})
            continue
        text = pattern(kind, value)
        if text in made:
            duplicates += 1
            continue
        indicator: Dict[str, Any] = {
            "type": "indicator",
            "spec_version": SPEC_VERSION,
            "id": f"indicator--{uuid.uuid4()}",
            "created": created,
            "modified": created,
            **marked,
            "name": value,
            "indicator_types": ["malicious-activity"],
            "pattern": text,
            "pattern_type": "stix",
            "valid_from": created,
        }
        if note:
            indicator["description"] = note
        if valid_days is not None:
            indicator["valid_until"] = _stamp(now + timedelta(days=valid_days))
        if confidence is not None:
            indicator["confidence"] = confidence
        made[text] = indicator
        by_type[kind] = by_type.get(kind, 0) + 1

    summary: Dict[str, Any] = {
        "given": len(indicators),
        "indicators": len(made),
        "by_type": by_type,
        "duplicates": duplicates,
        "dropped": dropped,
        "attack_techniques": techniques if made else [],
        "tlp": marking["name"],
        "identity": config.identity_name,
    }
    if not made:
        return None, summary

    # A technique is public knowledge and the same for every producer: no author, no marking,
    # one id and one creation time, so two bundles never disagree about it
    patterns = [
        {
            "type": "attack-pattern",
            "spec_version": SPEC_VERSION,
            "id": f"attack-pattern--{uuid.uuid5(_NAMESPACE, 'attack-pattern:' + technique)}",
            "created": FIXED_CREATED,
            "modified": FIXED_CREATED,
            "name": technique,
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": technique,
                    "url": f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/",
                }
            ],
        }
        for technique in techniques
    ]
    relationships = [
        {
            "type": "relationship",
            "spec_version": SPEC_VERSION,
            "id": f"relationship--{uuid.uuid4()}",
            "created": created,
            "modified": created,
            **marked,
            "relationship_type": "indicates",
            "source_ref": indicator["id"],
            "target_ref": technique["id"],
        }
        for indicator in made.values()
        for technique in patterns
    ]
    contents = [*made.values(), *patterns, *relationships]
    report: Dict[str, Any] = {
        "type": "report",
        "spec_version": SPEC_VERSION,
        "id": f"report--{uuid.uuid4()}",
        "created": created,
        "modified": created,
        **marked,
        "name": name,
        "report_types": ["indicator"],
        "published": created,
        "object_refs": [item["id"] for item in contents],
    }
    if summary_text:
        report["description"] = summary_text
    if confidence is not None:
        report["confidence"] = confidence
    identity = {
        "type": "identity",
        "spec_version": SPEC_VERSION,
        "id": producer,
        "created": FIXED_CREATED,
        "modified": FIXED_CREATED,
        "name": config.identity_name,
        "identity_class": config.identity_class,
    }
    definition = {
        "type": "marking-definition",
        "spec_version": SPEC_VERSION,
        "id": marking["id"],
        "created": TLP_CREATED,
        "definition_type": "tlp",
        "name": marking["name"],
        "definition": {"tlp": marking["name"].split(":", 1)[1].lower()},
    }
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": [identity, definition, report, *contents]}
    summary["objects"] = len(bundle["objects"])
    return bundle, summary


def write_bundle(config: StixSettings, bundle: Dict[str, Any], now: Optional[datetime] = None) -> Dict[str, Any]:
    """Write the bundle to a new file in the export directory. An existing file is never replaced."""
    with os.scandir(config.directory) as entries:
        kept = sum(1 for entry in entries if entry.name.startswith("wazuh-stix-") and entry.name.endswith(".json"))
    if kept >= MAX_FILES:
        raise StixError(
            f"The export directory already holds {kept} STIX bundles; the limit is {MAX_FILES}. "
            "An operator removes the ones that are no longer needed."
        )
    if shutil.disk_usage(config.directory).free < MIN_FREE_BYTES:
        raise StixError(f"Less than {MIN_FREE_BYTES // 1024**2} MiB is free in the export directory")
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"wazuh-stix-{stamp}-{secrets.token_hex(4)}.json"
    final = os.path.join(config.directory, name)
    partial = final + ".partial"
    content = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    descriptor = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
        _publish(partial, final)
    finally:
        if os.path.lexists(partial):
            os.unlink(partial)
    return {
        "file": name,
        "directory": config.directory,
        "bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def export(config: StixSettings, shareable, principal: str = "unknown", **request: Any) -> Dict[str, Any]:
    """Build and write one export. The result names the file and what was left out, never the values."""
    bundle, summary = build_bundle(config, shareable, **request)
    data: Dict[str, Any] = {"file": None, "directory": config.directory, "format": "STIX 2.1 bundle (JSON)", **summary}
    if bundle is None:
        data["note"] = "No indicator may be shared, so no file was written. See dropped for the reason of each."
        return {"data": data}
    try:
        data.update(write_bundle(config, bundle))
    except OSError as e:
        audit_logger.error(f"STIX export: could not write to {config.directory}: {type(e).__name__}: {e}")
        raise StixError(
            "The bundle could not be written to the export directory. The server log has the reason."
        ) from None
    data["note"] = (
        "The file is the bundle: nothing was sent anywhere. It holds the indicators as given, marked "
        f"{summary['tlp']}; share it only as that marking allows."
        + (" Dropped values are not in the file." if summary["dropped"] else "")
    )
    audit_logger.info(
        f"STIX export: file={data['file']} indicators={summary['indicators']} dropped={len(summary['dropped'])} "
        f"tlp={summary['tlp']} principal={principal}"
    )
    return {"data": data}
