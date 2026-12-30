"""Opt-in lookup of your own users' addresses and domains in breach and stealer-log data.

Unlike lookup_threat_intel, which sends an attacker's indicator, this sends the identifiers of
your own users to a third party, so it has its own switch and its own limits:

- Nothing is sent, and lookup_credential_exposure is not listed, unless WAZUH_EXPOSURE_LOOKUP is
  true (default false). WAZUH_THREAT_INTEL does not turn it on.
- Only addresses and domains under WAZUH_EXPOSURE_DOMAINS, the domains the operator lists as their
  own, are looked up. Anything else is refused before a request is made.
- No password, hash or session token is ever returned. A result is built field by field from the
  names, dates and counts below; whatever else a provider sends is dropped.
- A check that failed or was not made is never reported as "not found".

Provider: Have I Been Pwned (API v3), over HTTPS at a fixed host, with HIBP_API_KEY.
"""

import logging
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import quote

import httpx

from wazuh_mcp_server.config import ConfigurationError
from wazuh_mcp_server.security import DOMAIN_PATTERN, ToolValidationError
from wazuh_mcp_server.threat_intel import _bool, _text, _texts

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("wazuh_mcp_server.audit")

PROVIDERS = ("hibp",)
HIBP_URL = "https://haveibeenpwned.com/api/v3"
DEFAULT_CACHE_HOURS = 24
CACHE_MAX_ENTRIES = 1000
REQUEST_TIMEOUT = 30.0  # a domain search answers with every address at once
ANSWER_MAX_BYTES = 20 * 1024**2  # the list of all breaches is just over 1 MB
EMAIL_MAX = 254

BREACHES_MAX = 50
ACCOUNTS_MAX = 50
SITES_MAX = 50

EXPOSED, NOT_FOUND, ERROR, NOT_CHECKED = "exposed", "not_found", "error", "not_checked"

_HIBP_KEY = re.compile(r"[0-9a-fA-F]{32}")
_LOCAL_PART = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")
_BREACH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")  # HIBP's stable identifier, not the title
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
# HIBP data classes that let someone in, or help them to, without anything else
_CREDENTIAL_CLASSES = frozenset(
    {
        "Auth tokens",
        "Encrypted keys",
        "Historical passwords",
        "Mnemonic phrases",
        "Password hints",
        "Passwords",
        "PINs",
        "Security questions and answers",
    }
)
# What a breach record says about how far to trust it, and how each reads in a result
_BREACH_FLAGS = {
    "IsFabricated": "fabricated",
    "IsSpamList": "spam_list",
    "IsMalware": "malware",
    "IsStealerLog": "stealer_log",
}


@dataclass
class CredentialExposure:
    enabled: bool = False
    domains: Tuple[str, ...] = ()
    providers: List[str] = field(default_factory=lambda: ["hibp"])
    api_key: str = field(default="", repr=False)
    stealer_logs: bool = False
    cache_hours: int = DEFAULT_CACHE_HOURS
    _cache: Dict[Tuple[str, ...], Tuple[float, Any]] = field(default_factory=dict, repr=False)

    @classmethod
    def from_env(cls, env: Optional[Dict[str, str]] = None) -> "CredentialExposure":
        env = os.environ if env is None else env

        def get(name: str) -> str:
            return (env.get(name) or "").strip()

        enabled = _bool("WAZUH_EXPOSURE_LOOKUP", get("WAZUH_EXPOSURE_LOOKUP"))
        domains = []
        for item in (d.strip().lower().strip(".") for d in get("WAZUH_EXPOSURE_DOMAINS").split(",")):
            if not item:
                continue
            # A top-level domain alone would open the lookup to everyone under it
            if not DOMAIN_PATTERN.match(item):
                raise ConfigurationError(f"WAZUH_EXPOSURE_DOMAINS: '{item}' is not a domain such as corp.example")
            if item not in domains:
                domains.append(item)
        api_key = get("HIBP_API_KEY")
        if enabled and not domains:
            raise ConfigurationError(
                "WAZUH_EXPOSURE_LOOKUP is on but WAZUH_EXPOSURE_DOMAINS does not list the domains that are yours"
            )
        if enabled and not api_key:
            raise ConfigurationError("WAZUH_EXPOSURE_LOOKUP is on but HIBP_API_KEY is not set")
        if enabled and not (api_key.isascii() and api_key.isprintable()):
            raise ConfigurationError("HIBP_API_KEY has characters that cannot be sent in a request header")
        if enabled and not _HIBP_KEY.fullmatch(api_key):
            # Not an error: HIBP may change the format, and it answers a wrong key with a 401
            logger.warning("HIBP_API_KEY is not 32 hexadecimal characters, the format HIBP uses; check it")
        cache_raw = get("WAZUH_EXPOSURE_CACHE_HOURS") or str(DEFAULT_CACHE_HOURS)
        if not cache_raw.isdigit() or int(cache_raw) > 720:
            raise ConfigurationError(f"WAZUH_EXPOSURE_CACHE_HOURS must be 0 to 720, got '{cache_raw}'")
        return cls(
            enabled=enabled,
            domains=tuple(domains),
            api_key=api_key,
            stealer_logs=_bool("HIBP_STEALER_LOGS", get("HIBP_STEALER_LOGS")),
            cache_hours=int(cache_raw),
        )

    # ------------------------------------------------------------------ what may be sent

    def prepare(self, indicator: Any) -> Tuple[str, str]:
        """("email" or "domain", the value to send), or ToolValidationError before anything is sent."""
        if not isinstance(indicator, str) or not indicator.strip():
            raise ToolValidationError("indicator", "is required", "Pass an e-mail address or a domain")
        value = indicator.strip().lower()
        local, at, domain = value.rpartition("@")
        kind = "email" if at else "domain"
        valid = DOMAIN_PATTERN.fullmatch(domain) and len(value) <= EMAIL_MAX
        if at:
            valid = valid and len(local) <= 64 and _LOCAL_PART.fullmatch(local)
        if not valid:
            raise ToolValidationError(
                "indicator", "is not an e-mail address or a domain", "Use alice@corp.example or corp.example"
            )
        if not any(domain == own or domain.endswith("." + own) for own in self.domains):
            raise ToolValidationError(
                "indicator",
                f"'{domain}' is not one of the domains this server may look up; nothing was sent",
                "Only domains the operator lists in WAZUH_EXPOSURE_DOMAINS are looked up",
            )
        return kind, value

    # ------------------------------------------------------------------ lookups

    async def lookup(self, indicator: Any, providers: Optional[List[str]] = None) -> Dict[str, Any]:
        """Look one of the organisation's own addresses or domains up with each provider."""
        kind, value = self.prepare(indicator)
        # One provider so far; the result already has room for more
        by_provider = {provider: await self._hibp(kind, value) for provider in providers or self.providers}
        statuses = [result["status"] for result in by_provider.values()]
        if EXPOSED in statuses:
            exposure = EXPOSED
            note = (
                "Exposed in the past does not say the credentials still work, or that the account is compromised now."
            )
        elif ERROR in statuses:
            exposure = "inconclusive"
            note = "A check failed, so this does not say whether the credentials were exposed."
        else:
            exposure = NOT_FOUND
            note = "The checks that were made found nothing. That is not proof the credentials were never exposed."
            if any(NOT_CHECKED in result["checks"].values() for result in by_provider.values()):
                note += " Not every check was made: see checks."
            if kind == "email":
                note += " HIBP leaves breaches it calls sensitive out of a search by address."
        return {
            "data": {
                "indicator": value,
                "type": kind,
                "exposure": exposure,
                "providers": by_provider,
                "sent_to": list(by_provider),
                "note": note,
            }
        }

    async def _hibp(self, kind: str, value: str) -> Dict[str, Any]:
        cached = self._cached(("hibp", kind, value))
        # An answer from the cache is logged too: who was looked up matters, not only what was sent
        audit_logger.info(
            f"Credential exposure lookup: provider=hibp type={kind} indicator={value} cached={cached is not None}"
        )
        if cached is not None:
            return {**cached, "cached": True}
        result: Dict[str, Any] = {"status": ERROR, "checks": {}}
        details: List[str] = []
        complete = True
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, follow_redirects=False) as client:
            search = _hibp_email_breaches if kind == "email" else _hibp_domain_breaches
            stealer = _hibp_email_stealer_logs if kind == "email" else _hibp_domain_stealer_logs
            status, found = await self._ask(client, *search(value))
            result["checks"]["breaches"] = status
            if status == EXPOSED:
                details.extend(_unreadable(found, "breaches"))
                if kind == "domain":
                    catalogue = await self._catalogue(client, found["by_breach"])
                    found, detail = _with_records(found, catalogue)
                    details.extend(detail)
                    complete = catalogue is not None
                result.update(found)
            elif status == ERROR:
                details.append(f"breaches: {found}")
            if self.stealer_logs:
                status, found = await self._ask(client, *stealer(value))
                result["checks"]["stealer_logs"] = status
                if status == EXPOSED:
                    details.extend(_unreadable(found, "stealer logs"))
                    result["stealer_logs"] = found
                elif status == ERROR:
                    details.append(f"stealer logs: {found}")
            else:
                result["checks"]["stealer_logs"] = NOT_CHECKED
                details.append("stealer logs: not checked (HIBP_STEALER_LOGS is off)")
        made = [s for s in result["checks"].values() if s != NOT_CHECKED]
        result["status"] = next(s for s in (EXPOSED, ERROR, NOT_FOUND) if s in made)
        if details:
            result["detail"] = "; ".join(details)
        result["source"] = "Have I Been Pwned"
        result["link"] = "https://haveibeenpwned.com"
        result["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if ERROR not in made and complete:
            self._keep(("hibp", kind, value), result)
        return result

    async def _ask(self, client: httpx.AsyncClient, path: str, params: Optional[Dict[str, str]], parse):
        """(EXPOSED, fields), (NOT_FOUND, None) or (ERROR, why)."""
        headers = {"Accept": "application/json", "User-Agent": "wazuh-mcp-server", "hibp-api-key": self.api_key}
        try:
            response = await client.get(HIBP_URL + path, params=params, headers=headers)
        except httpx.HTTPError as e:
            return ERROR, f"request failed: {type(e).__name__}"
        if response.status_code == 404:
            return NOT_FOUND, None
        if response.status_code != 200:
            return ERROR, _hibp_refusal(response)
        if len(response.content) > ANSWER_MAX_BYTES:
            return ERROR, f"the answer is over {ANSWER_MAX_BYTES // 1024**2} MB and was not read"
        try:
            body = response.json()
            found = parse(body)
        except (ValueError, AttributeError, TypeError, KeyError) as e:
            return ERROR, f"unexpected response ({type(e).__name__})"
        if found:
            return EXPOSED, found
        # Entries this server cannot read are still entries: that is not "not found"
        return (ERROR, "the answer held no entry this server can read") if body else (NOT_FOUND, None)

    async def _catalogue(self, client: httpx.AsyncClient, names: Iterable[str]) -> Optional[Dict[str, Dict[str, Any]]]:
        """HIBP's public list of breaches by name, or None. The request says nothing about your users."""
        cached = self._cached(("hibp", "catalogue"))
        if cached is not None and all(name in cached for name in names):
            return cached
        # Not read yet, or a breach was added since
        status, found = await self._ask(client, "/breaches", None, _by_name)
        if status != EXPOSED:
            return cached
        self._keep(("hibp", "catalogue"), found)
        return found

    def _cached(self, key: Tuple[str, ...]) -> Any:
        entry = self._cache.get(key)
        return entry[1] if entry and time.time() - entry[0] < self.cache_hours * 3600 else None

    def _keep(self, key: Tuple[str, ...], value: Any) -> None:
        if not self.cache_hours:
            return
        if len(self._cache) >= CACHE_MAX_ENTRIES:
            self._cache.pop(next(iter(self._cache)))
        self._cache[key] = (time.time(), value)


def _hibp_refusal(response: httpx.Response) -> str:
    status = response.status_code
    if status == 401:
        return "HIBP rejected the API key (HTTP 401)"
    if status == 403:
        return (
            "HIBP refused (HTTP 403): the domain is not verified for this key, or its plan does not cover this search"
        )
    if status == 429:
        wait = response.headers.get("retry-after", "")
        return "HIBP rate limit reached; try again " + (f"in {wait} seconds" if wait.isdigit() else "later")
    return f"HIBP answered HTTP {status}"


# ---------------------------------------------------------------------- what is read from a response


def _breach(record: Any) -> Optional[Dict[str, Any]]:
    """The fields of one breach record that a result may carry."""
    name = record.get("Name") if isinstance(record, dict) else None
    if not isinstance(name, str) or not _BREACH_NAME.fullmatch(name):
        return None
    date, classes = record.get("BreachDate"), record.get("DataClasses")
    classes = classes if isinstance(classes, list) else []
    breach: Dict[str, Any] = {
        "name": name,
        "title": _text(record.get("Title")),
        "domain": _domain(record.get("Domain")),
        "breach_date": date if isinstance(date, str) and _DATE.fullmatch(date) else None,
        "data_classes": _texts(classes, len(classes)),
        "includes_credentials": record.get("IsStealerLog") is True
        or any(isinstance(name, str) and name in _CREDENTIAL_CLASSES for name in classes),
    }
    flags = [label for key, label in _BREACH_FLAGS.items() if record.get(key) is True]
    if record.get("IsVerified") is False:
        flags.append("unverified")
    if flags:
        breach["flags"] = flags
    return {key: value for key, value in breach.items() if value is not None}


def _by_name(body: Any) -> Dict[str, Dict[str, Any]]:
    if not isinstance(body, list):
        raise TypeError("not a list")
    return {breach["name"]: breach for breach in map(_breach, body) if breach}


def _domain(value: Any) -> Optional[str]:
    return value.lower() if isinstance(value, str) and DOMAIN_PATTERN.fullmatch(value) else None


def _newest_first(breaches: List[Dict[str, Any]]) -> Dict[str, Any]:
    # One without a date is most likely new, and must not be the one that is cut
    ordered = sorted(breaches, key=lambda b: (b.get("breach_date", "9999"), b["name"]), reverse=True)
    result: Dict[str, Any] = {
        "breach_count": len(ordered),
        "breaches_with_credentials": sum(b.get("includes_credentials", False) for b in ordered),
        "breaches": ordered[:BREACHES_MAX],
    }
    if len(ordered) > BREACHES_MAX:
        result["breaches_truncated"] = f"only the newest {BREACHES_MAX} breaches are listed"
    return result


def _sites(values: Any) -> Dict[str, Any]:
    """The sites in a stealer-log answer. All are counted; one that is not a domain is not listed."""
    if not isinstance(values, list):
        raise TypeError("not a list")
    named = {value for value in values if isinstance(value, str) and value}
    sites = sorted({site for site in map(_domain, named) if site})[:SITES_MAX]
    result: Dict[str, Any] = {"site_count": len(named), "sites": sites}
    if len(named) > len(sites):
        result["sites_truncated"] = f"{len(sites)} of {len(named)} sites are listed"
    return result


def _aliases(body: Any) -> Tuple[Dict[str, List[Any]], int]:
    """The {"local part": [...]} answers without the empty ones, and how many could not be read."""
    if not isinstance(body, dict):
        raise TypeError("not an object")
    found: Dict[str, List[Any]] = {}
    unreadable = 0
    for alias, values in body.items():
        if not isinstance(values, list):
            unreadable += 1
        elif values:
            found.setdefault(alias.lower(), []).extend(values)
    return found, unreadable


def _unreadable(found: Dict[str, Any], check: str) -> List[str]:
    """Take the count of entries that could not be read out of a parsed answer, as a line of detail."""
    count = found.pop("unreadable", 0)
    return [f"{check}: {count} entries of the answer could not be read and are missing here"] if count else []


def _accounts(rows: Dict[str, Dict[str, Any]], domain: str, count_key: str) -> Dict[str, Any]:
    """The accounts with the most entries first. All are counted; one that is not a plain address is not listed."""
    ordered = sorted(rows, key=lambda alias: (-rows[alias][count_key], alias))
    listed = [
        {"account": f"{alias}@{domain}", **rows[alias]}
        for alias in ordered
        if len(alias) <= 64 and _LOCAL_PART.fullmatch(alias)
    ][:ACCOUNTS_MAX]
    result: Dict[str, Any] = {"account_count": len(rows), "accounts": listed}
    if len(rows) > len(listed):
        result["accounts_truncated"] = f"{len(listed)} of {len(rows)} accounts are listed, most entries first"
    return result


# Each search returns (path, query parameters, parser). A parser that finds nothing returns something false.


def _hibp_email_breaches(email: str):
    def parse(body: Any) -> Optional[Dict[str, Any]]:
        breaches = _by_name(body)
        return {**_newest_first(list(breaches.values())), "unreadable": len(body) - len(breaches)} if breaches else None

    return f"/breachedAccount/{quote(email, safe='')}", {"truncateResponse": "false"}, parse


def _hibp_domain_breaches(domain: str):
    def parse(body: Any) -> Optional[Dict[str, Any]]:
        aliases, unreadable = _aliases(body)
        names: Dict[str, Set[str]] = {}
        for alias, values in aliases.items():
            names[alias] = {name for name in values if isinstance(name, str) and _BREACH_NAME.fullmatch(name)}
            unreadable += sum(not isinstance(name, str) or name not in names[alias] for name in values)
        rows = {alias: {"breaches": len(found)} for alias, found in names.items() if found}
        counts = Counter(name for found in names.values() for name in found)
        return {**_accounts(rows, domain, "breaches"), "by_breach": counts, "unreadable": unreadable} if rows else None

    return f"/breachedDomain/{quote(domain, safe='')}", None, parse


def _with_records(found: Dict[str, Any], catalogue: Optional[Dict[str, Dict[str, Any]]]):
    """Replace the breach names of a domain search by their records, with the accounts in each."""
    counts = found.pop("by_breach")
    records = catalogue or {}
    breaches = [{**records.get(name, {"name": name}), "accounts": n} for name, n in counts.items()]
    result = {**found, **_newest_first(breaches)}
    if catalogue is None:
        del result["breaches_with_credentials"]  # not known without the data classes
        return result, ["breach dates and data classes are missing: the HIBP breach list could not be read"]
    unknown = sum(name not in records for name in counts)
    if unknown:
        return result, [
            f"{unknown} of the breaches have no date or data classes, and breaches_with_credentials leaves them out"
        ]
    return result, []


def _hibp_email_stealer_logs(email: str):
    def parse(body: Any) -> Optional[Dict[str, Any]]:
        found = _sites(body)
        return found if found["site_count"] else None

    return f"/stealerLogsByEmail/{quote(email, safe='')}", None, parse


def _hibp_domain_stealer_logs(domain: str):
    def parse(body: Any) -> Optional[Dict[str, Any]]:
        aliases, unreadable = _aliases(body)
        sites = {alias: _sites(values) for alias, values in aliases.items()}
        rows = {alias: found for alias, found in sites.items() if found["site_count"]}
        return {**_accounts(rows, domain, "site_count"), "unreadable": unreadable} if rows else None

    return f"/stealerLogsByEmailDomain/{quote(domain, safe='')}", None, parse
