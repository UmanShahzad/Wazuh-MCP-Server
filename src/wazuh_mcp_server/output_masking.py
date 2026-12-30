"""Optional masking of the organisation's own identifiers in tool results.

Off by default. With `WAZUH_MASK_OUTPUT=internal`, values that identify the defended
environment are replaced by stable tokens before a result leaves the server, so a model (or a
transcript, or a ticket the output is pasted into) works with `masked-host-3f9a61c2d0` instead
of the real name. What an attacker controls stays readable: public addresses and domains that
are not the organisation's.

Masked:

* internal IP addresses: private, carrier-grade NAT, link-local and unique-local ranges, plus
  the ranges in `WAZUH_MASK_NETWORKS` (for the organisation's public space);
* host names and e-mail addresses under the domains in `WAZUH_MASK_DOMAINS`, and the domains;
* agent, manager and host names, and user names, found under the keys Wazuh uses for them. A
  name seen there is then masked wherever else it appears in results, raw log lines included.

A token is an HMAC of the value, so the same value always gets the same token and an analyst
can still follow one host or user through an investigation. The server remembers, in memory,
which value each token it issued stands for and translates tokens in tool arguments back, so
a masked name can be used to ask the next question. The key is random per start unless
`WAZUH_MASK_KEY` is set, which keeps tokens the same across restarts and instances.

This reduces what is exposed; it is not a guarantee. A name the server has never seen under
a known key (for example a user who only ever appears inside free text) is not recognised.
"""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Optional, Set

from wazuh_mcp_server.config import ConfigurationError

MODES = ("off", "internal")
TOKEN = re.compile(r"masked-(?:ip|host|user|email|domain)-[0-9a-f]{10}")
MAX_KNOWN = 20_000
MIN_NAME = 3

DEFAULT_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
)
# Keys whose string value is a user name
USER_KEYS = frozenset(
    {
        "srcuser",
        "dstuser",
        "user",
        "username",
        "user_name",
        "targetUserName",
        "subjectUserName",
        "login_user",
        "effective_user",
        "euser",
        "ruser",
        "suser",
        "acct",
        "uname_after",
        "uname_before",
    }
)
# Keys whose string value is a host name
HOST_KEYS = frozenset({"agent_name", "hostname", "host_name", "computer", "node_name", "manager_name"})
# "name" is a host under these parents and a user under those
HOST_PARENTS = frozenset({"agent", "manager", "host"})
USER_PARENTS = frozenset({"user", "login_user", "effective_user", "target", "actor"})
# Accounts every system has: masking them hides nothing and garbles every log line
BUILTIN_NAMES = frozenset(
    name.casefold()
    for name in (
        "root",
        "system",
        "administrator",
        "admin",
        "nobody",
        "daemon",
        "local service",
        "network service",
        "nt authority",
        "www-data",
        "wazuh",
        "ossec",
        "unknown",
        "none",
        "null",
        "guest",
        "user",
        "users",
        "localhost",
    )
)

# Not followed by more of a name or number (1.2.3.4.5, 10.0.0.5.example); a full stop that ends a sentence is fine
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\w)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
MAX_LOCAL_PART = 64
_LOCAL_PART = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")
# Words that turn up as user names in password-guessing lists and as ordinary words in every
# result. Masking one hides nothing about the site and rewrites rule descriptions and log lines.
COMMON_WORDS = frozenset(
    """access account action active agent alert alerts apache app application audit auth authentication
    backup bin block blocked change check client cloud command config connection console critical cron
    data database date db debug default demo deploy description dev device disabled docker domain
    enabled error event events failed failure false file firewall ftp full git group guest high home
    host http https id info information install internal invalid ip level linux local log login logs
    low mail manager master medium message monitor mysql name network new nginx node null office
    operator oracle password path pi port postgres process prod production public query remote
    report result root rule rules scan security server service session shell source ssh sshd staff
    status student success sudo support sys system target temp test tester testing time timestamp
    tmp token tomcat true ubuntu unknown update upload user username users value web webmaster
    windows www""".split()
    # Values the server writes itself: a user who happens to be called one must not rewrite them
    + ["false_positive", "benign_true_positive", "true_positive", "inconclusive"]
)
_SID = re.compile(r"(?i)S-1-\d+(?:-\d+)*")
_DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def _split_env(name: str) -> List[str]:
    return [item.strip() for item in os.getenv(name, "").split(",") if item.strip()]


def _is_agent_record(record: Dict[str, Any]) -> bool:
    """An agent as the Manager lists it ({"id", "name", "ip", "status", ...}): its name is a host."""
    if any(key in record for key in ("lastKeepAlive", "registerIP", "dateAdd", "node_name", "manager")):
        return True
    return "id" in record and ("ip" in record or "status" in record)


class Masker:
    """Replaces internal identifiers by tokens and translates tokens back."""

    def __init__(self, networks: List[str], domains: List[str], key: bytes):
        self._networks = [ipaddress.ip_network(n, strict=False) for n in networks]
        self._key = key
        self._domains = sorted({d.lower().strip(".") for d in domains}, key=len, reverse=True)
        self._domain_pattern: Optional[re.Pattern] = None
        self._address_pattern: Optional[re.Pattern] = None
        if self._domains:
            names = "|".join(re.escape(d) for d in self._domains)
            # The local part of an e-mail address is found by looking back from the match, not by
            # an optional prefix in the pattern: that prefix was retried from every position of a
            # long run of %41%41... and took seconds on one URL-encoded log line.
            self._domain_pattern = re.compile(rf"(?i)(?<![\w.-])((?:[a-z0-9-]+\.)*(?:{names}))(?![\w-]|\.[a-z0-9])")
            # A value that is an address and nothing else may use every character an address can
            # (o'brien@): in running text those end the name, and masking brien@ alone would show
            # the rest and give the token of somebody else.
            self._address_pattern = re.compile(
                rf"(?i)[a-z0-9.!#$%&'*+/=?^_`{{|}}~-]{{1,{MAX_LOCAL_PART}}}@(?:[a-z0-9-]+\.)*(?:{names})"
            )
        self._known: "OrderedDict[str, str]" = OrderedDict()  # casefolded name -> kind
        self._known_pattern: Optional[re.Pattern] = None
        self._known_changed = False
        # Field names seen in results. A user name is whatever a remote party typed at a login
        # prompt; one that is also a field name or a common word must not be replaced everywhere.
        self._vocabulary: Set[str] = set()
        self._originals: "OrderedDict[str, str]" = OrderedDict()  # token -> value

    @classmethod
    def from_env(cls, own_domains: Iterable[str] = ()) -> Optional["Masker"]:
        """The masker the environment asks for, or None when masking is off.

        own_domains are masked like those in WAZUH_MASK_DOMAINS."""
        mode = os.getenv("WAZUH_MASK_OUTPUT", "off").strip().lower() or "off"
        if mode not in MODES:
            raise ConfigurationError(f"WAZUH_MASK_OUTPUT: '{mode}' is not one of {', '.join(MODES)}")
        if mode == "off":
            return None
        networks = list(DEFAULT_NETWORKS)
        for item in _split_env("WAZUH_MASK_NETWORKS"):
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                raise ConfigurationError(f"WAZUH_MASK_NETWORKS: '{item}' is not a network such as 198.51.100.0/24")
            networks.append(item)
        domains = _split_env("WAZUH_MASK_DOMAINS")
        for item in domains:
            if not _DOMAIN.fullmatch(item.lower().strip(".")):
                raise ConfigurationError(f"WAZUH_MASK_DOMAINS: '{item}' is not a domain such as corp.example")
        domains.extend(own_domains)
        raw = os.getenv("WAZUH_MASK_KEY", "")
        if raw and len(raw) < 16:
            raise ConfigurationError("WAZUH_MASK_KEY: needs at least 16 characters")
        return cls(networks, domains, raw.encode() if raw else secrets.token_bytes(32))

    # ------------------------------------------------------------ tokens

    def _token(self, kind: str, value: str) -> str:
        digest = hmac.new(self._key, f"{kind}:{value.casefold()}".encode(), hashlib.sha256).hexdigest()[:10]
        token = f"masked-{kind}-{digest}"
        # The first spelling seen is the one given back: Web01 must not become web01 because a
        # log line wrote it that way later, or a case-sensitive filter on the name stops matching
        self._originals.setdefault(token, value)
        self._originals.move_to_end(token)
        while len(self._originals) > MAX_KNOWN * 4:
            self._originals.popitem(last=False)
        return token

    def _internal(self, text: str) -> bool:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return False
        return any(address.version == net.version and address in net for net in self._networks)

    # ------------------------------------------------------------ names

    @staticmethod
    def _maskable(name: str) -> bool:
        name = name.strip()
        if len(name) < MIN_NAME or name.casefold() in BUILTIN_NAMES or name.casefold() in COMMON_WORDS:
            return False
        if TOKEN.fullmatch(name):
            return False
        if _SID.fullmatch(name):  # a Windows security identifier is an id, not a name
            return False
        return any(ch.isalpha() for ch in name)  # not an id, a SID's number or "-"

    def _learn(self, name: str, kind: str) -> None:
        added = False
        parts = [name]
        if kind == "user":  # DOMAIN\alice and alice@corp are also "alice" in a log line
            for separator in ("\\", "@"):
                if separator in name:
                    head, _, tail = name.partition(separator)
                    parts.append(tail if separator == "\\" else head)
        for part in parts:
            key = part.strip().casefold()
            if self._maskable(part) and key not in self._known:
                self._known[key] = kind
                added = True
        if added:
            while len(self._known) > MAX_KNOWN:
                self._known.popitem(last=False)
            self._known_changed = True  # compiled once per result, not once per name

    def _names(self) -> Optional["re.Pattern"]:
        if self._known_changed:
            self._known_changed = False
            names = sorted(self._known, key=len, reverse=True)
            # A name may follow a backslash (CORP\alice, C:\Users\alice) but not be part of a longer word
            self._known_pattern = re.compile(
                r"(?i)(?<![\w.@-])(" + "|".join(re.escape(n) for n in names) + r")(?![\w-]|\.\w)"
            )
        return self._known_pattern

    def _collect(self, node: Any, parent: str = "") -> None:
        if isinstance(node, dict):
            if isinstance(node.get("name"), str) and _is_agent_record(node):
                self._learn(node["name"], "host")
            for key, value in node.items():
                if isinstance(key, str) and len(self._vocabulary) < MAX_KNOWN:
                    self._vocabulary.add(key.casefold())
                if isinstance(value, str):
                    if key in USER_KEYS or (key == "name" and parent in USER_PARENTS):
                        self._learn(value, "user")
                    elif key in HOST_KEYS or (key == "name" and parent in HOST_PARENTS):
                        self._learn(value, "host")
                else:
                    self._collect(value, key)
        elif isinstance(node, list):
            for item in node:
                self._collect(item, parent)

    # ------------------------------------------------------------ masking

    def mask_text(self, text: str, key: bool = False) -> str:
        """Mask internal addresses, owned domains and known names inside one string.

        In a key of a result (key=True) host names are masked, since results are grouped by
        agent, but user names are not: see _masked."""
        if not text:
            return text
        if self._address_pattern is not None and self._address_pattern.fullmatch(text):
            return self._token("email", text)

        def address(match: "re.Match") -> str:
            found = match.group(0)
            return self._token("ip", found) if self._internal(found) else found

        text = _IPV4.sub(address, text)
        if ":" in text:
            text = _IPV6.sub(address, text)
        if self._domain_pattern is not None:
            text = self._mask_domains(text)
        pattern = self._names()
        if pattern is not None:

            def known(match: "re.Match") -> str:
                found = match.group(1)
                kind = self._known[found.casefold()]
                if kind == "user" and (key or found.casefold() in self._vocabulary):
                    return found
                return self._token(kind, found)

            text = pattern.sub(known, text)
        return text

    def _mask_domains(self, text: str) -> str:
        out: List[str] = []
        last = 0
        for match in self._domain_pattern.finditer(text):  # type: ignore[union-attr]
            start, host = match.start(), match.group(1)
            if start > last and text[start - 1] == "@":
                # An e-mail address: take the local part too, back to the previous match at most
                begin = start - 1
                floor = max(last, start - 1 - MAX_LOCAL_PART)
                while begin > floor and text[begin - 1] in _LOCAL_PART:
                    begin -= 1
                if begin < start - 1:
                    out.append(text[last:begin])
                    out.append(self._token("email", text[begin : match.end()]))
                    last = match.end()
                    continue
            out.append(text[last:start])
            out.append(self._token("domain" if host.lower() in self._domains else "host", host))
            last = match.end()
        out.append(text[last:])
        return "".join(out)

    def _masked(self, node: Any) -> Any:
        if isinstance(node, str):
            return self.mask_text(node)
        if isinstance(node, dict):
            # A key is a field name, or an address or host a result is grouped by. Addresses,
            # owned domains and host names are masked in it. User names are not: they are whatever
            # a remote party typed at a login prompt, and an attempt as user "data" or "rule"
            # would rename the fields of every later result.
            return {
                (self.mask_text(k, key=True) if isinstance(k, str) else k): self._masked(v) for k, v in node.items()
            }
        if isinstance(node, list):
            return [self._masked(item) for item in node]
        return node

    def mask_data(self, data: Any) -> Any:
        """Mask a result that is still a structure, for encodings other than JSON."""
        self._collect(data)
        return self._masked(data)

    def mask_result(self, text: str) -> str:
        """Mask a tool result: a title line followed by JSON, or any other text."""
        title, newline, rest = text.partition("\n")
        try:
            data = json.loads(rest) if newline and rest.lstrip()[:1] in ("{", "[") else None
        except ValueError:
            data = None
        if data is None:
            return self.mask_text(text)
        return f"{self.mask_text(title)}\n{json.dumps(self.mask_data(data), indent=2, default=str)}"

    # ------------------------------------------------------------ arguments

    def unmask(self, value: Any) -> Any:
        """Tool arguments with every token replaced by the value it stands for."""
        if isinstance(value, str):
            if "masked-" not in value:
                return value

            def original(match: "re.Match") -> str:
                token = match.group(0)
                if token not in self._originals:
                    raise UnknownToken(token)
                return self._originals[token]

            return TOKEN.sub(original, value)
        if isinstance(value, dict):
            return {k: self.unmask(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.unmask(item) for item in value]
        return value

    def describe(self) -> Dict[str, Any]:
        return {"mode": "internal", "networks": [str(n) for n in self._networks], "domains": list(self._domains)}


class UnknownToken(ValueError):
    """A masked-* token this process did not issue (another instance, or before a restart)."""

    def __init__(self, token: str):
        super().__init__(
            f"{token} is not a token this server instance has issued since it started, so it cannot be "
            "translated back. Run the query that returned it again."
        )
        self.token = token
