"""
lookup_credential_exposure: its own switch, the domains it may look up, what is read from each
Have I Been Pwned answer, that no secret reaches a result, partial failures, caching, masking, and
the tool. The provider is mocked; no test reaches the network.
"""

import dataclasses
import json
import logging
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import credential_exposure as ce  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError, ServerConfig  # noqa: E402
from wazuh_mcp_server.output_masking import Masker  # noqa: E402
from wazuh_mcp_server.security import ToolValidationError  # noqa: E402

KEY = "0123456789abcdef0123456789abcdef"
ON = {"WAZUH_EXPOSURE_LOOKUP": "true", "WAZUH_EXPOSURE_DOMAINS": "corp.example", "HIBP_API_KEY": KEY}
API = "/api/v3"


def _exposure(**env):
    return ce.CredentialExposure.from_env({**ON, **env})


def _breach(name="Adobe", date="2013-10-04", classes=("Email addresses", "Passwords"), **extra):
    return {
        "Name": name,
        "Title": f"{name} Inc",
        "Domain": f"{name.lower()}.com",
        "BreachDate": date,
        "AddedDate": "2013-12-04T00:00:00Z",
        "PwnCount": 152445165,
        "Description": "<a href='https://x.example'>text</a>",
        "DataClasses": list(classes),
        "IsVerified": True,
        "IsFabricated": False,
        "IsSpamList": False,
        "IsMalware": False,
        "IsStealerLog": False,
        **extra,
    }


class Hibp:
    """Stands in for the API: answers by path, records each request."""

    def __init__(self, monkeypatch, answers):
        self.answers = answers  # path -> (status, json[, headers]) or an exception
        self.requests = []
        real = httpx.AsyncClient
        monkeypatch.setattr(
            ce.httpx, "AsyncClient", lambda **kwargs: real(transport=httpx.MockTransport(self.handle), **kwargs)
        )

    def handle(self, request):
        self.requests.append(request)
        answer = self.answers.get(request.url.path, (404, None))
        if isinstance(answer, Exception):
            raise answer
        status, body, *headers = answer
        if body is None:
            return httpx.Response(status, headers=headers[0] if headers else None)
        return httpx.Response(status, json=body, headers=headers[0] if headers else None)

    @property
    def paths(self):
        return [request.url.path for request in self.requests]


async def _hibp(exposure, indicator):
    return (await exposure.lookup(indicator))["data"]["providers"]["hibp"]


EMAIL = "alice@corp.example"
BY_EMAIL = f"{API}/breachedAccount/{EMAIL}"
BY_DOMAIN = f"{API}/breachedDomain/corp.example"
LOGS_BY_EMAIL = f"{API}/stealerLogsByEmail/{EMAIL}"
LOGS_BY_DOMAIN = f"{API}/stealerLogsByEmailDomain/corp.example"
CATALOGUE = f"{API}/breaches"


class TestSettings:
    def test_off_by_default(self):
        assert ce.CredentialExposure.from_env({}).enabled is False

    def test_threat_intel_does_not_turn_it_on(self, monkeypatch):
        monkeypatch.delenv("WAZUH_EXPOSURE_LOOKUP", raising=False)
        monkeypatch.setenv("WAZUH_THREAT_INTEL", "true")
        enabled = ServerConfig.from_env().ENABLED_TOOLS
        assert "lookup_threat_intel" in enabled and "lookup_credential_exposure" not in enabled
        monkeypatch.setenv("WAZUH_EXPOSURE_LOOKUP", "true")
        assert "lookup_credential_exposure" in ServerConfig.from_env().ENABLED_TOOLS

    @pytest.mark.parametrize(
        "env, message",
        [
            ({"WAZUH_EXPOSURE_DOMAINS": ""}, "WAZUH_EXPOSURE_DOMAINS"),
            ({"WAZUH_EXPOSURE_DOMAINS": " , "}, "WAZUH_EXPOSURE_DOMAINS"),
            ({"WAZUH_EXPOSURE_DOMAINS": "corp.example,com"}, "'com' is not a domain"),
            ({"WAZUH_EXPOSURE_DOMAINS": "*.corp.example"}, "is not a domain"),
            ({"HIBP_API_KEY": ""}, "HIBP_API_KEY is not set"),
            ({"HIBP_API_KEY": "k\u00e9y"}, "cannot be sent"),
            ({"WAZUH_EXPOSURE_CACHE_HOURS": "721"}, "0 to 720"),
            ({"WAZUH_EXPOSURE_CACHE_HOURS": "-1"}, "0 to 720"),
            ({"WAZUH_EXPOSURE_LOOKUP": "maybe"}, "must be a boolean"),
            ({"HIBP_STEALER_LOGS": "maybe"}, "must be a boolean"),
        ],
    )
    def test_bad_settings_stop_startup(self, env, message):
        with pytest.raises(ConfigurationError, match=message) as error:
            _exposure(**env)
        assert KEY not in str(error.value)

    def test_a_key_in_another_format_is_a_warning(self, caplog):
        with caplog.at_level(logging.WARNING):
            assert _exposure(HIBP_API_KEY="hibp_new-format").enabled is True
        assert "HIBP_API_KEY is not 32 hexadecimal" in caplog.text and "new-format" not in caplog.text
        caplog.clear()
        _exposure()
        assert caplog.text == ""

    def test_the_key_is_not_in_the_repr(self):
        assert KEY not in repr(_exposure())


class TestWhatMayBeSent:
    @pytest.mark.parametrize(
        "indicator, kind, value",
        [
            (EMAIL, "email", EMAIL),
            (" Alice.B+x@Mail.CORP.example\n", "email", "alice.b+x@mail.corp.example"),
            ("corp.example", "domain", "corp.example"),
            ("eu.corp.example", "domain", "eu.corp.example"),
        ],
    )
    def test_own(self, indicator, kind, value):
        assert _exposure().prepare(indicator) == (kind, value)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "indicator",
        [
            "bob@gmail.com",
            "gmail.com",
            "example",
            "notcorp.example",
            "corp.example.evil.example",
            "alice@corp.example@evil.example",
            "alice@evil.example/corp.example",
            "@corp.example",
            "a b@corp.example",
            "a/../b@corp.example/",
            ".alice@corp.example",
            "al..ice@corp.example",
            '"a b"@corp.example',
            "a" * 65 + "@corp.example",
            "alice@corp.example?x=1",
            "https://corp.example",
            "corp.example.",
            "",
            None,
            7,
            [EMAIL],
        ],
    )
    async def test_refused_before_any_request(self, monkeypatch, caplog, indicator):
        hibp = Hibp(monkeypatch, {})
        with caplog.at_level(logging.INFO, logger="wazuh_mcp_server.audit"):
            with pytest.raises(ToolValidationError):
                await _exposure().lookup(indicator)
        assert hibp.requests == [] and not [r for r in caplog.records if r.name == "wazuh_mcp_server.audit"]

    @pytest.mark.asyncio
    async def test_the_request(self, monkeypatch, caplog):
        hibp = Hibp(monkeypatch, {})
        with caplog.at_level(logging.DEBUG):
            await _exposure().lookup("a+b/c@corp.example")
        (request,) = hibp.requests
        assert str(request.url) == (
            "https://haveibeenpwned.com/api/v3/breachedAccount/a%2Bb%2Fc%40corp.example?truncateResponse=false"
        )
        assert request.headers["hibp-api-key"] == KEY and request.headers["user-agent"] == "wazuh-mcp-server"
        assert KEY not in caplog.text
        audit = [r.getMessage() for r in caplog.records if r.name == "wazuh_mcp_server.audit"]
        assert audit == [
            "Credential exposure lookup: provider=hibp type=email indicator=a+b/c@corp.example cached=False"
        ]


class TestEmail:
    @pytest.mark.asyncio
    async def test_exposed(self, monkeypatch):
        old = _breach("Old", "2010-01-01", ["Email addresses"], IsVerified=False, IsSpamList=True)
        Hibp(monkeypatch, {BY_EMAIL: (200, [old, _breach()])})
        data = (await _exposure().lookup(EMAIL))["data"]
        assert data["exposure"] == "exposed" and data["type"] == "email" and data["sent_to"] == ["hibp"]
        result = data["providers"]["hibp"]
        assert result["status"] == "exposed"
        assert result["checks"] == {"breaches": "exposed", "stealer_logs": "not_checked"}
        assert result["breach_count"] == 2 and result["breaches_with_credentials"] == 1
        assert result["breaches"] == [
            {
                "name": "Adobe",
                "title": "Adobe Inc",
                "domain": "adobe.com",
                "breach_date": "2013-10-04",
                "data_classes": ["Email addresses", "Passwords"],
                "includes_credentials": True,
            },
            {
                "name": "Old",
                "title": "Old Inc",
                "domain": "old.com",
                "breach_date": "2010-01-01",
                "data_classes": ["Email addresses"],
                "includes_credentials": False,
                "flags": ["spam_list", "unverified"],
            },
        ]
        assert result["link"] == "https://haveibeenpwned.com" and "Pwned" in result["source"]

    @pytest.mark.asyncio
    async def test_not_found_says_what_was_not_checked(self, monkeypatch):
        Hibp(monkeypatch, {})
        data = (await _exposure().lookup(EMAIL))["data"]
        assert data["exposure"] == "not_found" and "not proof" in data["note"]
        assert "Not every check was made" in data["note"] and "sensitive" in data["note"]
        result = data["providers"]["hibp"]
        assert result["status"] == "not_found" and "stealer logs: not checked" in result["detail"]

    @pytest.mark.asyncio
    async def test_stealer_logs(self, monkeypatch):
        hibp = Hibp(monkeypatch, {LOGS_BY_EMAIL: (200, ["VPN.corp.example", "netflix.com", "not a site"])})
        result = await _hibp(_exposure(HIBP_STEALER_LOGS="true"), EMAIL)
        assert hibp.paths == [BY_EMAIL, LOGS_BY_EMAIL]
        assert result["status"] == "exposed"
        assert result["checks"] == {"breaches": "not_found", "stealer_logs": "exposed"}
        assert result["stealer_logs"] == {
            "site_count": 3,
            "sites": ["netflix.com", "vpn.corp.example"],
            "sites_truncated": "2 of 3 sites are listed",
        }

    @pytest.mark.asyncio
    async def test_long_lists_are_cut_and_counted(self, monkeypatch):
        breaches = [_breach(f"B{n:03}", f"2020-01-{n % 28 + 1:02}") for n in range(60)]
        Hibp(monkeypatch, {BY_EMAIL: (200, breaches)})
        result = await _hibp(_exposure(), EMAIL)
        assert (
            result["breach_count"] == 60
            and len(result["breaches"]) == 50
            and "newest 50" in result["breaches_truncated"]
        )


class TestDomain:
    ANSWER = {"alice": ["Adobe", "Gawker"], "Bob": ["Adobe"], "carol": []}

    @pytest.mark.asyncio
    async def test_exposed(self, monkeypatch):
        hibp = Hibp(
            monkeypatch,
            {
                BY_DOMAIN: (200, self.ANSWER),
                CATALOGUE: (200, [_breach(), _breach("Other")]),
                LOGS_BY_DOMAIN: (200, {"alice": ["netflix.com", "spotify.com"], "bob": ["netflix.com"]}),
            },
        )
        result = await _hibp(_exposure(HIBP_STEALER_LOGS="true"), "corp.example")
        assert hibp.paths == [BY_DOMAIN, CATALOGUE, LOGS_BY_DOMAIN]
        assert result["account_count"] == 2
        assert result["accounts"] == [
            {"account": "alice@corp.example", "breaches": 2},
            {"account": "bob@corp.example", "breaches": 1},
        ]
        by_name = {b["name"]: b for b in result["breaches"]}
        assert by_name["Adobe"]["accounts"] == 2 and by_name["Adobe"]["breach_date"] == "2013-10-04"
        assert by_name["Gawker"] == {"name": "Gawker", "accounts": 1}  # not in the catalogue
        assert "1 of the breaches have no date" in result["detail"] and result["breaches_with_credentials"] == 1
        assert result["stealer_logs"]["accounts"][0] == {
            "account": "alice@corp.example",
            "site_count": 2,
            "sites": ["netflix.com", "spotify.com"],
        }

    @pytest.mark.asyncio
    async def test_without_the_breach_list_the_names_stay(self, monkeypatch):
        hibp = Hibp(monkeypatch, {BY_DOMAIN: (200, self.ANSWER), CATALOGUE: (503, None)})
        exposure = _exposure()
        result = await _hibp(exposure, "corp.example")
        assert result["status"] == "exposed" and "dates and data classes are missing" in result["detail"]
        assert {b["name"] for b in result["breaches"]} == {"Adobe", "Gawker"}
        assert "breaches_with_credentials" not in result
        await _hibp(exposure, "corp.example")  # not kept: the dates may be there next time
        assert hibp.paths.count(BY_DOMAIN) == 2

    @pytest.mark.asyncio
    async def test_many_accounts_and_odd_ones(self, monkeypatch):
        body = {f"user{n:03}": ["Adobe"] for n in range(60)}
        body["not an alias"] = ["Adobe", "Gawker"]
        Hibp(monkeypatch, {BY_DOMAIN: (200, body), CATALOGUE: (200, [_breach()])})
        result = await _hibp(_exposure(), "corp.example")
        assert result["account_count"] == 61 and len(result["accounts"]) == 50
        assert result["accounts_truncated"] == "50 of 61 accounts are listed, most entries first"
        assert "not an alias" not in json.dumps(result)

    @pytest.mark.asyncio
    async def test_a_breach_newer_than_the_kept_list_is_read_again(self, monkeypatch):
        hibp = Hibp(monkeypatch, {BY_DOMAIN: (200, {"a": ["Adobe"]}), CATALOGUE: (200, [_breach()])})
        exposure = _exposure(WAZUH_EXPOSURE_DOMAINS="corp.example,new.example")
        await exposure.lookup("corp.example")
        hibp.answers[f"{API}/breachedDomain/new.example"] = (200, {"b": ["Fresh"]})
        hibp.answers[CATALOGUE] = (200, [_breach(), _breach("Fresh", "2026-12-01")])
        result = await _hibp(exposure, "new.example")
        assert result["breaches"][0]["breach_date"] == "2026-12-01" and hibp.paths.count(CATALOGUE) == 2

    @pytest.mark.asyncio
    async def test_a_breach_without_a_date_is_not_the_one_cut(self, monkeypatch):
        old = [_breach(f"B{n:03}", "2020-01-01") for n in range(55)]
        names = [breach["Name"] for breach in old] + ["Aardvark"]
        Hibp(monkeypatch, {BY_DOMAIN: (200, {"a": names}), CATALOGUE: (200, old)})
        result = await _hibp(_exposure(), "corp.example")
        assert result["breaches"][0]["name"] == "Aardvark" and result["breach_count"] == 56

    @pytest.mark.asyncio
    async def test_a_stealer_log_result_alone_is_kept(self, monkeypatch):
        hibp = Hibp(monkeypatch, {LOGS_BY_DOMAIN: (200, {"alice": ["netflix.com"]})})
        exposure = _exposure(HIBP_STEALER_LOGS="true")
        await exposure.lookup("corp.example")
        assert (await _hibp(exposure, "corp.example"))["cached"] is True and len(hibp.requests) == 2


class TestUnreadableEntries:
    @pytest.mark.asyncio
    async def test_they_are_reported(self, monkeypatch):
        Hibp(
            monkeypatch,
            {
                BY_EMAIL: (200, [_breach(), {"Title": "no name"}, _breach("alice:pw")]),
                BY_DOMAIN: (200, {"alice": ["Adobe", 7], "bob": "Adobe"}),
                CATALOGUE: (200, [_breach()]),
            },
        )
        for indicator in (EMAIL, "corp.example"):
            result = await _hibp(_exposure(), indicator)
            assert result["breach_count"] == 1
            assert "breaches: 2 entries of the answer could not be read" in result["detail"]
            assert "unreadable" not in result

    @pytest.mark.asyncio
    async def test_one_account_in_two_spellings(self, monkeypatch):
        body = {"Carl": ["Adobe"], "carl": ["Adobe", "Gawker"]}
        Hibp(monkeypatch, {BY_DOMAIN: (200, body), CATALOGUE: (200, [_breach(), _breach("Gawker")])})
        result = await _hibp(_exposure(), "corp.example")
        assert result["accounts"] == [{"account": "carl@corp.example", "breaches": 2}]
        assert {b["name"]: b["accounts"] for b in result["breaches"]} == {"Adobe": 1, "Gawker": 1}

    @pytest.mark.asyncio
    async def test_passwords_after_many_other_classes(self, monkeypatch):
        classes = [f"Class {n}" for n in range(40)] + ["Passwords"]
        Hibp(monkeypatch, {BY_EMAIL: (200, [_breach(classes=classes)])})
        result = await _hibp(_exposure(), EMAIL)
        assert result["breaches_with_credentials"] == 1 and result["breaches"][0]["data_classes"] == classes


class TestIncludesCredentials:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "classes, extra, expected",
        [
            (["Passwords"], {}, True),
            (["Email addresses", "Password hints"], {}, True),
            (["Auth tokens"], {}, True),
            (["Security questions and answers"], {}, True),
            (["Email addresses"], {"IsStealerLog": True}, True),
            (["Email addresses", "Password strengths", "Usernames"], {}, False),
            ([["Passwords"], None], {}, False),
        ],
    )
    async def test_by_class_and_stealer_log(self, monkeypatch, classes, extra, expected):
        Hibp(monkeypatch, {BY_EMAIL: (200, [_breach(classes=classes, **extra)])})
        result = await _hibp(_exposure(), EMAIL)
        assert result["breaches"][0]["includes_credentials"] is expected
        assert result["breaches_with_credentials"] == int(expected)


class TestFailures:
    @pytest.mark.asyncio
    async def test_an_answer_over_the_size_limit_is_an_error(self, monkeypatch):
        body = {"alice": ["Adobe"]}
        monkeypatch.setattr(ce, "ANSWER_MAX_BYTES", len(httpx.Response(200, json=body).content))
        hibp = Hibp(monkeypatch, {BY_DOMAIN: (200, body), LOGS_BY_DOMAIN: (200, {"alice": ["netflix.com"]})})
        exposure = _exposure(HIBP_STEALER_LOGS="true")
        result = await _hibp(exposure, "corp.example")
        assert result["checks"] == {"breaches": "exposed", "stealer_logs": "error"}
        assert "stealer logs: the answer is over" in result["detail"]
        await exposure.lookup("corp.example")
        assert hibp.paths.count(LOGS_BY_DOMAIN) == 2  # not cached

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "answer, detail",
        [
            ((401, None), "rejected the API key"),
            ((403, None), "not verified for this key"),
            ((429, {"message": "x"}, {"retry-after": "6"}), "try again in 6 seconds"),
            ((429, None), "try again later"),
            ((500, None), "HTTP 500"),
            ((301, None), "HTTP 301"),
            ((200, {"message": "x"}), "unexpected response"),
            ((200, None), "unexpected response"),
            ((200, [{"Title": "no name"}]), "no entry this server can read"),
            (httpx.ConnectTimeout("x"), "ConnectTimeout"),
        ],
    )
    async def test_an_error_is_never_not_found(self, monkeypatch, answer, detail):
        hibp = Hibp(monkeypatch, {BY_EMAIL: answer})
        exposure = _exposure()
        data = (await exposure.lookup(EMAIL))["data"]
        result = data["providers"]["hibp"]
        assert result["status"] == "error" and detail in result["detail"]
        assert data["exposure"] == "inconclusive" and "does not say" in data["note"]
        await exposure.lookup(EMAIL)
        assert len(hibp.requests) == 2  # not cached

    @pytest.mark.asyncio
    async def test_no_breach_but_failed_stealer_logs_is_an_error(self, monkeypatch):
        Hibp(monkeypatch, {LOGS_BY_EMAIL: (403, None)})
        result = await _hibp(_exposure(HIBP_STEALER_LOGS="true"), EMAIL)
        assert result["status"] == "error"
        assert result["checks"] == {"breaches": "not_found", "stealer_logs": "error"}

    @pytest.mark.asyncio
    async def test_a_breach_stays_exposed_when_the_stealer_logs_fail(self, monkeypatch):
        Hibp(monkeypatch, {BY_EMAIL: (200, [_breach()]), LOGS_BY_EMAIL: (500, None)})
        result = await _hibp(_exposure(HIBP_STEALER_LOGS="true"), EMAIL)
        assert result["status"] == "exposed" and "stealer logs: HIBP answered HTTP 500" in result["detail"]


class TestNoSecretInAResult:
    SECRET = "Hunter2-s3cret"

    def _names(self, node):
        if isinstance(node, dict):
            return set(node) | set().union(*map(self._names, node.values())) if node else set()
        return set().union(*map(self._names, node)) if isinstance(node, list) and node else set()

    @pytest.mark.asyncio
    async def test_fields_a_provider_adds_are_dropped(self, monkeypatch):
        secrets = {
            name: self.SECRET for name in ("Password", "password", "PasswordHash", "hash", "Token", "session", "Cookie")
        }
        record = _breach(**secrets, Extra={"password": self.SECRET}, Description=self.SECRET, LogoPath=self.SECRET)
        Hibp(
            monkeypatch,
            {
                BY_EMAIL: (200, [record]),
                BY_DOMAIN: (200, {"alice": ["Adobe", f"alice:{self.SECRET}"], f"bob:{self.SECRET}": ["Adobe"]}),
                CATALOGUE: (200, [record]),
                LOGS_BY_EMAIL: (200, ["netflix.com", f"alice:{self.SECRET}", {"password": self.SECRET}]),
                LOGS_BY_DOMAIN: (
                    200,
                    {"alice": [f"https://x.example alice {self.SECRET}"], self.SECRET + ":": ["a.com"]},
                ),
            },
        )
        for indicator in (EMAIL, "corp.example"):
            result = await _exposure(HIBP_STEALER_LOGS="true").lookup(indicator)
            assert result["data"]["providers"]["hibp"]["checks"] == {"breaches": "exposed", "stealer_logs": "exposed"}
            assert self.SECRET.lower() not in json.dumps(result).lower()
            words = ("password", "hash", "token", "session", "cookie", "secret")
            assert not [name for name in self._names(result) if any(word in name.lower() for word in words)]


class TestCache:
    @pytest.mark.asyncio
    async def test_an_answer_from_the_cache_is_audited(self, monkeypatch, caplog):
        Hibp(monkeypatch, {})
        exposure = _exposure()
        with caplog.at_level(logging.INFO, logger="wazuh_mcp_server.audit"):
            await exposure.lookup(EMAIL)
            await exposure.lookup(EMAIL)
        lines = [r.getMessage() for r in caplog.records if r.name == "wazuh_mcp_server.audit"]
        assert [line.rsplit(" ", 1)[1] for line in lines] == ["cached=False", "cached=True"]

    @pytest.mark.asyncio
    async def test_answers_are_kept(self, monkeypatch):
        hibp = Hibp(monkeypatch, {BY_DOMAIN: (200, {"a": ["Adobe"]}), CATALOGUE: (200, [_breach()])})
        exposure = _exposure()
        for indicator in (EMAIL, EMAIL, "corp.example", "CORP.example"):
            result = await _hibp(exposure, indicator)
        assert result["cached"] is True and hibp.paths == [BY_EMAIL, BY_DOMAIN, CATALOGUE]

    @pytest.mark.asyncio
    async def test_zero_hours_keeps_nothing(self, monkeypatch):
        hibp = Hibp(monkeypatch, {})
        exposure = _exposure(WAZUH_EXPOSURE_CACHE_HOURS="0")
        await exposure.lookup(EMAIL)
        await exposure.lookup(EMAIL)
        assert len(hibp.requests) == 2


def _session():
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"])
    return s


async def _call(arguments):
    params = {"name": "lookup_credential_exposure", "arguments": arguments}
    result = await mcp_server.handle_tools_call(params, _session())
    return result["isError"], result["content"][0]["text"]


def _enable(monkeypatch, exposure):
    monkeypatch.setattr(mcp_server, "credential_exposure", exposure)
    tools = set(mcp_server.config.ENABLED_TOOLS) | {"lookup_credential_exposure"}
    monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
    monkeypatch.setattr(mcp_server, "_TOOL_ARGUMENT_NAMES", None)


class TestTool:
    @pytest.mark.asyncio
    async def test_not_listed_by_default(self):
        listed = await mcp_server.handle_tools_list({}, _session())
        assert "lookup_credential_exposure" not in {t["name"] for t in listed["tools"]}

    @pytest.mark.asyncio
    async def test_listed_when_on(self, monkeypatch):
        _enable(monkeypatch, _exposure())
        listed = await mcp_server.handle_tools_list({}, _session())
        tool = next(t for t in listed["tools"] if t["name"] == "lookup_credential_exposure")
        assert tool["annotations"] == {"readOnlyHint": True, "openWorldHint": True}
        assert tool["inputSchema"]["additionalProperties"] is False
        assert tool["inputSchema"]["properties"]["providers"]["items"]["enum"] == list(ce.PROVIDERS)

    @pytest.mark.asyncio
    async def test_call(self, monkeypatch):
        Hibp(monkeypatch, {BY_EMAIL: (200, [_breach()])})
        _enable(monkeypatch, _exposure())
        is_error, text = await _call({"indicator": EMAIL, "providers": ["hibp"]})
        title, body = text.split("\n", 1)
        breach = json.loads(body)["data"]["providers"]["hibp"]["breaches"][0]
        # The redaction of results must not eat the data class
        assert not is_error and title == "Credential Exposure:" and "Passwords" in breach["data_classes"]

    @pytest.mark.asyncio
    async def test_bad_arguments_send_nothing(self, monkeypatch):
        hibp = Hibp(monkeypatch, {})
        _enable(monkeypatch, _exposure())
        for arguments in (
            {},
            {"indicator": "bob@gmail.com"},
            {"indicator": EMAIL, "providers": ["hudsonrock"]},
            {"indicator": EMAIL, "providers": []},
            {"indicator": EMAIL, "url": "https://evil.example"},
        ):
            is_error, _ = await _call(arguments)
            assert is_error is True, arguments
        assert hibp.requests == []

    @pytest.mark.asyncio
    async def test_switched_off_object_refuses(self, monkeypatch):
        hibp = Hibp(monkeypatch, {})
        _enable(monkeypatch, ce.CredentialExposure.from_env({**ON, "WAZUH_EXPOSURE_LOOKUP": ""}))
        is_error, text = await _call({"indicator": EMAIL})
        assert is_error is True and "WAZUH_EXPOSURE_LOOKUP" in text and hibp.requests == []


class TestMasking:
    @pytest.fixture
    def masker(self, monkeypatch):
        for name in ("WAZUH_MASK_DOMAINS", "WAZUH_MASK_NETWORKS", "WAZUH_MASK_KEY"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("WAZUH_MASK_OUTPUT", "internal")
        masker = Masker.from_env(("corp.example",))
        monkeypatch.setattr(mcp_server, "output_masker", masker)
        return masker

    @pytest.mark.asyncio
    async def test_a_masked_address_is_looked_up_and_masked_again(self, monkeypatch, masker):
        hibp = Hibp(
            monkeypatch,
            {
                BY_EMAIL: (200, [_breach()]),
                BY_DOMAIN: (200, {"alice": ["Adobe"], "bob": ["Adobe"]}),
                CATALOGUE: (200, [_breach()]),
            },
        )
        _enable(monkeypatch, _exposure())
        token = masker.mask_text(EMAIL)
        assert token.startswith("masked-email-")
        is_error, text = await _call({"indicator": token})
        assert not is_error and hibp.paths == [BY_EMAIL]
        assert token in text and "corp.example" not in text and "alice" not in text
        is_error, text = await _call({"indicator": "corp.example"})
        assert not is_error and token in text
        assert "corp.example" not in text and "bob" not in text and "adobe.com" in text

    @pytest.mark.asyncio
    async def test_an_address_with_unusual_characters_keeps_one_token(self, monkeypatch, masker):
        obrien = "o'brien@corp.example"
        hibp = Hibp(monkeypatch, {BY_DOMAIN: (200, {"o'brien": ["Adobe"]}), CATALOGUE: (200, [_breach()])})
        _enable(monkeypatch, _exposure())
        _, text = await _call({"indicator": "corp.example"})
        token = json.loads(text.split("\n", 1)[1])["data"]["providers"]["hibp"]["accounts"][0]["account"]
        assert ce.re.fullmatch(r"masked-email-[0-9a-f]{10}", token)
        _, text = await _call({"indicator": token})
        assert hibp.paths[-1] == f"{API}/breachedAccount/{obrien}" and token in text and "brien" not in text

    def test_running_text_is_masked_as_before(self, masker):
        masked = masker.mask_text("login user=alice@corp.example failed")
        assert masked == f"login user={masker.mask_text(EMAIL)} failed"

    @pytest.mark.asyncio
    async def test_a_disabled_tool_does_not_look_a_token_up(self, monkeypatch, masker):
        hibp = Hibp(monkeypatch, {})
        is_error, text = await _call({"indicator": masker.mask_text(EMAIL)})
        assert is_error is True and hibp.requests == [] and "corp.example" not in text
