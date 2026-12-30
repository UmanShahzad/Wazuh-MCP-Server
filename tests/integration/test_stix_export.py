"""
export_stix_indicators: indicators to a STIX 2.1 bundle file in WAZUH_EXPORT_DIR. What belongs to
the organisation never goes into the file, the result never repeats a value, and the same
indicator from the same producer always gets the same id.
"""

import dataclasses
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import stix_export as sx  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError, ServerConfig  # noqa: E402
from wazuh_mcp_server.threat_intel import ThreatIntel  # noqa: E402

NOW = datetime(2026, 12, 30, 12, 0, 0, 123000, tzinfo=timezone.utc)
SHA256 = "a" * 64
PREPARE = ThreatIntel().prepare
ID = re.compile(r"^[a-z-]+--[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")


def _config(tmp_path, **env):
    return sx.settings({"WAZUH_EXPORT_DIR": str(tmp_path), "WAZUH_STIX_IDENTITY_NAME": "Example SOC", **env})


def _ind(kind, value, description=None):
    return {"type": kind, "value": value, "description": description}


def _build(config, indicators, **kwargs):
    kwargs.setdefault("title", "Brute force against VPN")
    return sx.build_bundle(config, PREPARE, indicators, now=NOW, **kwargs)


def _by_type(bundle):
    found = {}
    for item in bundle["objects"]:
        found.setdefault(item["type"], []).append(item)
    return found


class TestSettings:
    def test_off_without_an_identity(self, tmp_path):
        assert sx.settings({}) is None
        assert sx.settings({"WAZUH_EXPORT_DIR": str(tmp_path)}) is None

    def test_on(self, tmp_path):
        config = _config(tmp_path, WAZUH_MASK_NETWORKS="8.8.8.0/24, 2606:4700::/32", WAZUH_MASK_DOMAINS="Example.org.")
        assert config.directory == os.path.realpath(tmp_path) and config.identity_class == "organization"
        assert len(config.own_networks) == 2 and config.own_domains == ("example.org",)

    @pytest.mark.parametrize(
        "env,match",
        [
            ({"WAZUH_EXPORT_DIR": ""}, "WAZUH_EXPORT_DIR is not"),
            ({"WAZUH_STIX_IDENTITY_NAME": "x" * 201}, "WAZUH_STIX_IDENTITY_NAME"),
            ({"WAZUH_STIX_IDENTITY_NAME": "a\nb"}, "WAZUH_STIX_IDENTITY_NAME"),
            ({"WAZUH_STIX_IDENTITY_CLASS": "company"}, "WAZUH_STIX_IDENTITY_CLASS"),
            ({"WAZUH_MASK_NETWORKS": "ten"}, "WAZUH_MASK_NETWORKS"),
            ({"WAZUH_MASK_DOMAINS": "not a domain"}, "WAZUH_MASK_DOMAINS"),
            ({"WAZUH_EXPOSURE_DOMAINS": "not a domain"}, "WAZUH_EXPOSURE_DOMAINS"),
        ],
    )
    def test_a_bad_value_stops_startup(self, tmp_path, env, match):
        with pytest.raises(ConfigurationError, match=match):
            _config(tmp_path, **env)

    def test_listed_only_with_directory_and_identity(self, monkeypatch, tmp_path):
        monkeypatch.delenv("WAZUH_EXPORT_DIR", raising=False)
        monkeypatch.setenv("WAZUH_STIX_IDENTITY_NAME", "Example SOC")
        assert "export_stix_indicators" not in ServerConfig.from_env().ENABLED_TOOLS
        monkeypatch.setenv("WAZUH_EXPORT_DIR", str(tmp_path))
        assert "export_stix_indicators" in ServerConfig.from_env().ENABLED_TOOLS
        monkeypatch.delenv("WAZUH_STIX_IDENTITY_NAME")
        assert "export_stix_indicators" not in ServerConfig.from_env().ENABLED_TOOLS


class TestPattern:
    @pytest.mark.parametrize(
        "kind,value,expected",
        [
            ("ip", "45.155.205.7", "[ipv4-addr:value = '45.155.205.7']"),
            ("ip", "2606:4700::1111", "[ipv6-addr:value = '2606:4700::1111']"),
            ("domain", "evil.example", "[domain-name:value = 'evil.example']"),
            ("url", "http://evil.example/a'b\\c", "[url:value = 'http://evil.example/a\\'b\\\\c']"),
            ("hash", "d" * 32, f"[file:hashes.MD5 = '{'d' * 32}']"),
            ("hash", "d" * 40, f"[file:hashes.'SHA-1' = '{'d' * 40}']"),
            ("hash", SHA256, f"[file:hashes.'SHA-256' = '{SHA256}']"),
            ("hash", "d" * 128, f"[file:hashes.'SHA-512' = '{'d' * 128}']"),
        ],
    )
    def test_patterns(self, kind, value, expected):
        assert sx.pattern(kind, value) == expected

    def test_a_hash_of_no_known_length_is_refused(self):
        with pytest.raises(sx.StixError):
            sx.pattern("hash", "d" * 50)


class TestBundle:
    def test_shape(self, tmp_path):
        config = _config(tmp_path)
        bundle, summary = _build(
            config,
            [
                _ind("ip", "45.155.205.7", "SSH brute force"),
                _ind("hash", SHA256.upper()),
                _ind("domain", "Evil.Example."),
            ],
            description="Seen on three hosts.",
            tlp="clear",
            confidence=80,
            valid_days=30,
            techniques=["T1110.001", "T1110.001", "T1078"],
        )
        kinds = _by_type(bundle)
        assert bundle["type"] == "bundle" and ID.match(bundle["id"]) and "spec_version" not in bundle
        assert {k: len(v) for k, v in kinds.items()} == {
            "identity": 1,
            "marking-definition": 1,
            "report": 1,
            "indicator": 3,
            "attack-pattern": 2,
            "relationship": 6,
        }
        ids = [item["id"] for item in bundle["objects"]]
        assert len(set(ids)) == len(ids) and all(
            ID.match(i) and i.startswith(o["type"] + "--") for i, o in zip(ids, bundle["objects"])
        )
        identity, marking, report = kinds["identity"][0], kinds["marking-definition"][0], kinds["report"][0]
        assert identity["name"] == "Example SOC" and identity["identity_class"] == "organization"
        assert marking == {
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
            "created": "2017-01-20T00:00:00.000Z",
            "definition_type": "tlp",
            "name": "TLP:WHITE",
            "definition": {"tlp": "white"},
        }
        for item in bundle["objects"]:
            assert item["spec_version"] == "2.1" and STAMP.match(item["created"])
            if item["type"] in ("indicator", "relationship", "report"):
                assert item["created_by_ref"] == identity["id"] and item["object_marking_refs"] == [marking["id"]]
                assert item["modified"] == item["created"] == "2026-12-30T12:00:00.123Z"
                assert uuid.UUID(item["id"].split("--")[1]).version == 4
        for fixed in (identity, *kinds["attack-pattern"]):
            # the same object in every export: one creation time, and a technique has no author or marking
            assert fixed["created"] == fixed["modified"] == sx.FIXED_CREATED
        assert not {"created_by_ref", "object_marking_refs"} & set(kinds["attack-pattern"][0])
        first = kinds["indicator"][0]
        assert first["pattern"] == "[ipv4-addr:value = '45.155.205.7']" and first["pattern_type"] == "stix"
        assert first["valid_from"] == "2026-12-30T12:00:00.123Z" and first["valid_until"] == "2027-01-29T12:00:00.123Z"
        assert first["confidence"] == 80 and first["description"] == "SSH brute force"
        assert first["indicator_types"] == ["malicious-activity"]
        assert kinds["indicator"][1]["pattern"] == f"[file:hashes.'SHA-256' = '{SHA256}']"  # lower case
        assert kinds["indicator"][2]["pattern"] == "[domain-name:value = 'evil.example']"
        technique = kinds["attack-pattern"][0]
        assert technique["external_references"] == [
            {
                "source_name": "mitre-attack",
                "external_id": "T1110.001",
                "url": "https://attack.mitre.org/techniques/T1110/001/",
            }
        ]
        for link in kinds["relationship"]:
            assert link["relationship_type"] == "indicates"
            assert link["source_ref"].startswith("indicator--") and link["target_ref"].startswith("attack-pattern--")
        assert report["name"] == "Brute force against VPN" and report["description"] == "Seen on three hosts."
        assert report["published"] == report["created"] and report["report_types"] == ["indicator"]
        assert report["object_refs"] == ids[3:]  # everything but identity, marking and the report itself
        assert summary["indicators"] == 3 and summary["by_type"] == {"ip": 1, "hash": 1, "domain": 1}
        assert summary["tlp"] == "TLP:WHITE" and summary["objects"] == 14 and summary["dropped"] == []
        json.dumps(bundle)

    @pytest.mark.parametrize(
        "tlp,name", [("clear", "TLP:WHITE"), ("green", "TLP:GREEN"), ("amber", "TLP:AMBER"), ("red", "TLP:RED")]
    )
    def test_tlp(self, tmp_path, tlp, name):
        bundle, summary = _build(_config(tmp_path), [_ind("ip", "45.155.205.7")], tlp=tlp)
        marking = _by_type(bundle)["marking-definition"][0]
        assert marking["name"] == name == summary["tlp"] and marking["id"] == sx.TLP[marking["definition"]["tlp"]]["id"]

    def test_amber_is_the_default_and_optional_fields_stay_out(self, tmp_path):
        bundle, summary = _build(_config(tmp_path), [_ind("ip", "45.155.205.7")])
        indicator = _by_type(bundle)["indicator"][0]
        assert summary["tlp"] == "TLP:AMBER"
        assert not {"valid_until", "confidence", "description"} & set(indicator)
        assert "description" not in _by_type(bundle)["report"][0]

    def test_what_is_the_same_object_keeps_its_id_and_the_rest_is_new(self, tmp_path):
        config = _config(tmp_path)
        one, _ = _build(config, [_ind("ip", "45.155.205.7")], techniques=["T1110"])
        two, _ = sx.build_bundle(
            config,
            PREPARE,
            [_ind("ip", "45.155.205.7")],
            title="Later",
            techniques=["T1110"],
            now=NOW + timedelta(days=1),
        )
        other, _ = _build(_config(tmp_path, WAZUH_STIX_IDENTITY_NAME="Another SOC"), [_ind("ip", "45.155.205.7")])
        a, b = _by_type(one), _by_type(two)
        # identical in both files, so a consumer never sees one id with two creation times
        assert a["identity"] == b["identity"] and a["attack-pattern"] == b["attack-pattern"]
        for kind in ("indicator", "relationship", "report"):
            assert a[kind][0]["id"] != b[kind][0]["id"]
        assert one["id"] != two["id"] and a["identity"][0]["id"] != _by_type(other)["identity"][0]["id"]

    def test_duplicates_collapse(self, tmp_path):
        bundle, summary = _build(
            _config(tmp_path),
            [
                _ind("ip", "45.155.205.7"),
                _ind("ip", "45.155.205.7"),
                _ind("hash", SHA256),
                _ind("hash", SHA256.upper()),
            ],
        )
        assert summary["indicators"] == 2 and summary["duplicates"] == 2 and summary["given"] == 4
        assert len(_by_type(bundle)["indicator"]) == 2


class TestWhatNeverLeaves:
    @pytest.mark.parametrize(
        "kind,value",
        [
            ("ip", "10.0.0.5"),
            ("ip", "192.168.1.1"),
            ("ip", "127.0.0.1"),
            ("ip", "169.254.1.1"),
            ("ip", "100.64.0.1"),
            ("ip", "::ffff:10.0.0.5"),
            ("ip", "fd00::1"),
            ("domain", "db01.corp"),
            ("domain", "printer.local"),
            ("url", "http://10.0.0.5/admin"),
            ("url", "http://intranet.internal/x"),
            ("url", "https://user:secret@evil.example/x"),
            ("url", "http://[fd00::1]:8080/x"),
        ],
    )
    def test_internal_values_are_dropped(self, tmp_path, kind, value):
        bundle, summary = _build(_config(tmp_path), [_ind("ip", "45.155.205.7"), _ind(kind, value)])
        assert summary["indicators"] == 1 and len(summary["dropped"]) == 1
        dropped = summary["dropped"][0]
        assert dropped["position"] == 2 and dropped["type"] == kind and dropped["reason"]
        assert value not in json.dumps(summary) and value not in json.dumps(bundle)
        assert "secret" not in json.dumps(summary)

    @pytest.mark.parametrize(
        "kind,value",
        [
            ("ip", "8.8.8.9"),
            ("ip", "2606:4700:1::5"),
            ("domain", "example.org"),
            ("domain", "mail.example.org"),
            ("url", "https://vpn.example.org/login"),
            ("url", "http://8.8.8.9:8443/x"),
            ("url", "http://[2606:4700::9]/x"),
            ("url", "https://VPN.Example.ORG./login"),
        ],
    )
    def test_the_organisations_own_values_are_dropped(self, tmp_path, kind, value):
        config = _config(tmp_path, WAZUH_MASK_NETWORKS="8.8.8.0/24,2606:4700::/32", WAZUH_MASK_DOMAINS="example.org")
        bundle, summary = _build(config, [_ind(kind, value), _ind("domain", "evil.net")])
        assert summary["indicators"] == 1 and summary["dropped"][0]["position"] == 1
        assert "your own" in summary["dropped"][0]["reason"]
        assert value not in json.dumps(bundle) and value not in json.dumps(summary)

    @pytest.mark.parametrize(
        "kind,value", [("domain", "mail.corp-own.com"), ("url", "https://evil.net/r?to=alice@corp-own.com")]
    )
    def test_the_domains_named_for_exposure_lookups_are_yours_too(self, tmp_path, kind, value):
        # also with the lookups themselves off: the setting says whose the domain is
        config = _config(
            tmp_path, WAZUH_MASK_DOMAINS="example.org", WAZUH_EXPOSURE_DOMAINS="Corp-Own.com., example.org"
        )
        assert config.own_domains == ("example.org", "corp-own.com")
        _, summary = _build(config, [_ind(kind, value), _ind("domain", "evil.net")])
        (dropped,) = summary["dropped"]
        assert summary["indicators"] == 1 and dropped["position"] == 1 and "your" in dropped["reason"]

    def test_a_name_that_only_ends_like_yours_is_not_yours(self, tmp_path):
        config = _config(tmp_path, WAZUH_MASK_DOMAINS="example.org")
        _, summary = _build(config, [_ind("domain", "notexample.org"), _ind("domain", "example.org.evil.net")])
        assert summary["indicators"] == 2 and summary["dropped"] == []

    @pytest.mark.parametrize(
        "kind,value",
        [
            ("ip", "::ffff:8.8.8.9"),
            ("ip", "64:ff9b::8.8.8.9"),
            ("ip", "::8.8.8.9"),
            ("ip", "::10.0.0.5"),
            ("ip", "::ffff:0:10.0.0.5"),
            ("ip", "2001:4860:4860::8888%eth0"),
            ("url", "http://[::ffff:8.8.8.9]/x"),
            ("url", "https://evil.net/?email=alice@example.org"),
            ("url", "https://evil.net/?h=db01.corp"),
            ("url", "https://evil.net/x?ip=10.0.0.5"),
            ("url", "https://evil.net/http://10.0.0.5/admin"),
            ("url", "https://evil.net/%31%30.0.0.5"),
            ("url", "https://evil.net/%2531%2530.0.0.5"),
            ("url", "https://vpn.example\u3002org/login"),
            ("url", "https://vpn.\uff45xample.org/login"),
            ("url", "https://vpn.example.org\\.evil.net/x"),
            ("url", "http://10.0.0.5\\.evil.net/x"),
            ("url", "https://vpn.example.org%20/login"),
            ("url", "https://vpn.%65xample.org/login"),
            ("url", "https://vpn.example.org%00/login"),
            ("url", "http://evil.net/a\x00b"),
            ("url", "http://evil.net/a b"),
            ("url", "http://[::1"),
            ("url", "http://evil.net/" + "a" * 2050),
        ],
    )
    def test_spellings_that_hide_an_internal_value_are_dropped(self, tmp_path, kind, value):
        config = _config(tmp_path, WAZUH_MASK_NETWORKS="8.8.8.0/24", WAZUH_MASK_DOMAINS="example.org")
        bundle, summary = _build(config, [_ind("ip", "45.155.205.7"), _ind(kind, value)])
        assert summary["indicators"] == 1 and summary["dropped"][0]["position"] == 2
        assert len(_by_type(bundle)["indicator"]) == 1 and value not in json.dumps(summary)

    @pytest.mark.parametrize(
        "text",
        [
            "_dmarc.example.org",
            "sql_prod.example.org",
            "sql_prod.corp",
            "-vpn.example.org",
            "srv10.0.0.5",
            "v8.8.8.9",
            "10.0.0.5_x",
            "010.0.0.5",
            "10.0.0.05",
            "10[.]0[.]0[.]5",
            "vpn.example[.]org",
            "vpn(dot)example(dot)org",
            "hxxp://10.0.0.5/x",
            "\u30db\u30b9\u30c8vpn.example.org",
            "\u65e5\u672c10.0.0.5",
            "10.0\u200b.0.5",
            "example\u3002org",
            "::ffff:808:809",
            "64:ff9b::808:809",
            "fd00[:]:1",
            "mail alice@example.org now",
        ],
    )
    def test_spellings_in_free_text(self, tmp_path, text):
        config = _config(tmp_path, WAZUH_MASK_NETWORKS="8.8.8.0/24", WAZUH_MASK_DOMAINS="example.org")
        with pytest.raises(sx.StixError, match="description contains"):
            _build(config, [_ind("ip", "45.155.205.7")], description=f"seen {text} today")

    def test_names_the_masker_knows(self, tmp_path):
        known = lambda text: "web01" in text or "jdoe-admin" in text  # noqa: E731
        config = _config(tmp_path)
        for field, text in (("title", "Brute force against web01"), ("description", "Account jdoe-admin was hit")):
            with pytest.raises(sx.StixError, match=f"{field} contains a name or address that this server masks"):
                sx.build_bundle(
                    config, PREPARE, [_ind("ip", "45.155.205.7")], **{"title": "Report", field: text}, known=known
                )
        bundle, summary = sx.build_bundle(
            config,
            PREPARE,
            [
                _ind("ip", "45.155.205.7", "hit web01"),
                _ind("url", "http://evil.net/web01/x"),
                _ind("ip", "45.155.205.8"),
            ],
            title="Report",
            known=known,
        )
        assert [d["position"] for d in summary["dropped"]] == [1, 2] and "web01" not in json.dumps(bundle)

    def test_nothing_shareable_means_no_bundle(self, tmp_path):
        bundle, summary = _build(_config(tmp_path), [_ind("ip", "10.0.0.5")], techniques=["T1110"])
        assert bundle is None and summary["indicators"] == 0 and summary["attack_techniques"] == []

    @pytest.mark.parametrize(
        "text",
        [
            "Seen from 10.0.0.5 overnight",
            "host db01.corp was hit",
            "target was vpn.example.org",
            "via fd00::1",
            "from 8.8.8.9.",
        ],
    )
    def test_internal_values_in_free_text_stop_the_export(self, tmp_path, text):
        config = _config(tmp_path, WAZUH_MASK_NETWORKS="8.8.8.0/24", WAZUH_MASK_DOMAINS="example.org")
        for field in ("title", "description"):
            kwargs = {"title": "Report", field: text}
            with pytest.raises(sx.StixError, match=field) as raised:
                _build(config, [_ind("ip", "45.155.205.7")], **kwargs)
            assert not any(v in str(raised.value) for v in ("10.0.0.5", "db01", "vpn.example", "fd00", "8.8.8"))
        bundle, summary = _build(config, [_ind("ip", "45.155.205.7", text), _ind("ip", "45.155.205.8")])
        assert summary["indicators"] == 1 and summary["dropped"][0]["position"] == 1

    def test_public_values_in_free_text_are_fine(self, tmp_path):
        text = "Scanner 45.155.205.9 hit evil.example at 12:30:45, v1.2 of the kit, file a.txt; see T1110.001"
        bundle, _ = _build(_config(tmp_path), [_ind("ip", "45.155.205.7")], description=text)
        assert _by_type(bundle)["report"][0]["description"] == text

    def test_control_characters_are_removed(self, tmp_path):
        bundle, _ = _build(_config(tmp_path), [_ind("ip", "45.155.205.7", "a\x00b\nc")], title="  A\ttitle\u2028 ")
        assert _by_type(bundle)["report"][0]["name"] == "A title"
        assert _by_type(bundle)["indicator"][0]["description"] == "a b c"


class TestRefusals:
    @pytest.mark.parametrize(
        "kwargs,match",
        [
            ({"tlp": "purple"}, "tlp"),
            ({"tlp": "white"}, "tlp"),
            ({"tlp": ["amber"]}, "tlp"),
            ({"techniques": [["T1110"]]}, "attack_techniques"),
            ({"techniques": [{"a": 1}]}, "attack_techniques"),
            ({"title": ""}, "title is required"),
            ({"title": "x" * 201}, "title is 201"),
            ({"description": "x" * 2001}, "description is 2001"),
            ({"title": 5}, "title must be a string"),
            ({"techniques": ["T1110", "brute force"]}, "attack_techniques"),
            ({"techniques": ["t1110"]}, "attack_techniques"),
            ({"techniques": [f"T{1000 + n}" for n in range(11)]}, "limit is 10"),
        ],
    )
    def test_bad_requests(self, tmp_path, kwargs, match):
        with pytest.raises(sx.StixError, match=match):
            _build(_config(tmp_path), [_ind("ip", "45.155.205.7")], **kwargs)

    def test_counts(self, tmp_path):
        with pytest.raises(sx.StixError, match="at least one"):
            _build(_config(tmp_path), [])
        with pytest.raises(sx.StixError, match="limit is 500"):
            _build(_config(tmp_path), [_ind("ip", "45.155.205.7")] * 501)


class TestFile:
    def test_written_once_and_whole(self, tmp_path):
        config = _config(tmp_path)
        result = sx.export(config, PREPARE, indicators=[_ind("ip", "45.155.205.7")], title="Report")["data"]
        path = tmp_path / result["file"]
        content = path.read_bytes()
        assert re.fullmatch(r"wazuh-stix-\d{8}T\d{6}Z-[0-9a-f]{8}\.json", result["file"])
        assert result["bytes"] == len(content) and result["sha256"] == __import__("hashlib").sha256(content).hexdigest()
        assert json.loads(content)["type"] == "bundle" and result["objects"] == 4
        assert oct(path.stat().st_mode & 0o777) == "0o640"
        assert [p.name for p in tmp_path.iterdir()] == [result["file"]]  # no partial left behind
        assert "45.155.205.7" not in json.dumps(result)

    def test_never_overwrites(self, tmp_path, monkeypatch):
        config = _config(tmp_path)
        monkeypatch.setattr(sx.secrets, "token_hex", lambda n: "00000000")
        bundle, _ = _build(config, [_ind("ip", "45.155.205.7")])
        first = sx.write_bundle(config, bundle, now=NOW)
        before = (tmp_path / first["file"]).read_bytes()
        with pytest.raises(FileExistsError):
            sx.write_bundle(config, {"type": "bundle", "objects": []}, now=NOW)
        assert (tmp_path / first["file"]).read_bytes() == before
        assert [p.name for p in tmp_path.iterdir()] == [first["file"]]

    def test_a_planted_partial_is_not_written_through(self, tmp_path, monkeypatch):
        config = _config(tmp_path)
        monkeypatch.setattr(sx.secrets, "token_hex", lambda n: "00000000")
        target = tmp_path / "victim"
        target.write_text("keep")
        os.symlink(target, tmp_path / "wazuh-stix-20261230T120000Z-00000000.json.partial")
        with pytest.raises(OSError):
            sx.write_bundle(config, {"type": "bundle", "objects": []}, now=NOW)
        assert target.read_text() == "keep"

    def test_a_full_directory_is_refused(self, tmp_path, monkeypatch):
        config = _config(tmp_path)
        monkeypatch.setattr(sx, "MAX_FILES", 2)
        for _ in range(2):
            sx.export(config, PREPARE, indicators=[_ind("ip", "45.155.205.7")], title="Report")
        (tmp_path / "other.jsonl").write_text("")  # only bundles count
        with pytest.raises(sx.StixError, match="already holds 2"):
            sx.export(config, PREPARE, indicators=[_ind("ip", "45.155.205.7")], title="Report")
        assert len(list(tmp_path.iterdir())) == 3

    def test_a_write_failure_is_a_refusal_without_the_reason(self, tmp_path, monkeypatch):
        config = _config(tmp_path)
        monkeypatch.setattr(
            sx.os, "open", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "denied", "/secret/path"))
        )
        with pytest.raises(sx.StixError) as raised:
            sx.export(config, PREPARE, indicators=[_ind("ip", "45.155.205.7")], title="Report")
        assert "/secret/path" not in str(raised.value)

    def test_low_disk_space_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sx.shutil, "disk_usage", lambda path: type("U", (), {"free": 1024})())
        with pytest.raises(sx.StixError, match="MiB is free"):
            sx.export(_config(tmp_path), PREPARE, indicators=[_ind("ip", "45.155.205.7")], title="Report")
        assert list(tmp_path.iterdir()) == []

    def test_nothing_written_when_nothing_may_leave(self, tmp_path):
        result = sx.export(_config(tmp_path), PREPARE, indicators=[_ind("ip", "10.0.0.5")], title="Report")["data"]
        assert result["file"] is None and "No indicator may be shared" in result["note"]
        assert list(tmp_path.iterdir()) == []

    def test_audit_line_has_no_values(self, tmp_path, caplog):
        with caplog.at_level("INFO", logger="wazuh_mcp_server.audit"):
            sx.export(
                _config(tmp_path), PREPARE, principal="soc", indicators=[_ind("ip", "45.155.205.7")], title="Report"
            )
        line = caplog.records[-1].getMessage()
        assert "STIX export" in line and "principal=soc" in line and "45.155.205.7" not in line


# ---------------------------------------------------------------------- the tool


def _session(*scopes):
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=list(scopes)
    )
    return session


WRITE = ("wazuh:read", "wazuh:write")
ARGS = {"title": "Report", "indicators": [{"type": "ip", "value": "45.155.205.7"}]}


async def _call(monkeypatch, arguments, config, scopes=WRITE, confirm=False):
    tools = set(mcp_server.config.ENABLED_TOOLS) | {"export_stix_indicators"}
    monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
    monkeypatch.setattr(mcp_server, "stix_settings", config)
    monkeypatch.setattr(mcp_server, "_TOOL_ARGUMENT_NAMES", None)  # schemas are cached; list this tool too
    monkeypatch.setattr(mcp_server, "_require_action_confirmation", lambda: confirm)
    result = await mcp_server.handle_tools_call(
        {"name": "export_stix_indicators", "arguments": arguments}, _session(*scopes)
    )
    return result["isError"], result["content"][0]["text"]


class TestTool:
    @pytest.mark.asyncio
    async def test_export(self, monkeypatch, tmp_path):
        arguments = {
            "title": "Report",
            "indicators": [
                {"type": "ip", "value": "45.155.205.7", "description": "scanner"},
                {"type": "ip", "value": "10.0.0.5"},
                {"type": "url", "value": "https://evil.example/a"},
            ],
            "tlp": "green",
            "confidence": 70,
            "valid_days": 90,
            "attack_techniques": ["T1110"],
        }
        error, text = await _call(monkeypatch, arguments, _config(tmp_path))
        assert not error and text.startswith("STIX Export:")
        data = json.loads(text.split("\n", 1)[1].split("\n\n[")[0])["data"]
        assert data["indicators"] == 2 and data["dropped"] == [
            {"position": 2, "type": "ip", "reason": "not a public address (private, loopback, link-local or reserved)"}
        ]
        bundle = json.loads((tmp_path / data["file"]).read_text())
        assert (
            len(_by_type(bundle)["indicator"]) == 2 and _by_type(bundle)["marking-definition"][0]["name"] == "TLP:GREEN"
        )
        assert "10.0.0.5" not in text and "10.0.0.5" not in json.dumps(bundle)

    @pytest.mark.asyncio
    async def test_masked_tokens_do_not_come_back_as_real_names(self, monkeypatch, tmp_path):
        from wazuh_mcp_server.output_masking import Masker

        masker = Masker([], [], b"k" * 32)
        shown = masker.mask_result("Alerts:\n" + json.dumps({"data": {"agent": {"name": "web01", "ip": "10.0.0.5"}}}))
        host = re.search(r"masked-host-[0-9a-f]+", shown).group(0)
        monkeypatch.setattr(mcp_server, "output_masker", masker)
        error, text = await _call(monkeypatch, {**ARGS, "title": f"Brute force against {host}"}, _config(tmp_path))
        assert error and "web01" not in text and list(tmp_path.iterdir()) == []
        arguments = {
            "title": "Report",
            "indicators": [
                {"type": "ip", "value": "45.155.205.7", "description": f"hit {host}"},
                {"type": "url", "value": f"http://evil.net/{host}/x"},
                {"type": "ip", "value": "45.155.205.8"},
            ],
        }
        error, text = await _call(monkeypatch, arguments, _config(tmp_path))
        assert not error and "web01" not in text
        (written,) = tmp_path.iterdir()
        assert "web01" not in written.read_text() and "45.155.205.8" in written.read_text()

    @pytest.mark.asyncio
    async def test_a_refused_value_is_not_echoed(self, monkeypatch, tmp_path):
        for kind, value in (
            ("domain", "db01_x.example.org"),
            ("url", "ftp://fileserver.corp/x"),
            ("ip", "srv10.0.0.5"),
        ):
            arguments = {**ARGS, "indicators": [{"type": kind, "value": value}]}
            error, text = await _call(monkeypatch, arguments, _config(tmp_path))
            assert error and value not in text and "indicators[1].value" in text
        for change in ({"tlp": ["x"]}, {"attack_techniques": [["T1110"]]}):
            error, text = await _call(monkeypatch, {**ARGS, **change}, _config(tmp_path))
            assert error and "Tool execution failed" not in text

    @pytest.mark.asyncio
    async def test_not_listed_or_callable_on_an_unconfigured_server(self, monkeypatch):
        tools = set(mcp_server.config.ENABLED_TOOLS) - {"export_stix_indicators"}
        monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
        listed = {t["name"] for t in (await mcp_server.handle_tools_list({}, _session(*WRITE)))["tools"]}
        assert "export_stix_indicators" not in listed
        result = await mcp_server.handle_tools_call(
            {"name": "export_stix_indicators", "arguments": ARGS}, _session(*WRITE)
        )
        assert result["isError"]

    @pytest.mark.asyncio
    async def test_off(self, monkeypatch):
        error, text = await _call(monkeypatch, ARGS, None)
        assert error and "WAZUH_STIX_IDENTITY_NAME" in text

    @pytest.mark.asyncio
    async def test_needs_the_write_scope(self, monkeypatch, tmp_path):
        error, text = await _call(monkeypatch, ARGS, _config(tmp_path), scopes=("wazuh:read",))
        assert error and "wazuh:write" in text and list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_confirmation_gate(self, monkeypatch, tmp_path):
        error, text = await _call(monkeypatch, ARGS, _config(tmp_path), confirm=True)
        assert error and "confirm" in text and list(tmp_path.iterdir()) == []
        error, text = await _call(monkeypatch, {**ARGS, "confirm": True}, _config(tmp_path), confirm=True)
        assert not error and len(list(tmp_path.iterdir())) == 1

    @pytest.mark.parametrize(
        "change",
        [
            {"indicators": []},
            {"indicators": "45.155.205.7"},
            {"indicators": [{"type": "email", "value": "a@b.example"}]},
            {"indicators": [{"type": "ip", "value": "not-an-ip"}]},
            {"indicators": [{"type": "hash", "value": "xyz"}]},
            {"indicators": [{"type": "url", "value": "ftp://evil.example/x"}]},
            {"indicators": [{"type": "ip", "value": "45.155.205.7", "path": "/etc"}]},
            {"indicators": [{"type": "ip", "value": "45.155.205.7"}] * 501},
            {"confidence": 101},
            {"valid_days": 0},
            {"attack_techniques": "T1110"},
            {"attack_techniques": ["nope"]},
            {"tlp": "purple"},
            {"title": ""},
            {"path": "/tmp/x.json"},
        ],
    )
    @pytest.mark.asyncio
    async def test_bad_arguments(self, monkeypatch, tmp_path, change):
        error, _ = await _call(monkeypatch, {**ARGS, **change}, _config(tmp_path))
        assert error and list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_listing_scope_and_annotations(self, monkeypatch):
        tools = set(mcp_server.config.ENABLED_TOOLS) | {"export_stix_indicators"}
        monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
        listed = {t["name"]: t for t in (await mcp_server.handle_tools_list({}, _session("wazuh:read")))["tools"]}
        assert "export_stix_indicators" not in listed
        tool = {t["name"]: t for t in (await mcp_server.handle_tools_list({}, _session(*WRITE)))["tools"]}[
            "export_stix_indicators"
        ]
        assert tool["annotations"]["readOnlyHint"] is False and tool["annotations"]["destructiveHint"] is False
        assert not {"path", "file", "directory"} & set(tool["inputSchema"]["properties"])
