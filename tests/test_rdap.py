"""RDAP 摘要测试。"""

from __future__ import annotations

from ipgeosearch import rdap


def test_summarize_computes_prefix_and_abuse_email():
    payload = {
        "name": "APNIC-NET",
        "country": "CN",
        "startAddress": "117.151.32.0",
        "endAddress": "117.151.47.255",
        "events": [{"eventAction": "registration", "eventDate": "2007-07-17T00:00:00Z"}],
        "entities": [
            {
                "roles": ["administrative"],
                "vcardArray": ["vcard", [["fn", {}, "text", "NOC"]]],
                "entities": [
                    {
                        "roles": ["abuse"],
                        "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.cn"]]],
                    }
                ],
            }
        ],
    }
    result = rdap.summarize(payload)
    assert result["prefix"] == "117.151.32.0/20"
    assert result["abuseEmail"] == "abuse@example.cn"
    assert result["events"]["registration"].startswith("2007-07-17")
    assert any("abuse" in [role.lower() for role in item["roles"]] for item in result["entities"])


def test_summarize_handles_missing_addresses():
    result = rdap.summarize({"handle": "X"})
    assert result["prefix"] == ""
    assert result["abuseEmail"] == ""
