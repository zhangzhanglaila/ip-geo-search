"""信誉评分测试：IP 侧、浏览器侧与综合分。"""

from __future__ import annotations

from ipgeosearch import reputation


def lookup_payload(country: str = "CN", hosting: bool = False, tor: bool = False, proxy: bool = False) -> dict:
    flags = {
        "hosting": hosting,
        "cdn": False,
        "mobile": not hosting,
        "proxy": proxy,
        "torExit": tor,
        "dnsblListed": False,
        "private": False,
    }
    return {
        "ip": "1.2.3.4",
        "consensus": {"country": country},
        "risk": {"flags": flags},
        "results": [],
    }


def test_clean_cheap_ip_scores_full_marks():
    result = reputation.ip_reputation(
        "1.2.3.4", lookup_payload(), {"checked": True, "matches": [], "results": []}, {}, {}
    )
    assert result["score"] == 100
    assert result["level"] == "good"
    assert result["label"] == "良好"
    assert result["deductions"] == []


def test_datacenter_ip_deducts_fifteen_with_fix_hint():
    result = reputation.ip_reputation(
        "1.2.3.4", lookup_payload(hosting=True), {"checked": True, "matches": []}, {}, {"available": False}
    )
    assert result["score"] == 85
    assert result["deductions"][0]["delta"] == -15
    assert result["deductions"][0]["code"] == "proxy_vpn_datacenter"
    assert result["deductions"][0]["fix"]


def test_vpn_and_tor_and_blacklist_deductions():
    results = [
        {
            "zone": "bl.spamcop.net",
            "status": "listed",
            "meaning": "已收录",
        }
    ]
    vpn = reputation.ip_reputation(
        "1.2.3.4",
        lookup_payload(hosting=False),
        {"checked": True, "matches": [], "results": []},
        {"checked": True, "isTorExit": False},
        {"available": True, "isVpn": True},
    )
    assert vpn["score"] == 85

    tor = reputation.ip_reputation(
        "1.2.3.4",
        lookup_payload(tor=True),
        {"checked": True, "matches": []},
        {"checked": True, "isTorExit": True},
        {"available": False},
    )
    assert tor["score"] == 70
    assert tor["deductions"][0]["delta"] == -30

    blacklisted = reputation.ip_reputation(
        "1.2.3.4",
        lookup_payload(),
        {"checked": True, "matches": results, "results": results},
        {},
        {"available": False},
    )
    assert blacklisted["score"] == 85
    assert blacklisted["deductions"][0]["code"] == "blacklist"


def test_reference_only_blacklist_does_not_deduct():
    results = [{"zone": "dnsbl-2.uceprotect.net", "status": "reference"}]
    result = reputation.ip_reputation(
        "1.2.3.4",
        lookup_payload(),
        {"checked": True, "matches": results, "results": results},
        {},
        {"available": False},
    )
    assert result["score"] == 100


def test_abuse_report_deducts():
    result = reputation.ip_reputation(
        "1.2.3.4", lookup_payload(), {"checked": True, "matches": []}, {}, {"available": True, "abuse": True}
    )
    assert result["score"] == 85
    assert any(item["code"] == "abuse" for item in result["deductions"])


def test_unknown_checks_are_reported_not_hidden():
    result = reputation.ip_reputation("1.2.3.4", lookup_payload(), {"checked": False, "reason": "ipv6"}, {}, {})
    statuses = {item["code"]: item["status"] for item in result["checks"]}
    assert statuses["blacklist"] == "unknown"
    assert statuses["abuse"] == "unknown"
    assert result["score"] == 100


def test_ipv6_without_extended_dnsbl_detects_tor_from_external():
    payload = lookup_payload(tor=False)
    payload["risk"]["flags"]["torExit"] = False
    result = reputation.ip_reputation(
        "2001:db8::1", payload, {"checked": True, "matches": []}, {}, {"available": True, "isTor": True}
    )
    assert result["score"] == 70


def clean_browser_context(**overrides):
    context = {
        "deviceTimezone": "Asia/Shanghai",
        "ipTimezone": "Asia/Shanghai",
        "deviceOffsetMinutes": 480,
        "ipOffsetMinutes": 480,
        "languages": ["zh-CN", "en"],
        "dnsLeak": {"checked": True, "leaked": False},
        "webRtc": {"checked": True, "leaked": False, "leakedAddresses": []},
        "fingerprint": {
            "bits": 20,
            "canvasReadable": False,
            "fontCount": 0,
            "uaConsistent": True,
        },
    }
    context.update(overrides)
    return context


def test_clean_browser_scores_full_marks():
    result = reputation.browser_reputation(clean_browser_context(), country="CN")
    assert result["score"] == 100
    assert result["deductions"] == []


def test_leaks_and_mismatch_deduct_with_fix_hints():
    context = clean_browser_context(
        dnsLeak={"checked": True, "leaked": True},
        webRtc={"checked": True, "leaked": True, "leakedAddresses": ["1.2.3.4"]},
        ipTimezone="Asia/Tokyo",
        ipOffsetMinutes=540,
        languages=["zh-CN"],
    )
    result = reputation.browser_reputation(context, country="JP")
    deltas = {item["code"]: item["delta"] for item in result["deductions"]}
    assert deltas["dns_leak"] == -25
    assert deltas["webrtc_leak"] == -25
    assert deltas["timezone"] == -10
    assert deltas["language"] == -8
    assert all(item["fix"] for item in result["deductions"])
    assert result["score"] == 100 - 25 - 25 - 10 - 8


def test_fingerprint_signals():
    context = clean_browser_context(
        fingerprint={
            "bits": 52,
            "canvasReadable": True,
            "fontCount": 27,
            "uaConsistent": False,
        }
    )
    result = reputation.browser_reputation(context, country="CN")
    deltas = {item["code"]: item["delta"] for item in result["deductions"]}
    assert deltas["fingerprint_uniqueness"] == -15
    assert deltas["canvas_fonts"] == -8
    assert deltas["ua_inconsistent"] == -10


def test_composite_weighting_and_partial_mode():
    context = clean_browser_context(dnsLeak={"checked": True, "leaked": True})
    full = reputation.evaluate(
        "1.2.3.4",
        lookup_payload(hosting=True),
        {"checked": True, "matches": []},
        {"checked": True, "isTorExit": False},
        {"available": False},
        context=context,
    )
    # IP 85 * 0.6 + 浏览器 75 * 0.4 = 81
    assert full["composite"]["score"] == 81
    assert full["partial"] is False
    assert full["issueCount"] == 2
    assert full["browserReputation"]["score"] == 75

    partial = reputation.evaluate(
        "1.2.3.4",
        lookup_payload(hosting=True),
        {"checked": True, "matches": []},
        {"checked": True, "isTorExit": False},
        {"available": False},
        context=None,
    )
    assert partial["partial"] is True
    assert partial["browserReputation"] is None
    assert partial["composite"]["score"] == 85
    assert partial["issueCount"] == 1


def test_level_thresholds():
    assert reputation.level_for(85) == ("good", "良好")
    assert reputation.level_for(55) == ("fair", "一般")
    assert reputation.level_for(30) == ("poor", "较差")
    assert reputation.level_for(9) == ("high", "高风险")


def test_merge_and_fetch_helpers(monkeypatch):
    monkeypatch.setattr(
        reputation,
        "_fetch_json",
        lambda url, timeout=0: (
            {"risk": {"is_vpn": False, "is_proxy": False, "is_tor": True, "is_datacenter": False}}
            if "ipquery" in url
            else {"8.8.8.8": {"proxy": "no", "type": "Hosting", "risk": 33}}
        ),
    )
    ipquery = reputation.fetch_ipquery("8.8.8.8")
    assert ipquery["isTor"] is True
    proxycheck = reputation.fetch_proxycheck("8.8.8.8")
    assert proxycheck["isDatacenter"] is True
    assert proxycheck["isTor"] is False


def test_external_intel_merges_and_caches(monkeypatch):
    calls = {"count": 0}

    def fake_fetch(url, timeout=0):
        calls["count"] += 1
        if "ipquery" in url:
            return {"risk": {"is_vpn": True, "is_datacenter": True, "risk_score": 0}}
        return {"1.2.3.4": {"proxy": "yes", "type": "VPN", "risk": 66, "isocode": "JP", "timezone": "Asia/Tokyo"}}

    monkeypatch.setattr(reputation, "_fetch_json", fake_fetch)
    monkeypatch.setenv(reputation.EXTERNAL_ENV, "1")
    reputation.clear_external_cache()
    first = reputation.external_intel("1.2.3.4")
    assert first["available"] is True
    assert first["isVpn"] is True
    assert first["isDatacenter"] is True
    assert set(first["sources"]) == {"ipquery.io", "proxycheck.io"}
    count_after_first = calls["count"]
    reputation.external_intel("1.2.3.4")
    assert calls["count"] == count_after_first


def test_external_intel_can_be_disabled(monkeypatch):
    monkeypatch.setenv(reputation.EXTERNAL_ENV, "0")
    reputation.clear_external_cache()
    result = reputation.external_intel("1.2.3.4")
    assert result["available"] is False
    assert result["disabled"] is True
