"""DNS 泄露检测测试（纯函数，不发真实请求）。"""

from __future__ import annotations

from ipgeosearch import dnsleak

RESOLVER_MOBILE = {
    "ip": "120.202.250.20",
    "asn": "AS9808 China Mobile Communications Group Co. Ltd.",
    "org": "China Mobile Communications Group Co. Ltd.",
    "type": "dns",
}
RESOLVER_TELECOM = {
    "ip": "202.101.173.164",
    "asn": "AS4134 China Telecom",
    "org": "China Telecom",
    "type": "dns",
}
IP_ENTRY = {"ip": "117.151.14.94", "asn": "AS9808 China Mobile", "org": "China Mobile", "type": "ip"}


def test_resolver_matches_same_asn():
    assert dnsleak.resolver_matches_ip(RESOLVER_MOBILE, "AS9808", "China Mobile") is True
    assert dnsleak.resolver_matches_ip(RESOLVER_TELECOM, "AS9808", "China Mobile") is False


def test_resolver_matches_by_org_name_when_asn_missing():
    resolver = {"ip": "1.1.1.1", "asn": "", "org": "China Mobile Communications Group Co. Ltd.", "type": "dns"}
    assert dnsleak.resolver_matches_ip(resolver, "", "China Mobile Communications Group Co., Ltd.") is True


def test_summarize_marks_foreign_resolver_as_leak():
    entries = [IP_ENTRY, RESOLVER_MOBILE, RESOLVER_TELECOM]
    result = dnsleak.summarize(entries, ip_asn="AS9808", ip_org="China Mobile")
    assert result["checked"] is True
    assert result["leaked"] is True
    assert [item["ip"] for item in result["foreignResolvers"]] == ["202.101.173.164"]
    assert len(result["resolvers"]) == 2


def test_summarize_clean_when_all_resolvers_match():
    entries = [IP_ENTRY, RESOLVER_MOBILE]
    result = dnsleak.summarize(entries, ip_asn="AS9808", ip_org="China Mobile")
    assert result["checked"] is True
    assert result["leaked"] is False
    assert result["foreignResolvers"] == []


def test_summarize_uses_conclusion_when_present():
    entries = [
        IP_ENTRY,
        {**RESOLVER_MOBILE, "ip": "10.0.0.1"},
        {"ip": "DNS may be leaking.", "type": "conclusion"},
    ]
    result = dnsleak.summarize(entries, ip_asn="AS9808", ip_org="China Mobile")
    assert result["leaked"] is True
    assert result["conclusions"]


def test_summarize_handles_error_payload():
    result = dnsleak.summarize({"error": "No DNS servers found"}, ip_asn="AS9808")
    assert result["checked"] is False
    assert "No DNS servers" in result["error"]


def test_summarize_handles_empty_entries():
    result = dnsleak.summarize([], ip_asn="AS9808")
    assert result["checked"] is False
    assert result["leaked"] is None


def test_lookup_returns_checked_false_when_service_unreachable(monkeypatch):
    monkeypatch.setattr(dnsleak, "_resolve", lambda host: None)
    monkeypatch.setattr(dnsleak, "POLL_INTERVAL_SECONDS", 0)
    monkeypatch.setattr(dnsleak, "POLL_ATTEMPTS", 2)
    monkeypatch.setattr(dnsleak, "_fetch_result", lambda run_id: {"error": "No DNS servers found"})
    result = dnsleak.lookup(run_id="test1234", query_count=2)
    assert result["checked"] is False
    assert result["resolvers"] == []
    assert result["leaked"] is None


def test_lookup_success_path(monkeypatch):
    monkeypatch.setattr(dnsleak, "_resolve", lambda host: None)
    monkeypatch.setattr(dnsleak, "_fetch_result", lambda run_id: [IP_ENTRY, RESOLVER_TELECOM])
    result = dnsleak.lookup(ip_asn="AS9808", ip_org="China Mobile", run_id="test1234", query_count=1)
    assert result["checked"] is True
    assert result["leaked"] is True
    assert result["runId"] == "test1234"
