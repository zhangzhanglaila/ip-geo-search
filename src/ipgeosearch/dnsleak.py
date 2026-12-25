"""DNS 泄露检测（基于 bash.ws 公开测试协议）。

流程：生成随机 run id，向若干随机子域 ``<rand>.<run_id>.bash.ws`` 发起解析，
再由 ``https://bash.ws/dnsleak/test/<run_id>?json`` 取回记录到的解析器列表，
把解析器的 ASN / 组织与当前出口 IP 的 ASN / 组织对比，判断是否存在"隧道外"解析器。

前端在浏览器里直接用同样的协议解析（这样测到的是访客本机的 DNS），
这里的服务端实现用于 ``/dnsleak`` 接口与离线兜底。解析与判定部分保持纯函数，
便于测试。
"""

from __future__ import annotations

import json
import random
import re
import socket
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

BASHWS_RESULT_URL = "https://bash.ws/dnsleak/test/{run_id}?json"
BASHWS_SUBDOMAIN = "{rand}.{run_id}.bash.ws"
DEFAULT_QUERY_COUNT = 10
POLL_ATTEMPTS = 8
POLL_INTERVAL_SECONDS = 0.7
REQUEST_TIMEOUT_SECONDS = 5.0

_ASN_TOKEN = re.compile(r"as\d+", re.IGNORECASE)
_WORD_TOKEN = re.compile(r"[a-z0-9]+")

# 组织名里的通用词（公司后缀、地理词、行业词）不能用来判断"同一家"：
# 否则 "China Mobile" 与 "China Telecom" 会因为共享 china 而被误判为同一网络。
_GENERIC_ORG_TOKENS = {
    "ltd",
    "inc",
    "llc",
    "co",
    "corp",
    "company",
    "limited",
    "the",
    "and",
    "group",
    "communications",
    "communication",
    "network",
    "networks",
    "services",
    "service",
    "internet",
    "technology",
    "technologies",
    "china",
    "chinese",
    "japan",
    "korea",
    "united",
    "states",
    "america",
    "american",
    "asia",
    "europe",
    "european",
    "africa",
    "pacific",
    "germany",
    "france",
    "britain",
    "british",
    "canada",
    "australia",
    "russia",
    "india",
    "brasil",
    "brazil",
    "mobile",
    "telecom",
    "telecommunications",
    "wireless",
    "broadband",
    "cable",
    "online",
    "hosting",
    "cloud",
    "data",
    "center",
    "systems",
    "info",
    "soft",
    "digital",
}


def _asn_token(value: str) -> str:
    match = _ASN_TOKEN.search(value or "")
    return match.group(0).lower() if match else ""


def new_run_id() -> str:
    return f"test{random.getrandbits(32):08x}"


def _org_tokens(value: str) -> set[str]:
    tokens = {token for token in _WORD_TOKEN.findall((value or "").lower()) if len(token) > 2}
    return tokens - _GENERIC_ORG_TOKENS


def resolver_matches_ip(resolver: dict[str, object], ip_asn: str, ip_org: str) -> bool:
    """判断一个解析器是否属于与出口 IP 相同的网络。"""
    res_asn = _asn_token(str(resolver.get("asn", "")))
    res_org = str(resolver.get("org", "")) or str(resolver.get("asn", ""))
    if res_asn and ip_asn and res_asn == _asn_token(ip_asn):
        return True
    if not ip_org:
        return False
    res_tokens = _org_tokens(res_org)
    ip_tokens = _org_tokens(ip_org)
    if res_tokens and ip_tokens:
        return bool(res_tokens & ip_tokens)
    # 两边都只剩通用词（如 "China Mobile Communications Group"）时，退回到规范化全名比较。
    return _normalized_org(res_org) == _normalized_org(ip_org) and bool(_normalized_org(res_org))


def _normalized_org(value: str) -> str:
    return " ".join(_WORD_TOKEN.findall((value or "").lower()))


def summarize(
    entries: object,
    ip_asn: str = "",
    ip_org: str = "",
) -> dict[str, object]:
    """把 bash.ws 返回的条目列表整理成结果并给出泄露判定。"""
    if not isinstance(entries, list):
        error = ""
        if isinstance(entries, dict):
            error = str(entries.get("error", ""))
        return {"checked": False, "error": error or "invalid dns leak response", "resolvers": [], "leaked": None}

    ip_entry = next((item for item in entries if isinstance(item, dict) and item.get("type") == "ip"), None)
    resolvers = [
        {
            "ip": str(item.get("ip", "")),
            "asn": str(item.get("asn", "")),
            "org": str(item.get("org", "")),
            "country": str(item.get("country", "")),
        }
        for item in entries
        if isinstance(item, dict) and item.get("type") == "dns"
    ]
    conclusions = [
        str(item.get("ip", "")) for item in entries if isinstance(item, dict) and item.get("type") == "conclusion"
    ]

    if ip_entry and not ip_asn:
        ip_asn = str(ip_entry.get("asn", ""))
    if ip_entry and not ip_org:
        ip_org = str(ip_entry.get("org", ""))

    foreign: list[dict[str, object]] = []
    if ip_asn or ip_org:
        foreign = [resolver for resolver in resolvers if not resolver_matches_ip(resolver, ip_asn, ip_org)]

    conclusion_text = " ".join(conclusions).lower()
    if not resolvers:
        return {
            "checked": False,
            "error": "no dns resolvers observed",
            "observedIp": str(ip_entry.get("ip", "")) if ip_entry else "",
            "resolvers": [],
            "conclusions": conclusions,
            "leaked": None,
        }

    if "leaking" in conclusion_text:
        leaked = True
    else:
        leaked = bool(foreign) if (ip_asn or ip_org) else None

    return {
        "checked": True,
        "observedIp": str(ip_entry.get("ip", "")) if ip_entry else "",
        "observedAsn": ip_asn,
        "observedOrg": ip_org,
        "resolvers": resolvers,
        "foreignResolvers": foreign,
        "conclusions": conclusions,
        "leaked": leaked,
    }


def _resolve(host: str) -> None:
    try:
        socket.getaddrinfo(host, 443)
    except OSError:
        pass


def _fetch_result(run_id: str) -> object:
    request = urllib.request.Request(
        BASHWS_RESULT_URL.format(run_id=run_id),
        headers={"User-Agent": "ip-geo-search/1.0", "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def lookup(
    ip_asn: str = "",
    ip_org: str = "",
    run_id: str | None = None,
    query_count: int = DEFAULT_QUERY_COUNT,
) -> dict[str, object]:
    """服务端执行一次 DNS 泄露检测；任何失败都返回 ``checked: False`` 加原因。"""
    rid = run_id or new_run_id()
    hosts = [BASHWS_SUBDOMAIN.format(rand=random.randrange(10**8, 10**9), run_id=rid) for _ in range(query_count)]
    with ThreadPoolExecutor(max_workers=min(8, query_count)) as pool:
        list(pool.map(_resolve, hosts))

    entries: object = None
    last_error = ""
    for attempt in range(POLL_ATTEMPTS):
        if attempt:
            time.sleep(POLL_INTERVAL_SECONDS)
        try:
            entries = _fetch_result(rid)
        except Exception as exc:
            last_error = str(exc)
            continue
        if isinstance(entries, list) and any(isinstance(item, dict) and item.get("type") == "dns" for item in entries):
            break

    if entries is None:
        return {
            "checked": False,
            "error": last_error or "dns leak service unavailable",
            "resolvers": [],
            "leaked": None,
        }
    result = summarize(entries, ip_asn=ip_asn, ip_org=ip_org)
    result["runId"] = rid
    return result
