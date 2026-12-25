"""IP 类型判定与风险评分的唯一实现。

前端曾经维护了第二套等价逻辑（`classifyIp`），两边的正则词表、加分项与阈值都不一致，
同一个 IP 在"欺诈风险评估"卡片（前端计算）和 `/intel`（后端计算）里会得到不同结论。
这里把规则收敛成纯函数，`/lookup`、`/intel`、批量查询与 CLI 共用同一份结果，
前端只负责渲染。

评分采用"信号制"：每个加分项都会在 ``signals`` 里留下一条可解释的记录
（代码、文案、分值、来源、细节），并附带 ``formulaVersion``，便于结果复现与比较。
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

FORMULA_VERSION = "2026-12-25.1"

IP_TYPE_CDN = "CDN / 边缘网络"
IP_TYPE_HOSTING = "云服务 / 机房 IP"
IP_TYPE_MOBILE = "移动网络"
IP_TYPE_BROADBAND = "宽带网络"
IP_TYPE_COMMERCIAL = "商业 IP"
IP_TYPE_UNKNOWN = "未知"
IP_TYPE_PRIVATE = "非公网地址"

LEVEL_LOW = "low"
LEVEL_MEDIUM = "medium"
LEVEL_HIGH = "high"

SUMMARY_HIGH = "较高风险 - 重点关注"
SUMMARY_MEDIUM = "中低风险 - 建议复核"
SUMMARY_LOW = "极低风险 - 安全可信"

CDN_PATTERN = re.compile(r"cloudflare|akamai|fastly|cdn|edgecast|cachefly|incapsula|cdn77")
HOSTING_PATTERN = re.compile(
    r"cloud|hosting|host|server|data\s*center|datacenter|colo|aws|amazon|google|"
    r"azure|microsoft|oracle|digitalocean|linode|ovh|aliyun|alibaba|tencent|huawei|"
    r"hetzner|vultr|choopa|contabo|leaseweb|scaleway|packethub|m247|datacamp|"
    r"colocation|vps|dedicated"
)
MOBILE_PATTERN = re.compile(r"mobile|cellular|wireless|cmcc|chinamobile|移动")
BROADBAND_PATTERN = re.compile(r"telecom|unicom|broadband|宽带|电信|联通|cable|fiber|dsl")
PROXY_PATTERN = re.compile(r"proxy|vpn|tor|anonymous|privacy|warp|mullvad|nordvpn|expressvpn|surfshark")
ABUSE_PATTERN = re.compile(r"abuse|spam|blacklist|malware|botnet")

# 已知的云服务/机房与 CDN 自治系统，弥补运营商名称里不含关键词的情况。
CDN_ASNS: dict[int, str] = {
    13335: "Cloudflare",
    20940: "Akamai",
    16625: "Akamai",
    54113: "Fastly",
    60068: "CDN77",
    19551: "Imperva/Incapsula",
}
HOSTING_ASNS: dict[int, str] = {
    16509: "Amazon AWS",
    14618: "Amazon AWS",
    15169: "Google",
    396982: "Google Cloud",
    8075: "Microsoft Azure",
    14061: "DigitalOcean",
    24940: "Hetzner",
    16276: "OVH",
    63949: "Akamai/Linode",
    31898: "Oracle Cloud",
    37963: "Alibaba Cloud",
    45102: "Alibaba Cloud",
    132203: "Tencent Cloud",
    45090: "Tencent Cloud",
    20473: "Vultr/Choopa",
    51167: "Contabo",
    60781: "Leaseweb",
    12876: "Scaleway",
    55990: "Huawei Cloud",
    9009: "M247",
    212238: "Datacamp",
}

TAG_CDN = "CDN/边缘网络"
TAG_HOSTING = "云服务/机房"
TAG_MOBILE = "移动网络"
TAG_BROADBAND = "宽带网络"
TAG_PROXY = "疑似代理/VPN/Tor"
TAG_TOR = "Tor 出口节点"
TAG_ABUSE = "疑似滥用风险"
TAG_DNSBL = "命中 DNSBL"
TAG_PRIVATE = "非公网地址"
TAG_DEFAULT = "常规网络"

CDN_SCORE = 18
HOSTING_SCORE = 24
MOBILE_SCORE = 4
BROADBAND_SCORE = 2
PROXY_SCORE = 34
ABUSE_SCORE = 30
DNSBL_SCORE = 42
TOR_SCORE = 55

MAX_SCORE = 98
HIGH_RISK_SCORE = 45
LOW_RISK_SCORE = 20

# 类型按优先级取第一个命中的分类：Cloudflare 这类词会同时命中 CDN 与机房词表，
# 用优先级链避免重复加分，也让"IP 类型"字段只有一个确定取值。
TYPE_RULES: tuple[tuple[str, re.Pattern[str], str, str, int], ...] = (
    ("cdn", CDN_PATTERN, IP_TYPE_CDN, TAG_CDN, CDN_SCORE),
    ("hosting", HOSTING_PATTERN, IP_TYPE_HOSTING, TAG_HOSTING, HOSTING_SCORE),
    ("mobile", MOBILE_PATTERN, IP_TYPE_MOBILE, TAG_MOBILE, MOBILE_SCORE),
    ("broadband", BROADBAND_PATTERN, IP_TYPE_BROADBAND, TAG_BROADBAND, BROADBAND_SCORE),
)


def _iter_result_data(lookup_payload: dict[str, Any] | None):
    for result in (lookup_payload or {}).get("results") or []:
        if not isinstance(result, dict):
            continue
        data = result.get("data")
        if isinstance(data, dict):
            yield result.get("source", ""), data


def network_text(lookup_payload: dict[str, Any] | None, extra_text: str = "") -> str:
    """把各数据源返回的内容拼成一段用于关键词匹配的小写文本。"""
    parts: list[str] = []
    for result in (lookup_payload or {}).get("results") or []:
        if isinstance(result, dict):
            parts.append(json.dumps(result.get("data", {}), ensure_ascii=False))
    if extra_text:
        parts.append(extra_text)
    return " ".join(parts).lower()


def _find_key(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        if key in value and value[key] not in (None, "", 0, "0"):
            return value[key]
        for item in value.values():
            found = _find_key(item, key)
            if found not in (None, ""):
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_key(item, key)
            if found not in (None, ""):
                return found
    return None


def extract_asn(lookup_payload: dict[str, Any] | None) -> tuple[int | None, str]:
    """从查询结果里取出自洽系统号与组织名。"""
    for _, data in _iter_result_data(lookup_payload):
        raw = _find_key(data, "autonomous_system_number")
        if raw is not None:
            try:
                number = int(str(raw).strip().removeprefix("AS").removeprefix("as"))
            except ValueError:
                continue
            org = _find_key(data, "autonomous_system_organization") or ""
            return number, str(org)
    return None, ""


def has_network_identity(lookup_payload: dict[str, Any] | None) -> bool:
    """数据源是否给出了 ASN 信息，用于区分"商业 IP"与"未知"。"""
    return extract_asn(lookup_payload)[0] is not None


def detect_flags(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    text: str,
    dnsbl_listed: bool = False,
) -> dict[str, bool]:
    return {
        "private": ip.is_private,
        "loopback": ip.is_loopback,
        "reserved": ip.is_reserved,
        "multicast": ip.is_multicast,
        "global": ip.is_global,
        "hosting": bool(HOSTING_PATTERN.search(text)),
        "cdn": bool(CDN_PATTERN.search(text)),
        "mobile": bool(MOBILE_PATTERN.search(text)),
        "broadband": bool(BROADBAND_PATTERN.search(text)),
        "proxy": bool(PROXY_PATTERN.search(text)),
        "abuse": bool(ABUSE_PATTERN.search(text)),
        "dnsblListed": bool(dnsbl_listed),
    }


def _signal(code: str, label: str, delta: int, source: str, detail: str = "") -> dict[str, Any]:
    return {"code": code, "label": label, "delta": delta, "source": source, "detail": detail}


def classify(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    lookup_payload: dict[str, Any] | None = None,
    extra_text: str = "",
    dnsbl_listed: bool = False,
    dnsbl_zones: list[str] | None = None,
    tor_exit: bool | None = None,
) -> dict[str, Any]:
    """返回统一的评估结果，供 /lookup、/intel 与 CLI 共用。

    ``tor_exit`` 为 None 表示没有可用情报（未知），False 表示已确认不是出口节点，
    True 表示是 Tor 出口节点。
    """
    text = network_text(lookup_payload, extra_text)
    flags = detect_flags(ip, text, dnsbl_listed)
    asn, org = extract_asn(lookup_payload)
    asn_cdn = CDN_ASNS.get(asn) if asn is not None else None
    asn_hosting = HOSTING_ASNS.get(asn) if asn is not None else None
    if asn_cdn:
        flags["cdn"] = True
    if asn_hosting:
        flags["hosting"] = True
    if tor_exit:
        flags["torExit"] = True
    else:
        flags["torExit"] = False

    score = 0
    tags: list[str] = []
    signals: list[dict[str, Any]] = []
    ip_type = IP_TYPE_COMMERCIAL if asn is not None else IP_TYPE_UNKNOWN

    if flags["private"] or flags["loopback"] or flags["reserved"]:
        ip_type = IP_TYPE_PRIVATE
        tags.append(TAG_PRIVATE)
        signals.append(_signal("non_global", "非公网地址，不参与风险评分", 0, "ipaddress"))
    else:
        for key, _, type_name, tag, points in TYPE_RULES:
            if flags[key]:
                ip_type = type_name
                tags.append(tag)
                score += points
                if key == "cdn":
                    source = f"asn:{asn} {asn_cdn}" if asn_cdn else "keyword"
                elif key == "hosting":
                    source = f"asn:{asn} {asn_hosting}" if asn_hosting else "keyword"
                else:
                    source = "keyword"
                detail = org or ""
                signals.append(_signal(f"type_{key}", f"IP 类型：{type_name}", points, source, detail))
                break
        if not tags:
            tags.append(TAG_DEFAULT)

    if flags["proxy"]:
        score += PROXY_SCORE
        tags.append(TAG_PROXY)
        signals.append(_signal("proxy_keyword", "运营商/网络名称含代理或 VPN 特征", PROXY_SCORE, "keyword"))

    if tor_exit:
        score += TOR_SCORE
        tags.append(TAG_TOR)
        signals.append(_signal("tor_exit", "Tor 出口节点（Tor Project 出口列表）", TOR_SCORE, "tor-exit-list"))

    if flags["abuse"]:
        score += ABUSE_SCORE
        tags.append(TAG_ABUSE)
        signals.append(_signal("abuse_keyword", "运营商/网络名称含滥用特征", ABUSE_SCORE, "keyword"))

    if flags["dnsblListed"]:
        score += DNSBL_SCORE
        tags.append(TAG_DNSBL)
        zones = [zone for zone in (dnsbl_zones or []) if zone]
        detail = "、".join(zones) if zones else ""
        signals.append(_signal("dnsbl", "命中 DNSBL 黑名单", DNSBL_SCORE, ",".join(zones) or "dnsbl", detail))

    score = min(MAX_SCORE, score)
    if score >= HIGH_RISK_SCORE:
        level, summary = LEVEL_HIGH, SUMMARY_HIGH
    elif score > LOW_RISK_SCORE:
        level, summary = LEVEL_MEDIUM, SUMMARY_MEDIUM
    else:
        level, summary = LEVEL_LOW, SUMMARY_LOW

    return {
        "flags": flags,
        "score": score,
        "level": level,
        "summary": summary,
        "tags": list(dict.fromkeys(tags)),
        "ipType": ip_type,
        "proxyLike": flags["proxy"] or bool(tor_exit),
        "serverLike": flags["cdn"] or flags["hosting"],
        "abuseLike": flags["abuse"] or flags["dnsblListed"] or bool(tor_exit),
        "signals": signals,
        "formulaVersion": FORMULA_VERSION,
    }
