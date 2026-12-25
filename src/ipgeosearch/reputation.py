"""IP 与浏览器综合信誉评估（可解释扣分制）。

- IP 信誉：从 DNSBL、Tor 列表、云厂商 ASN 与外部情报（ipquery.io / proxycheck.io）扣分；
- 浏览器信誉：从 DNS 泄露、WebRTC 泄露、时区/语言不一致、指纹唯一性、Canvas/字体、UA 一致性扣分；
- 综合评分 = 0.6 × IP 信誉 + 0.4 × 浏览器信誉。

外部情报全部走可失败的网络请求，拿不到时标记为 unknown，绝不伪装成"干净"。
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.parse
import urllib.request
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any

FORMULA_VERSION = "2026-12-25.1"

EXTERNAL_TTL_SECONDS = 600.0
EXTERNAL_TIMEOUT_SECONDS = 6.0
EXTERNAL_MAX_ENTRIES = 128
EXTERNAL_ENV = "IPGEOSEARCH_EXTERNAL_INTEL"
IPQUERY_URL = "https://api.ipquery.io/{ip}?format=json"
PROXYCHECK_URL = "https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1"

COMPOSITE_IP_WEIGHT = 0.6
COMPOSITE_BROWSER_WEIGHT = 0.4

FIX_PROXY = "如果你是有意使用 VPN 或代理，则无需修复。对于拦截你的网站，可切换到家庭或移动网络，或换一个出口。"
FIX_DNS_LEAK = "开启 VPN 的 DNS 保护，或将系统设置为使用隧道内的解析器，然后重新运行 DNS 泄露测试。"
FIX_WEBRTC_LEAK = "启用 VPN 的 WebRTC 保护或禁用 WebRTC 的扩展，然后重新运行 WebRTC 测试。"
FIX_TIMEZONE = "将设备时区设置为所用地址的时区，或选择位于你自己时区的 VPN 出口。"
FIX_LANGUAGE = "把当地语言加入浏览器语言列表，或使用与你的语言相符地区的出口。"
FIX_FINGERPRINT = (
    "使用默认设置的主流浏览器比经过改动的浏览器更不显眼；"
    "Firefox 的 resist-fingerprinting 模式和 Brave 的随机化可以减少位数。"
)
FIX_CANVAS = "Brave 会随机化 Canvas；Firefox 的 privacy.resistFingerprinting 会阻止 Canvas 读取并限制字体探测。"
FIX_UA = "避免使用修改 User Agent 的扩展，保持浏览器默认设置。"
FIX_BLACKLIST = "先修复原因（清理被入侵设备、检查邮件配置），再通过各黑名单运营者的页面申请移除。"
FIX_ABUSE = "检查设备是否感染或被滥用，必要时更换出口地址。"

# 常见国家/地区的主导语言（ISO 639-1 前缀）；多语言国家列出多个，命中任意一个即视为一致。
COUNTRY_LANGUAGES: dict[str, tuple[str, ...]] = {
    "CN": ("zh",),
    "TW": ("zh",),
    "HK": ("zh",),
    "MO": ("zh",),
    "SG": ("en", "zh", "ms", "ta"),
    "MY": ("ms", "en", "zh"),
    "JP": ("ja",),
    "KR": ("ko",),
    "US": ("en",),
    "GB": ("en",),
    "AU": ("en",),
    "CA": ("en", "fr"),
    "NZ": ("en",),
    "IE": ("en",),
    "DE": ("de",),
    "AT": ("de",),
    "CH": ("de", "fr", "it"),
    "FR": ("fr",),
    "BE": ("fr", "nl"),
    "ES": ("es",),
    "MX": ("es",),
    "AR": ("es",),
    "CO": ("es",),
    "CL": ("es",),
    "IT": ("it",),
    "PT": ("pt",),
    "BR": ("pt",),
    "RU": ("ru",),
    "NL": ("nl",),
    "PL": ("pl",),
    "TR": ("tr",),
    "VN": ("vi",),
    "TH": ("th",),
    "ID": ("id",),
    "IN": ("hi", "en"),
    "PH": ("en", "tl"),
    "SA": ("ar",),
    "AE": ("ar",),
    "EG": ("ar",),
    "IL": ("he",),
    "IR": ("fa",),
    "UA": ("uk",),
    "CZ": ("cs",),
    "SE": ("sv",),
    "NO": ("no",),
    "DK": ("da",),
    "FI": ("fi",),
    "GR": ("el",),
    "HU": ("hu",),
    "RO": ("ro",),
    "PK": ("ur", "en"),
    "BD": ("bn",),
    "LK": ("si", "ta"),
    "NP": ("ne",),
    "MM": ("my",),
    "KH": ("km",),
    "LA": ("lo",),
    "MN": ("mn",),
    "KZ": ("kk", "ru"),
    "NG": ("en",),
    "ZA": ("en",),
    "KE": ("en", "sw"),
}

_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_cache_lock = threading.Lock()


def external_enabled() -> bool:
    return os.getenv(EXTERNAL_ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


def _fetch_json(url: str, timeout: float = EXTERNAL_TIMEOUT_SECONDS, attempts: int = 2) -> Any:
    """外部接口偶发断连（ipquery.io 常见），失败重试一次再放弃。"""
    last_error: Exception | None = None
    for _ in range(max(1, attempts)):
        request = urllib.request.Request(url, headers={"User-Agent": "ip-geo-search/1.0", "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            last_error = exc
    raise last_error  # type: ignore[misc]


def fetch_ipquery(ip: str) -> dict[str, Any]:
    data = _fetch_json(IPQUERY_URL.format(ip=urllib.parse.quote(ip)))
    if not isinstance(data, dict):
        raise ValueError("unexpected ipquery response")
    risk = data.get("risk") if isinstance(data.get("risk"), dict) else {}
    location = data.get("location") if isinstance(data.get("location"), dict) else {}
    return {
        "isVpn": risk.get("is_vpn"),
        "isProxy": risk.get("is_proxy"),
        "isTor": risk.get("is_tor"),
        "isDatacenter": risk.get("is_datacenter"),
        "isMobile": risk.get("is_mobile"),
        "riskScore": risk.get("risk_score"),
        "timezone": location.get("timezone"),
        "country": location.get("country_code"),
    }


def fetch_proxycheck(ip: str) -> dict[str, Any]:
    data = _fetch_json(PROXYCHECK_URL.format(ip=urllib.parse.quote(ip)))
    if not isinstance(data, dict):
        raise ValueError("unexpected proxycheck response")
    entry = data.get(ip)
    if not isinstance(entry, dict):
        raise ValueError("proxycheck entry missing")
    type_name = str(entry.get("type") or "")
    proxy = str(entry.get("proxy") or "").lower() == "yes"
    upper_type = type_name.upper()
    return {
        "proxy": proxy,
        "type": type_name,
        "risk": entry.get("risk"),
        "provider": entry.get("provider"),
        "isVpn": proxy and upper_type == "VPN",
        "isTor": upper_type == "TOR",
        "isDatacenter": type_name.lower() == "hosting",
        "isProxy": proxy and upper_type not in {"VPN", "TOR"},
        "timezone": entry.get("timezone"),
        "country": entry.get("isocode"),
    }


def _merge_bool(current: bool | None, incoming: Any) -> bool | None:
    if incoming is True or current is True:
        return True
    if incoming is False or current is False:
        return False
    return None


def _merge_int(current: Any, incoming: Any) -> int | None:
    try:
        value = int(incoming)
    except (TypeError, ValueError):
        return current if isinstance(current, int) else None
    if isinstance(current, int):
        return max(current, value)
    return value


def _empty_external(ip: str) -> dict[str, Any]:
    return {
        "ip": ip,
        "available": False,
        "sources": [],
        "errors": {},
        "isVpn": None,
        "isProxy": None,
        "isTor": None,
        "isDatacenter": None,
        "isMobile": None,
        "abuse": None,
        "riskScore": None,
        "type": "",
        "provider": "",
    }


def _cache_get(key: str) -> dict[str, Any] | None:
    now = time.monotonic()
    with _cache_lock:
        entry = _cache.get(key)
        if entry is None:
            return None
        stored_at, payload = entry
        if now - stored_at > EXTERNAL_TTL_SECONDS:
            del _cache[key]
            return None
        _cache.move_to_end(key)
        return json.loads(json.dumps(payload))


def _cache_put(key: str, payload: dict[str, Any]) -> None:
    with _cache_lock:
        _cache[key] = (time.monotonic(), json.loads(json.dumps(payload)))
        _cache.move_to_end(key)
        while len(_cache) > EXTERNAL_MAX_ENTRIES:
            _cache.popitem(last=False)


def clear_external_cache() -> None:
    with _cache_lock:
        _cache.clear()


def external_intel(ip: str) -> dict[str, Any]:
    """汇总 ipquery.io 与 proxycheck.io 的判定；任一失败只记 errors，不影响另一来源。"""
    key = str(ip)
    if not external_enabled():
        payload = _empty_external(key)
        payload["disabled"] = True
        return payload
    cached = _cache_get(key)
    if cached is not None:
        return cached

    payload = _empty_external(key)
    fetchers = (("ipquery.io", fetch_ipquery), ("proxycheck.io", fetch_proxycheck))
    with ThreadPoolExecutor(max_workers=len(fetchers)) as pool:
        futures = {name: pool.submit(fetcher, key) for name, fetcher in fetchers}
        for name, future in futures.items():
            try:
                result = future.result()
            except Exception as exc:
                payload["errors"][name] = str(exc)
                continue
            payload["sources"].append(name)
            payload["available"] = True
            for flag in ("isVpn", "isProxy", "isTor", "isDatacenter", "isMobile"):
                payload[flag] = _merge_bool(payload[flag], result.get(flag))
            if result.get("abuse") is not None:
                payload["abuse"] = _merge_bool(payload["abuse"], result.get("abuse"))
            payload["riskScore"] = _merge_int(payload["riskScore"], result.get("riskScore"))
            if result.get("type"):
                payload["type"] = result["type"]
            if result.get("provider"):
                payload["provider"] = result["provider"]

    if payload["available"]:
        _cache_put(key, payload)
    return payload


def level_for(score: int) -> tuple[str, str]:
    if score >= 80:
        return "good", "良好"
    if score >= 50:
        return "fair", "一般"
    if score >= 25:
        return "poor", "较差"
    return "high", "高风险"


def _finding(code: str, title: str, delta: int, detail: str, fix: str = "") -> dict[str, Any]:
    return {"code": code, "title": title, "delta": delta, "detail": detail, "fix": fix}


def _check(code: str, label: str, status: str, detail: str) -> dict[str, Any]:
    return {"code": code, "label": label, "status": status, "detail": detail}


def _score_from_deductions(deductions: list[dict[str, Any]]) -> int:
    total = sum(int(item.get("delta", 0)) for item in deductions)
    return max(0, min(100, 100 + total))


def ip_reputation(
    ip_string: str,
    lookup_payload: dict[str, Any] | None,
    dnsbl_payload: dict[str, Any] | None,
    tor_payload: dict[str, Any] | None,
    external: dict[str, Any] | None,
) -> dict[str, Any]:
    """IP 侧信誉：基础 100 分，按命中的信号逐项扣分。"""
    deductions: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []

    risk = (lookup_payload or {}).get("risk") or {}
    flags = risk.get("flags") if isinstance(risk.get("flags"), dict) else {}
    ext = external or {}
    dnsbl = dnsbl_payload or {}
    tor = tor_payload or {}

    is_tor = bool(flags.get("torExit")) or ext.get("isTor") is True or tor.get("isTorExit") is True
    is_vpn = ext.get("isVpn") is True or ext.get("isProxy") is True or bool(flags.get("proxy"))
    is_datacenter = ext.get("isDatacenter") is True or bool(flags.get("hosting")) or bool(flags.get("cdn"))
    is_mobile = ext.get("isMobile") is True or bool(flags.get("mobile"))

    # --- 代理 / VPN / Tor / 托管 ---
    proxy_detail = ""
    if is_tor or is_vpn or is_datacenter:
        if is_tor:
            title, delta = "代理、VPN 或 Tor", -30
            detail = "该地址是 Tor 出口节点，许多网站会直接限制访问。"
        elif is_vpn:
            title, delta = "代理、VPN 或 Tor", -15
            detail = "检测到代理或 VPN 出口地址。"
        else:
            title, delta = "托管或云端地址", -15
            detail = ""
        if is_datacenter and not is_tor:
            detail += (" " if detail else "") + "托管或云端地址，而非家庭线路。部分网站会将其视为自动化流量。"
        proxy_detail = detail.strip()
        deductions.append(_finding("proxy_vpn_datacenter", title, delta, proxy_detail, FIX_PROXY))
        proxy_status = "flagged"
    else:
        proxy_status = "clean" if (ext.get("available") or risk) else "unknown"
        if is_mobile:
            proxy_detail = "移动网络地址，未检测到 VPN、代理或 Tor 出口。"
        else:
            proxy_detail = "未检测到 VPN、代理或 Tor 出口。"
    checks.append(_check("proxy_vpn", "代理、VPN 或 Tor", proxy_status, proxy_detail))

    # --- 黑名单 ---
    matches = [
        item for item in (dnsbl.get("matches") or []) if isinstance(item, dict) and item.get("status") != "reference"
    ]
    if matches:
        zones = ", ".join(str(item.get("zone")) for item in matches if item.get("zone"))
        delta = -min(40, 15 * len(matches))
        deductions.append(
            _finding(
                "blacklist", "黑名单收录", delta, f"该地址被 {len(matches)} 个黑名单收录（{zones}）。", FIX_BLACKLIST
            )
        )
        checks.append(_check("blacklist", "黑名单", "flagged", f"命中 {len(matches)} 个黑名单：{zones}"))
    elif dnsbl.get("checked"):
        zones = (
            ", ".join(str(item.get("zone")) for item in (dnsbl.get("results") or []) if isinstance(item, dict))
            or "全部列表"
        )
        checks.append(_check("blacklist", "黑名单", "clean", f"未出现在查询的黑名单（{zones}）中的任何一个。"))
    else:
        reason = dnsbl.get("reason") or "未检测"
        checks.append(_check("blacklist", "黑名单", "unknown", f"未完成黑名单检测：{reason}"))

    # --- 滥用举报 ---
    abuse = ext.get("abuse")
    if abuse is True:
        deductions.append(_finding("abuse", "滥用举报", -15, "外部数据源报告该地址存在滥用或僵尸网络记录。", FIX_ABUSE))
        checks.append(_check("abuse", "滥用举报", "flagged", "外部数据源报告该地址存在滥用或僵尸网络记录。"))
    elif ext.get("available"):
        checks.append(_check("abuse", "滥用举报", "clean", "在检查的免费数据源中没有滥用或僵尸网络记录。"))
    else:
        checks.append(_check("abuse", "滥用举报", "unknown", "外部数据源不可用，未检查滥用记录。"))

    score = _score_from_deductions(deductions)
    level, label = level_for(score)
    return {"score": score, "level": level, "label": label, "deductions": deductions, "checks": checks}


def browser_reputation(context: dict[str, Any] | None, country: str = "") -> dict[str, Any]:
    """浏览器侧信誉：基础 100 分，按泄露/不一致/指纹信号逐项扣分。"""
    ctx = context if isinstance(context, dict) else {}
    deductions: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []

    # --- DNS 泄露 ---
    dns = ctx.get("dnsLeak") if isinstance(ctx.get("dnsLeak"), dict) else {}
    if dns.get("checked"):
        if dns.get("leaked"):
            detail = "你的 DNS 查询通过 VPN 或代理路径之外的解析器发出。"
            deductions.append(_finding("dns_leak", "DNS 泄露", -25, detail, FIX_DNS_LEAK))
            checks.append(_check("dns_leak", "DNS 泄露", "flagged", detail))
        else:
            checks.append(_check("dns_leak", "DNS 泄露", "clean", "DNS 解析器与当前出口网络一致，未发现泄露。"))
    else:
        checks.append(_check("dns_leak", "DNS 泄露", "unknown", dns.get("error") or "未运行 DNS 泄露检测。"))

    # --- WebRTC 泄露 ---
    webrtc = ctx.get("webRtc") if isinstance(ctx.get("webRtc"), dict) else {}
    if webrtc.get("checked"):
        if webrtc.get("leaked"):
            addresses = "、".join(str(item) for item in (webrtc.get("leakedAddresses") or [])) or "未知地址"
            detail = f"WebRTC 暴露了一个与网站所见不同的地址：{addresses}。"
            deductions.append(_finding("webrtc_leak", "WebRTC 泄露", -25, detail, FIX_WEBRTC_LEAK))
            checks.append(_check("webrtc_leak", "WebRTC 泄露", "flagged", detail))
        else:
            checks.append(_check("webrtc_leak", "WebRTC 泄露", "clean", "WebRTC 没有暴露与网站所见不同的公网地址。"))
    else:
        checks.append(_check("webrtc_leak", "WebRTC 泄露", "unknown", webrtc.get("error") or "未运行 WebRTC 检测。"))

    # --- 时区 ---
    device_tz = str(ctx.get("deviceTimezone") or "")
    ip_tz = str(ctx.get("ipTimezone") or "")
    device_offset = ctx.get("deviceOffsetMinutes")
    ip_offset = ctx.get("ipOffsetMinutes")
    if device_tz and ip_tz:
        mismatch = _offset_mismatch(device_offset, ip_offset)
        if mismatch is None:
            mismatch = device_tz != ip_tz
        if mismatch:
            detail = f"你的设备显示 {device_tz}，该地址显示 {ip_tz}。网站会注意到两者不一致。"
            deductions.append(_finding("timezone", "时区不一致", -10, detail, FIX_TIMEZONE))
            checks.append(_check("timezone", "时区", "flagged", detail))
        else:
            checks.append(
                _check("timezone", "时区", "clean", f"设备时区（{device_tz}）与该地址的时区（{ip_tz}）一致。")
            )
    else:
        checks.append(_check("timezone", "时区", "unknown", "缺少时区信息，无法对比。"))

    # --- 语言 ---
    languages = [str(item) for item in (ctx.get("languages") or []) if item]
    allowed = COUNTRY_LANGUAGES.get(country.upper()) if country else None
    if languages and allowed:
        prefixes = {language.lower().replace("_", "-").split("-")[0] for language in languages}
        if prefixes & set(allowed):
            checks.append(
                _check("language", "语言", "clean", f"浏览器语言（{', '.join(languages)}）与地址所在地相符。")
            )
        else:
            detail = f"你的浏览器语言（{', '.join(languages)}）在此地址所在地并不常见。这是一个弱信号，权重很低。"
            deductions.append(_finding("language", "语言", -8, detail, FIX_LANGUAGE))
            checks.append(_check("language", "语言", "flagged", detail))
    else:
        checks.append(_check("language", "语言", "unknown", "缺少语言或国家信息，无法对比。"))

    # --- 指纹唯一性与 Canvas/字体/UA 一致性 ---
    fingerprint = ctx.get("fingerprint") if isinstance(ctx.get("fingerprint"), dict) else {}
    bits = fingerprint.get("bits")
    if isinstance(bits, (int, float)) and bits > 0:
        if bits >= 33:
            detail = f"约 {int(bits)} 位识别信息：此浏览器很容易被再次认出。"
            deductions.append(_finding("fingerprint_uniqueness", "指纹唯一性", -15, detail, FIX_FINGERPRINT))
            checks.append(_check("fingerprint", "指纹唯一性", "flagged", detail))
        else:
            checks.append(_check("fingerprint", "指纹唯一性", "clean", f"约 {int(bits)} 位识别信息，唯一性较低。"))
    else:
        checks.append(_check("fingerprint", "指纹唯一性", "unknown", "未计算浏览器指纹。"))

    canvas_readable = fingerprint.get("canvasReadable")
    font_count = fingerprint.get("fontCount")
    font_count = int(font_count) if isinstance(font_count, (int, float)) else 0
    if canvas_readable or font_count > 0:
        parts = []
        if canvas_readable:
            parts.append("Canvas 渲染可读")
        if font_count > 0:
            parts.append(f"检测到 {font_count} 种已安装字体")
        detail = f"{'，并'.join(parts)}；两者都有助于跟踪器认出你。"
        deductions.append(_finding("canvas_fonts", "Canvas 与字体", -8, detail, FIX_CANVAS))
        checks.append(_check("canvas_fonts", "Canvas 与字体", "flagged", detail))
    else:
        checks.append(_check("canvas_fonts", "Canvas 与字体", "clean", "Canvas 不可读且未探测到字体。"))

    ua_consistent = fingerprint.get("uaConsistent")
    if ua_consistent is False:
        detail = "User Agent 字符串与浏览器自身报告的信息不一致。"
        deductions.append(_finding("ua_inconsistent", "浏览器与 User Agent 一致性", -10, detail, FIX_UA))
        checks.append(_check("ua_consistency", "浏览器与 User Agent 一致性", "flagged", detail))
    elif ua_consistent is True:
        checks.append(
            _check(
                "ua_consistency", "浏览器与 User Agent 一致性", "clean", "User Agent 字符串与浏览器自身报告的信息一致。"
            )
        )
    else:
        checks.append(
            _check("ua_consistency", "浏览器与 User Agent 一致性", "unknown", "浏览器未提供可校验的客户端提示。")
        )

    score = _score_from_deductions(deductions)
    level, label = level_for(score)
    return {"score": score, "level": level, "label": label, "deductions": deductions, "checks": checks}


def _offset_mismatch(device_offset: Any, ip_offset: Any) -> bool | None:
    if not isinstance(device_offset, (int, float)) or not isinstance(ip_offset, (int, float)):
        return None
    return int(device_offset) != int(ip_offset)


def evaluate(
    ip_string: str,
    lookup_payload: dict[str, Any] | None,
    dnsbl_payload: dict[str, Any] | None,
    tor_payload: dict[str, Any] | None,
    external: dict[str, Any] | None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """综合评估：IP 信誉 60% + 浏览器信誉 40%。

    ``context`` 为空时只能评估 IP 侧，``browserReputation`` 为 None、``partial`` 为 True，
    综合分暂按 IP 信誉给出，避免用"未知即满分"的浏览器评分把结果抬高。
    """
    country = _country_of(lookup_payload, context)
    ip_rep = ip_reputation(ip_string, lookup_payload, dnsbl_payload, tor_payload, external)
    if context is None:
        composite = ip_rep["score"]
        browser_rep = None
        findings = ip_rep["deductions"]
        checks = ip_rep["checks"]
        partial = True
    else:
        browser_rep = browser_reputation(context, country=country)
        composite = int(round(COMPOSITE_IP_WEIGHT * ip_rep["score"] + COMPOSITE_BROWSER_WEIGHT * browser_rep["score"]))
        findings = ip_rep["deductions"] + browser_rep["deductions"]
        checks = ip_rep["checks"] + browser_rep["checks"]
        partial = False
    level, label = level_for(composite)
    return {
        "ip": str(ip_string),
        "formulaVersion": FORMULA_VERSION,
        "country": country,
        "partial": partial,
        "composite": {"score": composite, "level": level, "label": label},
        "ipReputation": ip_rep,
        "browserReputation": browser_rep,
        "findings": findings,
        "issueCount": len(findings),
        "checks": checks,
        "external": external or {},
    }


def _country_of(lookup_payload: dict[str, Any] | None, context: dict[str, Any] | None) -> str:
    consensus = (lookup_payload or {}).get("consensus") if isinstance(lookup_payload, dict) else None
    if isinstance(consensus, dict) and consensus.get("country"):
        return str(consensus["country"]).upper()
    if isinstance(context, dict) and context.get("country"):
        return str(context["country"]).upper()
    timezone = (lookup_payload or {}).get("timezone") if isinstance(lookup_payload, dict) else None
    if isinstance(timezone, dict) and timezone.get("country"):
        return str(timezone["country"]).upper()
    return ""
