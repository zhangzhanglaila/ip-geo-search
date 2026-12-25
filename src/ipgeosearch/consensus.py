"""多数据源一致性汇总（共识 / 置信度 / 坐标离散度）。

三个本地数据源各说各话时，与其"取第一个成功的"，不如把分歧摆出来：
- 国家/城市按数据源投票，平票时不断言城市，只给候选；
- 有多个坐标时计算最大球面距离（km）作为离散度；
- 按投票一致程度与是否有注册数据佐证给出 0–1 的置信度。
"""

from __future__ import annotations

import math
from typing import Any

EARTH_RADIUS_KM = 6371.0
SOURCE_PRIORITY = ("ip2region", "ip-location-db", "geoip2")


def clean(value: Any) -> str:
    text = str(value or "").strip()
    return "" if text in ("", "0", "None", "null") else text


def _float(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a)))


def _find_nested(value: Any, keys: tuple[str, ...]) -> Any:
    if isinstance(value, dict):
        for key in keys:
            candidate = value.get(key)
            if candidate not in (None, "", 0, "0"):
                return candidate
        for item in value.values():
            found = _find_nested(item, keys)
            if found not in (None, ""):
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_nested(item, keys)
            if found not in (None, ""):
                return found
    return None


def _results_by_source(lookup_payload: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for result in (lookup_payload or {}).get("results") or []:
        if not isinstance(result, dict) or not result.get("ok"):
            continue
        source = str(result.get("source", ""))
        data = result.get("data")
        if source and isinstance(data, dict):
            rows[source] = data
    return rows


def _source_entry(source: str, data: dict[str, Any]) -> dict[str, Any] | None:
    if source == "ip2region":
        region = data.get("region")
        if not isinstance(region, str):
            return None
        parts = region.split("|")
        parts += [""] * (5 - len(parts))
        country, province, city, isp, code = (clean(part) for part in parts[:5])
        entry = {
            "source": source,
            "country": (code or country).upper()[:2] if code or country else "",
            "countryName": country,
            "province": province,
            "city": city,
            "isp": isp,
            "lat": None,
            "lon": None,
        }
        if not (entry["country"] or entry["province"] or entry["city"]):
            return None
        return entry

    if source == "ip-location-db":
        entry = {"source": source, "country": "", "province": "", "city": "", "lat": None, "lon": None}
        for dataset, row in data.items():
            if not isinstance(row, dict):
                continue
            if not entry["country"] and clean(row.get("country_code")):
                entry["country"] = clean(row.get("country_code")).upper()
                entry["province"] = entry["province"] or clean(row.get("state1"))
                entry["city"] = entry["city"] or clean(row.get("city"))
                entry["lat"] = _float(row.get("latitude"))
                entry["lon"] = _float(row.get("longitude"))
                entry["dataset"] = dataset
            elif dataset.endswith("-asn") and clean(row.get("autonomous_system_organization")):
                entry["asnOrg"] = clean(row.get("autonomous_system_organization"))
        if not (entry["country"] or entry["city"]):
            return None
        return entry

    if source == "geoip2":
        record = data.get("record") if isinstance(data, dict) else None
        if not isinstance(record, dict):
            return None
        country = _find_nested(record, ("iso_code", "country_code", "isoCode"))
        province = _find_nested(record, ("subdivisions", "subdivision", "state1"))
        city = _find_nested(record, ("city", "city_name"))
        # GeoIP2 的城市字段常见形式是 {"en": "..."}，取第一个字符串值
        if isinstance(city, dict):
            city = next((value for value in city.values() if isinstance(value, str)), "")
        if isinstance(province, list) and province:
            first = province[0]
            province = first.get("iso_code", "") if isinstance(first, dict) else str(first)
        elif isinstance(province, dict):
            province = province.get("iso_code") or next((v for v in province.values() if isinstance(v, str)), "")
        latitude = _find_nested(record, ("latitude",))
        longitude = _find_nested(record, ("longitude",))
        entry = {
            "source": source,
            "country": clean(country).upper()[:2],
            "province": clean(province),
            "city": clean(city),
            "lat": _float(latitude),
            "lon": _float(longitude),
        }
        if not (entry["country"] or entry["city"]):
            return None
        return entry
    return None


def summarize(lookup_payload: dict[str, Any] | None) -> dict[str, Any]:
    """把各数据源的地理解析结果汇总成共识对象。"""
    by_source = _results_by_source(lookup_payload)
    sources: list[dict[str, Any]] = []
    for source in SOURCE_PRIORITY:
        if source in by_source:
            entry = _source_entry(source, by_source[source])
            if entry is not None:
                sources.append(entry)

    country_votes: dict[str, list[str]] = {}
    for entry in sources:
        if entry["country"]:
            country_votes.setdefault(entry["country"], []).append(entry["source"])

    countries_total = sum(len(voters) for voters in country_votes.values())
    if country_votes:
        best_country, voters = max(
            country_votes.items(), key=lambda item: (len(item[1]), -SOURCE_PRIORITY.index(item[1][0]))
        )
        country_agreement = round(len(voters) / countries_total, 3)
        country = best_country
    else:
        country, country_agreement = "", 0.0

    city_votes: dict[str, list[str]] = {}
    for entry in sources:
        city = entry["city"]
        if city and (not country or entry["country"] in ("", country)):
            city_votes.setdefault(city, []).append(entry["source"])
    city: str | None = None
    city_candidates: list[dict[str, str]] = []
    if len(city_votes) == 1:
        city = next(iter(city_votes))
        city_candidates = [{"city": city, "source": ",".join(city_votes[city])}]
    elif len(city_votes) > 1:
        # 平票或分歧：不断言城市
        city_candidates = [
            {"city": name, "source": ",".join(voters)}
            for name, voters in sorted(city_votes.items(), key=lambda item: -len(item[1]))
        ]

    points = [
        (entry["lat"], entry["lon"]) for entry in sources if entry["lat"] is not None and entry["lon"] is not None
    ]
    spread_km: float | None = None
    if len(points) >= 2:
        spread_km = round(max(haversine_km(a[0], a[1], b[0], b[1]) for a in points for b in points), 1)

    # 置信度：国家全票一致 0.75，再加每个同意源 0.05，上限 0.95；
    # 存在分歧按一致比例 × 0.6；任何来源都没国家时给 0。
    if countries_total == 0:
        confidence = 0.0
    elif country_agreement >= 1.0:
        confidence = min(0.95, round(0.75 + 0.05 * countries_total, 2))
    else:
        confidence = round(country_agreement * 0.6, 2)
    if len(sources) < 2 and countries_total > 0:
        confidence = min(confidence, 0.6)

    agreement_text = _agreement_text(countries_total, country_agreement, country_votes, city_votes, spread_km)

    return {
        "country": country,
        "countryAgreement": country_agreement,
        "city": city,
        "cityCandidates": city_candidates,
        "coordinateSpreadKm": spread_km,
        "confidence": confidence,
        "agreement": agreement_text,
        "sources": sources,
    }


def _agreement_text(
    countries_total: int,
    country_agreement: float,
    country_votes: dict[str, list[str]],
    city_votes: dict[str, list[str]],
    spread_km: float | None,
) -> str:
    if countries_total == 0:
        return "无数据源给出国家信息"
    if country_agreement < 1.0:
        detail = "，".join(f"{name}: {'/'.join(voters)}" for name, voters in country_votes.items())
        return f"数据源对国家判断不一致（{detail}）"
    if len(city_votes) > 1:
        towns = " / ".join(f"{name} ({','.join(voters)})" for name, voters in city_votes.items())
        text = f"国家一致，但城市判断不一致：{towns}"
        if spread_km is not None:
            text += f"，坐标相差约 {spread_km} 公里"
        return text
    if len(city_votes) == 1:
        return "数据源对国家和城市判断一致"
    return "数据源对国家判断一致，城市信息不足"
