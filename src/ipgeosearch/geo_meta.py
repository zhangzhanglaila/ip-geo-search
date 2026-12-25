"""从各数据源的查询结果中提取地理元信息（当前只有时区）。

时区字段优先取 ip-location-db 城市级数据集的 ``timezone`` 列或 GeoIP2 记录里的
``timeZone``；两者都没有时，对时区唯一的国家退回到内置映射表，并明确标注来源。
"""

from __future__ import annotations

from typing import Any

TIMEZONE_KEYS = ("timezone", "time_zone", "timeZone")

# 只收录全国统一使用单个时区的国家/地区；美国、加拿大、澳大利亚、俄罗斯、巴西等
# 多时区国家不在表内，避免给出误导性的单一答案。
COUNTRY_TIMEZONES: dict[str, str] = {
    "CN": "Asia/Shanghai",
    "HK": "Asia/Hong_Kong",
    "MO": "Asia/Macau",
    "TW": "Asia/Taipei",
    "JP": "Asia/Tokyo",
    "KR": "Asia/Seoul",
    "KP": "Asia/Pyongyang",
    "SG": "Asia/Singapore",
    "MY": "Asia/Kuala_Lumpur",
    "PH": "Asia/Manila",
    "TH": "Asia/Bangkok",
    "VN": "Asia/Ho_Chi_Minh",
    "KH": "Asia/Phnom_Penh",
    "LA": "Asia/Vientiane",
    "MM": "Asia/Yangon",
    "BN": "Asia/Brunei",
    "IN": "Asia/Kolkata",
    "PK": "Asia/Karachi",
    "BD": "Asia/Dhaka",
    "NP": "Asia/Kathmandu",
    "LK": "Asia/Colombo",
    "MV": "Indian/Maldives",
    "BT": "Asia/Thimphu",
    "MN": "Asia/Ulaanbaatar",
    "KZ": "Asia/Almaty",
    "UZ": "Asia/Tashkent",
    "KG": "Asia/Bishkek",
    "TJ": "Asia/Dushanbe",
    "TM": "Asia/Ashgabat",
    "AE": "Asia/Dubai",
    "SA": "Asia/Riyadh",
    "QA": "Asia/Qatar",
    "KW": "Asia/Kuwait",
    "BH": "Asia/Bahrain",
    "OM": "Asia/Muscat",
    "YE": "Asia/Aden",
    "JO": "Asia/Amman",
    "LB": "Asia/Beirut",
    "SY": "Asia/Damascus",
    "IQ": "Asia/Baghdad",
    "IL": "Asia/Jerusalem",
    "PS": "Asia/Gaza",
    "IR": "Asia/Tehran",
    "TR": "Europe/Istanbul",
    "GE": "Asia/Tbilisi",
    "AM": "Asia/Yerevan",
    "AZ": "Asia/Baku",
    "EG": "Africa/Cairo",
    "LY": "Africa/Tripoli",
    "TN": "Africa/Tunis",
    "DZ": "Africa/Algiers",
    "MA": "Africa/Casablanca",
    "SD": "Africa/Khartoum",
    "ET": "Africa/Addis_Ababa",
    "KE": "Africa/Nairobi",
    "TZ": "Africa/Dar_es_Salaam",
    "UG": "Africa/Kampala",
    "RW": "Africa/Kigali",
    "NG": "Africa/Lagos",
    "GH": "Africa/Accra",
    "CI": "Africa/Abidjan",
    "SN": "Africa/Dakar",
    "CM": "Africa/Douala",
    "ZA": "Africa/Johannesburg",
    "ZW": "Africa/Harare",
    "ZM": "Africa/Lusaka",
    "MZ": "Africa/Maputo",
    "AO": "Africa/Luanda",
    "BW": "Africa/Gaborone",
    "NA": "Africa/Windhoek",
    "MW": "Africa/Blantyre",
    "GB": "Europe/London",
    "IE": "Europe/Dublin",
    "PT": "Europe/Lisbon",
    "FR": "Europe/Paris",
    "DE": "Europe/Berlin",
    "NL": "Europe/Amsterdam",
    "BE": "Europe/Brussels",
    "LU": "Europe/Luxembourg",
    "CH": "Europe/Zurich",
    "AT": "Europe/Vienna",
    "IT": "Europe/Rome",
    "PL": "Europe/Warsaw",
    "CZ": "Europe/Prague",
    "SK": "Europe/Bratislava",
    "HU": "Europe/Budapest",
    "RO": "Europe/Bucharest",
    "BG": "Europe/Sofia",
    "GR": "Europe/Athens",
    "HR": "Europe/Zagreb",
    "SI": "Europe/Ljubljana",
    "RS": "Europe/Belgrade",
    "BA": "Europe/Sarajevo",
    "ME": "Europe/Podgorica",
    "MK": "Europe/Skopje",
    "AL": "Europe/Tirane",
    "LT": "Europe/Vilnius",
    "LV": "Europe/Riga",
    "EE": "Europe/Tallinn",
    "FI": "Europe/Helsinki",
    "SE": "Europe/Stockholm",
    "NO": "Europe/Oslo",
    "DK": "Europe/Copenhagen",
    "IS": "Atlantic/Reykjavik",
    "BY": "Europe/Minsk",
    "MD": "Europe/Chisinau",
    "CY": "Asia/Nicosia",
    "MT": "Europe/Malta",
    "NZ": "Pacific/Auckland",
    "FJ": "Pacific/Fiji",
    "PG": "Pacific/Port_Moresby",
    "AR": "America/Argentina/Buenos_Aires",
    "CL": "America/Santiago",
    "UY": "America/Montevideo",
    "PY": "America/Asuncion",
    "BO": "America/La_Paz",
    "PE": "America/Lima",
    "CO": "America/Bogota",
    "VE": "America/Caracas",
    "CR": "America/Costa_Rica",
    "PA": "America/Panama",
    "GT": "America/Guatemala",
    "SV": "America/El_Salvador",
    "HN": "America/Tegucigalpa",
    "NI": "America/Managua",
    "DO": "America/Santo_Domingo",
    "PR": "America/Puerto_Rico",
    "CU": "America/Havana",
    "JM": "America/Jamaica",
    "HT": "America/Port-au-Prince",
    "TT": "America/Port_of_Spain",
    "BS": "America/Nassau",
}


def _result_data(lookup_payload: dict[str, Any] | None, source: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for result in (lookup_payload or {}).get("results") or []:
        if not isinstance(result, dict):
            continue
        if result.get("source") != source or not result.get("ok"):
            continue
        data = result.get("data")
        if isinstance(data, dict):
            rows.append(data)
    return rows


def _find_timezone_value(value: Any) -> str:
    """在任意嵌套结构里找第一个非空的时区字符串。"""
    if isinstance(value, dict):
        for key in TIMEZONE_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        for item in value.values():
            found = _find_timezone_value(item)
            if found:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_timezone_value(item)
            if found:
                return found
    return ""


def _clean_region_part(part: str) -> str:
    text = part.strip()
    return "" if text in ("", "0") else text


def extract_country_code(lookup_payload: dict[str, Any] | None) -> str:
    """尽量从各数据源中取国家代码（两位大写）。"""
    for data in _result_data(lookup_payload, "ip2region"):
        region = data.get("region")
        if isinstance(region, str):
            parts = region.split("|")
            if len(parts) >= 5 and _clean_region_part(parts[4]).upper():
                code = _clean_region_part(parts[4]).upper()
                if len(code) == 2:
                    return code
    for data in _result_data(lookup_payload, "ip-location-db"):
        for row in data.values():
            if isinstance(row, dict) and row.get("country_code"):
                return str(row["country_code"]).strip().upper()
    for data in _result_data(lookup_payload, "geoip2"):
        code = _find_country_value(data.get("record"))
        if code:
            return code
    return ""


def _find_country_value(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("iso_code", "country_code", "isoCode"):
            candidate = value.get(key)
            if isinstance(candidate, str) and len(candidate.strip()) == 2:
                return candidate.strip().upper()
        for item in value.values():
            found = _find_country_value(item)
            if found:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_country_value(item)
            if found:
                return found
    return ""


def extract_timezone(lookup_payload: dict[str, Any] | None) -> dict[str, str] | None:
    """返回 ``{"id", "source", "country"}``；拿不到时返回 None。"""
    for data in _result_data(lookup_payload, "ip-location-db"):
        for row in data.values():
            if not isinstance(row, dict):
                continue
            candidate = row.get("timezone")
            if isinstance(candidate, str) and candidate.strip():
                country = str(row.get("country_code") or "").strip().upper() or extract_country_code(lookup_payload)
                return {"id": candidate.strip(), "source": "ip-location-db", "country": country}

    for data in _result_data(lookup_payload, "geoip2"):
        candidate = _find_timezone_value(data.get("record"))
        if candidate:
            return {"id": candidate, "source": "geoip2", "country": extract_country_code(lookup_payload)}

    country = extract_country_code(lookup_payload)
    if country and country in COUNTRY_TIMEZONES:
        return {"id": COUNTRY_TIMEZONES[country], "source": "country-map", "country": country}
    return None
