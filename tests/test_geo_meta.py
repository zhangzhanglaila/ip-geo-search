"""时区提取测试。"""

from __future__ import annotations

from ipgeosearch import geo_meta


def test_timezone_from_ip_location_db_city_row():
    payload = {
        "results": [
            {
                "source": "ip-location-db",
                "ok": True,
                "data": {
                    "user-country": {"country_code": "US"},
                    "dbip-city-lite": {"country_code": "CN", "timezone": "Asia/Shanghai"},
                },
            }
        ]
    }
    assert geo_meta.extract_timezone(payload) == {
        "id": "Asia/Shanghai",
        "source": "ip-location-db",
        "country": "CN",
    }


def test_timezone_from_geoip2_record_when_csv_missing():
    payload = {
        "results": [
            {"source": "ip-location-db", "ok": True, "data": {"user-country": {"country_code": "JP"}}},
            {
                "source": "geoip2",
                "ok": True,
                "data": {"method": "city", "record": {"location": {"timeZone": "Asia/Tokyo"}}},
            },
        ]
    }
    result = geo_meta.extract_timezone(payload)
    assert result is not None
    assert result["id"] == "Asia/Tokyo"
    assert result["source"] == "geoip2"
    assert result["country"] == "JP"


def test_timezone_falls_back_to_country_map():
    payload = {
        "results": [
            {"source": "ip2region", "ok": True, "data": {"region": "中国|广东|广州|移动|CN"}},
        ]
    }
    result = geo_meta.extract_timezone(payload)
    assert result is not None
    assert result["id"] == "Asia/Shanghai"
    assert result["source"] == "country-map"


def test_no_timezone_for_multi_timezone_country():
    payload = {
        "results": [
            {"source": "ip-location-db", "ok": True, "data": {"user-country": {"country_code": "US"}}},
        ]
    }
    assert geo_meta.extract_timezone(payload) is None


def test_failed_source_is_ignored():
    payload = {
        "results": [
            {"source": "ip-location-db", "ok": False, "data": None, "error": "missing"},
            {"source": "ip2region", "ok": True, "data": {"region": "Japan|Tokyo|Tokyo||JP"}},
        ]
    }
    result = geo_meta.extract_timezone(payload)
    assert result is not None and result["id"] == "Asia/Tokyo"


def test_extract_timezone_handles_empty_payload():
    assert geo_meta.extract_timezone(None) is None
    assert geo_meta.extract_timezone({}) is None
