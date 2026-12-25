"""多数据源一致性汇总测试。"""

from __future__ import annotations

from ipgeosearch import consensus


def payload(*results: dict) -> dict:
    return {"results": list(results)}


def test_haversine_known_distance():
    # 北京天安门到上海人民广场约 1060 km
    distance = consensus.haversine_km(39.9087, 116.3975, 31.2304, 121.4737)
    assert 1040 <= distance <= 1080


def test_agreeing_sources_have_high_confidence():
    data = payload(
        {"source": "ip2region", "ok": True, "data": {"region": "中国|广东|广州|移动|CN"}},
        {
            "source": "ip-location-db",
            "ok": True,
            "data": {
                "dbip-city-lite": {"country_code": "CN", "city": "广州", "latitude": "23.13", "longitude": "113.26"}
            },
        },
        {
            "source": "geoip2",
            "ok": True,
            "data": {
                "record": {
                    "country": {"iso_code": "CN"},
                    "city": {"en": "广州"},
                    "latitude": 23.13,
                    "longitude": 113.26,
                }
            },
        },
    )
    result = consensus.summarize(data)
    assert result["country"] == "CN"
    assert result["countryAgreement"] == 1.0
    assert result["city"] == "广州"
    assert result["confidence"] >= 0.9
    assert result["agreement"] == "数据源对国家和城市判断一致"


def test_disagreeing_cities_do_not_assert_city():
    data = payload(
        {
            "source": "ip-location-db",
            "ok": True,
            "data": {
                "dbip-city-lite": {"country_code": "CN", "city": "广州", "latitude": "23.13", "longitude": "113.26"}
            },
        },
        {
            "source": "geoip2",
            "ok": True,
            "data": {
                "record": {
                    "country": {"iso_code": "CN"},
                    "city": {"en": "上海"},
                    "latitude": 31.22,
                    "longitude": 121.46,
                }
            },
        },
    )
    result = consensus.summarize(data)
    assert result["country"] == "CN"
    assert result["city"] is None
    assert {candidate["city"] for candidate in result["cityCandidates"]} == {"广州", "上海"}
    assert result["coordinateSpreadKm"] is not None
    assert result["coordinateSpreadKm"] > 1000
    assert "不一致" in result["agreement"]


def test_disagreeing_countries_lower_confidence():
    data = payload(
        {"source": "ip2region", "ok": True, "data": {"region": "中国|广东|广州|移动|CN"}},
        {"source": "ip-location-db", "ok": True, "data": {"user-country": {"country_code": "US"}}},
    )
    result = consensus.summarize(data)
    assert result["countryAgreement"] == 0.5
    assert result["confidence"] < 0.5
    assert "不一致" in result["agreement"]


def test_empty_payload_is_safe():
    result = consensus.summarize(None)
    assert result["country"] == ""
    assert result["city"] is None
    assert result["confidence"] == 0.0
    assert result["sources"] == []
    assert result["agreement"] == "无数据源给出国家信息"


def test_failed_sources_are_ignored():
    data = payload(
        {"source": "ip2region", "ok": False, "error": "missing"},
        {"source": "ip2region", "ok": True, "data": {"region": "Japan|Tokyo|Tokyo||JP"}},
    )
    result = consensus.summarize(data)
    assert [entry["source"] for entry in result["sources"]] == ["ip2region"]
    assert result["country"] == "JP"
    assert result["confidence"] <= 0.6
