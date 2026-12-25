"""Tor 出口列表判定测试。"""

from __future__ import annotations

import ipaddress

import pytest

from ipgeosearch import tor


@pytest.fixture()
def list_file(tmp_path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "exit-list.txt"
    path.write_text("# comment\n185.220.101.1\n2606:4700:4700::1111\nnot-an-ip\n", encoding="utf-8")
    monkeypatch.setenv(tor.LIST_ENV, str(path))
    monkeypatch.setenv(tor.CACHE_ENV, str(tmp_path / "cache.txt"))
    tor.clear_cache()
    try:
        yield path
    finally:
        tor.clear_cache()


def test_file_list_matches_ipv4(list_file):
    result = tor.lookup(ipaddress.ip_address("185.220.101.1"))
    assert result == {"ip": "185.220.101.1", "checked": True, "isTorExit": True}


def test_file_list_does_not_match_other_address(list_file):
    result = tor.lookup(ipaddress.ip_address("8.8.8.8"))
    assert result["checked"] is True
    assert result["isTorExit"] is False


def test_file_list_supports_ipv6(list_file):
    assert tor.lookup(ipaddress.ip_address("2606:4700:4700::1111"))["isTorExit"] is True


def test_non_global_address_is_skipped(list_file):
    result = tor.lookup(ipaddress.ip_address("192.168.1.1"))
    assert result["checked"] is False
    assert result["isTorExit"] is None


def test_unavailable_list_reports_unknown(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(tor.LIST_ENV, raising=False)
    monkeypatch.setenv(tor.CACHE_ENV, str(tmp_path / "missing.txt"))
    tor.clear_cache()
    result = tor.lookup(ipaddress.ip_address("8.8.8.8"), allow_fetch=False)
    assert result["checked"] is False
    assert result["isTorExit"] is None


def test_cached_list_is_reused_without_fetch(tmp_path, monkeypatch: pytest.MonkeyPatch):
    cache = tmp_path / "cache.txt"
    cache.write_text("8.8.8.8\n", encoding="utf-8")
    monkeypatch.delenv(tor.LIST_ENV, raising=False)
    monkeypatch.setenv(tor.CACHE_ENV, str(cache))
    tor.clear_cache()
    try:
        result = tor.lookup(ipaddress.ip_address("8.8.8.8"), allow_fetch=False)
        assert result["isTorExit"] is True
    finally:
        tor.clear_cache()
