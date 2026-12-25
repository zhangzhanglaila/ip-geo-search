"""Tor 出口节点判定。

优先读取本地出口列表文件（环境变量 ``IPGEOSEARCH_TOR_EXIT_LIST`` 指定），
其次使用带 TTL 的磁盘缓存；缓存缺失或过期时才尝试从 Tor Project 官方接口下载。
所有失败都返回 ``None``（未知），绝不把网络错误当成"不是 Tor"。
"""

from __future__ import annotations

import ipaddress
import os
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

TOR_LIST_URL = "https://check.torproject.org/torbulkexitlist"
CACHE_TTL_SECONDS = 24 * 3600
FETCH_TIMEOUT_SECONDS = 5.0
LIST_ENV = "IPGEOSEARCH_TOR_EXIT_LIST"
CACHE_ENV = "IPGEOSEARCH_TOR_LIST_CACHE"

_lock = threading.Lock()
_cache: dict[str, object] = {"loaded_at": 0.0, "path": None, "addresses": set()}


def _cache_path() -> Path:
    override = os.getenv(CACHE_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return Path(tempfile.gettempdir()) / "ipgeosearch-tor-exit-list.txt"


def _parse_lines(text: str) -> set[str]:
    addresses: set[str] = set()
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        try:
            addresses.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return addresses


def _load_from_file(path: Path) -> set[str]:
    return _parse_lines(path.read_text(encoding="utf-8", errors="replace"))


def _download(url: str = TOR_LIST_URL) -> set[str]:
    request = urllib.request.Request(url, headers={"User-Agent": "ip-geo-search/1.0"})
    with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
        text = response.read().decode("utf-8", errors="replace")
    return _parse_lines(text)


def _current_addresses(allow_fetch: bool) -> set[str] | None:
    """返回当前可用的出口集合；拿不到时返回 None。"""
    override = os.getenv(LIST_ENV, "").strip()
    if override:
        path = Path(override).expanduser()
        if path.exists():
            try:
                return _load_from_file(path)
            except OSError:
                pass

    cache_path = _cache_path()
    now = time.time()
    with _lock:
        if _cache["path"] == str(cache_path) and _cache["addresses"]:
            if now - float(_cache["loaded_at"]) <= CACHE_TTL_SECONDS:
                return set(_cache["addresses"])  # type: ignore[arg-type]

    if cache_path.exists():
        try:
            if now - cache_path.stat().st_mtime <= CACHE_TTL_SECONDS:
                addresses = _load_from_file(cache_path)
                with _lock:
                    _cache.update({"loaded_at": now, "path": str(cache_path), "addresses": addresses})
                return addresses
        except OSError:
            pass

    if not allow_fetch:
        return None

    try:
        addresses = _download()
    except Exception:
        return None
    if not addresses:
        return None
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text("\n".join(sorted(addresses)) + "\n", encoding="utf-8")
    except OSError:
        pass
    with _lock:
        _cache.update({"loaded_at": now, "path": str(cache_path), "addresses": addresses})
    return addresses


def lookup(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_fetch: bool = True) -> dict[str, object]:
    """判定一个 IP 是否属于 Tor 出口节点。"""
    address = str(ip)
    if not ip.is_global:
        return {"ip": address, "checked": False, "isTorExit": None, "reason": "non-global address"}
    addresses = _current_addresses(allow_fetch)
    if addresses is None:
        return {"ip": address, "checked": False, "isTorExit": None, "reason": "tor exit list unavailable"}
    return {"ip": address, "checked": True, "isTorExit": address in addresses}


def lookup_unknown(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, object]:
    """只看本地已有数据（文件 / 未过期缓存），不发起网络请求。"""
    return lookup(ip, allow_fetch=False)


def clear_cache() -> None:
    with _lock:
        _cache.update({"loaded_at": 0.0, "path": None, "addresses": set()})
