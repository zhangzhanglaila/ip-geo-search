# ip-geo-search

本地 IP 与域名地理位置查询工具，提供动漫风前端、在线地图定位、批量查询、网络情报分析、查询历史与结果导出。

Local IP and domain geolocation search tool with a playful web UI, online maps, batch lookup, network intelligence, history, and export.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-none-lightgrey)
![Stars](https://img.shields.io/github/stars/zhangzhanglaila/ip-geo-search?style=flat)
![Last commit](https://img.shields.io/github/last-commit/zhangzhanglaila/ip-geo-search)

**Language / 语言:** [简体中文](#简体中文) · [English](#english)

---

## 简体中文

ip-geo-search 是一个本地运行的 IP 与域名地理位置查询工具，内置动漫风 Web 页面、在线地图、批量查询、网络情报分析、查询历史与结果导出，并提供轻量 HTTP 接口与 CLI。

### 功能

| 分类 | 能力 |
| --- | --- |
| 查询 | 每次打开/刷新自动检测当前公网 IP（IPv4 + IPv6 双栈回显，并经服务端 `/whoami` 补充），也可手动查询任意 IP 或域名，支持批量模式。 |
| 信誉评分 | 综合评分 = IP 信誉 60% + 浏览器信誉 40%，0–100 分并给出评级（良好/一般/较差/高风险）；逐条列出扣分项（代理/VPN/Tor/托管、黑名单、滥用举报、DNS 泄露、WebRTC 泄露、时区/语言不一致、指纹唯一性、Canvas 与字体、UA 一致性）及修复建议。 |
| 泄露检测 | 浏览器侧执行 DNS 泄露（bash.ws 公开测试协议）、WebRTC ICE 候选泄露与组合指纹（约 52 比特熵估算）；服务端提供 `GET /dnsleak` 兜底。 |
| 检测进度 | 页面顶部实时展示每一步检测的状态、耗时与结果摘要（IP 检测 / 情报查询 / WebRTC / DNS 泄露 / 指纹 / 评分汇总）。 |
| 解析 | 查询前先做域名到 IP 解析，批量域名会展开为多条结果。 |
| DNS | 支持 A、AAAA、CNAME、MX、NS 记录查询与反向 DNS 查询。 |
| 归属 | 通过 RDAP / WHOIS 汇总公网 IP 归属与分配信息，含 CIDR 前缀与滥用投诉邮箱。 |
| 情报 | DNSBL 黑名单检查（11 个列表，含类别、返回码含义与移除链接，过滤拒答码与“仅供参考”级收录），启发式识别代理、VPN、Tor、CDN、托管、移动网络与私有地址，并对 80/443 端口做 TCP 连通探测。 |
| 时区 | 从城市级数据集 / GeoIP2 提取 IP 所在时区（无数据时对单一主体时区国家映射兜底），对比设备时区并提示是否存在偏差。 |
| 地图 | 腾讯地图 GL JS 在线底图、单点与多点标注、同坐标聚合、批量筛选、可选热力图与顺序连线、丰富弹窗，以及点击结果定位。 |
| 历史 | 查询历史支持一键重查、收藏、单条删除与全部清空。 |
| 批量 | 支持 TXT/CSV 导入、去重、失败重试与结果统计。 |
| 导出 | 批量结果可导出为 CSV 或 JSON，包含 IP 类型、风险、ASN 与 ISP 字段。 |
| 部署 | 可选 API Key 保护、[Docker](https://www.docker.com/) 部署、轻量 HTTP 接口，以及内置 API 文档面板。 |
| 浏览器工具 | 展示 User Agent、屏幕、语言、时区等设备信息；可检测 WebRTC ICE 候选地址，并在本地计算浏览器指纹（SHA-256）。 |
| 网络计算器 | 纯前端实现子网计算器、CIDR 转 IP 范围与 MAC 地址查询（内置常见 OUI 厂商表）。 |
| 主题 | 明暗动漫风主题切换。 |

### 快速开始

启动 Web 服务：

```powershell
cd D:\Code\ip\ip-geo-search
python api.py --host 127.0.0.1 --port 8787
```

在浏览器打开：

```text
http://127.0.0.1:8787/
```

命令行查询：

```powershell
python lookup.py 8.8.8.8
python lookup.py 8.8.8.8 --json
```

### 页面用法

1. 打开页面，默认处于 **单个查询** 模式。
2. 输入 IP 或域名，例如 `8.8.8.8` 或 `github.com`。
3. 点击 **立即查询**，查看位置、ASN、ISP、风险评分与地图标注。
4. 点击 **多个查询** 批量查询多个 IP 或域名。
5. 导入 TXT/CSV 文件，或在批量框中粘贴多个目标。
6. 使用结果筛选、热力图与连线展示查看批量地图结果。
7. 使用 **重试失败** 重新查询失败的批量目标。
8. 使用 **导出 CSV** 或 **导出 JSON** 保存批量结果。
9. 若启用了 API Key 保护，点击顶部 **API Key** 按钮，一次性输入密钥。

### 命令行选项

`python lookup.py` 支持以下选项：

| 选项 | 说明 |
| --- | --- |
| `ip` | 要查询的 IP 地址。 |
| `--source` | 指定数据源（`ip2region`、`ip-location-db`、`csv`、`geoip2`），可重复；默认查询全部。 |
| `--csv-db` | 指定 ip-location-db 数据集，可重复。 |
| `--ip2region-cache` | ip2region 缓存策略（`content`、`vector`、`file`），默认 `content`。 |
| `--list-csv` | 列出可用的 CSV 数据集。 |
| `--json` | 以 JSON 格式输出。 |

示例：

```powershell
python lookup.py 8.8.8.8 --source geoip2 --json
```

### HTTP 接口

全部接口由 `python api.py` 提供，基础地址 `http://127.0.0.1:8787`。

| 接口 | 说明 |
| --- | --- |
| `/lookup?ip=8.8.8.8` | 查询 IP 地址。 |
| `/resolve?host=github.com` | 将域名解析为地址。 |
| `/dns?host=github.com` | 查询 DNS 记录。 |
| `/reverse-dns?ip=8.8.8.8` | 反向 DNS 查询。 |
| `/intel?ip=8.8.8.8` | 网络情报汇总。 |
| `/rdap?ip=8.8.8.8` | RDAP / WHOIS 汇总。 |
| `/probe?target=github.com` | TCP 连通探测。 |
| `/whoami` | 返回服务端看到的访问者地址（可选 `IPGEOSEARCH_PUBLIC_IP_URL` 获取公网 IP）。 |
| `/reputation` | `POST`，请求体含 `ip` 与浏览器检测上下文 `context`，返回 IP 信誉、浏览器信誉与综合评分（含扣分项与修复建议）。 |
| `/dnsleak?ip=8.8.8.8` | 服务端执行一次 DNS 泄露检测（bash.ws 协议）。 |
| `/datasets` | 列出可用数据集。 |
| `/health` | 健康检查。 |

`/lookup` 与 `/intel` 都接受 `source`（可重复，取值 `ip2region`、`ip-location-db`、`csv`、`geoip2`）和 `csv_db`（可重复）参数；不传时使用默认数据源与数据集。

`/intel` 的响应包含 `lookup` 字段，直接复用同一份本地查询结果，调用方不需要再单独请求一次 `/lookup`。结果带 60 秒进程内缓存。

可选 API Key：

```powershell
$env:IPGEOSEARCH_API_KEY="change-me"
python api.py --host 127.0.0.1 --port 8787
```

启用后，接口请求需携带 `X-API-Key: change-me` 或 `?api_key=change-me`。页面可通过 **API Key** 按钮保存该密钥。

### Docker 部署

镜像内**不包含**数据仓库，需要把 `ip2region`、`ip-location-db`、`GeoIP2-python` 挂载到容器的 `/data` 下。容器启动时会打印每个数据源的可用状态，缺失的数据源会被明确标出。

构建并运行：

```bash
docker build -t ip-geo-search .
docker run --rm -p 8787:8787 \
  -v /path/to/ip2region:/data/ip2region:ro \
  -v /path/to/ip-location-db:/data/ip-location-db:ro \
  -v /path/to/GeoIP2-python:/data/GeoIP2-python:ro \
  ip-geo-search
```

Windows PowerShell 单行写法（把 `D:\Code\ip` 换成实际的数据仓库父目录）：

```powershell
docker run --rm -p 8787:8787 -v D:\Code\ip\ip2region:/data/ip2region:ro -v D:\Code\ip\ip-location-db:/data/ip-location-db:ro -v D:\Code\ip\GeoIP2-python:/data/GeoIP2-python:ro ip-geo-search
```

带 API Key 保护运行：

```bash
docker run --rm -p 8787:8787 -e IPGEOSEARCH_API_KEY=change-me \
  -v /path/to/ip2region:/data/ip2region:ro \
  -v /path/to/ip-location-db:/data/ip-location-db:ro \
  ip-geo-search
```

只挂载需要的数据源也可以：未挂载的数据源会在查询结果里返回明确的失败原因，而不是静默返回空结果。镜像以非 root 用户运行，并借助 `/health` 提供健康检查。

### 环境变量

| 变量 | 说明 |
| --- | --- |
| `IPGEOSEARCH_DATA_ROOT` | 数据仓库的父目录。默认自动探测：选取真正含有数据仓库的那个目录；容器内为 `/data`。 |
| `IPGEOSEARCH_IP2REGION_ROOT` | ip2region 仓库目录，默认 `<DATA_ROOT>/ip2region`。 |
| `IPGEOSEARCH_IP_LOCATION_DB_ROOT` | ip-location-db 仓库目录，默认 `<DATA_ROOT>/ip-location-db`。 |
| `IPGEOSEARCH_GEOIP2_PYTHON_ROOT` | GeoIP2-python 仓库目录，默认 `<DATA_ROOT>/GeoIP2-python`。 |
| `IPGEOSEARCH_GEOIP2_MMDB` | 可选，MaxMind MMDB 文件路径，用于取精确经纬度。 |
| `IPGEOSEARCH_TMAP_KEY` | 可选，腾讯位置服务 Key（JS API GL）。未设置时页面的地图区域会提示如何配置。 |
| `IPGEOSEARCH_API_KEY` | 可选，设置后所有接口都要求携带密钥。 |
| `DNS_SERVER` | 可选，DNS 记录与 DNSBL 查询使用的服务器，默认 `223.5.5.5`。 |
| `IPGEOSEARCH_TOR_EXIT_LIST` | 可选，本地 Tor 出口 IP 列表文件；设置后不发起网络下载。 |
| `IPGEOSEARCH_PUBLIC_IP_URL` | 可选，公网 IP 回显地址（如 `https://api.ipify.org`），供 `/whoami` 获取真实公网 IP。 |
| `IPGEOSEARCH_TRUST_PROXY` | 可选，设为 `1` 时 `/whoami` 信任 `X-Forwarded-For`（仅限可信反向代理后使用）。 |
| `IPGEOSEARCH_EXTERNAL_INTEL` | 可选，设为 `0` 关闭 ipquery.io / proxycheck.io 外部信誉情报（关闭后相关检查标记为“未知”）。 |

旧变量名（`IP_UNIFIED_WORKSPACE`、`IP2REGION_ROOT`、`IP_LOCATION_DB_ROOT`、`GEOIP2_PYTHON_ROOT`、`GEOIP2_MMDB`）仍然兼容，但建议改用上表的新名字。

### 地图服务

地图使用**腾讯位置服务 JavaScript API GL**（GCJ-02 坐标），不使用 Leaflet、OpenStreetMap 等非白名单方案。

配置步骤：

1. 打开 [腾讯位置服务控制台](https://lbs.qq.com/dev/console/application/mine)，注册账号并创建应用，在应用下**添加 Key**（JavaScript API GL 不需要勾选任何产品）。
2. 通过环境变量把 Key 交给服务端，不要写进前端代码：

   ```powershell
   $env:IPGEOSEARCH_TMAP_KEY="你的腾讯地图Key"
   python api.py --host 127.0.0.1 --port 8787
   ```

3. 页面通过 `/map-config` 接口取到该 Key 后加载 SDK。未设置时地图区域会显示配置提示，其余功能不受影响。

说明：

- 代码里不硬编码任何地图密钥，也没有可用的内置 Key；Key 只存在于服务端环境变量中。
- 浏览器地图 SDK 的 Key 必然对客户端可见，请到控制台为该 Key 设置 **Referer 白名单**（例如 `http://127.0.0.1:8787/*`），避免被其他站点盗用。
- 底图署名由腾讯地图 SDK 保留，请勿关闭。
- GeoIP2 返回的 WGS-84 经纬度在国内会自动转换为 GCJ-02 后再上图；境外 WGS-84 与 GCJ-02 一致，不做转换。

### 查询返回

查询接口会返回 IP、IP 版本和 `results` 数组，每个结果项包含：

| 字段 | 说明 |
| --- | --- |
| `source` | 本地查询模块名称。 |
| `ok` | 查询是否成功。 |
| `data` | 匹配到的位置、网络、ASN 或坐标数据。 |
| `error` | 查询模块无法返回数据时的错误信息。 |

响应还包含一个 `timezone` 字段（`{"id": "Asia/Shanghai", "source": "ip-location-db", "country": "CN"}`，无法确定时为 `null`）和一个 `consensus` 字段：各数据源对国家/城市的投票、平票不断言城市、坐标离散度（km）、0–1 置信度与一致性说明。默认数据集会在 `user-country`、`origin-asn` 之外自动加入一个存在的城市级数据集（优先 `dbip-city-lite`）。

除 `results` 之外，响应还包含一个 `risk` 字段：IP 类型判定与风险评分，含 `ipType`、`score`、`level`（`low` / `medium` / `high`）、`summary`、`tags`、`proxyLike`、`serverLike`、`abuseLike`、`signals`（逐条加分项：`code` / `label` / `delta` / `source` / `detail`）与 `formulaVersion`。`/intel` 的 `privacy` 字段与它结构一致，两者由同一套规则产出。

信誉评分结合运营商名称关键词、已知云厂商/CDN 的 ASN 表（AWS、Google Cloud、Azure、Cloudflare、Akamai、Fastly 等）、Tor 出口节点列表与 DNSBL 命中情况。Tor 列表来源优先 `IPGEOSEARCH_TOR_EXIT_LIST` 指定的本地文件，其次是 24 小时有效期的磁盘缓存，缺失时才尝试下载官方列表；拿不到列表时标记为未知，不会当作“不是 Tor”。

### 环境

本项目以本地 Python 服务运行（需要 Python 3.10 及以上），前端资源由 `src/ipgeosearch/static` 提供。

### 开发

安装开发依赖并运行检查：

```powershell
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

测试覆盖手写 DNS 报文编解码、风险评分规则、CSV 区间索引与缓存、静态文件路径校验、配置解析，以及真实启动服务的 HTTP 接口集成用例；测试不需要任何数据仓库，全部离线运行。以上三项检查由 `.github/workflows/ci.yml` 在每次 push 与 PR 时自动执行。

### 规划

- 可选的桌面端打包构建。
- 集成更多在线情报数据源。

[↑ 返回顶部](#ip-geo-search) · [English](#english)

---

## English

ip-geo-search is a locally-run IP and domain geolocation search tool with a playful anime-style web UI, online maps, batch lookup, network intelligence analysis, query history, and result export, plus a lightweight HTTP API and CLI.

### Features

| Area | Capability |
| --- | --- |
| Lookup | On every open/refresh the page detects the visitor's current public IP (dual-stack IPv4 + IPv6 echo, plus server-side `/whoami`), and still supports manual lookup of any IP or domain and batch mode. |
| Reputation | Composite score = 60% IP reputation + 40% browser reputation on a 0–100 scale with grades (good/fair/poor/high); lists every deduction (proxy/VPN/Tor/hosting, blacklists, abuse reports, DNS leak, WebRTC leak, timezone/language mismatch, fingerprint uniqueness, Canvas & fonts, UA consistency) with fix hints. |
| Leak tests | Browser-side DNS leak test (bash.ws public protocol), WebRTC ICE candidate leak check, and a composite browser fingerprint (~52 bits entropy estimate); server-side `GET /dnsleak` as fallback. |
| Progress | A live checklist shows per-step status, duration and result summary (IP detection / intel / WebRTC / DNS leak / fingerprint / score). |
| Resolution | Domain-to-IP resolution before geolocation; batch domains expand resolved addresses into result rows. |
| DNS | A / AAAA / CNAME / MX / NS record lookup and reverse DNS lookup. |
| Ownership | RDAP / WHOIS summary for public IP ownership and allocation data, including CIDR prefix and abuse email. |
| Intelligence | DNSBL blacklist checks (11 lists with categories, return-code meanings, and removal links; reject codes and reference-only listings are not treated as hits); heuristic proxy, VPN, Tor, CDN, hosting, mobile, and private detection; TCP probe on ports 80 and 443. |
| Timezone | Extracts the IP timezone from the city dataset / GeoIP2 (with a country-map fallback for single-timezone countries) and compares it with the device timezone. |
| Map | Tencent Maps GL JS basemap, single- and multi-point markers, same-coordinate grouping, batch filters, optional heatmap and order lines, rich popups, and click-to-focus. |
| History | Query history with one-click re-query, favorites, item deletion, and clear-all. |
| Batch | TXT/CSV import, duplicate removal, failure retry, and result summary. |
| Export | Export batch results to CSV or JSON with IP type, risk, ASN, and ISP fields. |
| Deployment | Optional API key protection, [Docker](https://www.docker.com/) support, a lightweight HTTP API, and a built-in API docs panel. |
| Browser tools | Shows User Agent, screen, language, timezone, etc.; detects WebRTC ICE candidates and computes a local browser fingerprint (SHA-256). |
| Network calculators | Client-side subnet calculator, CIDR-to-range converter, and MAC address lookup (built-in common OUI vendor table). |
| Theme | Light / dark anime-style theme switch. |

### Quick Start

Start the web service:

```powershell
cd D:\Code\ip\ip-geo-search
python api.py --host 127.0.0.1 --port 8787
```

Open in a browser:

```text
http://127.0.0.1:8787/
```

CLI lookup:

```powershell
python lookup.py 8.8.8.8
python lookup.py 8.8.8.8 --json
```

### Web Usage

1. Open the page and use the default **单个查询** (single) mode.
2. Enter an IP or domain, such as `8.8.8.8` or `github.com`.
3. Click **立即查询** to view location, ASN, ISP, risk score, and map marker.
4. Click **多个查询** to batch query multiple IPs or domains.
5. Import TXT/CSV files or paste multiple targets into the batch box.
6. Use result filters, heatmap, and line display to inspect batch map results.
7. Use **重试失败** to re-run failed batch targets.
8. Use **导出 CSV** or **导出 JSON** to save batch results.
9. If API key protection is enabled, click **API Key** in the top bar and enter the key once.

### CLI Options

`python lookup.py` accepts the following options:

| Option | Description |
| --- | --- |
| `ip` | IP address to query. |
| `--source` | Source to query (`ip2region`, `ip-location-db`, `csv`, `geoip2`). Can be repeated. Defaults to all sources. |
| `--csv-db` | ip-location-db dataset. Can be repeated. |
| `--ip2region-cache` | ip2region cache policy (`content`, `vector`, `file`). Defaults to `content`. |
| `--list-csv` | List available CSV datasets. |
| `--json` | Print JSON output. |

Example:

```powershell
python lookup.py 8.8.8.8 --source geoip2 --json
```

### HTTP API

All endpoints are served by `python api.py`. Base URL: `http://127.0.0.1:8787`.

| Endpoint | Description |
| --- | --- |
| `/lookup?ip=8.8.8.8` | Look up an IP address. |
| `/resolve?host=github.com` | Resolve a domain to addresses. |
| `/dns?host=github.com` | Look up DNS records. |
| `/reverse-dns?ip=8.8.8.8` | Reverse DNS lookup. |
| `/intel?ip=8.8.8.8` | Network intelligence summary. |
| `/rdap?ip=8.8.8.8` | RDAP / WHOIS summary. |
| `/probe?target=github.com` | TCP connectivity probe. |
| `/whoami` | Address the server sees for the visitor (optional `IPGEOSEARCH_PUBLIC_IP_URL` for the public IP). |
| `/reputation` | `POST` with `ip` and browser detection `context`; returns IP reputation, browser reputation and the composite score with deductions and fix hints. |
| `/dnsleak?ip=8.8.8.8` | Server-side DNS leak test (bash.ws protocol). |
| `/datasets` | List available datasets. |
| `/health` | Health check. |

Both `/lookup` and `/intel` accept `source` (repeatable: `ip2region`, `ip-location-db`, `csv`, `geoip2`) and `csv_db` (repeatable). Defaults apply when omitted.

The `/intel` response embeds a `lookup` field that reuses the same local lookup result, so callers do not need a separate `/lookup` request. Results are cached in-process for 60 seconds.

Optional API key:

```powershell
$env:IPGEOSEARCH_API_KEY="change-me"
python api.py --host 127.0.0.1 --port 8787
```

When enabled, API requests must include `X-API-Key: change-me` or `?api_key=change-me`. The web page can store the key from the **API Key** button.

### Docker

The image does **not** bundle the data repositories. Mount `ip2region`, `ip-location-db`, and `GeoIP2-python` under `/data`. On startup the container prints the availability of every data source and calls out the missing ones.

Build and run:

```bash
docker build -t ip-geo-search .
docker run --rm -p 8787:8787 \
  -v /path/to/ip2region:/data/ip2region:ro \
  -v /path/to/ip-location-db:/data/ip-location-db:ro \
  -v /path/to/GeoIP2-python:/data/GeoIP2-python:ro \
  ip-geo-search
```

Windows PowerShell one-liner (replace `D:\Code\ip` with the real data parent directory):

```powershell
docker run --rm -p 8787:8787 -v D:\Code\ip\ip2region:/data/ip2region:ro -v D:\Code\ip\ip-location-db:/data/ip-location-db:ro -v D:\Code\ip\GeoIP2-python:/data/GeoIP2-python:ro ip-geo-search
```

Run with API key protection:

```bash
docker run --rm -p 8787:8787 -e IPGEOSEARCH_API_KEY=change-me \
  -v /path/to/ip2region:/data/ip2region:ro \
  -v /path/to/ip-location-db:/data/ip-location-db:ro \
  ip-geo-search
```

Mounting only the sources you need is supported: an unmounted source reports an explicit failure reason in the result instead of silently returning nothing. The image runs as a non-root user and exposes `/health` as a health check.

### Environment Variables

| Variable | Description |
| --- | --- |
| `IPGEOSEARCH_DATA_ROOT` | Parent directory of the data repositories. Auto-detected by default (the first directory that actually contains data repositories); `/data` inside the container. |
| `IPGEOSEARCH_IP2REGION_ROOT` | ip2region repository. Defaults to `<DATA_ROOT>/ip2region`. |
| `IPGEOSEARCH_IP_LOCATION_DB_ROOT` | ip-location-db repository. Defaults to `<DATA_ROOT>/ip-location-db`. |
| `IPGEOSEARCH_GEOIP2_PYTHON_ROOT` | GeoIP2-python repository. Defaults to `<DATA_ROOT>/GeoIP2-python`. |
| `IPGEOSEARCH_GEOIP2_MMDB` | Optional MaxMind MMDB file used for precise coordinates. |
| `IPGEOSEARCH_TMAP_KEY` | Optional Tencent Location Service key (JS API GL). When unset, the map area explains how to configure it. |
| `IPGEOSEARCH_API_KEY` | Optional. When set, every endpoint requires the key. |
| `DNS_SERVER` | Optional DNS server used for record and DNSBL lookups. Defaults to `223.5.5.5`. |
| `IPGEOSEARCH_TOR_EXIT_LIST` | Optional local Tor exit IP list file; when set, no network download is attempted. |
| `IPGEOSEARCH_PUBLIC_IP_URL` | Optional public IP echo URL (e.g. `https://api.ipify.org`) used by `/whoami` to obtain the real public IP. |
| `IPGEOSEARCH_TRUST_PROXY` | Optional; set to `1` to make `/whoami` trust `X-Forwarded-For` (only behind a trusted reverse proxy). |
| `IPGEOSEARCH_EXTERNAL_INTEL` | Optional; set to `0` to disable the ipquery.io / proxycheck.io external reputation sources (checks become "unknown"). |

The previous names (`IP_UNIFIED_WORKSPACE`, `IP2REGION_ROOT`, `IP_LOCATION_DB_ROOT`, `GEOIP2_PYTHON_ROOT`, `GEOIP2_MMDB`) still work, but the new names above are preferred.

### Map Service

The map uses **Tencent Location Service JavaScript API GL** (GCJ-02 coordinates). Leaflet, OpenStreetMap, and other non-whitelisted basemaps are not used.

Setup:

1. Sign in to the [Tencent Location Service console](https://lbs.qq.com/dev/console/application/mine), create an application, and **add a Key** under it (JavaScript API GL needs no product selection).
2. Pass the key to the server through an environment variable — never put it in front-end code:

   ```powershell
   $env:IPGEOSEARCH_TMAP_KEY="your-tencent-map-key"
   python api.py --host 127.0.0.1 --port 8787
   ```

3. The page fetches the key from `/map-config` and then loads the SDK. When no key is set, the map area shows setup instructions and everything else keeps working.

Notes:

- No map key is hardcoded anywhere and no usable key ships with the project; the key only lives in the server environment.
- A browser map SDK key is necessarily visible to clients. Set a **Referer whitelist** for that key in the console (for example `http://127.0.0.1:8787/*`) so other sites cannot reuse it.
- The basemap attribution is provided by the Tencent Maps SDK and must stay enabled.
- WGS-84 coordinates from GeoIP2 are converted to GCJ-02 before plotting inside China; outside China WGS-84 and GCJ-02 coincide and no conversion is applied.

### Lookup Response

The lookup API returns the queried IP, IP version, and a `results` array. Each item contains:

| Field | Description |
| --- | --- |
| `source` | Local lookup module name. |
| `ok` | Whether the lookup succeeded. |
| `data` | Matched location, network, ASN, or coordinate data. |
| `error` | Error message when a lookup module cannot return data. |

The response also carries a `timezone` field and a `consensus` object: per-source country/city votes, no city assertion on ties, coordinate spread in km, a 0–1 confidence, and an agreement note. By default a city-level dataset is added when present (preferring `dbip-city-lite`).

Besides `results`, the response carries a `risk` field: the IP type and risk assessment with `ipType`, `score`, `level` (`low` / `medium` / `high`), `summary`, `tags`, `proxyLike`, `serverLike`, `abuseLike`, `signals` (each contribution: `code` / `label` / `delta` / `source` / `detail`), and `formulaVersion`. The `privacy` field of `/intel` has the same shape and is produced by the same rules.

The score combines organization-name keywords, a built-in ASN table of well-known cloud/CDN providers (AWS, Google Cloud, Azure, Cloudflare, Akamai, Fastly, ...), the Tor exit list, and DNSBL hits. The Tor list is read from a local file set by `IPGEOSEARCH_TOR_EXIT_LIST`, then a 24h disk cache, and only downloaded when missing; if unavailable the result is reported as unknown rather than "not Tor".

### Environment

The project runs as a local Python service (requires Python 3.10+) and serves the frontend from `src/ipgeosearch/static`.

### Development

Install the dev extras and run the checks:

```powershell
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

The suite covers the hand-written DNS message codec, risk scoring rules, the CSV range index and its cache, static file path validation, configuration parsing, and HTTP API integration tests against a real server. No data repositories are required — everything runs offline. All three checks run automatically on every push and pull request via `.github/workflows/ci.yml`.

### Roadmap

- Optional packaged desktop build.
- Larger offline-free intelligence source integrations.

[↑ Back to top](#ip-geo-search) · [简体中文](#简体中文)

---

## Repository / 仓库信息

| Item / 项 | Value / 值 |
| --- | --- |
| Repository / 仓库 | [zhangzhanglaila/ip-geo-search](https://github.com/zhangzhanglaila/ip-geo-search) |
| Language / 语言 | Python (3.10+) |
| Topics / 标签 | `ip-geolocation` · `dns` · `whois` · `rdap` · `network-intelligence` · `docker` · `http-api` |
| License / 许可证 | Not added yet / 暂未添加 |
| Deployment / 部署 | Docker / local service |

![Issues](https://img.shields.io/github/issues/zhangzhanglaila/ip-geo-search)
![Repo size](https://img.shields.io/github/repo-size/zhangzhanglaila/ip-geo-search)

[↑ 返回顶部 / Back to top](#ip-geo-search)
