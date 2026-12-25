const form = document.querySelector("#searchForm");
const ipInput = document.querySelector("#ipInput");
const myIpButton = document.querySelector("#myIpButton");
const whoamiNote = document.querySelector("#whoamiNote");
const singleModeButton = document.querySelector("#singleModeButton");
const batchModeButton = document.querySelector("#batchModeButton");
const apiKeyButton = document.querySelector("#apiKeyButton");
const themeToggleButton = document.querySelector("#themeToggleButton");
const multiTools = document.querySelector("#multiTools");
const batchInput = document.querySelector("#batchInput");
const batchButton = document.querySelector("#batchButton");
const batchFileInput = document.querySelector("#batchFileInput");
const batchFilter = document.querySelector("#batchFilter");
const retryFailedButton = document.querySelector("#retryFailedButton");
const heatmapToggleButton = document.querySelector("#heatmapToggleButton");
const lineToggleButton = document.querySelector("#lineToggleButton");
const clearBatchButton = document.querySelector("#clearBatchButton");
const copyBatchButton = document.querySelector("#copyBatchButton");
const exportCsvButton = document.querySelector("#exportCsvButton");
const exportJsonButton = document.querySelector("#exportJsonButton");
const batchResults = document.querySelector("#batchResults");
const batchStats = document.querySelector("#batchStats");
const historyList = document.querySelector("#historyList");
const clearHistoryButton = document.querySelector("#clearHistoryButton");
const copyDnsButton = document.querySelector("#copyDnsButton");
const dnsResults = document.querySelector("#dnsResults");
const copyIntelButton = document.querySelector("#copyIntelButton");
const intelResults = document.querySelector("#intelResults");
const ipv4Label = document.querySelector("#ipv4Label");
const ipv6Label = document.querySelector("#ipv6Label");
const ipv4Value = document.querySelector("#ipv4Value");
const ipv6Value = document.querySelector("#ipv6Value");
const basicIp = document.querySelector("#basicIp");
const basicLocation = document.querySelector("#basicLocation");
const basicAsn = document.querySelector("#basicAsn");
const basicIsp = document.querySelector("#basicIsp");
const basicIpType = document.querySelector("#basicIpType");
const basicCoords = document.querySelector("#basicCoords");
const riskScore = document.querySelector("#riskScore");
const riskNeedle = document.querySelector("#riskNeedle");
const riskSummary = document.querySelector("#riskSummary");
const riskTags = document.querySelector("#riskTags");
const analysisBody = document.querySelector("#analysisBody");
const mapNote = document.querySelector("#mapNote");
const timezoneResults = document.querySelector("#timezoneResults");
const consensusResults = document.querySelector("#consensusResults");
const browserResults = document.querySelector("#browserResults");
const refreshBrowserButton = document.querySelector("#refreshBrowserButton");
const webrtcButton = document.querySelector("#webrtcButton");
const fingerprintButton = document.querySelector("#fingerprintButton");
const copyBrowserButton = document.querySelector("#copyBrowserButton");
const webrtcResults = document.querySelector("#webrtcResults");
const fingerprintResult = document.querySelector("#fingerprintResult");
const subnetInput = document.querySelector("#subnetInput");
const subnetButton = document.querySelector("#subnetButton");
const subnetResult = document.querySelector("#subnetResult");
const rangeInput = document.querySelector("#rangeInput");
const rangeButton = document.querySelector("#rangeButton");
const rangeResult = document.querySelector("#rangeResult");
const macInput = document.querySelector("#macInput");
const macButton = document.querySelector("#macButton");
const macResult = document.querySelector("#macResult");
const progressPanel = document.querySelector("#progressPanel");
const progressBadge = document.querySelector("#progressBadge");
const progressList = document.querySelector("#progressList");
const reputationBody = document.querySelector("#reputationBody");
const rerunCheckButton = document.querySelector("#rerunCheckButton");
const dnsleakResults = document.querySelector("#dnsleakResults");

const HISTORY_KEY = "ipgeosearch.history";
const THEME_KEY = "ipgeosearch.theme";
const API_KEY_STORAGE = "ipgeosearch.apiKey";
const MAX_HISTORY = 8;
const BATCH_CONCURRENCY = 4;
const MAP_PROVIDER = "tencent";
const MAP_SDK_BASE = "https://map.qq.com/api/gljs?v=1.exp&libraries=visualization&key=";
const MAP_DEFAULT_CENTER = { lat: 30.65, lon: 114.32 };
const MAP_DEFAULT_ZOOM = 7;
const MAP_FIT_MAX_ZOOM = 8;
// 腾讯地图使用 GCJ-02，标注图标用内联 SVG，避免依赖外部图片资源。
const MAP_MARKER_ICON = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" width="26" height="34" viewBox="0 0 26 34">'
  + '<path d="M13 1C6.4 1 1 6.4 1 13c0 8.6 12 20 12 20s12-11.4 12-20c0-6.6-5.4-12-12-12z" fill="#ff4f9a" stroke="#ffffff" stroke-width="2"/>'
  + '<circle cx="13" cy="13" r="4.6" fill="#ffffff"/></svg>'
)}`;
const MAP_HEAT_GRADIENT = {
  0.2: "#30d5c8",
  0.45: "#ffd95a",
  0.7: "#ff7ab6",
  1: "#ff4f5e"
};

// 浏览器侧公网 IP 回显服务（均支持 CORS）：优先用带风险字段的 ipquery.io。
const IP_ECHO_SERVICES = {
  4: [
    { url: "https://api.ipquery.io/?format=json", parse: (data) => data.ip },
    { url: "https://ipinfo.io/json", parse: (data) => data.ip },
    { url: "https://api64.ipify.org?format=json", parse: (data) => data.ip },
    { url: "https://v4.ident.me/", parse: (text) => text },
    { url: "https://ipv4.icanhazip.com/", parse: (text) => text }
  ],
  6: [
    { url: "https://v6.ident.me/", parse: (text) => text },
    { url: "https://ipv6.icanhazip.com/", parse: (text) => text },
    { url: "https://api6.ipify.org/?format=json", parse: (data) => data.ip }
  ]
};

const PROGRESS_LABELS = {
  ip: "检测当前公网 IP（IPv4 / IPv6）",
  intel: "查询 IP 归属、网络情报与风险",
  webrtc: "检测 WebRTC 候选地址",
  dnsleak: "检测 DNS 泄露",
  fingerprint: "计算浏览器指纹",
  score: "汇总 IP 信誉与浏览器信誉"
};

const PROGRESS_BADGE = {
  pending: "等待中",
  running: "检测中",
  done: "完成",
  warn: "发现问题",
  error: "失败"
};
const limitBatchRequest = createLimiter(BATCH_CONCURRENCY);

// 地图状态统一放在一处：腾讯地图 GL JS 的图层对象与 Leaflet 不同，
// 标注/连线/热力各自是独立的图层实例。
const mapView = {
  map: null,
  markers: null,
  lines: null,
  heat: null,
  info: null,
  ready: false
};

const COUNTRY_CENTROIDS = {
  US: { lat: 39.5, lon: -98.35, label: "United States" },
  CN: { lat: 35.86, lon: 104.19, label: "中国" },
  HK: { lat: 22.32, lon: 114.17, label: "中国香港" },
  AU: { lat: -25.27, lon: 133.77, label: "Australia" },
  JP: { lat: 36.2, lon: 138.25, label: "Japan" },
  KR: { lat: 36.5, lon: 127.8, label: "South Korea" },
  IN: { lat: 20.59, lon: 78.96, label: "India" },
  SG: { lat: 1.35, lon: 103.82, label: "Singapore" },
  GB: { lat: 55.38, lon: -3.44, label: "United Kingdom" },
  DE: { lat: 51.16, lon: 10.45, label: "Germany" },
  FR: { lat: 46.23, lon: 2.21, label: "France" },
  CA: { lat: 56.13, lon: -106.35, label: "Canada" },
  BR: { lat: -14.24, lon: -51.92, label: "Brazil" },
  RU: { lat: 61.52, lon: 105.32, label: "Russia" }
};

const state = {
  mode: "single",
  chinaCoordinates: new Map(),
  chinaCoordinatesReady: null,
  mapReady: null,
  connectBatchPoints: false,
  showHeatmap: false,
  autoQuery: false,
  lastBatchRows: [],
  renderedBatchRows: [],
  lastDns: null,
  lastIntelText: "",
  selfCheckId: 0,
  selfIp: "",
  selfAddresses: null,
  lastReputation: null,
  lastLookupData: null,
  webRtcResult: null,
  dnsLeakResult: null,
  fingerprintResult: null,
  progress: null
};

state.chinaCoordinatesReady = loadChinaCoordinates();
state.mapReady = initMap();
applyTheme(readTheme());
renderAnalysis();
renderBrowserInfo();
renderHistory();

singleModeButton.addEventListener("click", () => setMode("single"));
batchModeButton.addEventListener("click", () => setMode("batch"));
apiKeyButton.addEventListener("click", () => {
  const current = localStorage.getItem(API_KEY_STORAGE) || "";
  const next = window.prompt("接口密钥是服务端 IPGEOSEARCH_API_KEY 环境变量的值。没有设置这个环境变量就不用填；留空并确认可清除。", current);
  if (next === null) return;
  if (next.trim()) {
    localStorage.setItem(API_KEY_STORAGE, next.trim());
    mapNote.textContent = "接口密钥已保存到当前浏览器。";
  } else {
    localStorage.removeItem(API_KEY_STORAGE);
    mapNote.textContent = "接口密钥已清除；未启用服务端密钥时不需要填写。";
  }
});
themeToggleButton.addEventListener("click", () => {
  const nextTheme = document.body.classList.contains("theme-dark") ? "light" : "dark";
  localStorage.setItem(THEME_KEY, nextTheme);
  applyTheme(nextTheme);
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const ip = ipInput.value.trim();
  if (!ip) return;

  const requestMode = state.mode;
  const shouldScrollResult = !state.autoQuery;
  const submitButton = form.querySelector('button[type="submit"]');
  if (submitButton) submitButton.disabled = true;
  mapNote.textContent = "正在查询 IP 信息...";
  try {
    const { payload, data } = await lookupTarget(ip);
    await Promise.all([state.chinaCoordinatesReady, state.mapReady]);
    if (requestMode !== state.mode) return;
    render(payload, data);
    addHistory(data);
    if (shouldScrollResult) scrollResultIntoView();
  } catch (error) {
    if (requestMode !== state.mode) return;
    renderError(error);
    if (shouldScrollResult) scrollResultIntoView();
  } finally {
    if (submitButton) submitButton.disabled = false;
  }
});

batchButton.addEventListener("click", runBatchLookup);

refreshBrowserButton?.addEventListener("click", renderBrowserInfo);
webrtcButton?.addEventListener("click", detectWebRtc);
fingerprintButton?.addEventListener("click", computeFingerprint);
copyBrowserButton?.addEventListener("click", async () => {
  const lines = Object.entries(browserInfo()).map(([label, value]) => `${label}: ${value}`);
  if (fingerprintResult?.textContent?.trim()) lines.push(`fingerprint: ${fingerprintResult.textContent.trim()}`);
  await copyText(lines.join("\n"), copyBrowserButton);
});

subnetButton?.addEventListener("click", calcSubnet);
rangeButton?.addEventListener("click", calcRange);
macButton?.addEventListener("click", lookupMac);
myIpButton?.addEventListener("click", () => runSelfCheck());
rerunCheckButton?.addEventListener("click", () => runSelfCheck());

batchFilter.addEventListener("change", () => {
  renderCurrentBatchView();
});

batchFileInput.addEventListener("change", async () => {
  const file = batchFileInput.files?.[0];
  if (!file) return;
  const text = await file.text();
  addTargetsToBatchInput(parseTargets(text));
  batchFileInput.value = "";
});

retryFailedButton.addEventListener("click", () => {
  const failedTargets = uniqueItems(state.lastBatchRows.filter((row) => row.error).map((row) => row.input).filter(Boolean));
  if (!failedTargets.length) {
    mapNote.textContent = "当前没有失败结果需要重试。";
    return;
  }
  batchInput.value = failedTargets.join("\n");
  runBatchLookup();
});

heatmapToggleButton.addEventListener("click", () => {
  state.showHeatmap = !state.showHeatmap;
  updateHeatmapToggle();
  renderCurrentBatchView();
});

lineToggleButton.addEventListener("click", () => {
  state.connectBatchPoints = !state.connectBatchPoints;
  updateLineToggle();
  const locatedRows = currentBatchRows().filter((row) => row.position);
  if (locatedRows.length) updateMapMany(locatedRows);
  if (state.connectBatchPoints && locatedRows.length < 2) {
    mapNote.textContent = "至少需要两个已定位结果才能连线。";
  }
});

clearBatchButton.addEventListener("click", () => {
  batchInput.value = "";
  state.lastBatchRows = [];
  state.renderedBatchRows = [];
  clearMapLayers();
  renderBatchStats([]);
  renderBatchResults([]);
});

copyBatchButton.addEventListener("click", async () => {
  const text = state.lastBatchRows
    .map((row) => [row.input || "-", row.ip || "-", row.location || row.error || "-", row.coords || "-"].join("\t"))
    .join("\n");
  await copyText(text || "暂无批量结果", copyBatchButton);
});

exportCsvButton.addEventListener("click", () => exportBatch("csv"));
exportJsonButton.addEventListener("click", () => exportBatch("json"));

document.querySelectorAll(".copy-button").forEach((button) => {
  button.addEventListener("click", async () => {
    const target = document.querySelector(`#${button.dataset.copyTarget}`);
    await copyText(target?.textContent?.trim() || "", button);
  });
});

historyList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-history-action]");
  if (!button) return;
  const target = button.dataset.historyTarget || "";
  if (button.dataset.historyAction === "query") {
    if (state.mode === "batch") {
      addTargetToBatchInput(target);
      return;
    }
    ipInput.value = target;
    form.requestSubmit();
    return;
  }
  if (button.dataset.historyAction === "favorite") {
    toggleHistoryFavorite(target);
    return;
  }
  if (button.dataset.historyAction === "remove") {
    removeHistoryItem(target);
  }
});

clearHistoryButton.addEventListener("click", () => {
  localStorage.removeItem(HISTORY_KEY);
  renderHistory();
});

copyDnsButton.addEventListener("click", async () => {
  await copyText(formatDnsText(state.lastDns), copyDnsButton);
});

copyIntelButton.addEventListener("click", async () => {
  await copyText(state.lastIntelText, copyIntelButton);
});

batchResults.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-row-index]");
  if (!button) return;
  const row = state.renderedBatchRows[Number(button.dataset.rowIndex)];
  if (!row?.position) return;
  focusBatchRow(row);
});

window.addEventListener("load", () => {
  setMode("single");
  runSelfCheck();
});

function setMode(mode) {
  const isBatch = mode === "batch";
  state.mode = isBatch ? "batch" : "single";
  form.classList.toggle("is-hidden", isBatch);
  multiTools.classList.toggle("is-hidden", !isBatch);
  singleModeButton.classList.toggle("active", !isBatch);
  batchModeButton.classList.toggle("active", isBatch);
  singleModeButton.setAttribute("aria-selected", String(!isBatch));
  batchModeButton.setAttribute("aria-selected", String(isBatch));
  if (isBatch) {
    window.setTimeout(() => batchInput.focus(), 0);
  } else {
    window.setTimeout(() => ipInput.focus(), 0);
  }
}

function readTheme() {
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === "dark" || saved === "light") return saved;
  return window.matchMedia?.("(prefers-color-scheme: dark)")?.matches ? "dark" : "light";
}

function applyTheme(theme) {
  const isDark = theme === "dark";
  document.body.classList.toggle("theme-dark", isDark);
  themeToggleButton.textContent = isDark ? "浅色" : "深色";
  themeToggleButton.setAttribute("aria-pressed", String(isDark));
}

async function lookupTarget(target) {
  const resolved = await resolveTarget(target);
  const [dns, intel, rdap, probe] = await Promise.all([
    resolved.resolved ? lookupDns(resolved.input).catch((error) => ({ error: error.message })) : Promise.resolve(null),
    lookupIntel(resolved.ip).catch((error) => ({ error: error.message })),
    lookupRdap(resolved.ip).catch((error) => ({ error: error.message })),
    lookupProbe(resolved.input).catch((error) => ({ error: error.message }))
  ]);
  const prefetched = intel && Array.isArray(intel.lookup?.results) ? intel.lookup : null;
  const result = await lookupIp(resolved.ip, resolved, prefetched);
  result.data.dns = dns;
  result.data.intel = intel;
  result.data.rdap = rdap;
  result.data.probe = probe;
  applyIntelRisk(result.data);
  return result;
}

async function fetchLookupPayload(ip) {
  const response = await apiFetch(`/lookup?ip=${encodeURIComponent(ip)}`);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "查询失败");
  return payload;
}

async function lookupIp(ip, resolved = { input: ip, ip, addresses: [ip], resolved: false }, prefetched = null) {
  const payload = prefetched || await fetchLookupPayload(ip);
  await state.chinaCoordinatesReady;
  const data = normalize(payload);
  data.input = resolved.input;
  data.resolvedIp = resolved.ip;
  data.resolvedAddresses = resolved.addresses;
  data.resolvedFromDomain = resolved.resolved;
  return { payload, data };
}

async function resolveTarget(target) {
  if (isIpAddress(target)) {
    return { input: target, ip: target, addresses: [target], resolved: false };
  }

  const response = await apiFetch(`/resolve?host=${encodeURIComponent(target)}`);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "域名解析失败");
  const ip = chooseAddress(payload.addresses || []);
  if (!ip) throw new Error("域名没有可查询的 IP");
  return { input: target, ip, addresses: payload.addresses || [ip], resolved: true };
}

async function lookupDns(host) {
  const response = await apiFetch(`/dns?host=${encodeURIComponent(host)}`);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "DNS 查询失败");
  return payload;
}

async function lookupIntel(ip) {
  const response = await apiFetch(`/intel?ip=${encodeURIComponent(ip)}`);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "网络情报查询失败");
  return payload;
}

async function lookupRdap(ip) {
  const response = await apiFetch(`/rdap?ip=${encodeURIComponent(ip)}`);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "RDAP 查询失败");
  return payload;
}

async function lookupProbe(target) {
  const response = await apiFetch(`/probe?target=${encodeURIComponent(target)}`);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "连通性检测失败");
  return payload;
}

function apiFetch(url, options = {}) {
  const apiKey = localStorage.getItem(API_KEY_STORAGE) || "";
  const headers = new Headers(options.headers || {});
  if (apiKey) headers.set("X-API-Key", apiKey);
  return fetch(url, { ...options, headers });
}

async function runBatchLookup() {
  const parsedTargets = parseTargets(batchInput.value);
  const targets = parsedTargets.unique.slice(0, 50);
  if (!targets.length) {
    renderBatchStats([]);
    renderBatchResults([]);
    mapNote.textContent = "请输入要批量查询的 IP。";
    return;
  }

  batchButton.disabled = true;
  mapNote.textContent = `正在批量查询 ${targets.length} 个目标...`;
  renderBatchStats([], parsedTargets);
  renderBatchResults(targets.map((target) => ({ input: target, loading: true })));
  try {
    await Promise.all([state.chinaCoordinatesReady, state.mapReady]);
    const groups = await Promise.all(targets.map(async (target) => {
      try {
        return await lookupTargetRows(target);
      } catch (error) {
        return [{ input: target, ip: "-", error: error.message }];
      }
    }));
    const rows = groups.flat();
    state.lastBatchRows = rows;
    renderCurrentBatchView(parsedTargets);
    rows.filter((row) => !row.error).forEach(addHistory);
    const located = rows.filter((row) => row.position).length;
    mapNote.textContent = `批量查询完成：${targets.length} 个输入，${rows.length} 条结果，${located} 个已定位到地图。`;
    if (located) scrollMapIntoView();
  } finally {
    batchButton.disabled = false;
  }
}

async function lookupTargetRows(target) {
  const resolved = await limitBatchRequest(() => resolveTarget(target));
  const addresses = resolved.resolved ? uniqueItems(resolved.addresses || [resolved.ip]).filter(isIpAddress) : [resolved.ip];
  if (!addresses.length) throw new Error("域名没有可查询的 IP");
  return Promise.all(addresses.map(async (ip) => {
    const { data } = await limitBatchRequest(() => lookupIp(ip, {
      input: resolved.input,
      ip,
      addresses,
      resolved: resolved.resolved
    }));
    return toBatchRow(target, data);
  }));
}

async function fetchMapConfig() {
  const response = await apiFetch("/map-config");
  if (!response.ok) return { provider: MAP_PROVIDER, key: "" };
  return response.json();
}
async function initMap() {
  try {
    const config = await fetchMapConfig();
    if (!config.key) {
      mapNote.textContent = "未配置腾讯地图密钥：请在服务端申请 Key 并设置 IPGEOSEARCH_TMAP_KEY 后重启。";
      return;
    }
    await loadScript(`${MAP_SDK_BASE}${encodeURIComponent(config.key)}`);
    if (typeof window.TMap === "undefined") throw new Error("腾讯地图 SDK 未能初始化");

    mapView.map = new TMap.Map("mapCanvas", {
      center: new TMap.LatLng(MAP_DEFAULT_CENTER.lat, MAP_DEFAULT_CENTER.lon),
      zoom: MAP_DEFAULT_ZOOM
    });
    mapView.markers = new TMap.MultiMarker({
      id: "ipgeo-markers",
      map: mapView.map,
      styles: {
        point: new TMap.MarkerStyle({
          width: 26,
          height: 34,
          anchor: { x: 13, y: 34 },
          src: MAP_MARKER_ICON,
          direction: "top",
          offset: { x: 0, y: -6 },
          color: "#25304a",
          size: 12,
          backgroundColor: "rgba(255, 253, 247, 0.94)",
          padding: "4px 8px",
          backgroundBorderRadius: 8
        })
      },
      geometries: []
    });
    mapView.lines = new TMap.MultiPolyline({
      id: "ipgeo-route",
      map: mapView.map,
      styles: {
        route: new TMap.PolylineStyle({
          color: "#ff4f9a",
          width: 4,
          borderWidth: 1,
          borderColor: "#ffffff",
          lineCap: "round"
        })
      },
      geometries: []
    });
    mapView.info = new TMap.InfoWindow({
      map: mapView.map,
      position: new TMap.LatLng(MAP_DEFAULT_CENTER.lat, MAP_DEFAULT_CENTER.lon),
      content: "",
      enableCustom: true,
      offset: { x: 0, y: -38 }
    });
    mapView.markers.on("click", (event) => {
      const geometry = event?.geometry;
      if (geometry?.properties?.popup) {
        openMapPopup(geometry.position, geometry.properties.popup);
      }
    });
    mapView.ready = true;
    mapNote.textContent = "查询 IP 后在地图中定位。";
  } catch (error) {
    mapNote.textContent = `地图加载失败：${error.message}`;
  }
}

function mapAvailable() {
  return Boolean(mapView.ready && mapView.map);
}

function clearMapLayers() {
  mapView.markers?.setGeometries([]);
  mapView.lines?.setGeometries([]);
  mapView.heat?.hide();
  mapView.info?.close();
}

function openMapPopup(position, html) {
  if (!mapView.info || !position) return;
  mapView.info.setPosition(position);
  mapView.info.setContent(html);
  mapView.info.open();
}

function markerGeometry(row, index) {
  const label = row.label || row.inputLabel || row.ip || "IP 位置";
  return {
    id: `ip-${index}`,
    styleId: "point",
    position: new TMap.LatLng(row.position.lat, row.position.lon),
    content: label,
    properties: { popup: row.popup, label }
  };
}

function setMapMarkers(entries) {
  if (!mapAvailable()) return;
  mapView.markers.setGeometries(entries.map((entry, index) => markerGeometry(entry, index)));
}

function setRouteLine(points) {
  if (!mapAvailable()) return;
  if (points.length < 2) {
    mapView.lines.setGeometries([]);
    return;
  }
  mapView.lines.setGeometries([
    {
      id: "route",
      styleId: "route",
      paths: points.map((point) => new TMap.LatLng(point.lat, point.lon))
    }
  ]);
}

function updateHeatLayer(rows) {
  if (!mapAvailable()) return;
  if (!state.showHeatmap) {
    mapView.heat?.hide();
    return;
  }
  const points = rows
    .filter((row) => row.position)
    .map((row) => ({ lat: row.position.lat, lng: row.position.lon, count: heatCount(row) }));
  if (!points.length) {
    mapView.heat?.hide();
    return;
  }
  if (!mapView.heat) {
    mapView.heat = new TMap.visualization.Heat({
      radius: 34,
      height: 60,
      opacity: 0.75,
      min: 0,
      max: 3,
      gradientColor: new TMap.GradientColor({ stops: MAP_HEAT_GRADIENT })
    }).addTo(mapView.map);
  }
  mapView.heat.setData(points);
  mapView.heat.show();
}

function heatCount(row) {
  const score = Number(row.riskScore) || 0;
  return Math.max(1, Math.round(1 + score / 34));
}

function fitMapToPositions(positions) {
  if (!mapAvailable() || !positions.length) return;
  if (positions.length === 1) {
    mapView.map.setCenter(new TMap.LatLng(positions[0].lat, positions[0].lon));
    mapView.map.setZoom(MAP_FIT_MAX_ZOOM);
    return;
  }
  const lats = positions.map((point) => point.lat);
  const lons = positions.map((point) => point.lon);
  const southWest = new TMap.LatLng(Math.min(...lats), Math.min(...lons));
  const northEast = new TMap.LatLng(Math.max(...lats), Math.max(...lons));
  try {
    mapView.map.fitBounds(new TMap.LatLngBounds(southWest, northEast), { padding: 70, maxZoom: MAP_FIT_MAX_ZOOM });
  } catch (error) {
    // 跨越大范围或坐标退化成一条线时，退回"取中点 + 固定级别"。
    mapView.map.setCenter(new TMap.LatLng(lats[0], lons[0]));
    mapView.map.setZoom(4);
  }
}

function render(payload, data) {
  basicIp.textContent = data.resolvedFromDomain ? `${data.input} -> ${payload.ip}` : payload.ip;
  basicLocation.textContent = data.locationDetail || data.location || "-";
  basicAsn.textContent = data.asn ? `ASN${data.asn}` : "-";
  basicIsp.textContent = data.isp || data.networkName || "-";
  basicIpType.textContent = data.ipType || "-";
  basicCoords.textContent = data.position ? `${data.position.lon.toFixed(6)}, ${data.position.lat.toFixed(6)}` : "-";
  const specialNote = specialAddressNote(payload.ip);
  if (specialNote) basicLocation.textContent = `${basicLocation.textContent === "-" ? "" : `${basicLocation.textContent} · `}${specialNote}`;
  renderRisk(data);
  renderAnalysis(data);
  renderDns(data.dns);
  renderIntel(data);
  renderTimezone(data);
  renderConsensus(data);
  const panels = ["resultPanel", "mapPanel", "intelPanel", "analysisPanel", "timezonePanel", "consensusPanel"];
  if (data.dns) panels.push("dnsPanel");
  showPanels(panels);

  if (data.position) {
    updateMap(data.position.lat, data.position.lon, mapPopupHtml(data), mapMarkerLabel(data));
    mapNote.textContent = data.mapLabel;
  } else {
    mapNote.textContent = "未找到可用于地图定位的坐标。";
  }
}

function specialAddressNote(ip) {
  const value = String(ip || "");
  const privateV4 = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.)/;
  if (value.includes(":")) {
    const lower = value.toLowerCase();
    if (lower === "::1") return "环回地址，仅在本机有效，公网上不可查询";
    if (lower.startsWith("fe80:")) return "链路本地地址，仅在同一局域网段内有效";
    if (lower.startsWith("fc") || lower.startsWith("fd")) return "唯一本地地址，仅在私有网络内有效";
    return "";
  }
  if (privateV4.test(value)) {
    if (value.startsWith("127.")) return "环回地址，仅在本机有效，公网上不可查询";
    if (value.startsWith("169.254.")) return "链路本地地址，通常表示未获取到 DHCP 地址";
    return "私有地址，仅在家庭/内网有效，公网上不可查询";
  }
  return "";
}

// ---- 进度面板 -------------------------------------------------------------

function setProgress(tasks) {
  state.progress = tasks;
  if (!progressList) return;
  progressList.innerHTML = tasks.map((task) => {
    const status = task.status || "pending";
    const badge = PROGRESS_BADGE[status] || status;
    const detail = task.detail ? `<small>${escapeHtml(task.detail)}</small>` : "";
    return `
      <li class="progress-item ${escapeHtml(status)}">
        <span class="progress-icon" aria-hidden="true">${status === "running" ? "<span class=\"spinner\"></span>" : status === "done" ? "✓" : status === "warn" ? "!" : status === "error" ? "×" : "·"}</span>
        <div class="progress-text">
          <strong>${escapeHtml(task.label)}</strong>
          ${detail}
        </div>
        <span class="progress-state">${escapeHtml(badge)}</span>
      </li>
    `;
  }).join("");
  const done = tasks.filter((task) => ["done", "warn", "error"].includes(task.status)).length;
  const running = tasks.some((task) => task.status === "running");
  if (progressBadge) {
    progressBadge.textContent = running ? `${done}/${tasks.length} 进行中` : `${done}/${tasks.length} 完成`;
    progressBadge.classList.toggle("running", running);
  }
}

function markProgress(id, status, detail = "") {
  if (!state.progress) return;
  const task = state.progress.find((item) => item.id === id);
  if (!task) return;
  task.status = status;
  if (detail !== undefined) task.detail = detail;
  setProgress(state.progress.map((item) => ({ ...item })));
}

function initialProgress() {
  return Object.entries(PROGRESS_LABELS).map(([id, label]) => ({ id, label, status: "pending", detail: "" }));
}

function showPanels(ids) {
  ids.forEach((id) => document.getElementById(id)?.classList.remove("is-hidden"));
}

// ---- 访问者地址与综合自检 ----------------------------------------------------

async function fetchEchoIp(version) {
  for (const service of IP_ECHO_SERVICES[version]) {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch(service.url, { signal: controller.signal, cache: "no-store" });
      if (!response.ok) continue;
      const text = await response.text();
      let data = text;
      try {
        data = JSON.parse(text);
      } catch {
        // 纯文本响应（ident.me / icanhazip）
      }
      const ip = String(service.parse(data) || "").trim();
      if (ip && isIpAddress(ip)) return { ip, service: service.url };
    } catch {
      // 换下一个回显服务
    } finally {
      window.clearTimeout(timer);
    }
  }
  return null;
}

async function whoamiIp() {
  try {
    const response = await apiFetch("/whoami");
    const payload = await response.json();
    if (response.ok && payload.global && payload.ip) {
      return { ip: payload.ip, source: payload.source };
    }
  } catch {
    // 回退到浏览器侧回显
  }
  return null;
}

function mergeAddresses(targets, extra) {
  for (const ip of extra) {
    if (ip && isIpAddress(ip) && !targets.includes(ip)) targets.push(ip);
  }
}

function chooseSelfIp(addresses) {
  const v4 = addresses.filter((ip) => !ip.includes(":"));
  return v4[0] || addresses[0] || "";
}

function renderSelfCards(addresses) {
  const v4 = addresses.find((ip) => !ip.includes(":"));
  const v6 = addresses.find((ip) => ip.includes(":"));
  if (ipv4Value) ipv4Value.textContent = v4 || "未检测到 IPv4";
  if (ipv6Value) ipv6Value.textContent = v6 || "未检测到 IPv6";
}

async function detectCurrentAddresses() {
  const found = [];
  const sources = [];
  const [serverV4, v4, v6] = await Promise.all([whoamiIp(), fetchEchoIp(4), fetchEchoIp(6)]);
  if (serverV4) {
    mergeAddresses(found, [serverV4.ip]);
    sources.push(serverV4.ip);
  }
  if (v4) {
    mergeAddresses(found, [v4.ip]);
    if (!sources.includes(v4.ip)) sources.push(v4.ip);
  }
  if (v6) mergeAddresses(found, [v6.ip]);
  return { addresses: found, ipv4: v4?.ip || "", ipv6: v6?.ip || "", serverIp: serverV4?.ip || "" };
}

function selfIpChanged(addresses) {
  const ip = chooseSelfIp(addresses);
  const key = addresses.join(",");
  if (state.selfAddresses === key) return false;
  state.selfAddresses = key;
  state.selfIp = ip;
  return true;
}

async function runSelfCheck({ force = false } = {}) {
  const checkId = ++state.selfCheckId;
  setProgress(initialProgress());
  whoamiNote.textContent = "正在检测当前公网 IP…";
  markProgress("ip", "running");

  const detected = await detectCurrentAddresses();
  if (checkId !== state.selfCheckId) return;
  const addresses = detected.addresses;
  if (!addresses.length) {
    markProgress("ip", "error", "所有回显服务均不可用");
    whoamiNote.textContent = "未能检测到公网 IP：公网回显服务不可用，请检查网络后点击“我的 IP”重试。";
    renderSelfCards([]);
    // 没有可用公网 IP 时退回服务端 /whoami（可能是内网地址）
    try {
      const response = await apiFetch("/whoami");
      const payload = await response.json();
      if (payload.ip) {
        addresses.push(payload.ip);
        state.selfAddresses = addresses.join(",");
        state.selfIp = chooseSelfIp(addresses);
        renderSelfCards(addresses);
        markProgress("ip", "warn", `仅检测到 ${payload.ip}（${payload.note || payload.source}）`);
      }
    } catch {
      // ignore
    }
  } else {
    const changed = selfIpChanged(addresses);
    renderSelfCards(addresses);
    markProgress(
      "ip",
      "done",
      `${addresses.join(" / ")}${changed && state.lastReputation ? " · 已切换" : ""}`
    );
  }
  const ip = state.selfIp;
  if (!ip) {
    markProgress("intel", "error", "没有可查询的 IP");
    markProgress("score", "error", "没有可查询的 IP");
    rerunBrowserChecks(checkId, addresses, null);
    return;
  }

  // 与浏览器检测并行：IP 情报查询（含归属、网络情报、RDAP 与端口探测）
  markProgress("intel", "running");
  const intelPromise = lookupIntel(ip)
    .then((intel) => {
      if (checkId !== state.selfCheckId) return intel;
      markProgress("intel", "done", describeIntelProgress(intel));
      return intel;
    })
    .catch((error) => {
      if (checkId !== state.selfCheckId) return { error: error.message };
      markProgress("intel", "error", error.message);
      return { error: error.message };
    });
  const rdapPromise = lookupRdap(ip).catch((error) => ({ error: error.message }));
  const probePromise = lookupProbe(ip).catch((error) => ({ error: error.message }));

  const browserResults = await rerunBrowserChecks(checkId, addresses, intelPromise);
  if (checkId !== state.selfCheckId) return;
  const intel = await intelPromise;
  if (checkId !== state.selfCheckId) return;
  if (!intel || intel.error) {
    markProgress("score", "error", (intel && intel.error) || "情报查询失败");
    return;
  }

  // 把当前 IP 的完整报告渲染到页面（基础信息、地图、网络情报、时区对比等）
  ipInput.value = ip;
  whoamiNote.textContent = `当前公网 IP：${addresses.join(" / ")}`;
  try {
    const { data } = await lookupIp(ip, { input: ip, ip, addresses, resolved: false }, intel.lookup);
    data.intel = intel;
    data.rdap = await rdapPromise;
    data.probe = await probePromise;
    data.dns = null;
    applyIntelRisk(data);
    if (checkId !== state.selfCheckId) return;
    state.lastLookupData = data;
    render(intel.lookup, data);
    addHistory(data);
  } catch (error) {
    if (checkId !== state.selfCheckId) return;
    renderError(error);
  }
  if (checkId !== state.selfCheckId) return;
  await finishSelfCheck(checkId, ip, intel, browserResults);
}

function describeIntelProgress(intel) {
  const parts = [];
  parts.push("归属地");
  if (intel.dnsbl?.checked) parts.push(`黑名单 ${intel.dnsbl.results?.length || 0} 个`);
  if (intel.external?.available) parts.push(`外部情报 ${intel.external.sources?.join(" + ")}`);
  if (intel.tor?.checked) parts.push("Tor 列表");
  return parts.join(" · ");
}

async function rerunBrowserChecks(checkId, addresses, intelPromise) {
  markProgress("webrtc", "running");
  markProgress("dnsleak", "running");
  markProgress("fingerprint", "running");

  const webRtcPromise = runWebRtcProbe()
    .then((result) => {
      if (checkId !== state.selfCheckId) return result;
      state.webRtcResult = result;
      renderWebRtcResult(result, addresses);
      if (!result.checked) markProgress("webrtc", "error", result.error || "检测失败");
      else markProgress("webrtc", result.leaked ? "warn" : "done", result.leaked ? `发现不同地址：${result.leakedAddresses.join("、")}` : "未发现泄露");
      return result;
    })
    .catch((error) => {
      if (checkId !== state.selfCheckId) return { checked: false, error: error.message };
      markProgress("webrtc", "error", error.message);
      return { checked: false, error: error.message };
    });

  const fingerprintPromise = computeFingerprintData()
    .then((result) => {
      if (checkId !== state.selfCheckId) return result;
      state.fingerprintResult = result;
      renderFingerprintResult(result);
      const warnings = [];
      if (result.bits >= 33) warnings.push("指纹唯一性高");
      if (result.canvasReadable) warnings.push("Canvas 可读");
      if (result.uaConsistent === false) warnings.push("UA 不一致");
      markProgress("fingerprint", warnings.length ? "warn" : "done", warnings.join(" · ") || `约 ${Math.round(result.bits)} 比特`);
      return result;
    })
    .catch((error) => {
      if (checkId !== state.selfCheckId) return { error: error.message };
      markProgress("fingerprint", "error", error.message);
      return { error: error.message };
    });

  const dnsPromise = runDnsLeakProbe()
    .then((result) => {
      if (checkId !== state.selfCheckId) return result;
      state.dnsLeakResult = result;
      renderDnsLeakResult(result);
      if (!result.checked) markProgress("dnsleak", "error", result.error || "检测失败");
      else markProgress("dnsleak", result.leaked === true ? "warn" : result.leaked === false ? "done" : "warn", describeDnsLeak(result));
      return result;
    })
    .catch((error) => {
      if (checkId !== state.selfCheckId) return { checked: false, error: error.message };
      markProgress("dnsleak", "error", error.message);
      return { checked: false, error: error.message };
    });

  const [webRtc, fingerprint, dnsLeak] = await Promise.all([webRtcPromise, fingerprintPromise, dnsPromise]);
  return { webRtc, fingerprint, dnsLeak };
}

function describeDnsLeak(result) {
  if (result.leaked === true) return `${result.resolvers.length} 个解析器，其中 ${result.foreignResolvers?.length || 0} 个不在当前网络`;
  if (result.leaked === false) return `${result.resolvers.length} 个解析器均与当前出口网络一致`;
  return `${result.resolvers.length} 个解析器（无法判定）`;
}

async function finishSelfCheck(checkId, ip, intel, browserResults) {
  markProgress("score", "running");
  const lookupPayload = intel.lookup || {};
  const context = buildBrowserContext(lookupPayload, browserResults);
  try {
    const response = await apiFetch("/reputation", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, context })
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "信誉评估失败");
    if (checkId !== state.selfCheckId) return;
    state.lastReputation = payload;
    renderReputation(payload);
    markProgress("score", payload.issueCount ? "warn" : "done", payload.issueCount ? `发现 ${payload.issueCount} 个问题 · ${payload.composite.score} / 100` : `${payload.composite.score} / 100`);
  } catch (error) {
    if (checkId !== state.selfCheckId) return;
    markProgress("score", "error", error.message);
    reputationBody.innerHTML = `<div class="rep-empty">信誉评估失败：${escapeHtml(error.message)}</div>`;
  }
}

function buildBrowserContext(lookupPayload, browserResults) {
  const timezone = lookupPayload.timezone || {};
  const deviceTz = deviceTimezone();
  const deviceOffset = -new Date().getTimezoneOffset();
  const ipOffset = timezone.id ? timezoneOffsetMinutes(timezone.id) : null;
  const fingerprint = browserResults?.fingerprint && !browserResults.fingerprint.error ? browserResults.fingerprint : null;
  return {
    deviceTimezone: deviceTz,
    deviceOffsetMinutes: deviceOffset,
    ipTimezone: timezone.id || "",
    ipOffsetMinutes: ipOffset,
    languages: Array.from(navigator.languages || [navigator.language]).filter(Boolean),
    webRtc: browserResults?.webRtc || { checked: false },
    dnsLeak: browserResults?.dnsLeak || { checked: false },
    fingerprint: fingerprint
      ? {
          bits: fingerprint.bits,
          canvasReadable: fingerprint.canvasReadable,
          fontCount: fingerprint.fontCount,
          uaConsistent: fingerprint.uaConsistent
        }
      : null
  };
}

// ---- 浏览器检测实现 ----------------------------------------------------------

async function runWebRtcProbe() {
  if (typeof window.RTCPeerConnection !== "function") {
    return { checked: false, error: "当前浏览器不支持 WebRTC" };
  }
  const candidates = new Map();
  const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
  pc.onicecandidate = (event) => {
    if (!event.candidate?.candidate) return;
    const parts = event.candidate.candidate.split(" ");
    const address = parts[4];
    if (!address) return;
    candidates.set(address, { address, type: parts[7] || "", protocol: parts[2] || "" });
  };
  try {
    pc.createDataChannel("probe");
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await new Promise((resolve) => {
      const timer = window.setTimeout(resolve, 3000);
      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === "complete") {
          window.clearTimeout(timer);
          resolve();
        }
      };
    });
  } catch (error) {
    return { checked: false, error: error.message };
  } finally {
    pc.close();
  }
  const rows = [...candidates.values()];
  const publicRows = rows.filter((row) => row.type === "srflx" || row.type === "prflx");
  const selfSet = new Set((state.selfAddresses || "").split(",").filter(Boolean));
  const leakedAddresses = publicRows
    .map((row) => row.address)
    .filter((address) => isIpAddress(address) && !selfSet.has(address));
  return {
    checked: true,
    candidates: rows,
    publicAddresses: publicRows.map((row) => row.address),
    leakedAddresses,
    leaked: leakedAddresses.length > 0
  };
}

function renderWebRtcResult(result, addresses = null) {
  if (!webrtcResults) return;
  if (!result?.checked) {
    webrtcResults.innerHTML = `<div class="tz-empty">${escapeHtml(result?.error || "未运行 WebRTC 检测。")}</div>`;
    return;
  }
  const selfList = addresses || (state.selfAddresses || "").split(",").filter(Boolean);
  const rows = result.candidates || [];
  if (!rows.length) {
    webrtcResults.innerHTML = `<div class="tz-empty">未收集到任何 ICE 候选（可能被浏览器或隐私设置阻止）。</div>`;
    return;
  }
  const verdict = result.leaked
    ? `<div class="tz-verdict warn">WebRTC 暴露了与网站所见不同的公网地址：${escapeHtml(result.leakedAddresses.join("、"))}</div>`
    : `<div class="tz-verdict ok">WebRTC 未暴露与网站所见不同的公网地址（当前地址：${escapeHtml(selfList.join(" / ") || "未知")}）</div>`;
  webrtcResults.innerHTML = `
    ${verdict}
    <table class="consensus-table">
      <thead><tr><th>候选地址</th><th>类型</th><th>协议</th></tr></thead>
      <tbody>
        ${rows.map((row) => `<tr><td>${escapeHtml(row.address)}</td><td>${escapeHtml(row.type)}</td><td>${escapeHtml(row.protocol)}</td></tr>`).join("")}
      </tbody>
    </table>
  `;
}

async function runDnsLeakProbe() {
  const runId = `test${Math.floor(Math.random() * 0xffffffff).toString(16).padStart(8, "0")}`;
  const count = 10;
  const hosts = Array.from({ length: count }, () => `${Math.floor(Math.random() * 900000000 + 100000000)}.${runId}.bash.ws`);
  await Promise.all(hosts.map((host) => new Promise((resolve) => {
    const img = new Image();
    const timer = window.setTimeout(resolve, 2500);
    img.onload = img.onerror = () => {
      window.clearTimeout(timer);
      resolve();
    };
    img.src = `https://${host}/css/z.css?t=${Date.now()}`;
  })));

  let entries = null;
  let lastError = "";
  for (let attempt = 0; attempt < 8; attempt += 1) {
    if (attempt) await new Promise((resolve) => window.setTimeout(resolve, 700));
    try {
      const response = await fetch(`https://bash.ws/dnsleak/test/${runId}?json`, { cache: "no-store" });
      entries = await response.json();
    } catch (error) {
      lastError = error.message;
      continue;
    }
    if (Array.isArray(entries) && entries.some((item) => item && item.type === "dns")) break;
  }
  return summarizeDnsLeak(entries, lastError);
}

const DNSLEAK_GENERIC_TOKENS = new Set([
  "ltd", "inc", "llc", "co", "corp", "company", "limited", "the", "and", "group", "communications",
  "communication", "network", "networks", "services", "service", "internet", "technology",
  "technologies", "china", "chinese", "japan", "korea", "united", "states", "america", "american",
  "asia", "europe", "european", "africa", "pacific", "germany", "france", "britain", "british",
  "canada", "australia", "russia", "india", "brasil", "brazil", "mobile", "telecom",
  "telecommunications", "wireless", "broadband", "cable", "online", "hosting", "cloud", "data",
  "center", "systems", "info", "soft", "digital"
]);

function orgTokens(value) {
  return new Set(String(value || "").toLowerCase().match(/[a-z0-9]+/g)?.filter((token) => token.length > 2 && !DNSLEAK_GENERIC_TOKENS.has(token)) || []);
}

function asnToken(value) {
  const match = String(value || "").match(/as\d+/i);
  return match ? match[0].toLowerCase() : "";
}

function summarizeDnsLeak(entries, lastError = "") {
  if (!Array.isArray(entries)) {
    return { checked: false, error: (entries && entries.error) || lastError || "DNS 泄露服务不可用", resolvers: [], leaked: null };
  }
  const ipEntry = entries.find((item) => item && item.type === "ip");
  const resolvers = entries.filter((item) => item && item.type === "dns").map((item) => ({
    ip: String(item.ip || ""),
    asn: String(item.asn || ""),
    org: String(item.org || ""),
    country: String(item.country || "")
  }));
  if (!resolvers.length) {
    return { checked: false, error: (entries && entries.error) || "未观察到 DNS 解析器", resolvers: [], leaked: null };
  }
  const ipAsn = asnToken(ipEntry?.asn || "");
  const ipOrg = ipEntry?.org || "";
  const ipOrgTokens = orgTokens(ipOrg);
  const foreignResolvers = resolvers.filter((resolver) => {
    const resAsn = asnToken(resolver.asn);
    if (resAsn && ipAsn && resAsn === ipAsn) return false;
    const overlap = [...orgTokens(resolver.org || resolver.asn)].some((token) => ipOrgTokens.has(token));
    return !overlap;
  });
  const conclusions = entries.filter((item) => item && item.type === "conclusion").map((item) => String(item.ip || ""));
  const conclusionText = conclusions.join(" ").toLowerCase();
  let leaked = null;
  if (conclusionText.includes("leaking")) leaked = true;
  else if (ipAsn || ipOrg) leaked = foreignResolvers.length > 0;
  return {
    checked: true,
    observedIp: ipEntry?.ip || "",
    observedAsn: ipEntry?.asn || "",
    observedOrg: ipOrg,
    resolvers,
    foreignResolvers,
    conclusions,
    leaked
  };
}

function renderDnsLeakResult(result) {
  if (!dnsleakResults) return;
  if (!result?.checked) {
    dnsleakResults.innerHTML = `<div class="tz-empty">DNS 泄露检测未完成：${escapeHtml(result?.error || "未知原因")}（可能是测试服务不可达或被浏览器拦截）。</div>`;
    return;
  }
  const verdict = result.leaked === true
    ? `<div class="tz-verdict warn">发现 ${result.foreignResolvers.length} 个不在当前出口网络内的 DNS 解析器，DNS 可能正在泄露。</div>`
    : result.leaked === false
      ? `<div class="tz-verdict ok">所有 DNS 解析器均与当前出口网络一致，未发现 DNS 泄露。</div>`
      : `<div class="tz-verdict unknown">观察到 ${result.resolvers.length} 个解析器，但无法判定是否属于当前网络。</div>`;
  dnsleakResults.innerHTML = `
    ${verdict}
    <table class="consensus-table">
      <thead><tr><th>解析器</th><th>ASN</th><th>组织</th><th>判定</th></tr></thead>
      <tbody>
        ${result.resolvers.map((resolver) => {
          const foreign = result.leaked === true && result.foreignResolvers.some((item) => item.ip === resolver.ip);
          return `<tr><td>${escapeHtml(resolver.ip)}</td><td>${escapeHtml(resolver.asn || "-")}</td><td>${escapeHtml(resolver.org || "-")}</td><td>${foreign ? "不在当前网络" : "与当前网络一致"}</td></tr>`;
        }).join("")}
      </tbody>
    </table>
  `;
}

const FONT_PROBE_LIST = [
  "Arial", "Arial Black", "Calibri", "Cambria", "Candara", "Comic Sans MS", "Consolas", "Constantia",
  "Corbel", "Courier New", "Georgia", "Impact", "Lucida Console", "Lucida Sans Unicode", "Microsoft YaHei",
  "微软雅黑", "SimSun", "宋体", "SimHei", "黑体", "KaiTi", "楷体", "FangSong", "仿宋", "Segoe UI",
  "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana", "Helvetica", "Menlo", "Monaco", "SF Pro Text",
  "PingFang SC", "Hiragino Sans GB", "Meiryo", "Yu Gothic", "Malgun Gothic", "Noto Sans CJK SC", "Ubuntu",
  "DejaVu Sans", "Liberation Sans", "Segoe UI Emoji", "Wingdings"
];

function detectInstalledFonts() {
  const baseFonts = ["monospace", "sans-serif", "serif"];
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d");
  if (!ctx) return [];
  const testText = "mmmmmmmmmmlli0O1Il";
  const baseWidths = {};
  for (const base of baseFonts) {
    ctx.font = `72px ${base}`;
    baseWidths[base] = ctx.measureText(testText).width;
  }
  const found = [];
  for (const font of FONT_PROBE_LIST) {
    for (const base of baseFonts) {
      ctx.font = `72px "${font}", ${base}`;
      if (ctx.measureText(testText).width !== baseWidths[base]) {
        found.push(font);
        break;
      }
    }
  }
  return found;
}

function entropyBits(values) {
  const total = values.length;
  if (!total) return 0;
  const counts = new Map();
  for (const value of values) counts.set(value, (counts.get(value) || 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / total;
    bits -= p * Math.log2(p);
  }
  return bits;
}

function parseUaBrands() {
  const ua = navigator.userAgent || "";
  const brands = navigator.userAgentData?.brands;
  const info = { name: "", version: "", os: "", osVersion: "" };
  if (brands?.length) {
    const meaningful = brands.filter((brand) => !/not[ )]a[ )]brand/i.test(brand.brand));
    const preferred = meaningful.find((brand) => !/chromium/i.test(brand.brand)) || meaningful[0];
    if (preferred) {
      info.name = preferred.brand;
      info.version = String(preferred.version || "").split(".")[0];
    }
    const platform = navigator.userAgentData.platform || "";
    info.platform = platform;
  }
  if (!info.name) {
    if (/Edg\//.test(ua)) info.name = "Microsoft Edge";
    else if (/Firefox\//.test(ua)) info.name = "Firefox";
    else if (/Chrome\//.test(ua)) info.name = "Chrome";
    else if (/Safari\//.test(ua)) info.name = "Safari";
  }
  if (!info.version) {
    const patterns = [[/Edg\/(\d+)/, 1], [/Firefox\/(\d+)/, 1], [/Chrome\/(\d+)/, 1], [/Version\/(\d+)/, 1]];
    for (const [pattern, group] of patterns) {
      const match = ua.match(pattern);
      if (match) {
        info.version = match[group];
        break;
      }
    }
  }
  const osPatterns = [
    [/Windows NT 10\.0/, "Windows 10/11"],
    [/Windows NT 6\.3/, "Windows 8.1"],
    [/Windows NT 6\.1/, "Windows 7"],
    [/Mac OS X/, "macOS"],
    [/Android/, "Android"],
    [/iPhone|iPad|iPod/, "iOS"],
    [/Linux/, "Linux"]
  ];
  for (const [pattern, label] of osPatterns) {
    if (pattern.test(ua)) {
      info.os = label;
      break;
    }
  }
  return info;
}

function uaConsistency() {
  const uaInfo = parseUaBrands();
  const brands = navigator.userAgentData?.brands;
  if (!brands?.length || !uaInfo.name) return null;
  const platform = navigator.userAgentData.platform || "";
  const ua = navigator.userAgent || "";
  // 浏览器自身报告的 brand 应当能在 UA 字符串里找到对应产品名
  const product = uaInfo.name.replace(/\s+/g, "");
  const uaCompact = ua.replace(/\s+/g, "");
  const brandMatch = uaCompact.includes(product) || (uaInfo.name === "Microsoft Edge" && /Edg\//.test(ua)) || (uaInfo.name === "Google Chrome" && /Chrome\//.test(ua));
  const platformMatch = !platform || platform === "macOS" ? true
    : platform === "Windows" ? /Windows/.test(ua)
    : platform === "Android" ? /Android/.test(ua)
    : platform === "Linux" ? /Linux/.test(ua)
    : true;
  return brandMatch && platformMatch;
}

async function computeFingerprintData() {
  const uaInfo = parseUaBrands();
  const components = {
    ua: navigator.userAgent,
    language: navigator.language,
    languages: (navigator.languages || []).join(","),
    platform: navigator.platform,
    timezone: deviceTimezone(),
    offset: -new Date().getTimezoneOffset(),
    screen: `${screen.width}x${screen.height}x${window.devicePixelRatio || 1}`,
    cores: navigator.hardwareConcurrency || "",
    memory: navigator.deviceMemory || "",
    touch: "ontouchstart" in window
  };
  let canvasReadable = false;
  try {
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    if (ctx) {
      ctx.textBaseline = "top";
      ctx.font = "14px 'Arial'";
      ctx.fillStyle = "#f60";
      ctx.fillRect(125, 1, 62, 20);
      ctx.fillStyle = "#069";
      ctx.fillText("IPGeoSearch 指纹测试 🦊", 2, 15);
      ctx.fillStyle = "rgba(102, 204, 0, 0.7)";
      ctx.fillText("IPGeoSearch 指纹测试 🦊", 4, 17);
      const dataUrl = canvas.toDataURL();
      canvasReadable = dataUrl.length > 100;
      components.canvas = dataUrl;
    }
    const gl = document.createElement("canvas").getContext("webgl");
    if (gl) {
      const debug = gl.getExtension("WEBGL_debug_renderer_info");
      components.webgl = debug
        ? `${gl.getParameter(debug.UNMASKED_VENDOR_WEBGL)} / ${gl.getParameter(debug.UNMASKED_RENDERER_WEBGL)}`
        : String(gl.getParameter(gl.RENDERER) || "");
    }
  } catch {
    // 忽略绘图异常，继续用已有组件
  }
  const fonts = detectInstalledFonts();
  components.fonts = fonts.join(",");
  const raw = JSON.stringify(components);
  let hash = "";
  if (window.crypto?.subtle) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
    hash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  } else {
    hash = `未加密环境：${raw.slice(0, 64)}...`;
  }
  // 唯一性估算：按已知的经验熵值累加（Canvas 8、字体 7、UA 6、WebGL 6、音频 4、
  // 屏幕 4、语言 4、时区 3、硬件 4、存储/Cookie 3、JS 引擎特性 4），上限约 52 比特。
  const bits =
    (canvasReadable ? 8 : 0) +
    (fonts.length ? 7 : 0) +
    (uaInfo.name ? 6 : 0) +
    (components.webgl ? 6 : 0) +
    4 + 4 + 4 + 3 + 4 + 3 + 4;
  return {
    components,
    hash,
    bits: Math.min(bits, 52),
    canvasReadable,
    fontCount: fonts.length,
    fonts,
    uaConsistent: uaConsistency(),
    browser: uaInfo
  };
}

function renderFingerprintResult(result) {
  if (!fingerprintResult) return;
  if (!result || result.error) {
    fingerprintResult.innerHTML = `<div class="tz-empty">指纹计算失败：${escapeHtml(result?.error || "未知原因")}</div>`;
    return;
  }
  const { browser = {}, components = {} } = result;
  const title = `${browser.os || "未知系统"} 上的 ${browser.name || "未知浏览器"}${browser.version ? ` ${browser.version}` : ""}`;
  const componentRows = [
    ["Canvas 渲染", result.canvasReadable ? `可读（约 8 比特）` : "不可读"],
    ["已安装字体", result.fontCount ? `${result.fontCount} 种（约 7 比特）` : "未探测到"],
    ["User Agent 与客户端提示", result.uaConsistent === false ? "不一致" : result.uaConsistent === true ? "一致（约 6 比特）" : "无法校验"],
    ["WebGL 渲染器", components.webgl || "不可用"]
  ];
  fingerprintResult.innerHTML = `
    <div class="fingerprint-summary">
      <strong>约 ${Math.round(result.bits)} 比特</strong>
      <span>${escapeHtml(title)}</span>
    </div>
    <div class="fingerprint-hash-row"><span>组合指纹（SHA-256，本地计算）</span><strong class="fingerprint-hash">${escapeHtml(result.hash)}</strong></div>
    <ul class="fingerprint-components">
      ${componentRows.map(([label, value]) => `<li><span>${escapeHtml(label)}</span><b>${escapeHtml(value)}</b></li>`).join("")}
    </ul>
  `;
}

async function computeFingerprint() {
  if (!fingerprintResult) return;
  fingerprintResult.innerHTML = `<div class="tz-empty">正在计算指纹...</div>`;
  try {
    const result = await computeFingerprintData();
    state.fingerprintResult = result;
    renderFingerprintResult(result);
  } catch (error) {
    fingerprintResult.innerHTML = `<div class="tz-empty">指纹计算失败：${escapeHtml(error.message)}</div>`;
  }
}

async function detectWebRtc() {
  if (!webrtcResults) return;
  webrtcResults.innerHTML = `<div class="tz-empty">正在收集 ICE 候选（约 3 秒）...</div>`;
  const result = await runWebRtcProbe();
  state.webRtcResult = result;
  renderWebRtcResult(result);
}

// ---- 信誉评分渲染 -----------------------------------------------------------

function levelClass(level) {
  return { good: "good", fair: "fair", poor: "poor", high: "high" }[level] || "fair";
}

function renderReputation(reputation) {
  if (!reputationBody) return;
  const composite = reputation.composite || {};
  const ipRep = reputation.ipReputation || {};
  const browserRep = reputation.browserReputation || {};
  const findings = Array.isArray(reputation.findings) ? reputation.findings : [];
  const checks = Array.isArray(reputation.checks) ? reputation.checks : [];
  const external = reputation.external || {};
  const score = Number(composite.score ?? ipRep.score ?? 0);
  const issueSummary = findings.length
    ? `部分网站可能会增加额外验证，例如验证码。发现 ${findings.length} 个问题`
    : "未发现明显问题";

  const scoreCard = `
    <div class="rep-hero">
      <div class="rep-ring ${levelClass(composite.level)}">
        <strong>${escapeHtml(score)}</strong><span>/ 100</span>
      </div>
      <div class="rep-hero-text">
        <span class="rep-tag">综合 · ${escapeHtml(composite.label || "一般")}</span>
        <strong>${escapeHtml(score)} / 100 · ${escapeHtml(composite.label || "一般")}</strong>
        <p>${escapeHtml(issueSummary)}</p>
        <small>评分按 IP 信誉 60% + 浏览器信誉 40% 加权，是依据可测量信号得出的估算，并不保证任何网站会如何对待你。</small>
      </div>
    </div>
    <div class="rep-split">
      <div class="rep-side ${levelClass(ipRep.level)}">
        <span>IP 信誉</span>
        <strong>${escapeHtml(ipRep.label || "-")}</strong>
        <b>${escapeHtml(ipRep.score ?? "-")}</b>
      </div>
      <div class="rep-side ${browserRep ? levelClass(browserRep.level) : "unknown"}">
        <span>浏览器信誉</span>
        <strong>${browserRep ? escapeHtml(browserRep.label || "-") : "未评估"}</strong>
        <b>${browserRep ? escapeHtml(browserRep.score ?? "-") : "—"}</b>
      </div>
    </div>
    ${reputation.partial && !browserRep ? `<div class="rep-note">当前只评估了 IP 侧（综合分暂按 IP 信誉给出）；点击“重新检测”可同时运行 DNS 泄露、WebRTC、时区与指纹检测。</div>` : ""}
  `;

  const findingCards = findings.map((item) => `
    <article class="rep-item warn">
      <div class="rep-item-head">
        <strong>${escapeHtml(item.title)}</strong>
        <b>${escapeHtml(item.delta)}</b>
      </div>
      <p>${escapeHtml(item.detail || "")}</p>
      ${item.fix ? `<small class="rep-fix"><b>修复：</b>${escapeHtml(item.fix)}</small>` : ""}
    </article>
  `).join("");

  const checkRows = checks.map((item) => `
    <div class="rep-check ${escapeHtml(item.status)}">
      <span class="rep-check-dot"></span>
      <div>
        <strong>${escapeHtml(item.label)}</strong>
        <small>${escapeHtml(item.detail || "")}</small>
      </div>
      <span class="rep-check-state">${item.status === "flagged" ? "发现问题" : item.status === "clean" ? "通过" : "未知"}</span>
    </div>
  `).join("");

  const externalNote = external.available
    ? `外部情报来源：${external.sources.join("、")}${external.riskScore !== null && external.riskScore !== undefined ? ` · 风险分 ${external.riskScore}` : ""}`
    : external.disabled
      ? "外部情报已通过 IPGEOSEARCH_EXTERNAL_INTEL=0 关闭。"
      : "外部情报不可用，部分检查已标记为“未知”。";

  reputationBody.innerHTML = `
    ${scoreCard}
    ${findingCards ? `<div class="rep-section-title">发现的问题</div><div class="rep-items">${findingCards}</div>` : ""}
    <div class="rep-section-title">全部检查项</div>
    <div class="rep-checks">${checkRows}</div>
    <div class="rep-meta">${escapeHtml(externalNote)} · 公式版本 ${escapeHtml(reputation.formulaVersion || "")}</div>
  `;
}

function renderReputationPlaceholder(text) {
  if (reputationBody) reputationBody.innerHTML = `<div class="rep-empty">${escapeHtml(text)}</div>`;
}

function renderError(error) {
  basicIp.textContent = ipInput.value.trim() || "-";
  basicLocation.textContent = error.message;
  basicAsn.textContent = "-";
  basicIsp.textContent = "-";
  basicIpType.textContent = "-";
  basicCoords.textContent = "-";
  renderDns(null);
  renderIntel(null);
  renderTimezone(null);
  renderConsensus(null);
  mapNote.textContent = error.message;
}

function renderBatchResults(rows) {
  state.renderedBatchRows = rows;
  if (!rows.length) {
    batchResults.innerHTML = "";
    return;
  }
  batchResults.innerHTML = rows.map((row, index) => {
    if (row.loading) {
      return `<div class="batch-row"><strong>${escapeHtml(row.input)}</strong><span>查询中...</span><span>-</span></div>`;
    }
    if (row.error) {
      return `<div class="batch-row error"><strong>${escapeHtml(row.input)}</strong><span>${escapeHtml(row.error)}</span><span>-</span></div>`;
    }
    return `
      <div class="batch-row">
        <strong>${escapeHtml(row.inputLabel || row.input)}</strong>
        <span>${escapeHtml(row.location || "-")}</span>
        <span>${escapeHtml(row.coords || "-")}</span>
        <button type="button" data-row-index="${index}" ${row.position ? "" : "disabled"}>定位</button>
      </div>
    `;
  }).join("");
}

function renderBatchStats(rows, parsed = null) {
  if (!batchStats) return;
  if (!rows.length && !parsed) {
    batchStats.innerHTML = "";
    return;
  }
  const totalInput = parsed?.rawCount ?? rows.length;
  const uniqueCount = parsed?.unique?.length ?? uniqueItems(rows.map((row) => row.input)).length;
  const deduped = Math.max(0, totalInput - uniqueCount);
  const located = rows.filter((row) => row.position).length;
  const failed = rows.filter((row) => row.error).length;
  const topLocations = topValues(rows.map((row) => row.location).filter((value) => value && value !== "-")).slice(0, 4);
  batchStats.innerHTML = `
    <span>输入 ${totalInput}</span>
    <span>去重后 ${uniqueCount}</span>
    <span>已定位 ${located}</span>
    <span>失败 ${failed}</span>
    ${deduped ? `<span>已去重 ${deduped}</span>` : ""}
    ${topLocations.length ? `<strong>位置摘要：${topLocations.map((item) => `${escapeHtml(item.value)} ${item.count}`).join(" / ")}</strong>` : ""}
  `;
}

function renderCurrentBatchView(parsed = null) {
  const rows = currentBatchRows();
  renderBatchStats(rows, parsed);
  renderBatchResults(rows);
  const locatedRows = rows.filter((row) => row.position);
  if (locatedRows.length) {
    updateMapMany(locatedRows);
  } else {
    clearMapLayers();
  }
}

function currentBatchRows() {
  const filter = batchFilter?.value || "all";
  return state.lastBatchRows.filter((row) => {
    if (filter === "located") return Boolean(row.position);
    if (filter === "failed") return Boolean(row.error);
    if (filter === "highRisk") return row.riskLevel ? row.riskLevel === "high" : Number(row.riskScore) >= 45;
    if (filter === "hosting") return /机房|云服务|CDN|边缘/.test(row.ipType || "");
    return true;
  });
}

function updateHeatmapToggle() {
  heatmapToggleButton.classList.toggle("active", state.showHeatmap);
  heatmapToggleButton.textContent = state.showHeatmap ? "隐藏热力图" : "热力图";
  heatmapToggleButton.setAttribute("aria-pressed", String(state.showHeatmap));
}

function parseTargets(text) {
  const raw = text
    .split(/[\s,，;；]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  return { rawCount: raw.length, unique: uniqueItems(raw) };
}

function addTargetsToBatchInput(targets) {
  const rows = uniqueItems([
    ...parseTargets(batchInput.value).unique,
    ...targets
  ]);
  batchInput.value = rows.join("\n");
  renderBatchStats([], { rawCount: rows.length, unique: rows });
  mapNote.textContent = `已加入 ${targets.length} 个目标，点击“批量定位”开始查询。`;
}

function topValues(values) {
  const counts = new Map();
  for (const value of values) counts.set(value, (counts.get(value) || 0) + 1);
  return [...counts.entries()]
    .map(([value, count]) => ({ value, count }))
    .sort((left, right) => right.count - left.count || left.value.localeCompare(right.value));
}

function renderHistory() {
  const rows = readHistory();
  if (!rows.length) {
    historyList.innerHTML = `<div class="history-empty">暂无查询历史</div>`;
    return;
  }
  historyList.innerHTML = rows.map((row) => `
    <div class="history-item${row.favorite ? " favorite" : ""}">
      <button type="button" class="history-main" data-history-action="query" data-history-target="${escapeHtml(row.target || row.ip)}">
        <strong>${escapeHtml(row.label || row.ip)}</strong>
        <span>${escapeHtml(row.location || "-")}</span>
        <span>${escapeHtml(row.coords || "-")}</span>
      </button>
      <div class="history-actions">
        <button type="button" data-history-action="favorite" data-history-target="${escapeHtml(row.target || row.ip)}">${row.favorite ? "已收藏" : "收藏"}</button>
        <button type="button" data-history-action="remove" data-history-target="${escapeHtml(row.target || row.ip)}">删除</button>
      </div>
    </div>
  `).join("");
}

function renderDns(payload) {
  state.lastDns = payload;
  if (!payload) {
    dnsResults.innerHTML = `<div class="dns-empty">输入域名后显示 A / AAAA / CNAME / MX / NS 记录。</div>`;
    return;
  }
  if (payload.error) {
    dnsResults.innerHTML = `<div class="dns-empty">${escapeHtml(payload.error)}</div>`;
    return;
  }

  const types = ["A", "AAAA", "CNAME", "MX", "NS"];
  const rows = types.map((type) => {
    const records = payload.records?.[type] || [];
    const values = records.length
      ? records.map((record) => `<span>${escapeHtml(record.value)}${record.ttl ? ` / TTL ${escapeHtml(record.ttl)}` : ""}</span>`).join("")
      : `<span>暂无记录</span>`;
    return `
      <div class="dns-record">
        <strong>${type}</strong>
        <div class="dns-values">${values}</div>
      </div>
    `;
  }).join("");

  dnsResults.innerHTML = rows;
}

function renderIntel(data) {
  if (!data) {
    state.lastIntelText = "";
    intelResults.innerHTML = `<div class="intel-empty">查询后显示 RDAP、反向 DNS、DNSBL、代理/VPN/机房判断和端口连通性。</div>`;
    return;
  }

  const intel = data.intel || {};
  const rdap = data.rdap || {};
  const probe = data.probe || {};
  const privacy = intel.privacy || {};
  const flags = privacy.flags || {};
  const rdapInfo = rdap.rdap || {};
  const reverseDns = intel.reverseDns || {};
  const dnsbl = intel.dnsbl || {};
  const probeRows = Array.isArray(probe.results) ? probe.results : [];
  const dnsblMatches = Array.isArray(dnsbl.matches) ? dnsbl.matches : [];
  const dnsblRows = Array.isArray(dnsbl.results) ? dnsbl.results : [];
  const rdapEntities = Array.isArray(rdapInfo.entities) ? rdapInfo.entities : [];

  const cards = [
    intelCard("代理/VPN/机房", [
      ["综合判断", privacy.summary || "-"],
      ["风险分", Number.isFinite(privacy.score) ? `${privacy.score}分` : "-"],
      ["标签", (privacy.tags || []).join("、") || "-"],
      ["代理/VPN/Tor", flags.proxy || flags.torExit ? "疑似" : "未命中"],
      ["Tor 出口节点", intel.tor?.checked ? (intel.tor.isTorExit ? "是" : "否") : "未知"],
      ["云服务/机房", flags.hosting ? "疑似" : "未命中"],
      ["CDN", flags.cdn ? "疑似" : "未命中"]
    ]),
    intelCard("反向 DNS", [
      ["主机名", reverseDns.hostname || reverseDns.error || "-"],
      ["别名", (reverseDns.aliases || []).join("、") || "-"]
    ]),
    intelCard("DNSBL 黑名单", [
      ["检测状态", dnsbl.checked ? "已检测" : dnsbl.reason || "未检测"],
      ["命中数量", String(dnsblMatches.filter((item) => item.status !== "reference").length)],
      ["命中来源", dnsblMatches.filter((item) => item.status !== "reference").map((item) => item.zone).join("、") || "-"],
      ...(dnsbl.checked ? [] : [["说明", "IPv6 地址或非公网地址不参与 DNSBL 检测"]])
    ]),
    dnsblRows.length ? `
      <article class="intel-card dnsbl-table-card">
        <strong>黑名单明细</strong>
        <div class="dnsbl-table">
          ${dnsblRows.map((row) => {
            const label = { listed: "已收录", reference: "仅供参考", clean: "干净", blocked: "被拒答", error: "查询失败" }[row.status] || row.status;
            return `
              <div class="dnsbl-row ${escapeHtml(row.status || "")}">
                <div><b>${escapeHtml(row.name || row.zone)}</b><span>${escapeHtml(row.category || "")}</span></div>
                <div><span class="dnsbl-status">${escapeHtml(label)}</span>${row.meaning ? `<small>${escapeHtml(row.meaning)}${row.code ? ` (${escapeHtml(row.code)})` : ""}</small>` : ""}</div>
                ${row.status === "listed" || row.status === "reference" ? (row.removeUrl ? `<a href="${escapeHtml(row.removeUrl)}" target="_blank" rel="noreferrer noopener">申请移除</a>` : "") : ""}
              </div>
            `;
          }).join("")}
        </div>
      </article>
    ` : "",
    intelCard("RDAP / WHOIS", [
      ["机构", rdapInfo.name || rdapInfo.handle || rdap.error || rdap.reason || "-"],
      ["国家", rdapInfo.country || "-"],
      ["地址段", [rdapInfo.startAddress, rdapInfo.endAddress].filter(Boolean).join(" - ") || "-"],
      ["前缀", rdapInfo.prefix || "-"],
      ["滥用联系", rdapInfo.abuseEmail || "-"],
      ["联系人", rdapEntities.map((item) => item.name || item.email).filter(Boolean).join("、") || "-"]
    ]),
    intelCard("连通性检测", probeRows.length
      ? probeRows.map((row) => [`端口 ${row.port}`, row.open ? `开放 / ${row.latencyMs}ms` : `关闭或超时 / ${row.latencyMs}ms`])
      : [["状态", probe.error || "-"]])
  ];

  intelResults.innerHTML = cards.join("");
  state.lastIntelText = formatIntelText(data);
}

function intelCard(title, rows) {
  return `
    <article class="intel-card">
      <strong>${escapeHtml(title)}</strong>
      ${rows.map(([label, value]) => `
        <div>
          <span>${escapeHtml(label)}</span>
          <b>${escapeHtml(value || "-")}</b>
        </div>
      `).join("")}
    </article>
  `;
}

function applyIntelRisk(data) {
  // /intel 的 privacy 与 /lookup 的 risk 出自后端同一个纯函数，
  // 这里只是用"信息更全"的那一份覆盖（多算了 DNSBL 与反向 DNS 文本）。
  const privacy = data.intel?.privacy;
  if (!privacy) return;
  if (Number.isFinite(privacy.score)) data.riskScore = privacy.score;
  if (Array.isArray(privacy.tags) && privacy.tags.length) data.riskTags = privacy.tags;
  if (privacy.level) data.riskLevel = privacy.level;
  if (privacy.summary) data.riskSummary = privacy.summary;
  if (privacy.ipType) data.ipType = privacy.ipType;
  if (Array.isArray(privacy.signals)) data.riskSignals = privacy.signals;
  if (privacy.formulaVersion) data.riskFormulaVersion = privacy.formulaVersion;
  data.proxyLike = Boolean(privacy.proxyLike ?? privacy.flags?.proxy);
  data.isServerLike = Boolean(privacy.serverLike ?? privacy.flags?.hosting ?? privacy.flags?.cdn);
  data.abuseLike = Boolean(privacy.abuseLike ?? privacy.flags?.dnsblListed);
}

function updateMap(lat, lon, popupHtml, label) {
  if (!mapAvailable()) return;
  const position = { lat, lon };
  setMapMarkers([{ position, popup: popupHtml, label: label || "IP 位置" }]);
  fitMapToPositions([position]);
  openMapPopup(new TMap.LatLng(lat, lon), popupHtml);
}

function updateMapMany(rows) {
  if (!mapAvailable() || !rows.length) return;
  const entries = groupRowsByPosition(rows).map((group) => ({
    position: { lat: group.rows[0].position.lat, lon: group.rows[0].position.lon },
    popup: mapGroupPopupHtml(group.rows),
    label: mapGroupMarkerLabel(group.rows)
  }));
  setMapMarkers(entries);
  const routePoints = state.connectBatchPoints
    ? rows.filter((row) => row.position).map((row) => ({ lat: row.position.lat, lon: row.position.lon }))
    : [];
  setRouteLine(routePoints);
  updateHeatLayer(rows);
  fitMapToPositions(entries.map((entry) => entry.position));
}

function groupRowsByPosition(rows) {
  const groups = new Map();
  for (const row of rows) {
    if (!row.position) continue;
    const key = `${row.position.lat.toFixed(5)},${row.position.lon.toFixed(5)}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  return [...groups.values()].map((groupRows) => ({ rows: groupRows }));
}

function latLngOf(position) {
  if (!position) return null;
  const lat = typeof position.getLat === "function" ? position.getLat() : position.lat;
  const lon = typeof position.getLng === "function" ? position.getLng() : position.lng;
  return Number.isFinite(lat) && Number.isFinite(lon) ? { lat, lon } : null;
}

function focusBatchRow(row) {
  if (!mapAvailable() || !row.position) return;
  const target = { lat: row.position.lat, lon: row.position.lon };
  mapView.map.setCenter(new TMap.LatLng(target.lat, target.lon));
  mapView.map.setZoom(MAP_FIT_MAX_ZOOM);
  const geometry = (mapView.markers?.getGeometries() || []).find((item) => {
    const point = latLngOf(item.position);
    return point && Math.abs(point.lat - target.lat) < 1e-6 && Math.abs(point.lon - target.lon) < 1e-6;
  });
  if (geometry) openMapPopup(geometry.position, geometry.properties?.popup || mapPopupHtml(row));
  mapNote.textContent = `${row.inputLabel || row.ip} - 已在地图中定位。`;
}

function scrollMapIntoView() {
  document.querySelector(".map-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
}

function scrollResultIntoView() {
  const panel = document.querySelector("#resultPanel");
  if (!panel) return;
  const top = panel.getBoundingClientRect().top + window.scrollY - 76;
  window.scrollTo({ top: Math.max(0, top), behavior: "auto" });
}

function updateLineToggle() {
  lineToggleButton.classList.toggle("active", state.connectBatchPoints);
  lineToggleButton.textContent = state.connectBatchPoints ? "隐藏连线" : "连线显示";
  lineToggleButton.setAttribute("aria-pressed", String(state.connectBatchPoints));
}

function addTargetToBatchInput(target) {
  if (!target) return;
  addTargetsToBatchInput([target]);
  batchInput.focus();
  mapNote.textContent = `${target} 已加入批量输入框，点击“批量定位”开始查询。`;
}

// 腾讯地图使用 GCJ-02（国测局坐标）。GeoIP2 等数据源给出的是 WGS-84，
// 直接把 WGS-84 叠在 GCJ-02 底图上会有数百米偏移，因此在中国境内做一次转换；
// 境外坐标不受影响（GCJ-02 与 WGS-84 在境外一致）。
const GCJ_SEMI_MAJOR_AXIS = 6378245.0;
const GCJ_ECCENTRICITY_SQ = 0.00669342162296594323;

function outsideChina(lat, lon) {
  return lon < 72.004 || lon > 137.8347 || lat < 0.8293 || lat > 55.8271;
}

function transformLat(x, y) {
  let value = -100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * Math.sqrt(Math.abs(x));
  value += (20.0 * Math.sin(6.0 * x * Math.PI) + 20.0 * Math.sin(2.0 * x * Math.PI)) * 2.0 / 3.0;
  value += (20.0 * Math.sin(y * Math.PI) + 40.0 * Math.sin(y / 3.0 * Math.PI)) * 2.0 / 3.0;
  value += (160.0 * Math.sin(y / 12.0 * Math.PI) + 320.0 * Math.sin(y * Math.PI / 30.0)) * 2.0 / 3.0;
  return value;
}

function transformLon(x, y) {
  let value = 300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * Math.sqrt(Math.abs(x));
  value += (20.0 * Math.sin(6.0 * x * Math.PI) + 20.0 * Math.sin(2.0 * x * Math.PI)) * 2.0 / 3.0;
  value += (20.0 * Math.sin(x * Math.PI) + 40.0 * Math.sin(x / 3.0 * Math.PI)) * 2.0 / 3.0;
  value += (150.0 * Math.sin(x / 12.0 * Math.PI) + 300.0 * Math.sin(x / 30.0 * Math.PI)) * 2.0 / 3.0;
  return value;
}

function wgs84ToGcj02(lat, lon) {
  if (outsideChina(lat, lon)) return { lat, lon };
  const deltaLat = transformLat(lon - 105.0, lat - 35.0);
  const deltaLon = transformLon(lon - 105.0, lat - 35.0);
  const radLat = lat / 180.0 * Math.PI;
  let magic = Math.sin(radLat);
  magic = 1 - GCJ_ECCENTRICITY_SQ * magic * magic;
  const sqrtMagic = Math.sqrt(magic);
  const offsetLat = (deltaLat * 180.0) / ((GCJ_SEMI_MAJOR_AXIS * (1 - GCJ_ECCENTRICITY_SQ)) / (magic * sqrtMagic) * Math.PI);
  const offsetLon = (deltaLon * 180.0) / (GCJ_SEMI_MAJOR_AXIS / sqrtMagic * Math.cos(radLat) * Math.PI);
  return { lat: lat + offsetLat, lon: lon + offsetLon };
}

function normalize(payload) {
  const locationResult = findResult(payload, "ip2region");
  const tableResult = findResult(payload, "ip-location-db");
  const precisionResult = findResult(payload, "geoip2");
  const region = locationResult?.data?.region || "";
  const parts = region.split("|");
  const country = clean(parts[0]);
  const province = clean(parts[1]);
  const city = clean(parts[2]);
  const isp = clean(parts[3]);
  const codeFromRegion = clean(parts[4]).toUpperCase();
  const network = findNetwork(tableResult?.data);
  const countryCode = network.countryCode || (/^[A-Z]{2}$/.test(codeFromRegion) ? codeFromRegion : "");
  const coordinates = findCoordinates(precisionResult?.data?.record);
  const chinaCoordinate = countryCode === "CN" ? findChinaCoordinate(city, province) : null;
  const centroid = countryCode ? COUNTRY_CENTROIDS[countryCode] : null;
  const consensus = payload.consensus || null;
  const consensusCity = consensus?.city || "";
  const resolvedCountryCode = consensus?.country || countryCode;
  // china-coordinates.json 本身就是 GCJ-02，GeoIP2 的经纬度需要先转换。
  const position = coordinates
    ? wgs84ToGcj02(coordinates.lat, coordinates.lon)
    : chinaCoordinate || centroid || null;
  const location = [country, province, city].filter(Boolean).join("/");
  const displayLocation = consensusCity
    ? [country, province, consensusCity].filter(Boolean).join("/")
    : location;
  const carrier = isp || network.name;
  const locationDetail = [displayLocation, carrier].filter(Boolean).join("/");
  // 类型与风险评分由后端统一给出（见 scoring.py），前端不再自行判断。
  const risk = payload.risk || {};
  const timezone = payload.timezone || null;

  return {
    ip: payload.ip,
    location: displayLocation,
    locationDetail,
    isp,
    asn: network.asn,
    networkName: network.name,
    countryCode: resolvedCountryCode,
    countryName: centroid?.label || country,
    ipType: risk.ipType || (network.asn ? "商业 IP" : "未知"),
    riskScore: Number.isFinite(risk.score) ? risk.score : 0,
    riskLevel: risk.level || "",
    riskSummary: risk.summary || "",
    riskTags: Array.isArray(risk.tags) ? risk.tags : [],
    riskSignals: Array.isArray(risk.signals) ? risk.signals : [],
    riskFormulaVersion: risk.formulaVersion || "",
    isServerLike: Boolean(risk.serverLike),
    isProxyLike: Boolean(risk.proxyLike),
    isAbuseLike: Boolean(risk.abuseLike),
    timezone,
    consensus,
    position,
    coords: position ? `${position.lon.toFixed(6)}, ${position.lat.toFixed(6)}` : "",
    mapLabel: position
      ? `${locationDetail || countryCode || "IP"} - ${coordinates ? "精确坐标" : chinaCoordinate ? "城市级坐标" : "国家级坐标"}${consensus?.coordinateSpreadKm ? ` · 多源相差约 ${Math.round(consensus.coordinateSpreadKm)} km` : ""}`
      : "无坐标"
  };
}

function toBatchRow(input, data) {
  const inputLabel = data.resolvedFromDomain ? `${input} -> ${data.resolvedIp}` : input;
  return {
    input,
    inputLabel,
    ip: data.resolvedIp || data.ip,
    location: data.locationDetail || data.location || data.countryName || "-",
    coords: data.coords || "",
    ipType: data.ipType || "",
    riskScore: data.riskScore,
    riskLevel: data.riskLevel || "",
    riskSummary: data.riskSummary || "",
    asn: data.asn || "",
    isp: data.isp || data.networkName || "",
    position: data.position || null,
    addresses: data.resolvedAddresses || []
  };
}

function mapPopupHtml(row) {
  const title = row.inputLabel || (row.resolvedFromDomain ? `${row.input} -> ${row.resolvedIp}` : row.ip) || "IP 位置";
  const ip = row.ip || row.resolvedIp || "";
  const location = row.locationDetail || row.location || row.countryName || "-";
  const type = row.ipType || "-";
  const risk = Number.isFinite(row.riskScore) ? `${row.riskScore}分` : "-";
  const coords = row.coords || (row.position ? `${row.position.lon.toFixed(6)}, ${row.position.lat.toFixed(6)}` : "-");
  return `
    <div class="map-popup">
      <strong>${escapeHtml(title)}</strong>
      <span>IP：${escapeHtml(ip || "-")}</span>
      <span>位置：${escapeHtml(location)}</span>
      <span>类型：${escapeHtml(type)}</span>
      <span>风险：${escapeHtml(risk)}</span>
      <span>坐标：${escapeHtml(coords)}</span>
    </div>
  `;
}

function mapGroupPopupHtml(rows) {
  if (rows.length === 1) return mapPopupHtml(rows[0]);
  const first = rows[0];
  const location = first.locationDetail || first.location || first.countryName || "-";
  const coords = first.coords || (first.position ? `${first.position.lon.toFixed(6)}, ${first.position.lat.toFixed(6)}` : "-");
  const items = rows.slice(0, 12).map((row) => `<li>${escapeHtml(row.inputLabel || row.ip || row.input || "-")}</li>`).join("");
  const more = rows.length > 12 ? `<li>还有 ${rows.length - 12} 个结果...</li>` : "";
  return `
    <div class="map-popup map-popup-group">
      <strong>${rows.length} 个结果位于此处</strong>
      <span>位置：${escapeHtml(location)}</span>
      <span>坐标：${escapeHtml(coords)}</span>
      <ul>${items}${more}</ul>
    </div>
  `;
}

function mapMarkerLabel(row) {
  return row.inputLabel || (row.resolvedFromDomain ? `${row.input} -> ${row.resolvedIp}` : row.ip) || "IP 位置";
}

function mapGroupMarkerLabel(rows) {
  if (rows.length === 1) return mapMarkerLabel(rows[0]);
  const first = rows[0];
  return `${rows.length} 个结果：${first.location || first.inputLabel || first.ip}`;
}

function renderRisk(data = {}) {
  const score = Number.isFinite(data.riskScore) ? data.riskScore : 0;
  riskScore.textContent = `${score}分`;
  riskNeedle.style.left = `${Math.min(98, score)}%`;
  riskSummary.textContent = data.riskSummary || "暂无评估";
  const tags = data.riskTags?.length ? data.riskTags : ["常规网络"];
  riskTags.innerHTML = tags.map((tag) => `<span>${escapeHtml(tag)}</span>`).join("");
  const signals = Array.isArray(data.riskSignals) ? data.riskSignals : [];
  let list = riskTags.parentElement.querySelector(".risk-signals");
  if (!list) {
    list = document.createElement("ul");
    list.className = "risk-signals";
    riskTags.parentElement.appendChild(list);
  }
  if (!signals.length) {
    list.innerHTML = `<li class="muted">暂无加分信号</li>`;
  } else {
    list.innerHTML = signals
      .map((signal) => `<li><span>${escapeHtml(signal.label || signal.code)}</span><b>+${escapeHtml(signal.delta)}</b></li>`)
      .join("");
  }
  const version = data.riskFormulaVersion ? `<p class="risk-version">评分公式版本 ${escapeHtml(data.riskFormulaVersion)}</p>` : "";
  const oldVersion = riskTags.parentElement.querySelector(".risk-version");
  if (oldVersion) oldVersion.remove();
  if (version) riskTags.parentElement.insertAdjacentHTML("beforeend", version);
}

function deviceTimezone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  } catch {
    return "";
  }
}

function timezoneOffsetMinutes(timeZone, date = new Date()) {
  try {
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone,
      timeZoneName: "shortOffset",
      hour: "2-digit",
      minute: "2-digit"
    }).formatToParts(date);
    const zoneName = parts.find((part) => part.type === "timeZoneName")?.value || "";
    const match = zoneName.match(/GMT([+-])(\d{1,2})(?::(\d{2}))?/);
    if (match) {
      const sign = match[1] === "-" ? -1 : 1;
      return sign * (Number(match[2]) * 60 + Number(match[3] || 0));
    }
    if (/GMT|UTC/.test(zoneName)) return 0;
  } catch {
    // 浏览器不支持 IANA 时区时走固定偏移兜底
  }
  return null;
}

function formatTimezoneOffset(minutes) {
  if (!Number.isFinite(minutes)) return "未知";
  const sign = minutes < 0 ? "-" : "+";
  const abs = Math.abs(minutes);
  const hours = Math.floor(abs / 60);
  const mins = abs % 60;
  return `UTC${sign}${hours}${mins ? `:${String(mins).padStart(2, "0")}` : ""}`;
}

function formatTimezoneClock(timeZone, minutes) {
  const now = new Date();
  if (timeZone) {
    try {
      return new Intl.DateTimeFormat("zh-CN", {
        timeZone,
        hour: "2-digit",
        minute: "2-digit",
        weekday: "short",
        hour12: false
      }).format(now);
    } catch {
      // fall through
    }
  }
  if (Number.isFinite(minutes) && timeZone === "") {
    const shifted = new Date(now.getTime() + minutes * 60000);
    return `${String(shifted.getUTCHours()).padStart(2, "0")}:${String(shifted.getUTCMinutes()).padStart(2, "0")}`;
  }
  return "--:--";
}

function renderTimezone(data = null) {
  if (!timezoneResults) return;
  if (!data || !data.timezone?.id) {
    timezoneResults.innerHTML = `<div class="tz-empty">${data ? "该 IP 没有可用的时区数据（数据源未提供，或所在国家有多个时区）。" : "查询后对比设备时区与 IP 所在时区。"}</div>`;
    return;
  }
  const ipTz = data.timezone.id;
  const deviceTz = deviceTimezone();
  const deviceOffset = -new Date().getTimezoneOffset();
  const ipOffset = timezoneOffsetMinutes(ipTz);
  const diffHours = ipOffset === null ? null : (deviceOffset - ipOffset) / 60;
  let verdictClass = "ok";
  let verdictText;
  if (!deviceTz) {
    verdictClass = "unknown";
    verdictText = "浏览器未暴露时区，无法对比";
  } else if (deviceTz === ipTz || (diffHours !== null && Math.abs(diffHours) < 0.01)) {
    verdictText = "一致：设备时区与 IP 所在时区相同";
  } else {
    verdictClass = "warn";
    const hours = diffHours === null ? null : Math.abs(diffHours);
    const diffText = hours === null ? "" : `，相差 ${hours % 1 === 0 ? hours : hours.toFixed(1)} 小时`;
    verdictText = `不一致：设备时区与 IP 所在时区不同${diffText}（可能使用了代理/VPN，或设备时区设置异常）`;
  }
  const sourceLabel = { "ip-location-db": "城市级数据集", geoip2: "GeoIP2", "country-map": "国家映射表" }[data.timezone.source] || data.timezone.source;
  const rows = [
    ["设备时区", deviceTz || "未知", formatTimezoneOffset(deviceOffset), formatTimezoneClock(deviceTz, deviceOffset)],
    ["IP 所在时区", ipTz, formatTimezoneOffset(ipOffset), formatTimezoneClock(ipTz, ipOffset)]
  ];
  timezoneResults.innerHTML = `
    <div class="tz-table">
      ${rows.map(([label, tz, offset, clock]) => `
        <div class="tz-row">
          <span>${escapeHtml(label)}</span>
          <strong>${escapeHtml(tz)}</strong>
          <span>${escapeHtml(offset)}</span>
          <span>当地时间 ${escapeHtml(clock)}</span>
        </div>
      `).join("")}
    </div>
    <div class="tz-verdict ${verdictClass}">${escapeHtml(verdictText)}</div>
    <div class="tz-source">时区来源：${escapeHtml(sourceLabel)}</div>
  `;
}

function renderConsensus(data = null) {
  if (!consensusResults) return;
  const consensus = data?.consensus;
  if (!consensus) {
    consensusResults.innerHTML = `<div class="consensus-empty">${data ? "没有可汇总的数据源结果。" : "查询后对比各数据源对国家、城市与坐标的判断。"}</div>`;
    return;
  }
  const sources = Array.isArray(consensus.sources) ? consensus.sources : [];
  const candidates = Array.isArray(consensus.cityCandidates) ? consensus.cityCandidates : [];
  const confidence = Number.isFinite(consensus.confidence) ? Math.round(consensus.confidence * 100) : 0;
  const rows = sources.map((entry) => `
    <tr>
      <td>${escapeHtml(entry.source)}</td>
      <td>${escapeHtml(entry.country || "-")}</td>
      <td>${escapeHtml(entry.city || "-")}</td>
      <td>${entry.lat !== null && entry.lat !== undefined ? `${Number(entry.lat).toFixed(2)}, ${Number(entry.lon).toFixed(2)}` : "-"}</td>
    </tr>
  `).join("");
  consensusResults.innerHTML = `
    <div class="consensus-summary">
      <span class="consensus-badge ${confidence >= 80 ? "ok" : confidence >= 50 ? "warn" : "low"}">置信度 ${confidence}%</span>
      <strong>${escapeHtml(consensus.agreement || "-")}</strong>
    </div>
    ${candidates.length > 1 ? `<div class="consensus-candidates">城市候选：${candidates.map((item) => `${escapeHtml(item.city)}（${escapeHtml(item.source)}）`).join(" / ")}</div>` : ""}
    ${consensus.coordinateSpreadKm ? `<div class="consensus-spread">坐标离散度：约 ${Math.round(consensus.coordinateSpreadKm)} 公里</div>` : ""}
    ${rows ? `
      <table class="consensus-table">
        <thead><tr><th>数据源</th><th>国家</th><th>城市</th><th>坐标</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    ` : ""}
  `;
}

function browserInfo() {
  const nav = navigator;
  const tz = deviceTimezone();
  const offset = -new Date().getTimezoneOffset();
  return {
    "User Agent": nav.userAgent || "-",
    "平台": nav.platform || "-",
    "语言": (nav.languages || [nav.language]).filter(Boolean).join(", ") || "-",
    "时区": `${tz || "未知"}（${formatTimezoneOffset(offset)}）`,
    "屏幕": `${screen.width}×${screen.height} @${window.devicePixelRatio || 1}x`,
    "视口": `${window.innerWidth}×${window.innerHeight}`,
    "CPU 核心": String(nav.hardwareConcurrency || "未知"),
    "设备内存": nav.deviceMemory ? `${nav.deviceMemory} GB` : "未知",
    "触摸支持": "ontouchstart" in window ? "支持" : "不支持",
    "Cookie 可用": nav.cookieEnabled ? "是" : "否",
    "Do Not Track": nav.doNotTrack || "未设置"
  };
}

function renderBrowserInfo() {
  if (!browserResults) return;
  const rows = Object.entries(browserInfo());
  browserResults.innerHTML = rows.map(([label, value]) => `
    <div><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>
  `).join("");
}

function parseIpv4(text) {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const bytes = parts.map((part) => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
  if (bytes.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) return null;
  return bytes;
}

function ipv4ToInt(bytes) {
  return ((bytes[0] << 24) >>> 0) + (bytes[1] << 16) + (bytes[2] << 8) + bytes[3];
}

function intToIpv4(value) {
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join(".");
}

function parseIpv6(text) {
  if (!text.includes(":")) return null;
  let groups = text.toLowerCase().split(":");
  let tail = [];
  if (groups.length && groups[groups.length - 1].includes(".")) {
    const v4 = parseIpv4(groups.pop());
    if (!v4) return null;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
  }
  const empty = groups.indexOf("");
  let head = groups.filter((group) => group !== "");
  let words = [];
  const parseGroups = (items) => items.map((group) => (/^[0-9a-f]{1,4}$/.test(group) ? parseInt(group, 16) : NaN));
  const parsed = parseGroups(head);
  if (parsed.some((word) => Number.isNaN(word))) return null;
  if (empty === -1) {
    words = parsed;
  } else {
    const missing = 8 - parsed.length - tail.length;
    if (missing < 1) return null;
    words = [...parsed, ...new Array(missing).fill(0)];
  }
  words = [...words, ...tail];
  if (words.length !== 8) return null;
  return words;
}

function parseCidr(text, version) {
  const [addr, prefixText] = String(text || "").trim().split("/");
  if (prefixText === undefined || !/^\d+$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  const maxBits = version === 4 ? 32 : 128;
  if (prefix < 0 || prefix > maxBits) return null;
  return { addr: addr.trim(), prefix, maxBits };
}

function expandIpv6(words) {
  return words.map((word) => word.toString(16)).join(":");
}

function compressIpv6(words) {
  let bestStart = -1;
  let bestLen = 0;
  let start = -1;
  for (let index = 0; index <= words.length; index += 1) {
    if (index < words.length && words[index] === 0) {
      if (start === -1) start = index;
    } else if (start !== -1) {
      const len = index - start;
      if (len > bestLen && len > 1) {
        bestStart = start;
        bestLen = len;
      }
      start = -1;
    }
  }
  const hex = words.map((word) => word.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

function calcSubnet() {
  if (!subnetResult) return;
  const raw = subnetInput.value.trim();
  const v4 = parseCidr(raw, 4);
  const v6 = parseCidr(raw, 6);
  const cidr = v4 || v6;
  if (!cidr) {
    subnetResult.textContent = "请输入合法的 CIDR，例如 192.168.1.10/24 或 2001:db8::/48。";
    return;
  }
  if (cidr.maxBits === 32) {
    const bytes = parseIpv4(cidr.addr);
    if (!bytes) {
      subnetResult.textContent = "IPv4 地址格式不正确。";
      return;
    }
    const value = ipv4ToInt(bytes);
    const hostBits = 32 - cidr.prefix;
    const mask = hostBits === 32 ? 0 : (0xffffffff << hostBits) >>> 0;
    const network = (value & mask) >>> 0;
    const broadcast = (network | (~mask >>> 0)) >>> 0;
    const size = hostBits === 32 ? 4294967296 : 2 ** hostBits;
    const usable = cidr.prefix === 32 ? 1 : cidr.prefix === 31 ? 2 : Math.max(0, size - 2);
    subnetResult.innerHTML = `
      <div><span>网络地址</span><b>${intToIpv4(network)}</b></div>
      <div><span>广播地址</span><b>${intToIpv4(broadcast)}</b></div>
      <div><span>子网掩码</span><b>${intToIpv4(mask)}</b></div>
      <div><span>可用主机</span><b>${usable.toLocaleString()} 个</b></div>
      <div><span>CIDR</span><b>${intToIpv4(network)}/${cidr.prefix}</b></div>
    `;
    return;
  }
  const words = parseIpv6(cidr.addr);
  if (!words) {
    subnetResult.textContent = "IPv6 地址格式不正确。";
    return;
  }
  const full = words.reduce((acc, word) => (BigInt(acc) << 16n) + BigInt(word), 0n);
  const hostBits = 128 - cidr.prefix;
  const mask = hostBits === 128 ? 0n : ((1n << 128n) - 1n) ^ ((1n << BigInt(hostBits)) - 1n);
  const network = full & mask;
  const last = network | ((1n << BigInt(hostBits)) - 1n);
  const toWords = (value) => Array.from({ length: 8 }, (_, index) => Number((value >> BigInt(112 - index * 16)) & 0xffffn));
  subnetResult.innerHTML = `
    <div><span>网络地址</span><b>${compressIpv6(toWords(network))}</b></div>
    <div><span>末地址</span><b>${compressIpv6(toWords(last))}</b></div>
    <div><span>地址数量</span><b>${hostBits === 128 ? "2^128" : `2^${hostBits}`} 个</b></div>
    <div><span>展开形式</span><b>${expandIpv6(toWords(network))}</b></div>
  `;
}

function calcRange() {
  if (!rangeResult) return;
  const raw = rangeInput.value.trim();
  const v4 = parseCidr(raw, 4);
  if (v4) {
    const bytes = parseIpv4(v4.addr);
    if (!bytes) {
      rangeResult.textContent = "IPv4 地址格式不正确。";
      return;
    }
    const value = ipv4ToInt(bytes);
    const hostBits = 32 - v4.prefix;
    const mask = hostBits === 32 ? 0 : (0xffffffff << hostBits) >>> 0;
    const start = (value & mask) >>> 0;
    const end = (start | (~mask >>> 0)) >>> 0;
    rangeResult.innerHTML = `
      <div><span>起始 IP</span><b>${intToIpv4(start)}</b></div>
      <div><span>结束 IP</span><b>${intToIpv4(end)}</b></div>
      <div><span>范围</span><b>${intToIpv4(start)} - ${intToIpv4(end)}</b></div>
    `;
    return;
  }
  const v6 = parseCidr(raw, 6);
  if (!v6) {
    rangeResult.textContent = "请输入合法的 CIDR，例如 10.0.0.0/8。";
    return;
  }
  const words = parseIpv6(v6.addr);
  if (!words) {
    rangeResult.textContent = "IPv6 地址格式不正确。";
    return;
  }
  const full = words.reduce((acc, word) => (BigInt(acc) << 16n) + BigInt(word), 0n);
  const hostBits = 128 - v6.prefix;
  const mask = hostBits === 128 ? 0n : ((1n << 128n) - 1n) ^ ((1n << BigInt(hostBits)) - 1n);
  const start = full & mask;
  const end = start | ((1n << BigInt(hostBits)) - 1n);
  const toWords = (value) => Array.from({ length: 8 }, (_, index) => Number((value >> BigInt(112 - index * 16)) & 0xffffn));
  rangeResult.innerHTML = `
    <div><span>起始 IP</span><b>${compressIpv6(toWords(start))}</b></div>
    <div><span>结束 IP</span><b>${compressIpv6(toWords(end))}</b></div>
  `;
}

const OUI_PREFIXES = {
  "00:00:0C": "Cisco Systems",
  "00:1A:2B": "示例厂商（测试用）",
  "00:1B:63": "Apple",
  "00:1C:B3": "Apple",
  "00:50:56": "VMware",
  "00:0C:29": "VMware",
  "00:05:69": "VMware",
  "00:1A:11": "Google",
  "00:25:9C": "Cisco-Linksys",
  "00:16:3E": "Xen 虚拟化",
  "08:00:27": "VirtualBox",
  "52:54:00": "QEMU/KVM",
  "DC:A6:32": "Raspberry Pi",
  "B8:27:EB": "Raspberry Pi",
  "F4:F5:D8": "Google",
  "3C:5A:B4": "Google",
  "00:1D:D8": "Microsoft",
  "00:15:5D": "Microsoft Hyper-V",
  "00:03:FF": "Microsoft Virtual PC",
  "00:1E:C9": "Dell",
  "00:14:22": "Dell",
  "00:18:8B": "Dell",
  "00:24:E8": "Dell",
  "00:1F:29": "HP",
  "00:1F:C6": "ASUSTek",
  "00:26:18": "ASUSTek",
  "04:D4:C4": "ASUSTek",
  "F0:9F:C2": "Ubiquiti",
  "78:8A:20": "Ubiquiti",
  "00:0D:93": "Apple",
  "00:17:F2": "Apple",
  "00:1F:F3": "Apple",
  "AC:DE:48": "Apple",
  "00:1E:65": "Intel",
  "00:21:5C": "Intel",
  "3C:97:0E": "Intel",
  "00:1B:21": "Intel",
  "00:0E:35": "Intel",
  "00:24:D7": "Intel"
};

function lookupMac() {
  if (!macResult) return;
  const normalized = macInput.value.trim().toUpperCase().replace(/[^0-9A-F:]/g, "");
  if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(normalized)) {
    macResult.textContent = "请输入 6 段十六进制 MAC 地址，例如 00:1A:2B:3C:4D:5E。";
    return;
  }
  const firstByte = parseInt(normalized.slice(0, 2), 16);
  const secondBit = Boolean(firstByte & 0x02);
  const firstBit = Boolean(firstByte & 0x01);
  const vendor = OUI_PREFIXES[normalized.slice(0, 8)] || "未收录的 OUI 前缀";
  const scope = secondBit ? "本地管理地址（常见于虚拟网卡/随机 MAC）" : "全球唯一地址（厂商分配）";
  const kind = firstBit ? "组播地址" : "单播地址";
  macResult.innerHTML = `
    <div><span>规范格式</span><b>${normalized}</b></div>
    <div><span>OUI 前缀</span><b>${normalized.slice(0, 8)}</b></div>
    <div><span>厂商</span><b>${escapeHtml(vendor)}</b></div>
    <div><span>地址范围</span><b>${escapeHtml(scope)}</b></div>
    <div><span>类型</span><b>${escapeHtml(kind)}</b></div>
  `;
}

function renderAnalysis(data = {}) {
  const ipType = data.ipType || (data.asn ? "商业 IP" : "未知");
  const proxy = data.proxyLike ? "疑似" : "否";
  const server = data.isServerLike ? "是" : "否";
  const abuse = data.abuseLike ? "疑似" : "否";
  const rows = [
    ["local-ip", proxy, server, ipType, abuse],
    ["region-db", proxy, server, ipType, abuse],
    ["geo-check", proxy, server, ipType, abuse]
  ];
  analysisBody.innerHTML = rows.map((row) => `
    <tr>
      <td>${escapeHtml(row[0])}</td>
      <td>${statusPill(row[1])}</td>
      <td>${statusPill(row[2])}</td>
      <td>${escapeHtml(row[3])}</td>
      <td>${statusPill(row[4])}</td>
    </tr>
  `).join("");
}

function statusPill(value) {
  return `<span class="pill${value === "无" ? " gray" : ""}">${escapeHtml(value)}</span>`;
}

function addHistory(data) {
  const label = data.inputLabel || (data.resolvedFromDomain ? `${data.input} -> ${data.resolvedIp}` : data.ip || data.ipAddress || "");
  const existingRows = readHistory();
  const existing = existingRows.find((item) => (item.target || item.ip) === (data.input || data.ip || data.ipAddress || ""));
  const row = {
    ip: data.resolvedIp || data.ip || data.ipAddress || "",
    target: data.input || data.ip || data.ipAddress || "",
    label,
    location: data.locationDetail || data.location || "-",
    coords: data.coords || "",
    favorite: Boolean(existing?.favorite)
  };
  if (!row.target) return;
  const rows = existingRows.filter((item) => (item.target || item.ip) !== row.target);
  rows.unshift(row);
  writeHistory(rows);
}

function toggleHistoryFavorite(target) {
  const rows = readHistory().map((row) => {
    if ((row.target || row.ip) !== target) return row;
    return { ...row, favorite: !row.favorite };
  });
  writeHistory(rows);
}

function removeHistoryItem(target) {
  writeHistory(readHistory().filter((row) => (row.target || row.ip) !== target));
}

function exportBatch(format) {
  const rows = state.lastBatchRows.filter((row) => !row.loading);
  if (!rows.length) {
    mapNote.textContent = "暂无可导出的批量结果。";
    return;
  }

  const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
  if (format === "json") {
    const payload = rows.map((row) => ({
      input: row.input,
      ip: row.ip,
      location: row.location || "",
      coordinates: row.coords || "",
      ipType: row.ipType || "",
      riskScore: row.riskScore ?? "",
      asn: row.asn || "",
      isp: row.isp || "",
      error: row.error || ""
    }));
    downloadFile(`ipgeosearch-${timestamp}.json`, JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
    return;
  }

  const header = ["input", "ip", "location", "coordinates", "ip_type", "risk_score", "asn", "isp", "error"];
  const body = rows.map((row) => [
    row.input,
    row.ip,
    row.location || "",
    row.coords || "",
    row.ipType || "",
    row.riskScore ?? "",
    row.asn || "",
    row.isp || "",
    row.error || ""
  ]);
  const csv = [header, ...body].map((items) => items.map(csvCell).join(",")).join("\n");
  downloadFile(`ipgeosearch-${timestamp}.csv`, `\uFEFF${csv}`, "text/csv;charset=utf-8");
}

function downloadFile(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function csvCell(value) {
  const text = String(value ?? "");
  return `"${text.replace(/"/g, '""')}"`;
}

function readHistory() {
  try {
    const rows = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(rows) ? sortHistory(rows) : [];
  } catch {
    return [];
  }
}

function writeHistory(rows) {
  localStorage.setItem(HISTORY_KEY, JSON.stringify(sortHistory(rows).slice(0, MAX_HISTORY)));
  renderHistory();
}

function sortHistory(rows) {
  return [...rows].sort((left, right) => Number(Boolean(right.favorite)) - Number(Boolean(left.favorite)));
}

function formatDnsText(payload) {
  if (!payload || payload.error) return "";
  const lines = [`host: ${payload.host}`, `server: ${payload.server || "-"}`];
  for (const type of ["A", "AAAA", "CNAME", "MX", "NS"]) {
    const values = (payload.records?.[type] || []).map((record) => record.value).join(", ") || "-";
    lines.push(`${type}: ${values}`);
  }
  return lines.join("\n");
}

function formatIntelText(data) {
  if (!data) return "";
  const intel = data.intel || {};
  const privacy = intel.privacy || {};
  const rdap = data.rdap?.rdap || {};
  const reverseDns = intel.reverseDns || {};
  const dnsbl = intel.dnsbl || {};
  const probeRows = data.probe?.results || [];
  return [
    `target: ${data.input || data.ip || "-"}`,
    `ip: ${data.resolvedIp || data.ip || "-"}`,
    `risk: ${privacy.summary || "-"} ${Number.isFinite(privacy.score) ? `${privacy.score}分` : ""}`.trim(),
    `tags: ${(privacy.tags || []).join(", ") || "-"}`,
    `reverse_dns: ${reverseDns.hostname || "-"}`,
    `dnsbl: ${(dnsbl.matches || []).map((item) => item.zone).join(", ") || "no match"}`,
    `rdap: ${rdap.name || rdap.handle || "-"}`,
    `rdap_range: ${[rdap.startAddress, rdap.endAddress].filter(Boolean).join(" - ") || "-"}`,
    `probe: ${probeRows.map((row) => `${row.port}:${row.open ? "open" : "closed"}:${row.latencyMs}ms`).join(", ") || "-"}`
  ].join("\n");
}

async function copyText(text, button) {
  if (!text || text === "-") return;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    document.execCommand("copy");
    textarea.remove();
  }
  const oldText = button.textContent;
  button.textContent = "已复制";
  button.classList.add("copied");
  window.setTimeout(() => {
    button.textContent = oldText;
    button.classList.remove("copied");
  }, 1200);
}

function createLimiter(limit) {
  let active = 0;
  const waiting = [];
  function acquire() {
    if (active < limit) {
      active += 1;
      return Promise.resolve();
    }
    return new Promise((resolve) => waiting.push(resolve));
  }
  function release() {
    active -= 1;
    const resume = waiting.shift();
    if (resume) {
      active += 1;
      resume();
    }
  }
  return async function run(task) {
    await acquire();
    try {
      return await task();
    } finally {
      release();
    }
  };
}

function uniqueItems(items) {
  return [...new Set(items)];
}

function isIpAddress(value) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(value) || /^[0-9a-fA-F:]+$/.test(value) && value.includes(":");
}

function chooseAddress(addresses) {
  return addresses.find((address) => /^(\d{1,3}\.){3}\d{1,3}$/.test(address)) || addresses[0] || "";
}

function clean(value) {
  if (!value || value === "0") return "";
  return String(value).trim();
}

function findResult(payload, source) {
  return (payload.results || []).find((result) => result.source === source && result.ok);
}

function findNetwork(data) {
  const result = { countryCode: "", asn: "", name: "" };
  if (!data) return result;

  for (const row of Object.values(data)) {
    if (!row) continue;
    if (!result.countryCode && row.country_code) result.countryCode = String(row.country_code).toUpperCase();
    if (!result.asn && row.autonomous_system_number) result.asn = String(row.autonomous_system_number);
    if (!result.name && row.autonomous_system_organization) result.name = String(row.autonomous_system_organization);
  }
  return result;
}

function findCoordinates(value) {
  if (!value || typeof value !== "object") return null;
  if (Number.isFinite(value.latitude) && Number.isFinite(value.longitude)) {
    return { lat: value.latitude, lon: value.longitude };
  }
  for (const item of Object.values(value)) {
    const result = findCoordinates(item);
    if (result) return result;
  }
  return null;
}

async function loadChinaCoordinates() {
  try {
    const response = await fetch("/static/assets/china-coordinates.json");
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const rows = await response.json();
    for (const row of rows) {
      const point = { lat: Number(row.lat), lon: Number(row.lon), level: row.level || "" };
      for (const key of chinaNameKeys(row.name)) state.chinaCoordinates.set(key, point);
    }
  } catch (error) {
    console.warn("China coordinates failed to load", error);
  }
}

function findChinaCoordinate(city, province) {
  for (const name of [city, province]) {
    for (const key of chinaNameKeys(name)) {
      const point = state.chinaCoordinates.get(key);
      if (point) return point;
    }
  }
  return null;
}

function chinaNameKeys(value) {
  const name = clean(value);
  if (!name) return [];
  const keys = new Set([name]);
  for (const item of ["北京", "天津", "上海", "重庆"]) {
    if (name === item || name === `${item}市`) {
      keys.add(item);
      keys.add(`${item}市`);
    }
  }
  for (const suffix of ["省", "市", "自治区", "特别行政区", "地区", "盟"]) {
    if (name.endsWith(suffix)) keys.add(name.slice(0, -suffix.length));
  }
  if (!/[省市区盟]$/.test(name)) {
    keys.add(`${name}市`);
    keys.add(`${name}省`);
  }
  return [...keys].filter(Boolean);
}

function loadScript(src) {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[src="${src}"]`);
    if (existing) {
      resolve();
      return;
    }
    const script = document.createElement("script");
    script.src = src;
    script.async = true;
    script.onload = resolve;
    script.onerror = () => reject(new Error(`Cannot load ${src}`));
    document.head.appendChild(script);
  });
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}
