/* Networkchart - dashboard SPA */
(function () {
  "use strict";

  const SERIES_COLORS = [
    "#4dd0e1", "#b39ddb", "#ffb74d", "#81c784",
    "#f06292", "#64b5f6", "#ffd54f", "#ba68c8",
    "#4db6ac", "#ff8a65",
  ];
  const GRID = "#1f2533";
  const TEXT_DIM = "#8a93a6";
  const TEXT_FAINT = "#5b657c";

  Chart.defaults.font.family = "ui-monospace, 'JetBrains Mono', 'SF Mono', Menlo, Consolas, monospace";
  Chart.defaults.font.size = 11;
  Chart.defaults.color = TEXT_DIM;
  Chart.defaults.borderColor = GRID;

  const els = {
    statusDot: document.getElementById("status-dot"),
    statusText: document.getElementById("status-text"),
    statusBox: document.getElementById("status"),
    interfaceSelect: document.getElementById("interface-select"),
    filterInput: document.getElementById("filter-input"),
    monitorToggle: document.getElementById("monitor-toggle"),
    monitorBanner: document.getElementById("monitor-banner"),
    applyBtn: document.getElementById("apply-btn"),
    pauseBtn: document.getElementById("pause-btn"),
    statBytes: document.getElementById("stat-bytes"),
    statBytesSub: document.getElementById("stat-bytes-sub"),
    statPackets: document.getElementById("stat-packets"),
    statPacketsSub: document.getElementById("stat-packets-sub"),
    statRate: document.getElementById("stat-rate"),
    statRateSub: document.getElementById("stat-rate-sub"),
    statHosts: document.getElementById("stat-hosts"),
    statIface: document.getElementById("stat-iface"),
    footer: document.getElementById("footer-text"),
    hostsCount: document.getElementById("hosts-count"),
    hostsTbody: document.getElementById("hosts-tbody"),
    sweepBtn: document.getElementById("sweep-btn"),
    hdTitle: document.getElementById("hd-title"),
    hdMeta: document.getElementById("hd-meta"),
    hdBack: document.getElementById("hd-back"),
    hdAlertBadge: document.getElementById("hd-alert-badge"),
    hdAlertsCard: document.getElementById("hd-alerts-card"),
    hdAlertsLog: document.getElementById("hd-alerts-log"),
    hdDnsLog: document.getElementById("hd-dns-log"),
    hdSniLog: document.getElementById("hd-sni-log"),
    hdHttpLog: document.getElementById("hd-http-log"),
    activityHost: document.getElementById("activity-host"),
    activityNoise: document.getElementById("activity-noise"),
    activityAlertBadge: document.getElementById("activity-alert-badge"),
    activityAlertsCard: document.getElementById("activity-alerts-card"),
    activityAlertsLog: document.getElementById("activity-alerts-log"),
    dnsLog: document.getElementById("dns-log"),
    sniLog: document.getElementById("sni-log"),
    httpLog: document.getElementById("http-log"),
  };

  const state = {
    metric: "bytes",
    interfaces: [],
    currentInterface: null,
    paused: false,
    activeTab: "dashboard",
    selectedHost: null,
    hostsCache: [],
  };

  const charts = {};

  // ============== formatting ==============
  function fmtBytes(n) {
    if (!n) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return n.toFixed(n >= 100 || i === 0 ? 0 : n >= 10 ? 1 : 2) + " " + units[i];
  }
  function fmtBits(bytes) {
    const bits = bytes * 8;
    if (bits < 1000) return bits.toFixed(0) + " bps";
    if (bits < 1e6)  return (bits / 1e3).toFixed(1) + " kbps";
    if (bits < 1e9)  return (bits / 1e6).toFixed(1) + " Mbps";
    return (bits / 1e9).toFixed(2) + " Gbps";
  }
  function fmtNum(n) {
    if (n < 1000) return String(n);
    if (n < 1e6) return (n / 1e3).toFixed(1) + "K";
    if (n < 1e9) return (n / 1e6).toFixed(1) + "M";
    return (n / 1e9).toFixed(1) + "B";
  }
  function fmtAge(epochSec) {
    if (!epochSec) return "—";
    const diff = Date.now() / 1000 - epochSec;
    if (diff < 60) return Math.round(diff) + "s ago";
    if (diff < 3600) return Math.round(diff / 60) + "m ago";
    if (diff < 86400) return Math.round(diff / 3600) + "h ago";
    return Math.round(diff / 86400) + "d ago";
  }
  function shortenIp(ip, host) {
    if (host) return host.length > 28 ? host.slice(0, 27) + "…" : host;
    return ip;
  }
  function timeOnly(epoch) {
    return new Date(epoch * 1000).toLocaleTimeString([], { hour12: false });
  }

  // ============== charts ==============
  function makeLineChart(canvas) {
    return new Chart(canvas, {
      type: "line",
      data: { labels: [], datasets: [{
        label: "bytes/sec", data: [],
        borderColor: SERIES_COLORS[0],
        backgroundColor: "rgba(77, 208, 225, 0.12)",
        borderWidth: 1.5, fill: true, tension: 0.25,
        pointRadius: 0, pointHoverRadius: 3,
      }]},
      options: {
        responsive: true, maintainAspectRatio: false, animation: false,
        plugins: { legend: { display: false }, tooltip: { intersect: false, mode: "index" } },
        scales: {
          x: { grid: { color: GRID, drawTicks: false }, ticks: { color: TEXT_FAINT, maxRotation: 0, autoSkipPadding: 24 }, border: { display: false } },
          y: {
            beginAtZero: true, grid: { color: GRID }, border: { display: false },
            ticks: { color: TEXT_FAINT, callback: (v) => state.metric === "bytes" ? fmtBytes(v) + "/s" : fmtNum(v) + "/s" },
          },
        },
      },
    });
  }
  function makeHBarChart(canvas) {
    return new Chart(canvas, {
      type: "bar",
      data: { labels: [], datasets: [{ data: [], backgroundColor: SERIES_COLORS, borderRadius: 4, borderSkipped: false }] },
      options: {
        indexAxis: "y", responsive: true, maintainAspectRatio: false, animation: false,
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (ctx) => fmtBytes(ctx.parsed.x) } } },
        scales: {
          x: { beginAtZero: true, grid: { color: GRID, drawTicks: false }, ticks: { color: TEXT_FAINT, callback: fmtBytes }, border: { display: false } },
          y: { grid: { display: false }, ticks: { color: TEXT_DIM }, border: { display: false } },
        },
      },
    });
  }
  function makeDonutChart(canvas) {
    return new Chart(canvas, {
      type: "doughnut",
      data: { labels: [], datasets: [{ data: [], backgroundColor: SERIES_COLORS, borderColor: "#131722", borderWidth: 2 }] },
      options: {
        responsive: true, maintainAspectRatio: false, animation: false, cutout: "62%",
        plugins: {
          legend: { position: "right", labels: { boxWidth: 10, boxHeight: 10, color: TEXT_DIM } },
          tooltip: { callbacks: { label: (ctx) => `${ctx.label}: ${fmtBytes(ctx.parsed)}` } },
        },
      },
    });
  }

  function setupCharts() {
    charts.throughput = makeLineChart(document.getElementById("throughput-chart"));
    charts.talkers = makeHBarChart(document.getElementById("talkers-chart"));
    charts.destinations = makeHBarChart(document.getElementById("destinations-chart"));
    charts.protocols = makeDonutChart(document.getElementById("protocols-chart"));
    charts.services = makeHBarChart(document.getElementById("services-chart"));
    // host detail charts
    charts.hdThroughput = makeLineChart(document.getElementById("hd-throughput-chart"));
    charts.hdPeers = makeHBarChart(document.getElementById("hd-peers-chart"));
    charts.hdServices = makeHBarChart(document.getElementById("hd-services-chart"));
    // activity
    charts.domains = makeHBarChart(document.getElementById("domains-chart"));
  }

  function updateHBar(chart, rows, labelFn, valueFn) {
    rows = rows || [];
    chart.data.labels = rows.map(labelFn);
    chart.data.datasets[0].data = rows.map(valueFn);
    chart.update("none");
  }

  // ============== dashboard render ==============
  function render(snapshot) {
    const totals = snapshot.totals || { bytes: 0, packets: 0 };
    const window = snapshot.window_seconds || 1;
    els.statBytes.textContent = fmtBytes(totals.bytes);
    els.statBytesSub.textContent = totals.bytes.toLocaleString() + " B";
    els.statPackets.textContent = fmtNum(totals.packets);
    els.statPacketsSub.textContent = "over " + window + " s";

    const points = (snapshot.throughput && snapshot.throughput.points) || [];
    const tail = points.slice(-3);
    const tailBytes = tail.reduce((a, b) => a + b.bytes, 0);
    const ratePerSec = tail.length ? tailBytes / tail.length : 0;
    els.statRate.textContent = fmtBits(ratePerSec);
    els.statRateSub.textContent = fmtBytes(ratePerSec) + "/s";

    if (snapshot.host_count != null) {
      els.statHosts.textContent = String(snapshot.host_count);
    }

    const status = snapshot.status || {};
    if (status.error) {
      els.statusBox.dataset.state = "error";
      els.statusText.textContent = "error: " + status.error;
    } else if (status.running) {
      els.statusBox.dataset.state = "running";
      const tag = status.monitor ? "monitor" : (status.promisc ? "promisc" : "live");
      els.statusText.textContent = `${tag} · ${status.interface || "—"}`;
    } else {
      els.statusBox.dataset.state = "paused";
      els.statusText.textContent = "paused";
    }
    els.pauseBtn.textContent = status.running ? "pause" : "resume";
    if (status.interface) {
      const iface = state.interfaces.find((i) => i.name === status.interface);
      els.statIface.textContent = (iface && iface.description) || status.interface;
    }
    els.monitorBanner.classList.toggle("hidden", !status.monitor);

    const labels = points.map((p) => formatTime(p.t));
    const data = points.map((p) => state.metric === "bytes" ? p.bytes : p.packets);
    charts.throughput.data.labels = labels;
    charts.throughput.data.datasets[0].data = data;
    charts.throughput.data.datasets[0].label = state.metric === "bytes" ? "bytes/sec" : "packets/sec";
    charts.throughput.update("none");

    updateHBar(charts.talkers, snapshot.talkers, (r) => shortenIp(r.ip, r.host), (r) => r.bytes);
    updateHBar(charts.destinations, snapshot.destinations, (r) => shortenIp(r.ip, r.host), (r) => r.bytes);
    updateHBar(charts.services, snapshot.services, (r) => r.name, (r) => r.bytes);

    const protos = snapshot.protocols || [];
    charts.protocols.data.labels = protos.map((p) => p.name);
    charts.protocols.data.datasets[0].data = protos.map((p) => p.bytes);
    charts.protocols.update("none");

    const ts = new Date((snapshot.server_time || Date.now() / 1000) * 1000);
    els.footer.textContent = `last update ${ts.toLocaleTimeString()} · window ${window}s · ${totals.packets.toLocaleString()} pkts · ${fmtBytes(totals.bytes)} · ${snapshot.host_count || 0} hosts`;
  }

  function formatTime(epochSec) {
    const d = new Date(epochSec * 1000);
    return d.toLocaleTimeString([], { hour12: false }).slice(3); // mm:ss
  }

  // ============== hosts view ==============
  async function loadHosts() {
    const r = await fetch("/api/hosts");
    if (!r.ok) return;
    const body = await r.json();
    state.hostsCache = body.hosts || [];
    els.hostsCount.textContent = `${body.count || 0} hosts`;
    renderHostsTable(state.hostsCache);
  }

  function renderHostsTable(rows) {
    els.hostsTbody.innerHTML = "";
    for (const h of rows) {
      const tr = document.createElement("tr");
      tr.dataset.ip = h.ip;
      const name = h.mdns_name || h.hostname || "";
      tr.innerHTML = `
        <td class="mono">${esc(h.ip)}</td>
        <td class="mono">${esc(h.mac || "—")}</td>
        <td>${esc(h.vendor || "—")}</td>
        <td>${esc(name || "—")}</td>
        <td class="num">${fmtBytes(h.bytes_sent)}</td>
        <td class="num">${fmtBytes(h.bytes_received)}</td>
        <td class="num">${fmtAge(h.first_seen)}</td>
        <td class="num">${fmtAge(h.last_seen)}</td>
      `;
      tr.addEventListener("click", () => showHostDetail(h.ip));
      els.hostsTbody.appendChild(tr);
    }
  }

  function esc(s) {
    if (s == null) return "";
    return String(s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
  }

  async function showHostDetail(ip) {
    state.selectedHost = ip;
    setActiveTab("host-detail");
    const r = await fetch(`/api/host/${encodeURIComponent(ip)}`);
    if (!r.ok) return;
    const body = await r.json();
    renderHostDetail(body);
  }

  function renderHostDetail(body) {
    const h = body.host;
    els.hdTitle.textContent = `host · ${h.ip}`;
    const fields = [
      ["ip", h.ip],
      ["mac", h.mac || "—"],
      ["vendor", h.vendor || "—"],
      ["hostname", h.hostname || "—"],
      ["mdns name", h.mdns_name || "—"],
      ["first seen", h.first_seen ? new Date(h.first_seen * 1000).toLocaleString() : "—"],
      ["last seen", h.last_seen ? new Date(h.last_seen * 1000).toLocaleString() : "—"],
      ["sent", fmtBytes(h.bytes_sent) + " · " + h.packets_sent.toLocaleString() + " pkt"],
      ["received", fmtBytes(h.bytes_received) + " · " + h.packets_received.toLocaleString() + " pkt"],
      ["window bytes", fmtBytes(body.totals_window.bytes)],
    ];
    els.hdMeta.innerHTML = fields.map(([k, v]) =>
      `<div class="hd-field"><div class="hd-field-label">${esc(k)}</div><div class="hd-field-value">${esc(String(v))}</div></div>`
    ).join("");

    const points = body.throughput.points || [];
    charts.hdThroughput.data.labels = points.map((p) => formatTime(p.t));
    charts.hdThroughput.data.datasets[0].data = points.map((p) => p.bytes);
    charts.hdThroughput.update("none");

    updateHBar(charts.hdPeers, h.top_peers, (r) => r.ip, (r) => r.bytes);
    const merged = [...(h.top_protocols || []).map(p => ({ name: "p:" + p.name, bytes: p.bytes })),
                    ...(h.top_services || []).map(s => ({ name: "s:" + s.name, bytes: s.bytes }))];
    merged.sort((a, b) => b.bytes - a.bytes);
    updateHBar(charts.hdServices, merged.slice(0, 10), (r) => r.name, (r) => r.bytes);

    // === per-host insights ===
    const ins = body.insights || { dns: [], sni: [], http: [], alerts: [] };
    const alerts = ins.alerts || [];
    if (alerts.length > 0) {
      els.hdAlertBadge.textContent = `${alerts.length} alert${alerts.length === 1 ? "" : "s"}`;
      els.hdAlertBadge.classList.remove("hidden");
      els.hdAlertsCard.style.display = "";
      renderLog(els.hdAlertsLog, alerts.slice(0, 30), formatAlertRow, true);
    } else {
      els.hdAlertBadge.classList.add("hidden");
      els.hdAlertsCard.style.display = "none";
      els.hdAlertsLog.innerHTML = "";
    }
    renderLog(els.hdDnsLog, ins.dns,
      (ev) => `<span class="ts">${timeOnly(ev.ts)}</span><span class="tag">${esc(ev.qtype)}</span><span class="what ${ev.category === "adult" ? "alert-text" : ""}">${esc(ev.qname)}</span>${ev.category ? `<span class="cat-tag">${esc(ev.category)}</span>` : ""}`);
    renderLog(els.hdSniLog, ins.sni,
      (ev) => `<span class="ts">${timeOnly(ev.ts)}</span><span class="what">${esc(ev.host)}</span>${ev.category ? `<span class="cat-tag">${esc(ev.category)}</span>` : ""}`);
    renderLog(els.hdHttpLog, ins.http,
      (ev) => `<span class="ts">${timeOnly(ev.ts)}</span><span class="tag">${esc(ev.method)}</span><span class="what">${esc(ev.host || "")}${esc(ev.path)}</span>`);
  }

  function formatAlertRow(ev) {
    const target = ev.qname || ev.host || "?";
    return `<span class="ts">${timeOnly(ev.ts)}</span><span class="who">${esc(ev.client)}</span><span class="what">${esc(target)}</span><span class="cat-tag">${esc(ev.category)}</span>`;
  }

  // ============== activity view ==============
  async function loadActivity() {
    // Make sure the host dropdown has fresh choices even if Hosts tab wasn't visited.
    if (state.hostsCache.length === 0) await loadHosts();
    const params = new URLSearchParams();
    if (els.activityHost.value) params.set("client", els.activityHost.value);
    if (els.activityNoise.checked) params.set("include_noise", "true");
    const r = await fetch("/api/insights" + (params.toString() ? "?" + params : ""));
    if (!r.ok) return;
    const body = await r.json();

    // populate the host filter dropdown from the live hosts list (don't reset selection)
    const cur = els.activityHost.value;
    const seen = new Set([""]);
    Array.from(els.activityHost.options).forEach(o => seen.add(o.value));
    for (const h of state.hostsCache) {
      if (!seen.has(h.ip)) {
        const opt = document.createElement("option");
        opt.value = h.ip;
        opt.textContent = `${h.ip}  ${h.mdns_name || h.hostname || h.vendor || ""}`.trim();
        els.activityHost.appendChild(opt);
        seen.add(h.ip);
      }
    }
    els.activityHost.value = cur;

    updateHBar(charts.domains, (body.top_domains || []).map(d => ({ name: d.name, bytes: d.queries })),
               (r) => r.name, (r) => r.bytes);

    const alerts = body.alerts || [];
    if (alerts.length > 0) {
      els.activityAlertBadge.textContent = `${alerts.length} alert${alerts.length === 1 ? "" : "s"}`;
      els.activityAlertBadge.classList.remove("hidden");
      els.activityAlertsCard.style.display = "";
      renderLog(els.activityAlertsLog, alerts.slice(0, 30), formatAlertRow, true);
    } else {
      els.activityAlertBadge.classList.add("hidden");
      els.activityAlertsCard.style.display = "none";
      els.activityAlertsLog.innerHTML = "";
    }

    renderLog(els.dnsLog, body.dns,
      (ev) => `<span class="ts">${timeOnly(ev.ts)}</span><span class="who">${esc(ev.client)}</span><span class="tag">${esc(ev.qtype)}</span><span class="what">${esc(ev.qname)}</span>${ev.category ? `<span class="cat-tag">${esc(ev.category)}</span>` : ""}`);
    renderLog(els.sniLog, body.sni,
      (ev) => `<span class="ts">${timeOnly(ev.ts)}</span><span class="who">${esc(ev.client)}</span><span class="what">→ ${esc(ev.host)}</span>${ev.category ? `<span class="cat-tag">${esc(ev.category)}</span>` : ""}`);
    renderLog(els.httpLog, body.http,
      (ev) => `<span class="ts">${timeOnly(ev.ts)}</span><span class="who">${esc(ev.client)}</span><span class="tag">${esc(ev.method)}</span><span class="what">${esc(ev.host || "")}${esc(ev.path)}</span>`);
  }

  function renderLog(container, events, fmt, alertClass) {
    container.innerHTML = "";
    for (const ev of (events || []).slice(0, 50)) {
      const row = document.createElement("div");
      row.className = "log-row" + (alertClass || (ev.category && ev.category !== "noise" && ev.category !== "ads_telemetry") ? " alert" : "");
      row.innerHTML = fmt(ev);
      container.appendChild(row);
    }
    if (!events || events.length === 0) {
      const empty = document.createElement("div");
      empty.className = "log-row";
      empty.style.color = "var(--text-faint)";
      empty.textContent = "(no events yet)";
      container.appendChild(empty);
    }
  }

  // ============== websocket ==============
  let ws = null;
  let reconnectDelay = 500;
  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${location.host}/ws/stats`;
    ws = new WebSocket(url);
    ws.onopen = () => {
      reconnectDelay = 500;
      els.statusBox.dataset.state = "running";
      els.statusText.textContent = "connected";
    };
    ws.onmessage = (ev) => {
      try { render(JSON.parse(ev.data)); }
      catch (e) { console.error("bad message", e); }
    };
    ws.onclose = () => {
      els.statusBox.dataset.state = "error";
      els.statusText.textContent = "disconnected · retry...";
      setTimeout(connectWs, reconnectDelay);
      reconnectDelay = Math.min(reconnectDelay * 2, 5000);
    };
    ws.onerror = () => { try { ws.close(); } catch (e) {} };
  }

  // ============== controls ==============
  async function loadInterfaces() {
    const r = await fetch("/api/interfaces");
    const body = await r.json();
    state.interfaces = body.interfaces || [];
    state.currentInterface = body.default;
    els.interfaceSelect.innerHTML = "";
    for (const i of state.interfaces) {
      const opt = document.createElement("option");
      opt.value = i.name;
      opt.textContent = `${i.name}  ${i.description}`;
      if (i.name === body.default) opt.selected = true;
      els.interfaceSelect.appendChild(opt);
    }
  }

  async function postControl(payload) {
    const r = await fetch("/api/control", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!r.ok) {
      const err = await r.json().catch(() => ({}));
      console.error("control failed", err);
      els.statusBox.dataset.state = "error";
      els.statusText.textContent = "error: " + (err.detail || "control failed");
    }
  }

  async function runSweep() {
    els.sweepBtn.disabled = true;
    els.sweepBtn.textContent = "scanning...";
    try {
      const r = await fetch("/api/sweep", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      if (!r.ok) {
        const err = await r.json().catch(() => ({}));
        alert("sweep failed: " + (err.detail || "unknown"));
        return;
      }
      const body = await r.json();
      els.sweepBtn.textContent = `scanned · +${body.arp_replies} arp · +${body.mdns_names} mdns`;
      await loadHosts();
    } finally {
      setTimeout(() => {
        els.sweepBtn.disabled = false;
        els.sweepBtn.textContent = "scan lan";
      }, 2500);
    }
  }

  // ============== tabs ==============
  function setActiveTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".view").forEach((v) => v.classList.add("hidden"));
    if (tab === "host-detail") {
      document.getElementById("view-host-detail").classList.remove("hidden");
    } else {
      document.getElementById("view-" + tab).classList.remove("hidden");
    }
    if (tab === "hosts") loadHosts();
    if (tab === "activity") loadActivity();
  }

  function bind() {
    els.applyBtn.addEventListener("click", () => {
      postControl({
        action: "reconfigure",
        interface: els.interfaceSelect.value,
        filter: els.filterInput.value.trim() || null,
        monitor: els.monitorToggle.checked,
      });
    });
    els.pauseBtn.addEventListener("click", () => {
      if (els.pauseBtn.textContent === "pause") {
        postControl({ action: "pause" });
      } else {
        postControl({
          action: "start",
          interface: els.interfaceSelect.value,
          filter: els.filterInput.value.trim() || null,
          monitor: els.monitorToggle.checked,
        });
      }
    });
    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.metric = btn.dataset.metric;
      });
    });
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
    });
    els.sweepBtn.addEventListener("click", runSweep);
    els.hdBack.addEventListener("click", () => setActiveTab("hosts"));
    els.activityHost.addEventListener("change", loadActivity);
    els.activityNoise.addEventListener("change", loadActivity);

    // refresh active tab content periodically
    setInterval(() => {
      if (state.activeTab === "hosts") loadHosts();
      else if (state.activeTab === "activity") loadActivity();
      else if (state.activeTab === "host-detail" && state.selectedHost) {
        fetch(`/api/host/${encodeURIComponent(state.selectedHost)}`)
          .then((r) => r.ok ? r.json() : null)
          .then((b) => b && renderHostDetail(b))
          .catch(() => {});
      }
    }, 2500);
  }

  async function init() {
    setupCharts();
    bind();
    await loadInterfaces();
    connectWs();
  }

  init();
})();
