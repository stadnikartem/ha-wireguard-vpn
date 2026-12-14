/* WireGuard VPN 1.0 — одностраничная панель (vanilla JS, без сборщика). */
(function () {
  "use strict";
  const { esc, fmtBytes, fmtRate, fmtDuration, fmtAgo, fmtDate, fmtExpires,
    toast, openModal, closeModal, confirmDialog, copyText, downloadBlob, icon, chart, badge } = window.SVUI;
  const I18N = window.SV_I18N;
  const t = (k, v) => I18N.t(k, v);

  const BASE = (() => {
    const p = location.pathname;
    return p.endsWith("/") ? p : p.replace(/[^/]*$/, "");
  })();

  // SynoToken нужен для локального Home Assistant WebAPI; Home Assistant хранит его в JS, не в cookie.
  const SYN_TOKEN = (() => {
    let token = "";
    try {
      const urlToken = new URLSearchParams(location.search).get("SynoToken");
      if (urlToken) { token = urlToken; sessionStorage.setItem("sv.synotoken", token); }
    } catch (e) { /* noop */ }
    if (!token) {
      try { token = sessionStorage.getItem("sv.synotoken") || ""; } catch (e) { /* noop */ }
    }
    if (!token) {
      try { token = sessionStorage.getItem("SynoToken") || localStorage.getItem("SynoToken") || ""; } catch (e) { /* noop */ }
    }
    if (!token) {
      try {
        const top = window.top;
        if (top && top.WGVPN_TOKEN) token = top.WGVPN_TOKEN;
        else if (top && top.SYNO && top.SYNO.SDS && top.SYNO.SDS.Session
                 && typeof top.SYNO.SDS.Session.getSynoToken === "function") {
          token = top.SYNO.SDS.Session.getSynoToken() || "";
        }
      } catch (e) { /* cross-origin */ }
    }
    if (!token) {
      const m = document.cookie.match(/(?:^|; )SynoToken=([^;]+)/);
      if (m) token = decodeURIComponent(m[1]);
    }
    if (token) {
      try { document.cookie = "SynoToken=" + encodeURIComponent(token) + "; path=/; SameSite=Lax"; } catch (e) { /* noop */ }
    }
    return token;
  })();
  const S = {
    auth: null, status: null, settings: null, network: null,
    route: { name: "overview", param: null },
    search: "", filter: "all", sort: "name", selected: new Set(),
    tab: "config", range: "24h", statsClient: "", stats: null,
    clientStats: {}, clientStatsRange: "24h", revealed: {},
    checks: null, logs: { source: "server", lines: [] }, audit: [], draft: null,
    es: null, connected: false, pollTimer: null, renderTimer: null,
    wizard: null, diagScope: "server",
    subs: null, subsNodes: "alive", subsLoading: false, subsTimer: null, subsError: "",
  };

  // ── API ─────────────────────────────────────────────────────────────
  class ApiError extends Error {
    constructor(status, code, message, details) {
      super(message || code || "error");
      this.status = status; this.code = code; this.details = details || {};
    }
  }

  function eUrl(path) { return BASE + path; }

  async function request(path, opts) {
    try {
      return await requestOnce(path, opts);
    } catch (e) {
      // CSRF-токен живёт 2 часа; если вкладка открыта дольше — обновляем
      // токен через /api/auth и повторяем мутацию один раз.
      if (e && e.status === 403 && e.code === "csrf" && !(opts && opts._csrfRetried)) {
        let ok = false;
        try { ok = await loadAuth(); } catch (err) { ok = false; }
        if (!ok) { renderAuth(); throw e; }
        return request(path, Object.assign({}, opts, { _csrfRetried: true }));
      }
      throw e;
    }
  }

  async function requestOnce(path, opts) {
    opts = opts || {};
    const headers = { "Accept": "application/json" };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    if (opts.csrf && S.auth && S.auth.csrf) headers["X-WireGuard-CSRF"] = S.auth.csrf;
    if (SYN_TOKEN) headers["X-Syno-Token"] = SYN_TOKEN;
    let res;
    try {
      res = await fetch(eUrl(path), {
        method: opts.method || "GET",
        headers,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        cache: "no-store",
      });
    } catch (e) {
      throw new ApiError(0, "network", t("err.helper_unavailable"));
    }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      if (res.status === 401) { renderAuth(); }
      throw new ApiError(res.status, (data && data.code) || "http", (data && data.error) || res.statusText, data && data.details);
    }
    return data;
  }

  function errText(e) {
    if (!e) return t("err.unknown");
    if (e.code) {
      const key = "err." + e.code;
      const translated = I18N.D[I18N.lang][key] || I18N.D.ru[key];
      if (translated) return translated;
    }
    return e.message || t("err.unknown");
  }

  function fail(e) {
    console.error(e);
    if (e && e.status === 401) return;
    toast(errText(e), "error", 6000);
  }

  // ── загрузка ────────────────────────────────────────────────────────
  async function loadAuth() {
    const headers = { "Accept": "application/json" };
    if (SYN_TOKEN) headers["X-Syno-Token"] = SYN_TOKEN;
    const res = await fetch(eUrl("api/auth"), { headers, cache: "no-store" });
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    S.auth = data || { authed: false };
    if (S.auth.csrf) S.auth.authed = true;
    return S.auth.authed;
  }

  async function loadAll() {
    renderLoading();
    try {
      if (!(await loadAuth())) { renderAuth(); return; }
      const [status, settings, subs] = await Promise.all([
        request("api/status"), request("api/settings"),
        request("api/subs").catch(() => null),
      ]);
      S.status = status;
      S.settings = settings;
      S.subs = subs;
      S.network = null;
      S.route = parseHash();
      renderShell();
      render();
      connectSSE();
    } catch (e) {
      fail(e);
      renderAuth();
    }
  }

  // ── роутинг ─────────────────────────────────────────────────────────
  const ROUTES = ["overview", "clients", "subs", "server", "stats", "logs", "settings", "wizard"];
  function parseHash() {
    const raw = (location.hash || "").replace(/^#\/?/, "");
    const [name, param] = raw.split("/");
    return { name: ROUTES.includes(name) ? name : "overview", param: param ? decodeURIComponent(param) : null };
  }
  function go(name, param) {
    const hash = "#/" + name + (param ? "/" + encodeURIComponent(param) : "");
    if (location.hash === hash) { S.route = { name, param }; render(); } else location.hash = hash;
  }
  window.addEventListener("hashchange", () => {
    S.route = parseHash();
    S.selected.clear();
    render();
  });

  // ── оболочка ────────────────────────────────────────────────────────
  function renderLoading() {
    document.getElementById("app").innerHTML =
      `<div class="boot"><div class="spinner"></div><p>${esc(t("loading"))}</p></div>`;
  }

  function renderAuth() {
    document.getElementById("app").innerHTML = `
      <div class="auth-screen">
        <div class="auth-card">
          <div class="auth-logo">${logoBig()}</div>
          <h1>${esc(t("auth.title"))}</h1>
          <p>${esc(t("auth.text"))}</p>
          <div class="row gap" style="justify-content:center;">
            <a class="btn primary" href="/webman/index.cgi" target="_top">${esc(t("auth.open_dsm"))}</a>
            <button class="btn" id="auth-retry">${esc(t("auth.retry"))}</button>
          </div>
        </div>
      </div>`;
    document.getElementById("auth-retry").addEventListener("click", (ev) => {
      const btn = ev.currentTarget; btn.disabled = true;
      loadAll().finally(() => { btn.disabled = false; });
    });
  }

  function logoBig() {
    return `<svg viewBox="0 0 48 48" width="48" height="48" fill="none" aria-hidden="true">
      <path d="M24 3l17 6v13c0 11-7.6 19.5-17 23C14.6 41.5 7 33 7 22V9z" fill="url(#g)" opacity=".18"/>
      <path d="M24 3l17 6v13c0 11-7.6 19.5-17 23C14.6 41.5 7 33 7 22V9z" stroke="currentColor" stroke-width="2"/>
      <path d="M16 24l5 5 11-12" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
      <defs><linearGradient id="g" x1="7" y1="3" x2="41" y2="45"><stop stop-color="#38bdf8"/><stop offset="1" stop-color="#6366f1"/></linearGradient></defs>
    </svg>`;
  }

  function renderShell() {
    const nav = [
      ["overview", "nav.overview", "overview"],
      ["clients", "nav.clients", "clients"],
      ["subs", "nav.subs", "subs"],
      ["server", "nav.server", "server"],
      ["stats", "nav.stats", "stats"],
      ["logs", "nav.logs", "logs"],
      ["settings", "nav.settings", "settings"],
    ];
    document.getElementById("app").innerHTML = `
      <div class="shell" id="shell">
        <aside class="sidebar" id="sidebar">
          <div class="brand">
            <span class="brand-mark">${logoBig()}</span>
            <span class="brand-text"><strong>${esc(t("app"))}</strong><small>WireGuard VPN 1.0</small></span>
          </div>
          <nav class="nav">
            ${nav.map(([id, label, ic]) => `<a class="nav-item" href="#/${id}" data-nav="${id}">${icon(ic)}<span>${esc(t(label))}</span></a>`).join("")}
            <a class="nav-item" href="#/wizard" data-nav="wizard">${icon("wizard")}<span>${esc(t("nav.wizard"))}</span></a>
          </nav><div class="sidebar-actions"><button class="icon-btn" id="lang-btn" type="button" title="RU/EN">${I18N.lang === "ru" ? "EN" : "RU"}</button><button class="icon-btn" id="theme-btn" type="button" title="${esc(t("settings.theme"))}">◐</button></div>
          <div class="sidebar-foot">
            <span class="muted tiny">WireGuard VPN 1.0</span>
            <span class="muted tiny">Home Assistant 7.2+</span>
          </div>
        </aside>
        <div class="content">
          <header class="topbar">
            <button class="icon-btn menu-btn" id="menu-btn" type="button" aria-label="Menu">☰</button>
            <div class="crumb" id="crumb"></div>
            <div class="spacer"></div>
            <span class="conn" id="conn" title="SSE"><span class="conn-dot"></span></span>
            <div class="status-pill" id="status-pill"></div>
            <span class="user" id="user-name">${esc(S.auth ? S.auth.user : "")}</span>
          </header>
          <main class="view" id="view"></main>
        </div>
      </div>`;
    document.getElementById("menu-btn").addEventListener("click", () => {
      document.getElementById("sidebar").classList.toggle("open");
    });
    document.getElementById("lang-btn").addEventListener("click", () => {
      const next = I18N.lang === "ru" ? "en" : "ru";
      I18N.setLang(next);
      localStorage.setItem("sv.lang", next);
      renderShell(); render();
    });
    document.getElementById("theme-btn").addEventListener("click", () => {
      const order = ["auto", "light", "dark"];
      const cur = localStorage.getItem("sv.theme") || "auto";
      const next = order[(order.indexOf(cur) + 1) % order.length];
      localStorage.setItem("sv.theme", next);
      applyTheme(next);
    });
    document.getElementById("view").addEventListener("click", onClick);
    document.getElementById("view").addEventListener("submit", onSubmit);
    document.getElementById("view").addEventListener("input", onInput);
    document.getElementById("view").addEventListener("change", onChange);
    document.getElementById("view").addEventListener("click", onTabClick);
    applyTheme(localStorage.getItem("sv.theme") || "auto");
    updateHeader();
  }

  function applyTheme(mode) {
    const dark = mode === "dark" || (mode === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  }

  function updateHeader() {
    const pill = document.getElementById("status-pill");
    const crumb = document.getElementById("crumb");
    if (!pill) return;
    const srv = S.status ? S.status.server : null;
    if (!srv) { pill.innerHTML = ""; }
    else if (!srv.helper_ok) {
      pill.className = "status-pill err";
      pill.innerHTML = `<span class="dot"></span>${esc(t("dash.status.helper_down"))}`;
    } else if (srv.running) {
      pill.className = "status-pill ok";
      pill.innerHTML = `<span class="dot"></span>${esc(t("dash.status.running"))}`;
    } else {
      pill.className = "status-pill off";
      pill.innerHTML = `<span class="dot"></span>${esc(t("dash.status.stopped"))}`;
    }
    if (crumb) {
      const names = { overview: "nav.overview", clients: "nav.clients", server: "nav.server",
        stats: "nav.stats", logs: "nav.logs", settings: "nav.settings", wizard: "nav.wizard" };
      const cur = S.route.name === "clients" && S.route.param ? S.route.param : t(names[S.route.name] || "nav.overview");
      crumb.textContent = cur;
    }
    document.querySelectorAll("[data-nav]").forEach((a) => {
      a.classList.toggle("active", a.dataset.nav === S.route.name ||
        (S.route.name === "clients" && a.dataset.nav === "clients"));
    });
    const conn = document.getElementById("conn");
    if (conn) conn.className = "conn " + (S.connected ? "on" : "off");
  }

  // ── render ──────────────────────────────────────────────────────────
  function render() {
    if (!S.auth || !S.auth.authed) { renderAuth(); return; }
    if (!S.status) { renderLoading(); return; }
    updateHeader();
    const view = document.getElementById("view");
    if (!view) return;
    let html = "";
    switch (S.route.name) {
      case "clients": html = S.route.param ? viewClient(S.route.param) : viewClients(); break;
      case "subs": html = viewSubs(); break;
      case "server": html = viewServer(); break;
      case "stats": html = viewStats(); break;
      case "logs": html = viewLogs(); break;
      case "settings": html = viewSettings(); break;
      case "wizard": html = viewWizard(); break;
      default: html = viewOverview();
    }
    view.innerHTML = html;
    updateHeader();
    afterRender();
  }

  function helperSetupHtml() {
    const cmd = "sudo systemctl enable wireguard-vpn-helper.service && sudo systemctl restart wireguard-vpn-helper.service";
    return `<div class="banner err helper-setup">
      ${icon("alert")}
      <div class="helper-setup-body">
        <strong>${esc(t("helper.setup_title"))}</strong>
        <p>${esc(t("helper.setup_text"))}</p>
        <pre class="cmd" id="helper-cmd">${esc(cmd)}</pre>
        <p class="muted tiny">${esc(t("helper.setup_security"))}</p>
        <div class="row gap wrap">
          <button class="btn small" data-action="copy" data-copy="${esc(cmd)}">${icon("copy")}<span>${esc(t("helper.copy_cmd"))}</span></button>
          <button class="btn small" data-action="helper-check">${icon("refresh")}<span>${esc(t("helper.check"))}</span></button>
        </div>
      </div>
    </div>`;
  }

  function banner(text, kind, action) {
    return `<div class="banner ${kind || ""}">${icon(kind === "err" ? "alert" : "alert")}<span>${esc(text)}</span>${action || ""}</div>`;
  }

  function actionBtn(action, label, ic, cls, dataset) {
    const attrs = Object.entries(dataset || {}).map(([k, v]) => `data-${k}="${esc(v)}"`).join(" ");
    return `<button type="button" class="btn ${cls || ""}" data-action="${action}" ${attrs}>${ic ? icon(ic) : ""}<span>${esc(label)}</span></button>`;
  }

  function statusBadge(c) {
    if (c.expires_at && c.expires_at * 1000 < Date.now()) return badge(t("clients.expired_badge"), "err");
    if (!c.enabled) return badge(t("clients.disabled_badge"), "muted");
    if (c.live && c.live.online) return badge(t("online"), "ok");
    return badge(t("offline"), "");
  }

  function clientChips(c) {
    let out = "";
    if (!c.has_private) out += badge(t("clients.no_key_badge"), "warn");
    if (c.stale) out += badge(t("clients.stale_badge"), "warn");
    if (c.imported) out += badge(t("clients.imported_badge"), "muted");
    return out;
  }

  // ── Обзор ───────────────────────────────────────────────────────────
  function viewOverview() {
    const st = S.status, srv = st.server, sum = st.summary;
    const notes = [];
    const online = st.clients.filter((c) => c.live.online);
    let html = `<section class="page">
      <div class="hero card">
        <div class="hero-main">
          <div class="hero-status ${srv.running ? "ok" : "off"}">${icon(srv.running ? "check" : "stop")}</div>
          <div>
            <h1>${esc(t("app"))}</h1>
            <p class="muted">${srv.endpoint ? esc(srv.endpoint) + ":" + srv.port : esc(t("err.no_endpoint"))}
              <span class="sep">·</span> ${esc(srv.subnet || "")} <span class="sep">·</span> MTU ${esc(srv.mtu || "")}</p>
            <div class="hero-actions">
              ${srv.running ? actionBtn("stop", t("dash.stop"), "stop", "") : actionBtn("start", t("dash.start"), "play", "primary")}
              ${actionBtn("restart", t("dash.restart"), "restart", "")}
              ${actionBtn("add-client", t("clients.add"), "add", "primary")}
              ${actionBtn("diagnostics", t("dash.diagnostics"), "check", "")}
            </div>
          </div>
        </div>
        <div class="hero-metrics">
          <div><span class="metric-label">${esc(t("dash.online"))}</span><strong data-live="online">${sum.online} / ${sum.clients}</strong></div>
          <div><span class="metric-label">${esc(t("dash.rx"))}</span><strong data-live="rx">${fmtBytes(sum.rx)}</strong></div>
          <div><span class="metric-label">${esc(t("dash.tx"))}</span><strong data-live="tx">${fmtBytes(sum.tx)}</strong></div>
          <div><span class="metric-label">${esc(t("dash.uptime"))}</span><strong>${srv.uptime ? fmtDuration(srv.uptime) : "—"}</strong></div>
        </div>
      </div>`;
    if (!srv.helper_ok) html += helperSetupHtml();
    if (srv.last_apply_error) html += banner(t("server.last_error") + ": " + srv.last_apply_error, "err");
    if (srv.pending_apply) html += banner(t("dash.pending"), "warn",
      `<button class="btn small" data-action="apply">${esc(t("dash.apply_now"))}</button>`);
    if (!st.wizard_done) html += banner(t("dash.wizard_banner"), "warn",
      `<button class="btn small" data-action="open-wizard">${esc(t("dash.wizard_link"))}</button>`);
    if (false) {
      html += `<div class="banner info">${icon("check")}<span><strong>${esc(t("dash.migration"))}</strong> ${notes.map(esc).join("; ")}</span></div>`;
    }
    html += `
      <div class="grid two">
        <div class="card pad">
          <div class="card-head"><h2>${esc(t("dash.quick"))}</h2></div>
          <div class="kv">
            <div><span>${esc(t("dash.endpoint"))}</span><code>${esc(srv.endpoint || "—")}:${esc(srv.port || "")}</code></div>
            <div><span>${esc(t("server.public_key"))}</span><code class="key" id="pubkey">${esc(srv.public_key || "")}</code></div>
            <div><span>${esc(t("server.subnet"))}</span><code>${esc(srv.subnet || "")}</code></div>
            <div><span>${esc(t("server.address"))}</span><code>${esc(srv.address || "")}</code></div>
          </div>
          <div class="row gap">
            <button class="btn small" data-action="copy" data-copy="${esc(srv.public_key || "")}">${icon("copy")}<span>${esc(t("copy"))}</span></button>
            ${actionBtn("open-server", t("nav.server"), "server", "ghost small")}
            ${actionBtn("open-wizard", t("nav.wizard"), "wizard", "ghost small")}
          </div>
        </div>
        <div class="card pad">
          <div class="card-head"><h2>${esc(t("dash.recent"))}</h2><span class="muted" data-live="online-badge">${sum.online} ${esc(t("online"))}</span></div>
          ${online.length ? `<table class="table compact"><tbody>${online.map((c) => `
            <tr data-client="${esc(c.id)}">
              <td><a href="#/clients/${esc(c.id)}" class="strong">${esc(c.name)}</a><div class="muted tiny">${esc(c.ip)}</div></td>
              <td class="right"><span class="muted tiny">${esc(t("speed"))}</span><div>${fmtRate(c.live.rx_rate + c.live.tx_rate)}</div></td>
              <td class="right"><span class="muted tiny">${esc(t("handshake"))}</span><div data-live="hs">${fmtAgo(c.live.handshake)}</div></td>
            </tr>`).join("")}</tbody></table>` :
        (st.clients.length
          ? `<div class="empty small"><p>${esc(t("dash.no_online"))}</p><a class="btn small" href="#/clients">${esc(t("dash.show_clients"))}</a></div>`
          : `<div class="empty small"><p>${esc(t("dash.no_clients"))}</p><button class="btn small" data-action="add-client">${esc(t("clients.add"))}</button></div>`)}
        </div>
      </div>
    </section>`;
    return html;
  }

  // ── Клиенты ─────────────────────────────────────────────────────────
  function filteredClients() {
    let list = (S.status.clients || []).slice();
    const q = S.search.trim().toLowerCase();
    if (q) list = list.filter((c) => [c.name, c.ip, c.note].some((v) => String(v || "").toLowerCase().includes(q)));
    if (S.filter === "online") list = list.filter((c) => c.live.online);
    else if (S.filter === "offline") list = list.filter((c) => !c.live.online && c.enabled);
    else if (S.filter === "expired") list = list.filter((c) => c.expires_at && c.expires_at * 1000 < Date.now());
    const sorters = {
      name: (a, b) => a.name.localeCompare(b.name, "ru"),
      ip: (a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }),
      handshake: (a, b) => (b.live.handshake || 0) - (a.live.handshake || 0),
      traffic: (a, b) => (b.live.rx + b.live.tx) - (a.live.rx + a.live.tx),
      expires: (a, b) => (a.expires_at || Infinity) - (b.expires_at || Infinity),
    };
    return list.sort(sorters[S.sort] || sorters.name);
  }

  function clientRowsHtml() {
    const list = filteredClients();
    if (!list.length) {
      return `<tr><td colspan="8"><div class="empty">${icon("clients")}<p>${esc(S.status.clients.length ? t("clients.nomatch") : t("clients.empty"))}</p>
        ${S.status.clients.length ? "" : `<button class="btn primary" data-action="add-client">${esc(t("clients.add"))}</button><p class="muted">${esc(t("clients.empty_hint"))}</p>`}</div></td></tr>`;
    }
    return list.map((c) => `
      <tr id="client-row-${esc(c.id)}" class="${S.selected.has(c.id) ? "selected" : ""}">
        <td class="check"><input type="checkbox" data-select="${esc(c.id)}" ${S.selected.has(c.id) ? "checked" : ""} aria-label="${esc(c.name)}"></td>
        <td><a class="strong" href="#/clients/${esc(c.id)}">${esc(c.name)}</a><div class="chips">${clientChips(c)}</div></td>
        <td><code>${esc(c.ip)}</code></td>
        <td><span class="online-dot ${c.live.online ? "on" : ""}"></span>${statusBadge(c)}</td>
        <td class="right"><span data-live="hs">${c.live.handshake ? fmtAgo(c.live.handshake) : "—"}</span></td>
        <td class="right">↓ ${fmtBytes(c.live.rx)}<div class="muted tiny">↑ ${fmtBytes(c.live.tx)}</div></td>
        <td class="right"><span data-live="rate">${fmtRate(c.live.rx_rate + c.live.tx_rate)}</span></td>
        <td class="right">${c.expires_at ? fmtExpires(c.expires_at) : `<span class="muted">${esc(t("common.unlimited"))}</span>`}</td>
        <td class="row-actions">
          <a class="icon-btn" href="#/clients/${esc(c.id)}" title="${esc(t("clients.config"))}">${icon("edit")}</a>
          ${actionBtn("del-client", "", "trash", "icon-btn danger-hover small", { id: c.id })}
        </td>
      </tr>`).join("");
  }

  function clientsTableHtml() {
    return `<div class="table-wrap"><table class="table" id="clients-table">
      <thead><tr>
        <th class="check"><input type="checkbox" data-check-all ${S.selected.size && S.selected.size === filteredClients().length ? "checked" : ""} aria-label="all"></th>
        <th data-sort="name">${esc(t("name"))}</th>
        <th data-sort="ip">${esc(t("ip"))}</th>
        <th>${esc(t("status"))}</th>
        <th class="right" data-sort="handshake">${esc(t("handshake"))}</th>
        <th class="right" data-sort="traffic">${esc(t("traffic"))}</th>
        <th class="right">${esc(t("speed"))}</th>
        <th class="right" data-sort="expires">${esc(t("expires"))}</th>
        <th></th>
      </tr></thead>
      <tbody>${clientRowsHtml()}</tbody>
    </table></div>`;
  }

  // ── подписки ───────────────────────────────────────────────────────
  function subsHost(url) {
    try { return new URL(url).host; } catch (e) { return url; }
  }

  function subsSourceState(src) {
    return ((S.subs && S.subs.state && S.subs.state.sources) || {})[src.id] || {};
  }

  function viewSubs() {
    if (!S.subs) {
      if (!S.subsLoading && !S.subsError) loadSubs();
      return `<section class="page"><div class="empty"><p>${esc(S.subsError || t("subs.loading"))}</p>
        ${S.subsError ? `<button class="btn" data-action="subs-retry">${esc(t("retry"))}</button>` : ""}</div></section>`;
    }
    const d = S.subs;
    const sources = d.sources || [];
    const links = d.links || [];
    const nodes = d.nodes || [];
    const alive = nodes.filter((n) => n.alive).length;
    const checked = d.state && d.state.checked ? fmtAgo(d.state.checked) : t("never");
    const running = !!d.running;
    const xray = d.xray || {};
    const sourceRows = sources.map((s) => {
      const st = subsSourceState(s);
      const state = st.error ? `<span class="chip err">${esc(st.error)}</span>`
        : st.count !== undefined ? `<span class="muted small">${st.count} ${esc(t("subs.nodes_short"))}${st.cached ? " · " + esc(t("subs.cached")) : ""}</span>`
        : `<span class="muted small">—</span>`;
      return `<tr>
        <td><label class="check-line"><input type="checkbox" data-subs-source-toggle="${esc(s.id)}" ${s.enabled ? "checked" : ""}> <span class="strong">${esc(s.name)}</span></label>
          <div class="muted tiny">${esc(subsHost(s.url))}</div></td>
        <td>${state}</td>
        <td class="right nowrap">
          <button class="icon-btn" data-action="subs-edit-source" data-id="${esc(s.id)}" title="${esc(t("edit"))}">${icon("edit")}</button>
          <button class="icon-btn" data-action="subs-del-source" data-id="${esc(s.id)}" title="${esc(t("delete"))}">${icon("trash")}</button>
        </td></tr>`;
    }).join("");
    const linkRows = links.map((l) => `<tr>
      <td><span class="strong">${esc(l.name)}</span><div class="muted tiny">${l.enabled ? esc(t("subs.enabled")) : esc(t("subs.disabled"))}</div></td>
      <td><code class="subs-url">${esc(l.url || "")}</code></td>
      <td class="right nowrap">
        <button class="icon-btn" data-action="copy" data-copy="${esc(l.url || "")}" title="${esc(t("copy"))}">${icon("copy")}</button>
        <button class="icon-btn" data-action="subs-qr" data-id="${esc(l.id)}" title="QR">${icon("qr")}</button>
        <button class="icon-btn" data-action="subs-rotate-link" data-id="${esc(l.id)}" title="${esc(t("subs.rotate"))}">${icon("refresh")}</button>
        <button class="icon-btn" data-action="subs-del-link" data-id="${esc(l.id)}" title="${esc(t("delete"))}">${icon("trash")}</button>
      </td></tr>`).join("");
    const visibleNodes = nodes.filter((n) => S.subsNodes === "all" || n.alive).slice(0, 120);
    const nodeRows = visibleNodes.map((n) => `<tr>
      <td><span class="strong">${esc(n.label)}</span><div class="muted tiny">${esc(n.proto)} · ${esc(n.address)}:${esc(n.port)}</div></td>
      <td>${n.alive ? `<span class="chip ok">${n.ms ? n.ms + " ms" : "ok"}</span>` : `<span class="chip err">${esc(n.error || t("subs.dead"))}</span>`}</td>
      <td class="muted small">${esc((n.src || []).join(", "))}</td>
    </tr>`).join("");
    const basePlaceholder = location.origin + BASE.replace(/\/$/, "");
    return `<section class="page">
      <div class="page-head">
        <div><h1>${esc(t("subs.title"))}</h1><p class="muted">${esc(t("subs.subtitle"))}</p></div>
        <div class="row gap">
          <button class="btn" data-action="subs-import">${icon("download")}<span>${esc(t("subs.import"))}</span></button>
          <button class="btn" data-action="subs-add-link">${icon("add")}<span>${esc(t("subs.add_link"))}</span></button>
          <button class="btn" data-action="subs-add-source">${icon("add")}<span>${esc(t("subs.add_source"))}</span></button>
          <button class="btn primary" data-action="subs-refresh" ${running ? "disabled" : ""}>${icon("refresh")}<span>${esc(running ? t("subs.checking") : t("subs.refresh"))}</span></button>
        </div>
      </div>
      ${running ? `<div class="banner info">${icon("refresh")}<span>${esc(d.progress || t("subs.checking"))}</span></div>` : ""}
      ${d.state && d.state.error ? `<div class="banner err">${icon("alert")}<span>${esc(d.state.error)}</span></div>` : ""}
      ${!xray.ok ? `<div class="banner err">${icon("alert")}<span>${esc(t("subs.xray_missing"))}</span></div>` : ""}
      <div class="grid four">
        <div class="card pad"><div class="muted small">${esc(t("subs.sources"))}</div><div class="metric">${sources.length}<span class="muted">/${d.limits ? d.limits.sources : "—"}</span></div></div>
        <div class="card pad"><div class="muted small">${esc(t("subs.nodes"))}</div><div class="metric">${alive}<span class="muted">/${nodes.length}</span></div></div>
        <div class="card pad"><div class="muted small">${esc(t("subs.last_check"))}</div><div class="metric small">${esc(checked)}</div></div>
        <div class="card pad"><div class="muted small">Xray</div><div class="metric small">${xray.ok ? `<span class="chip ok">${esc(t("subs.ready"))}</span>` : `<span class="chip err">${esc(t("subs.missing"))}</span>`}</div></div>
      </div>

      <div class="card pad">
        <div class="card-head"><h2>${esc(t("subs.sources"))}</h2><span class="muted small">${sources.length} / ${d.limits ? d.limits.sources : "—"}</span></div>
        ${sources.length ? `<div class="table-wrap"><table class="table compact"><thead><tr><th>${esc(t("name"))}</th><th>${esc(t("subs.status"))}</th><th></th></tr></thead><tbody>${sourceRows}</tbody></table></div>`
          : `<div class="empty small"><p>${esc(t("subs.no_sources"))}</p><button class="btn small primary" data-action="subs-add-source">${esc(t("subs.add_source"))}</button></div>`}
      </div>

      <div class="card pad">
        <div class="card-head"><h2>${esc(t("subs.links"))}</h2><span class="muted small">${links.length} / ${d.limits ? d.limits.links : "—"}</span></div>
        ${links.length ? `<div class="table-wrap"><table class="table compact"><thead><tr><th>${esc(t("name"))}</th><th>${esc(t("subs.url"))}</th><th></th></tr></thead><tbody>${linkRows}</tbody></table></div>`
          : `<div class="empty small"><p>${esc(t("subs.no_links"))}</p><button class="btn small" data-action="subs-add-link">${esc(t("subs.add_link"))}</button></div>`}
      </div>

      <div class="card pad">
        <div class="card-head"><h2>${esc(t("subs.nodes"))}</h2>
          <div class="row gap">
            <button class="btn tiny ${S.subsNodes === "alive" ? "primary" : ""}" data-action="subs-nodes-filter" data-mode="alive">${esc(t("subs.alive"))}</button>
            <button class="btn tiny ${S.subsNodes === "all" ? "primary" : ""}" data-action="subs-nodes-filter" data-mode="all">${esc(t("subs.all_nodes"))}</button>
          </div>
        </div>
        ${nodeRows ? `<div class="table-wrap"><table class="table compact"><thead><tr><th>${esc(t("subs.node"))}</th><th>${esc(t("subs.ping"))}</th><th>${esc(t("subs.source"))}</th></tr></thead><tbody>${nodeRows}</tbody></table></div>`
          : `<div class="empty small"><p>${esc(t("subs.no_nodes"))}</p></div>`}
        ${nodes.length > 120 ? `<p class="muted tiny">${esc(t("subs.showing_120"))}</p>` : ""}
      </div>

      <div class="card pad">
        <div class="card-head"><h2>${esc(t("subs.public"))}</h2></div>
        <p class="muted small">${esc(t("subs.public_hint"))}</p>
        <div class="row gap wrap">
          <input id="subs-public-base" class="grow" maxlength="500" value="${esc((d.settings || {}).public_base_url || "")}" placeholder="${esc(basePlaceholder)}">
          <button class="btn primary" data-action="subs-save-settings">${esc(t("save"))}</button>
        </div>
      </div>
    </section>`;
  }

  function subsSourceBody(form) {
    const fd = new FormData(form);
    return {
      name: fd.get("name") || "", url: fd.get("url") || "",
      ua: fd.get("ua") || "", hwid: fd.get("hwid") || "",
      os: fd.get("os") || "Android", osver: fd.get("osver") || "14",
      model: fd.get("model") || "WireGuard VPN",
      enabled: !!fd.get("enabled"),
    };
  }

  function openSubsImport() {
    openModal({
      title: t("subs.import_title"),
      wide: true,
      body: `<div class="form">
        <p class="muted small">${esc(t("subs.import_hint"))}</p>
        <label>${esc(t("subs.import_file"))}<input type="file" id="subs-import-file" accept=".json,application/json"></label>
        <div id="subs-import-result" class="muted small"></div>
        <div class="row gap"><button class="btn" type="button" data-subs-auto>${esc(t("subs.import_auto"))}</button>
        <button class="btn ghost" type="button" data-close>${esc(t("close"))}</button></div></div>`,
      onMount(m) {
        const box = m.querySelector("#subs-import-result");
        const show = (r) => {
          if (r.error || (!r.imported_sources && !r.imported_links)) {
            box.innerHTML = `<span class="chip err">${esc(r.error || t("subs.import_none"))}</span>`;
          } else {
            box.innerHTML = `<span class="chip ok">${esc(t("subs.import_ok", { sources: r.imported_sources, links: r.imported_links, skipped: r.skipped || 0 }))}</span>`;
          }
        };
        m.querySelector("[data-subs-auto]").addEventListener("click", async () => {
          box.textContent = t("loading");
          try { const r = await request("api/subs/import", { method: "POST", csrf: true, body: { auto: true } }); show(r); await loadSubs(); }
          catch (e) { box.innerHTML = `<span class="chip err">${esc(errText(e))}</span>`; }
        });
        m.querySelector("#subs-import-file").addEventListener("change", async (ev) => {
          const file = ev.target.files && ev.target.files[0];
          if (!file) return;
          try {
            const data = JSON.parse(await file.text());
            const r = await request("api/subs/import", { method: "POST", csrf: true, body: { state: data } });
            show(r); await loadSubs();
          } catch (e) { box.innerHTML = `<span class="chip err">${esc(e instanceof SyntaxError ? t("subs.import_bad") : errText(e))}</span>`; }
        });
      },
    });
  }

  function openSubsSource(src) {
    const edit = !!src;
    const d = S.subs || {};
    const presets = d.ua_presets || ["Happ/3.8.1"];
    const ua = (src && src.ua) || presets[0];
    openModal({
      title: edit ? t("subs.source.edit") : t("subs.source.add"),
      wide: true,
      body: `<form class="form" id="subs-source-form">
        <div class="grid two">
          <label>${esc(t("name"))}<input name="name" required maxlength="40" value="${esc(src ? src.name : "")}" placeholder="Provider"></label>
          <label>${esc(t("subs.source.enabled"))}<label class="check-line"><input type="checkbox" name="enabled" ${!src || src.enabled ? "checked" : ""}> ${esc(t("subs.source.enabled_hint"))}</label></label>
          <label class="wide">${esc(t("subs.source.url"))}<input name="url" required maxlength="2000" value="${esc(src ? src.url : "")}" placeholder="https://provider.example/sub?token=…"></label>
          <label>${esc(t("subs.source.ua"))}<select name="ua">${presets.map((u) => `<option ${u === ua ? "selected" : ""}>${esc(u)}</option>`).join("")}</select></label>
          <label>${esc(t("subs.source.hwid"))}<input name="hwid" maxlength="64" value="${esc(src ? src.hwid : "")}" placeholder="auto"></label>
          <label>${esc(t("subs.source.os"))}<input name="os" maxlength="64" value="${esc(src ? src.os : "Android")}"></label>
          <label>${esc(t("subs.source.osver"))}<input name="osver" maxlength="64" value="${esc(src ? src.osver : "14")}"></label>
          <label>${esc(t("subs.source.model"))}<input name="model" maxlength="64" value="${esc(src ? src.model : "WireGuard VPN")}"></label>
        </div>
        <div id="subs-test-result" class="muted small"></div>
        <div class="row gap">
          <button class="btn primary" type="submit">${esc(t("save"))}</button>
          <button class="btn" type="button" data-subs-test>${esc(t("subs.test"))}</button>
          <button class="btn ghost" type="button" data-close>${esc(t("cancel"))}</button>
        </div></form>`,
      onMount(m) {
        const form = m.querySelector("#subs-source-form");
        m.querySelector("[data-subs-test]").addEventListener("click", async () => {
          const box = m.querySelector("#subs-test-result");
          box.textContent = t("subs.testing");
          try {
            const body = subsSourceBody(form);
            if (edit) body.id = src.id;
            const r = await request("api/subs/sources/test", { method: "POST", csrf: true, body });
            box.innerHTML = `<span class="chip ok">${esc(t("subs.test_ok", { n: r.count, skipped: r.skipped }))}</span> ${esc(r.title || "")} ${r.why && r.why.length ? `<span class="muted">${esc(r.why.map((x) => x[0] + " ×" + x[1]).join(", "))}</span>` : ""}`;
          } catch (e) { box.innerHTML = `<span class="chip err">${esc(errText(e))}</span>`; }
        });
        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try {
            const body = subsSourceBody(form);
            if (edit) await request(`api/subs/sources/${src.id}`, { method: "PATCH", csrf: true, body });
            else await request("api/subs/sources", { method: "POST", csrf: true, body });
            closeModal();
            await loadSubs();
            toast(t("common.saved"), "success");
          } catch (e) { fail(e); }
        });
      },
    });
  }

  function openSubsLink(link) {
    const edit = !!link;
    openModal({
      title: edit ? t("subs.link.edit") : t("subs.add_link"),
      body: `<form class="form" id="subs-link-form">
        <label>${esc(t("name"))}<input name="name" required maxlength="40" value="${esc(link ? link.name : "")}" placeholder="Friends"></label>
        <label class="check-line"><input type="checkbox" name="enabled" ${!link || link.enabled ? "checked" : ""}> ${esc(t("subs.enabled"))}</label>
        <div class="row gap"><button class="btn primary" type="submit">${esc(t("save"))}</button>
        <button class="btn" type="button" data-close>${esc(t("cancel"))}</button></div></form>`,
      onMount(m) {
        m.querySelector("#subs-link-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const fd = new FormData(ev.target);
          const body = { name: fd.get("name") || "", enabled: !!fd.get("enabled") };
          try {
            if (edit) await request(`api/subs/links/${link.id}`, { method: "PATCH", csrf: true, body });
            else await request("api/subs/links", { method: "POST", csrf: true, body });
            closeModal();
            await loadSubs();
            toast(t("common.saved"), "success");
          } catch (e) { fail(e); }
        });
      },
    });
  }

  function openSubsQr(link) {
    openModal({
      title: link.name,
      body: `<div class="qr-wrap"><img class="qr-img" alt="QR" src="${BASE}api/subs/links/${encodeURIComponent(link.id)}/qr.png">
        <div class="code subs-url">${esc(link.url || "")}</div>
        <button class="btn" data-action="copy" data-copy="${esc(link.url || "")}">${esc(t("copy"))}</button></div>`,
    });
  }

  async function subsRefresh() {
    try {
      await request("api/subs/refresh", { method: "POST", csrf: true, body: {} });
      toast(t("subs.started"), "success");
      await loadSubs();
      scheduleSubsPoll();
    } catch (e) { fail(e); }
  }

  async function subsToggleSource(id, enabled) {
    const src = ((S.subs || {}).sources || []).find((s) => s.id === id);
    if (!src) return;
    try {
      await request(`api/subs/sources/${id}`, { method: "PATCH", csrf: true, body: { ...src, enabled } });
      await loadSubs();
    } catch (e) { fail(e); }
  }

  async function subsDeleteSource(id) {
    if (!confirm(t("subs.confirm_delete"))) return;
    try { await request(`api/subs/sources/${id}`, { method: "DELETE", csrf: true }); await loadSubs(); toast(t("common.deleted"), "success"); } catch (e) { fail(e); }
  }

  async function subsDeleteLink(id) {
    if (!confirm(t("subs.confirm_delete"))) return;
    try { await request(`api/subs/links/${id}`, { method: "DELETE", csrf: true }); await loadSubs(); toast(t("common.deleted"), "success"); } catch (e) { fail(e); }
  }

  async function subsRotateLink(id) {
    if (!confirm(t("subs.confirm_rotate"))) return;
    try { await request(`api/subs/links/${id}/token`, { method: "POST", csrf: true, body: {} }); await loadSubs(); toast(t("common.saved"), "success"); } catch (e) { fail(e); }
  }

  async function subsSaveSettings() {
    const el = document.getElementById("subs-public-base");
    try {
      await request("api/subs/settings", { method: "PUT", csrf: true, body: { public_base_url: el ? el.value : "" } });
      await loadSubs();
      toast(t("common.saved"), "success");
    } catch (e) { fail(e); }
  }

  function viewClients() {
    const total = S.status.clients.length;
    const shown = filteredClients().length;
    return `<section class="page">
      <div class="page-head">
        <div><h1>${esc(t("clients.title"))}</h1><p class="muted">${esc(t("clients.count", { n: shown, total }))}</p></div>
        <div class="row gap">
          ${actionBtn("add-client", t("clients.add"), "add", "primary")}
          ${actionBtn("import", t("clients.import"), "download", "ghost")}
          ${actionBtn("export", t("clients.export"), "copy", "ghost")}
        </div>
      </div>
      <div class="toolbar card">
        <label class="search">${icon("search")}<input type="search" id="client-search" placeholder="${esc(t("clients.search_ph"))}" value="${esc(S.search)}"></label>
        <select id="client-filter" aria-label="${esc(t("filter"))}">
          ${[["all", "clients.filter.all"], ["online", "clients.filter.online"], ["offline", "clients.filter.offline"], ["expired", "clients.filter.expired"]]
            .map(([v, k]) => `<option value="${v}" ${S.filter === v ? "selected" : ""}>${esc(t(k))}</option>`).join("")}
        </select>
        <select id="client-sort" aria-label="sort">
          ${[["name", "clients.sort.name"], ["ip", "clients.sort.ip"], ["handshake", "clients.sort.handshake"], ["traffic", "clients.sort.traffic"], ["expires", "clients.sort.expires"]]
            .map(([v, k]) => `<option value="${v}" ${S.sort === v ? "selected" : ""}>${esc(t(k))}</option>`).join("")}
        </select>
      </div>
      <div class="bulkbar ${S.selected.size ? "" : "hidden"}" id="bulkbar">
        <span>${esc(t("clients.selected", { n: S.selected.size }))}</span>
        <button class="btn small" data-action="bulk" data-mode="enable">${esc(t("clients.bulk_enable"))}</button>
        <button class="btn small" data-action="bulk" data-mode="disable">${esc(t("clients.bulk_disable"))}</button>
        <button class="btn small danger" data-action="bulk" data-mode="delete">${esc(t("clients.bulk_delete"))}</button>
      </div>
      <div class="card">${clientsTableHtml()}</div>
    </section>`;
  }

  // ── Карточка клиента ────────────────────────────────────────────────
  function viewClient(id) {
    const c = (S.status.clients || []).find((x) => x.id === id);
    if (!c) return `<section class="page"><div class="empty"><p>${esc(t("err.not_found"))}</p><a class="btn" href="#/clients">${esc(t("back"))}</a></div></section>`;
    const tab = S.tab;
    let body = "";
    if (tab === "config") body = clientConfigTab(c);
    else if (tab === "stats") body = clientStatsTab(c);
    else body = clientSettingsTab(c);
    return `<section class="page">
      <div class="page-head">
        <div class="row">
          <a class="icon-btn" href="#/clients" title="${esc(t("back"))}">${icon("back")}</a>
          <div><h1>${esc(c.name)}</h1><p class="muted"><code>${esc(c.ip)}</code> · ${esc(t("client.created"))} ${esc(fmtDate(c.created_at))}</p></div>
          <span class="chips">${statusBadge(c)}${clientChips(c)}</span>
        </div>
        <div class="row gap">
          ${actionBtn("duplicate", t("duplicate"), "copy", "ghost small", { id: c.id })}
          ${actionBtn("del-client", t("delete"), "trash", "danger small", { id: c.id })}
        </div>
      </div>
      <div class="tabs" role="tablist">
        ${[["config", "client.tab.config"], ["stats", "client.tab.stats"], ["settings", "client.tab.settings"]]
          .map(([k, label]) => `<button class="tab ${tab === k ? "active" : ""}" data-action="tab" data-tab="${k}" role="tab">${esc(t(label))}</button>`).join("")}
      </div>
      <div class="card">${body}</div>
    </section>`;
  }

  function clientConfigTab(c) {
    if (!c.has_private) {
      return `<div class="pad">
        <div class="banner warn">${icon("key")}<span><strong>${esc(t("client.no_private"))}</strong><br>${esc(t("client.no_private_hint"))}</span></div>
        <div class="row gap">
          ${actionBtn("import-key", t("client.import_key"), "key", "primary", { id: c.id })}
          ${actionBtn("rotate", t("rotate"), "restart", "", { id: c.id })}
        </div></div>`;
    }
    const r = S.revealed[c.id];
    if (!r) {
      return `<div class="pad">
        <p class="muted">${esc(t("client.config_hidden"))}</p>
        <div class="row gap">
          ${actionBtn("reveal", t("client.reveal"), "key", "primary", { id: c.id })}
          ${actionBtn("rotate", t("rotate"), "restart", "ghost", { id: c.id })}
        </div>
        <pre class="config muted-pre" id="masked-config">${esc(t("loading"))}</pre>
      </div>`;
    }
    return `<div class="pad">
      <div class="row gap wrap">
        ${actionBtn("copy-config", t("copy"), "copy", "", { id: c.id })}
        <a class="btn" href="${esc(eUrl(`api/clients/${c.id}/config.conf?token=${r.token}`))}" download="${esc(r.filename)}">${icon("download")}<span>${esc(t("client.download_conf"))}</span></a>
        <a class="btn ghost" href="${esc(eUrl(`api/clients/${c.id}/qr.png?token=${r.token}`))}" download>${icon("qr")}<span>${esc(t("client.download_qr"))}</span></a>
        <a class="btn ghost" href="${esc(eUrl(`api/clients/${c.id}/qr.svg?token=${r.token}`))}" download>SVG</a>
        ${actionBtn("hide-config", t("client.hide"), "", "ghost", { id: c.id })}
      </div>
      <div class="config-grid">
        <pre class="config" id="config-text">${esc(r.config)}</pre>
        <div class="qr-box">
          <img alt="${esc(t("client.qr"))}" src="${esc(eUrl(`api/clients/${c.id}/qr.png?token=${r.token}`))}" width="256" height="256">
          <div class="muted tiny">${esc(c.name)}</div>
        </div>
      </div>
    </div>`;
  }

  function clientStatsTab(c) {
    const st = S.clientStats[c.id];
    return `<div class="pad">
      <div class="row gap wrap">
        <label>${esc(t("client.stat_range"))}
          <select data-action="client-range" data-id="${esc(c.id)}" id="client-range">
            ${[["1h", "1 ч"], ["24h", "24 ч"], ["7d", "7 дн"], ["30d", "30 дн"]].map(([v, l]) => `<option value="${v}" ${S.clientStatsRange === v ? "selected" : ""}>${l}</option>`).join("")}
          </select>
        </label>
        <span class="muted">${esc(t("client.stat_total"))}: ↓ ${fmtBytes(c.live.rx)} · ↑ ${fmtBytes(c.live.tx)}</span>
      </div>
      <div id="client-chart" class="chart-box"></div>
    </div>`;
  }

  function clientSettingsTab(c) {
    return `<form class="pad form" data-form="client-edit" data-id="${esc(c.id)}">
      <div class="grid two">
        <label>${esc(t("name"))}<input name="name" required maxlength="64" value="${esc(c.name)}"></label>
        <label>${esc(t("ip"))}<input name="ip" value="${esc(c.ip)}" placeholder="${esc(t("client.ip_auto"))}"></label>
        <label>${esc(t("client.config_mode"))}
          <select name="config_mode">
            ${[["full", "client.mode.full"], ["split", "client.mode.split"], ["custom", "client.mode.custom"]]
              .map(([v, k]) => `<option value="${v}" ${c.config_mode === v ? "selected" : ""}>${esc(t(k))}</option>`).join("")}
          </select></label>
        <label>${esc(t("client.psk"))}
          <input name="psk" placeholder="${c.has_psk ? "•••••• (не менять)" : ""}">
          <span class="hint">${esc(t("client.psk_generate"))}: <input type="checkbox" name="psk_generate"> · ${esc(t("client.psk_clear"))}: <input type="checkbox" name="psk_clear"></span></label>
        <label>${esc(t("client.expires_at"))}<input type="date" name="expires_at" value="${esc(tsToDate(c.expires_at))}"></label>
        <label>${esc(t("client.keepalive"))}<input type="number" name="keepalive" min="0" max="3600" value="${esc(c.keepalive)}"></label>
        <label>${esc(t("server.lan_routes"))}<input name="allowed_ips" value="${esc((c.allowed_ips || []).join(", "))}" placeholder="192.168.1.0/24"></label>
        <label>${esc(t("common.more"))} AllowedIPs<input name="config_allowed" value="${esc((c.config_allowed || []).join(", "))}" placeholder="0.0.0.0/0"></label>
        <label>${esc(t("server.dns"))}<input name="dns" value="${esc((c.dns || []).join(", "))}" placeholder="${esc((S.settings.server.dns || []).join(", "))}"></label>
        <label class="check-line"><input type="checkbox" name="enabled" ${c.enabled ? "checked" : ""}> ${esc(t("enabled"))}</label>
      </div>
      <label>${esc(t("note"))}<input name="note" maxlength="500" value="${esc(c.note || "")}" placeholder="${esc(t("client.note_ph"))}"></label>
      <div class="row gap">
        <button class="btn primary" type="submit">${icon("check")}<span>${esc(t("save"))}</span></button>
      </div>
      <hr>
      <h3 class="danger-title">${esc(t("client.danger"))}</h3>
      <div class="row gap wrap">
        ${actionBtn("rotate", t("rotate"), "restart", "danger", { id: c.id })}
        ${actionBtn("import-key", t("client.import_key"), "key", "", { id: c.id })}
        ${actionBtn("del-client", t("delete"), "trash", "danger", { id: c.id })}
      </div>
      <p class="muted tiny">${esc(t("client.rotate_hint"))} ${esc(t("client.delete_hint"))}</p>
    </form>`;
  }

  // ── Сервер ──────────────────────────────────────────────────────────
  function viewServer() {
    const srv = S.status.server;
    const s = (S.draft && S.draft.server) || (S.settings && S.settings.server) || {};
    const nets = (S.network && S.network.networks) || [];
    return `<section class="page">
      <div class="page-head"><div><h1>${esc(t("server.title"))}</h1>
        <p class="muted">${esc(srv.running ? t("dash.status.running") : t("dash.status.stopped"))} · ${esc(srv.subnet || "")}</p></div>
        <div class="row gap">
          ${actionBtn("server-restart", t("server.restart"), "restart", "ghost")}
          ${actionBtn("server-stop", t("dash.stop"), "stop", "ghost")}
        </div>
      </div>
      ${srv.pending_apply ? banner(t("dash.pending"), "warn") : ""}
      ${srv.last_apply_error ? banner(t("server.last_error") + ": " + srv.last_apply_error, "err") : ""}
      <div class="grid two">
        <form class="card pad form" data-form="server">
          <div class="card-head"><h2>${esc(t("server.form"))}</h2></div>
          <div class="grid two">
            <label>${esc(t("server.iface"))}<input name="name" value="${esc(s.name || "wgvpn0")}" pattern="[a-z][a-z0-9]{0,14}"></label>
            <label>${esc(t("server.port"))}<input name="port" type="number" min="1" max="65535" value="${esc(s.port || 51821)}"></label>
            <label>${esc(t("server.subnet"))}<input name="subnet" value="${esc(s.subnet || "")}" placeholder="10.40.40.0/24"></label>
            <label>${esc(t("server.address"))}<input name="address" value="${esc(s.address || "")}" placeholder="10.40.40.1"></label>
            <label>${esc(t("server.mtu"))}<input name="mtu" type="number" min="1280" max="1500" value="${esc(s.mtu || 1420)}"></label>
            <label>${esc(t("server.keepalive"))}<input name="keepalive" type="number" min="0" max="3600" value="${esc(s.keepalive || 25)}"></label>
            <label class="wide">${esc(t("server.endpoint"))}<input name="endpoint" value="${esc(s.endpoint || "")}" placeholder="vpn.example.com">
              <span class="hint">${esc(t("server.endpoint_hint"))}</span></label>
            <label class="wide">${esc(t("server.dns"))}<input name="dns" value="${esc((s.dns || []).join(", "))}" placeholder="1.1.1.1, 8.8.8.8">
              <span class="hint">${esc(t("server.dns_hint"))}</span></label>
            <label class="wide">${esc(t("server.lan_routes"))}<input name="lan_routes" value="${esc((s.lan_routes || []).join(", "))}" placeholder="192.168.1.0/24">
              <span class="hint">${esc(t("server.lan_hint"))}</span></label>
          </div>
          <div class="row gap wrap">
            <label class="check-line"><input type="checkbox" name="nat" ${s.nat ? "checked" : ""}> ${esc(t("server.nat"))}</label>
            <label class="check-line"><input type="checkbox" name="autostart" ${s.autostart ? "checked" : ""}> ${esc(t("server.autostart"))}</label>
          </div>
          <p class="muted tiny">${esc(t("server.apply_warning"))}</p>
          <div class="row gap wrap">
            <button class="btn primary" type="submit">${icon("check")}<span>${esc(t("server.save_apply"))}</span></button>
            ${actionBtn("server-apply", t("apply"), "", "ghost")}
            ${actionBtn("server-rotate", t("server.rotate_key"), "key", "danger ghost")}
          </div>
        </form>
        <div class="stack">
          <div class="card pad">
            <div class="card-head"><h2>${esc(t("server.helper"))}</h2></div>
            <div class="kv">
              <div><span>${esc(t("status"))}</span><strong>${srv.helper_ok ? `<span class="ok-text">${esc(t("diag.ok"))}</span>` : `<span class="err-text">${esc(t("diag.fail"))}</span>`}</strong></div>
              <div><span>${esc(t("dash.uptime"))}</span><strong>${srv.uptime ? fmtDuration(srv.uptime) : "—"}</strong></div>
              <div><span>${esc(t("server.public_key"))}</span><code class="key">${esc(srv.public_key || "")}</code></div>
            </div>
            <div class="row gap">
              <button class="btn small" data-action="copy" data-copy="${esc(srv.public_key || "")}">${icon("copy")}<span>${esc(t("copy"))}</span></button>
              <button class="btn small ghost" data-action="helper-check">${icon("refresh")}<span>${esc(t("helper.check"))}</span></button>
            </div>
          </div>
          <div class="card pad">
            <div class="card-head"><h2>${esc(t("server.networks"))}</h2></div>
            ${nets.length ? `<ul class="netlist">${nets.map((n) => `<li><code>${esc(n.network)}</code><span class="muted">${esc(n.dev)}</span>
              <button class="btn tiny ghost" data-action="add-lan" data-net="${esc(n.network)}">+ LAN</button></li>`).join("")}</ul>` : `<p class="muted">—</p>`}
          </div>
          <div class="card pad">
            <div class="card-head"><h2>${esc(t("server.diagnostics"))}</h2>
              <button class="btn small" data-action="diagnostics">${icon("refresh")}<span>${esc(t("retry"))}</span></button></div>
            <div id="diag-box" class="diag-box">${renderChecks(S.checks)}</div>
          </div>
        </div>
      </div>
    </section>`;
  }

  function renderChecks(checks) {
    if (!checks) return `<p class="muted">${esc(t("common.loading"))}</p>`;
    if (!checks.length) return `<p class="muted">${esc(t("common.none"))}</p>`;
    return `<ul class="checks">${checks.map((c) => {
      const label = (I18N.D[I18N.lang]["diag." + c.id] || I18N.D.ru["diag." + c.id] || c.id);
      return `<li class="${c.ok ? "ok" : (c.level === "warning" ? "warn" : "err")}">
        <span class="check-icon">${c.ok ? "✓" : "!"}</span>
        <span class="check-name">${esc(label)}</span>
        <span class="check-detail muted">${esc(c.detail || "")}</span>
      </li>`;
    }).join("")}</ul>`;
  }

  // ── Статистика ──────────────────────────────────────────────────────
  function viewStats() {
    const clients = S.status.clients;
    if (!S.statsClient && clients.length) S.statsClient = clients[0].id;
    return `<section class="page">
      <div class="page-head"><div><h1>${esc(t("stats.title"))}</h1><p class="muted">${esc(t("client.stat_total"))}</p></div></div>
      <div class="toolbar card">
        <label>${esc(t("stats.client"))}
          <select id="stats-client">
            ${clients.map((c) => `<option value="${esc(c.id)}" ${S.statsClient === c.id ? "selected" : ""}>${esc(c.name)} (${esc(c.ip)})</option>`).join("")}
          </select></label>
        <label>${esc(t("stats.range"))}
          <select id="stats-range">
            ${[["1h", "1 ч"], ["24h", "24 ч"], ["7d", "7 дн"], ["30d", "30 дн"]].map(([v, l]) => `<option value="${v}" ${S.range === v ? "selected" : ""}>${l}</option>`).join("")}
          </select></label>
      </div>
      <div class="card pad">
        <div id="stats-chart" class="chart-box"></div>
        <div id="stats-totals" class="row gap muted"></div>
      </div>
    </section>`;
  }

  // ── Журнал ──────────────────────────────────────────────────────────
  function viewLogs() {
    const src = S.logs.source;
    return `<section class="page">
      <div class="page-head"><div><h1>${esc(t("logs.title"))}</h1><p class="muted">${esc(t("logs.lines"))}: ${S.logs.lines.length}</p></div>
        <div class="row gap">
          ${actionBtn("logs-refresh", t("refresh"), "refresh", "ghost")}
        </div></div>
      <div class="tabs">
        ${[["server", "logs.server"], ["helper", "logs.helper"], ["wireguard", "logs.wireguard"], ["audit", "logs.audit"]]
          .map(([k, l]) => `<button class="tab ${src === k ? "active" : ""}" data-action="log-source" data-source="${k}">${esc(t(l))}</button>`).join("")}
      </div>
      ${src === "audit" ? auditTableHtml() : `
        <div class="card pad">
          <div class="row gap">
            <label class="search">${icon("search")}<input type="search" id="log-search" placeholder="${esc(t("logs.search_ph"))}"></label>
            <button class="btn small" data-action="log-download">${icon("download")}<span>${esc(t("download"))}</span></button>
          </div>
          <pre class="log" id="log-box">${esc(S.logs.lines.join("\n")) || esc(t("logs.empty"))}</pre>
        </div>`}
    </section>`;
  }

  function auditTableHtml() {
    if (!S.audit.length) return `<div class="card empty"><p>${esc(t("logs.audit_empty"))}</p></div>`;
    return `<div class="card table-wrap"><table class="table">
      <thead><tr><th>${esc(t("logs.when"))}</th><th>${esc(t("logs.who"))}</th><th>${esc(t("logs.action"))}</th>
        <th>${esc(t("logs.object"))}</th><th>${esc(t("logs.result"))}</th></tr></thead>
      <tbody>${S.audit.map((a) => `<tr>
        <td>${esc(fmtDate(a.ts))}</td><td>${esc(a.user)}</td><td><code>${esc(a.action)}</code></td>
        <td class="muted">${esc(a.object || "—")}</td><td><span class="badge ${a.result === "ok" ? "ok" : "err"}">${esc(a.result)}</span></td>
      </tr>`).join("")}</tbody></table></div>`;
  }

  // ── Настройки ───────────────────────────────────────────────────────
  function viewSettings() {
    const app = (S.settings && S.settings.app) || {};
    return `<section class="page">
      <div class="page-head"><div><h1>${esc(t("settings.title"))}</h1></div></div>
      <div class="grid two">
        <form class="card pad form" data-form="app-settings">
          <div class="card-head"><h2>${esc(t("settings.title"))}</h2></div>
          <label>${esc(t("settings.online"))}<input type="number" name="online_threshold" min="30" max="3600" value="${esc(app.online_threshold || 180)}">
            <span class="hint">${esc(t("settings.online_hint"))}</span></label>
          <label>${esc(t("settings.retention"))}<input type="number" name="retention_days" min="1" max="365" value="${esc(app.retention_days || 30)}">
            <span class="hint">${esc(t("settings.retention_hint"))}</span></label>
          <label>${esc(t("settings.raw"))}<input type="number" name="raw_hours" min="2" max="720" value="${esc(app.raw_hours || 26)}">
            <span class="hint">${esc(t("settings.raw_hint"))}</span></label>
          <label>${esc(t("settings.lang"))}
            <select name="lang">${[["auto", "common.auto"], ["ru", "RU"], ["en", "EN"]].map(([v, l]) => `<option value="${v}" ${app.lang === v ? "selected" : ""}>${esc(l === "common.auto" ? t(l) : l)}</option>`).join("")}</select></label>
          <div class="row"><button class="btn primary" type="submit">${icon("check")}<span>${esc(t("save"))}</span></button></div>
        </form>
        <div class="stack">
          <div class="card pad">
            <div class="card-head"><h2>${esc(t("settings.backup"))}</h2></div>
            <p class="muted">${esc(t("settings.backup_hint"))}</p>
            <label class="check-line"><input type="checkbox" id="backup-keys"> ${esc(t("settings.backup_keys"))}</label>
            <div class="row gap">
              <button class="btn" data-action="backup">${icon("download")}<span>${esc(t("settings.backup_download"))}</span></button>
              <button class="btn ghost" data-action="restore">${esc(t("settings.restore"))}</button>
            </div>
          </div>
          <div class="card pad">
            <div class="card-head"><h2 class="danger-title">${esc(t("settings.factory"))}</h2></div>
            <p class="muted">${esc(t("settings.factory_hint"))}</p>
            <button class="btn danger" data-action="factory">${esc(t("settings.factory_do"))}</button>
          </div>
          <div class="card pad">
            <div class="card-head"><h2>${esc(t("settings.about"))}</h2></div>
            <div class="kv">
              <div><span>${esc(t("settings.version"))}</span><code>${esc(S.status.version)}</code></div>
              
            </div>
          </div>
        </div>
      </div>
    </section>`;
  }

  // ── Мастер ──────────────────────────────────────────────────────────
  function wizardData() {
    if (S.wizard) return S.wizard;
    const s = (S.settings && S.settings.server) || S.status.server || {};
    S.wizard = {
      step: 1,
      data: {
        endpoint: s.endpoint || "", port: s.port || 51821, subnet: s.subnet || "10.40.40.0/24",
        address: s.address || "10.40.40.1", dns: (s.dns || []).join(", ") || "1.1.1.1",
        mtu: s.mtu || 1420, nat: s.nat !== false, autostart: s.autostart !== false,
        lan_routes: (s.lan_routes || []).join(", "),
      },
    };
    return S.wizard;
  }

  function viewWizard() {
    const w = wizardData();
    const step = w.step;
    let body = "";
    if (step === 1) body = wizardStep1();
    else if (step === 2) body = wizardStep2(w);
    else if (step === 3) body = wizardStep3(w);
    else if (step === 4) body = wizardStep4(w);
    else body = wizardStep5(w);
    return `<section class="page wizard">
      <div class="page-head"><div><h1>${esc(t("wizard.title"))}</h1><p class="muted">${esc(t("wizard.step", { n: step, total: 5 }))}</p></div>
        <button class="btn ghost small" data-action="wizard-skip">${esc(t("wizard.skip"))}</button></div>
      <div class="steps">${[1, 2, 3, 4, 5].map((n) => `<span class="step ${n === step ? "active" : ""} ${n < step ? "done" : ""}">${n}</span>`).join("")}</div>
      <div class="card pad">${body}</div>
    </section>`;
  }

  function wizardStep1() {
    return `<h2>${esc(t("wizard.step1"))}</h2><p class="muted">${esc(t("wizard.step1_hint"))}</p>
      <div id="diag-box">${renderChecks(S.checks)}</div>
      <div class="row gap">
        <button class="btn" data-action="diagnostics">${icon("refresh")}<span>${esc(t("retry"))}</span></button>
        <button class="btn primary" data-action="wizard-next">${esc(t("wizard.continue"))}</button>
      </div>`;
  }

  function wizardStep2(w) {
    return `<h2>${esc(t("wizard.step2"))}</h2><p class="muted">${esc(t("wizard.step2_hint"))}</p>
      <div class="grid two">
        <label>${esc(t("server.endpoint"))}<input id="w-endpoint" value="${esc(w.data.endpoint)}" placeholder="vpn.example.com">
          <span class="hint">${esc(t("server.endpoint_hint"))}</span></label>
        <label>${esc(t("server.port"))}<input id="w-port" type="number" min="1" max="65535" value="${esc(w.data.port)}"></label>
      </div>
      <div class="row gap"><button class="btn ghost" data-action="wizard-back">${esc(t("wizard.back"))}</button>
        <button class="btn primary" data-action="wizard-next">${esc(t("wizard.continue"))}</button></div>`;
  }

  function wizardStep3(w) {
    const nets = (S.network && S.network.networks) || [];
    return `<h2>${esc(t("wizard.step3"))}</h2><p class="muted">${esc(t("wizard.step3_hint"))}</p>
      <div class="grid two">
        <label>${esc(t("server.subnet"))}<input id="w-subnet" value="${esc(w.data.subnet)}"></label>
        <label>${esc(t("server.address"))}<input id="w-address" value="${esc(w.data.address)}"></label>
      </div>
      ${nets.length ? `<p class="muted">${esc(t("wizard.suggest_lan"))}:</p><div class="row gap wrap">
        ${nets.map((n) => `<button class="btn small ghost" data-action="wizard-lan" data-net="${esc(n.network)}">+ ${esc(n.network)}</button>`).join("")}</div>` : ""}
      <label class="wide">${esc(t("server.lan_routes"))}<input id="w-lan" value="${esc(w.data.lan_routes)}"></label>
      <div class="row gap"><button class="btn ghost" data-action="wizard-back">${esc(t("wizard.back"))}</button>
        <button class="btn primary" data-action="wizard-next">${esc(t("wizard.continue"))}</button></div>`;
  }

  function wizardStep4(w) {
    return `<h2>${esc(t("wizard.step4"))}</h2><p class="muted">${esc(t("wizard.step4_hint"))}</p>
      <div class="grid two">
        <label>${esc(t("server.dns"))}<input id="w-dns" value="${esc(w.data.dns)}"></label>
        <label>${esc(t("server.mtu"))}<input id="w-mtu" type="number" min="1280" max="1500" value="${esc(w.data.mtu)}"></label>
      </div>
      <div class="row gap wrap">
        <label class="check-line"><input type="checkbox" id="w-nat" ${w.data.nat ? "checked" : ""}> ${esc(t("server.nat"))}</label>
        <label class="check-line"><input type="checkbox" id="w-autostart" ${w.data.autostart ? "checked" : ""}> ${esc(t("server.autostart"))}</label>
      </div>
      <div class="row gap"><button class="btn ghost" data-action="wizard-back">${esc(t("wizard.back"))}</button>
        <button class="btn primary" data-action="wizard-next">${esc(t("wizard.continue"))}</button></div>`;
  }

  function wizardStep5(w) {
    const d = w.data;
    return `<h2>${esc(t("wizard.step5"))}</h2><p class="muted">${esc(t("wizard.step5_hint"))}</p>
      <div class="kv">
        <div><span>${esc(t("server.endpoint"))}</span><code>${esc(d.endpoint || "—")}:${esc(d.port)}</code></div>
        <div><span>${esc(t("server.subnet"))}</span><code>${esc(d.subnet)} · ${esc(d.address)}</code></div>
        <div><span>${esc(t("server.dns"))}</span><code>${esc(d.dns)}</code></div>
        <div><span>MTU / NAT / autostart</span><code>${esc(d.mtu)} / ${d.nat ? "on" : "off"} / ${d.autostart ? "on" : "off"}</code></div>
        <div><span>${esc(t("server.lan_routes"))}</span><code>${esc(d.lan_routes || "—")}</code></div>
      </div>
      <div id="wizard-result"></div>
      <div class="row gap"><button class="btn ghost" data-action="wizard-back">${esc(t("wizard.back"))}</button>
        <button class="btn primary" data-action="wizard-run">${icon("play")}<span>${esc(t("wizard.run"))}</span></button></div>`;
  }

  // ── действия ────────────────────────────────────────────────────────
  async function onClick(e) {
    const el = e.target.closest("[data-action]");
    if (!el) return;
    const action = el.dataset.action;
    const id = el.dataset.id;
    try {
      switch (action) {
        case "start": await serverOp("start"); break;
        case "stop": await serverOp("stop"); break;
        case "restart": await serverOp("restart"); break;
        case "apply": await serverOp("apply"); break;
        case "server-restart": await serverOp("restart"); break;
        case "server-stop": await serverOp("stop"); break;
        case "server-apply": await saveServer(false); break;
        case "server-rotate": await rotateServer(); break;
        case "helper-restart": await helperRestart(); break;
        case "helper-check": await refreshAll(); toast(t("common.saved"), "success", 1500); break;
        case "diagnostics": await loadDiagnostics(); break;
        case "add-client": openAddClient(); break;
        case "subs-refresh": await subsRefresh(); break;
        case "subs-import": openSubsImport(); break;
        case "subs-retry": S.subs = null; S.subsError = ""; await loadSubs(); break;
        case "subs-add-source": openSubsSource(null); break;
        case "subs-edit-source": openSubsSource((S.subs.sources || []).find((x) => x.id === id)); break;
        case "subs-del-source": await subsDeleteSource(id); break;
        case "subs-add-link": openSubsLink(null); break;
        case "subs-qr": {
          const l = ((S.subs || {}).links || []).find((x) => x.id === id);
          if (l) openSubsQr(l);
          break;
        }
        case "subs-del-link": await subsDeleteLink(id); break;
        case "subs-rotate-link": await subsRotateLink(id); break;
        case "subs-nodes-filter": S.subsNodes = el.dataset.mode; render(); break;
        case "subs-save-settings": await subsSaveSettings(); break;
        case "open-server": go("server"); break;
        case "open-wizard": S.wizard = null; go("wizard"); break;
        case "tab": S.tab = el.dataset.tab; render(); break;
        case "reveal": await revealClient(id); break;
        case "hide-config": delete S.revealed[id]; render(); break;
        case "copy": copyText(el.dataset.copy || ""); break;
        case "copy-config": if (S.revealed[id]) copyText(S.revealed[id].config); break;
        case "rotate": await rotateClient(id); break;
        case "duplicate": await duplicateClient(id); break;
        case "del-client": await deleteClient(id); break;
        case "import-key": openImportKey(id); break;
        case "bulk": await bulk(el.dataset.mode); break;
        case "import": openImport(); break;
        case "export": await exportClients(); break;
        case "log-source": S.logs.source = el.dataset.source; await loadLogs(); break;
        case "logs-refresh": await loadLogs(); break;
        case "log-download": downloadLogs(); break;
        case "backup": await downloadBackup(); break;
        case "restore": openRestore(); break;
        case "factory": await factoryReset(); break;
        case "wizard-next": wizardNext(); break;
        case "wizard-back": wizardBack(); break;
        case "wizard-run": await wizardRun(); break;
        case "wizard-skip": await wizardSkip(); break;
        case "wizard-lan": {
          readWizardInputs();
          const w = wizardData(); const net = el.dataset.net;
          const parts = w.data.lan_routes.split(",").map((x) => x.trim()).filter(Boolean);
          if (!parts.includes(net)) parts.push(net);
          w.data.lan_routes = parts.join(", ");
          render();
          break;
        }
        case "add-lan": {
          const form = document.querySelector('form[data-form="server"]');
          if (!form) break;
          const input = form.querySelector('input[name="lan_routes"]');
          const parts = input.value.split(",").map((x) => x.trim()).filter(Boolean);
          if (!parts.includes(el.dataset.net)) parts.push(el.dataset.net);
          input.value = parts.join(", ");
          break;
        }
        default: break;
      }
    } catch (err) { fail(err); }
  }

  let tabClickBound = false;
  function onTabClick(e) {
    const tab = e.target.closest("[data-tab]");
    if (!tab || tab.dataset.action) return;
    S.tab = tab.dataset.tab;
    render();
  }

  function onInput(e) {
    if (e.target.id === "client-search") {
      S.search = e.target.value;
      const tbody = document.querySelector("#clients-table tbody");
      if (tbody) tbody.innerHTML = clientRowsHtml();
      const count = document.querySelector(".page-head .muted");
      if (count) count.textContent = t("clients.count", { n: filteredClients().length, total: S.status.clients.length });
    } else if (e.target.id === "log-search") {
      const needle = e.target.value.toLowerCase();
      const box = document.getElementById("log-box");
      if (box) box.textContent = S.logs.lines.filter((l) => l.toLowerCase().includes(needle)).join("\n") || t("logs.empty");
    }
  }

  function onChange(e) {
    if (e.target.dataset && e.target.dataset.subsSourceToggle) {
      subsToggleSource(e.target.dataset.subsSourceToggle, e.target.checked);
      return;
    }
    if (e.target.id === "client-filter") { S.filter = e.target.value; render(); }
    else if (e.target.id === "client-sort") { S.sort = e.target.value; render(); }
    else if (e.target.id === "stats-client") { S.statsClient = e.target.value; afterRender(); }
    else if (e.target.id === "stats-range") { S.range = e.target.value; afterRender(); }
    else if (e.target.id === "client-range") { S.clientStatsRange = e.target.value; afterRender(); }
    else if (e.target.dataset && e.target.dataset.select) {
      if (e.target.checked) S.selected.add(e.target.dataset.select); else S.selected.delete(e.target.dataset.select);
      updateBulk();
    } else if (e.target.hasAttribute && e.target.hasAttribute("data-check-all")) {
      const ids = filteredClients().map((c) => c.id);
      if (e.target.checked) ids.forEach((x) => S.selected.add(x)); else ids.forEach((x) => S.selected.delete(x));
      render();
    }
  }

  function updateBulk() {
    const bar = document.getElementById("bulkbar");
    if (bar) {
      bar.classList.toggle("hidden", !S.selected.size);
      const span = bar.querySelector("span");
      if (span) span.textContent = t("clients.selected", { n: S.selected.size });
    }
    document.querySelectorAll("tr[data-client]").forEach((tr) => tr.classList.remove("selected"));
    document.querySelectorAll("#clients-table tbody tr").forEach((tr) => {
      const cb = tr.querySelector("input[data-select]");
      if (cb) tr.classList.toggle("selected", cb.checked);
    });
  }

  // ── операции ────────────────────────────────────────────────────────
  async function refreshAll() {
    const [status, settings, subs] = await Promise.all([
      request("api/status"), request("api/settings"),
      request("api/subs").catch(() => null),
    ]);
    S.status = status; S.settings = settings;
    if (subs) S.subs = subs;
    render();
  }

  async function loadSubs() {
    if (S.subsLoading) return;
    S.subsLoading = true; S.subsError = "";
    try {
      S.subs = await request("api/subs");
      if (S.subs && S.subs.running) scheduleSubsPoll();
    } catch (e) { S.subsError = errText(e); fail(e); }
    finally { S.subsLoading = false; render(); }
  }

  function scheduleSubsPoll() {
    if (S.subsTimer) return;
    S.subsTimer = setTimeout(async () => {
      S.subsTimer = null;
      if (S.route.name !== "subs") return;
      await loadSubs();
      if (S.subs && S.subs.running) scheduleSubsPoll();
    }, 2500);
  }

  async function serverOp(op) {
    const data = await request("api/server/" + op, { method: "POST", csrf: true, body: {} });
    toast(t("common.applied"), "success", 2500);
    await refreshAll();
  }

  async function saveServer(alsoStart) {
    const form = document.querySelector('form[data-form="server"]');
    if (!form) return;
    const fd = new FormData(form);
    const body = {
      server: {
        name: fd.get("name"), port: Number(fd.get("port")), subnet: fd.get("subnet"), address: fd.get("address"),
        mtu: Number(fd.get("mtu")), keepalive: Number(fd.get("keepalive")), endpoint: fd.get("endpoint"),
        dns: splitList(fd.get("dns")), lan_routes: splitList(fd.get("lan_routes")),
        nat: !!fd.get("nat"), autostart: !!fd.get("autostart"),
      },
    };
    await request("api/settings", { method: "PUT", csrf: true, body });
    S.draft = null;
    try {
      await request("api/server/apply", { method: "POST", csrf: true, body: {} });
      toast(t("common.applied"), "success");
    } catch (e) {
      await refreshAll();
      throw e;
    }
    await refreshAll();
  }

  async function rotateServer() {
    if (!(await confirmDialog({ title: t("server.rotate_key"), message: t("server.rotate_warning"), danger: true, confirmText: t("server.rotate_key") }))) return;
    await request("api/server/rotate-key", { method: "POST", csrf: true, body: {} });
    toast(t("common.saved"), "success");
    await refreshAll();
  }

  async function helperRestart() {
    if (!(await confirmDialog({ title: t("server.helper_restart"), message: t("dash.helper_banner") }))) return;
    toast(t("loading"), "info", 2000);
    try {
      await request("api/server/restart-helper", { method: "POST", csrf: true, body: {} });
      toast(t("common.applied"), "success");
    } finally { await refreshAll(); }
  }

  async function loadDiagnostics() {
    const data = await request("api/diagnostics");
    S.checks = data.checks;
    const box = document.getElementById("diag-box");
    if (box) box.innerHTML = renderChecks(S.checks);
    if (S.route.name === "wizard") render();
    toast(data.ok ? t("server.all_ok") : t("server.has_errors"), data.ok ? "success" : "warn");
  }

  // ── клиенты ─────────────────────────────────────────────────────────
  function openAddClient() {
    openModal({
      title: t("clients.add"), wide: true,
      body: `<form class="form" id="add-client-form">
        <div class="grid two">
          <label>${esc(t("name"))}<input name="name" required maxlength="64" placeholder="${esc(t("client.name_ph"))}"></label>
          <label>${esc(t("ip"))}<input name="ip" placeholder="${esc(t("client.ip_auto"))}"></label>
          <label class="wide">${esc(t("client.config_mode"))}
            <select name="config_mode">
              <option value="full">${esc(t("client.mode.full"))}</option>
              <option value="split">${esc(t("client.mode.split"))}</option>
              <option value="custom">${esc(t("client.mode.custom"))}</option>
            </select></label>
          <label>${esc(t("client.keepalive"))}<input name="keepalive" type="number" min="0" max="3600" value="${esc((S.settings.server || {}).keepalive || 25)}"></label>
          <label>${esc(t("client.expires_at"))}<input name="expires_at" type="date"></label>
          <label class="wide">${esc(t("server.lan_routes"))}<input name="allowed_ips" placeholder="192.168.1.0/24"></label>
          <label class="wide">${esc(t("common.more"))} AllowedIPs<input name="config_allowed" placeholder="0.0.0.0/0"></label>
          <label class="wide">${esc(t("note"))}<input name="note" maxlength="500" placeholder="${esc(t("client.note_ph"))}"></label>
        </div>
        <label class="check-line"><input type="checkbox" name="psk"> ${esc(t("client.psk_generate"))}</label>
        <label class="check-line"><input type="checkbox" name="mode_client"> ${esc(t("client.mode_client"))}</label>
        <label class="wide" id="pubkey-row" hidden>${esc(t("client.public_key"))}<input name="public_key" placeholder="base64 32 bytes"></label>
        <div class="row gap">
          <button class="btn primary" type="submit">${esc(t("add"))}</button>
          <button class="btn" type="button" data-close>${esc(t("cancel"))}</button>
        </div></form>`,
      onMount(m) {
        const form = m.querySelector("#add-client-form");
        const modeClient = form.querySelector('[name="mode_client"]');
        const pubRow = m.querySelector("#pubkey-row");
        modeClient.addEventListener("change", () => { pubRow.hidden = !modeClient.checked; });
        form.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const fd = new FormData(form);
          const body = {
            name: fd.get("name"), ip: fd.get("ip") || null, keepalive: Number(fd.get("keepalive") || 25),
            allowed_ips: splitList(fd.get("allowed_ips")), config_allowed: splitList(fd.get("config_allowed")),
            config_mode: fd.get("config_mode"), note: fd.get("note") || "",
            expires_at: dateToTs(fd.get("expires_at")),
            psk: fd.get("psk") ? "generate" : "",
            mode: modeClient.checked ? "client" : "server",
            public_key: fd.get("public_key") || "",
          };
          try {
            const data = await request("api/clients", { method: "POST", csrf: true, body });
            closeModal();
            toast(t("common.saved"), "success");
            await refreshAll();
            go("clients", data.client.id);
          } catch (err) { fail(err); }
        });
      },
    });
  }

  async function revealClient(id) {
    const data = await request(`api/clients/${id}/reveal`, { method: "POST", csrf: true, body: {} });
    S.revealed[id] = data;
    render();
    toast(t("success"), "success", 2000);
  }

  async function rotateClient(id) {
    if (!(await confirmDialog({ title: t("rotate"), message: t("client.rotate_hint"), danger: true, confirmText: t("rotate") }))) return;
    const data = await request(`api/clients/${id}/rotate`, { method: "POST", csrf: true, body: {} });
    delete S.revealed[id];
    toast(t("common.applied"), "success");
    await refreshAll();
  }

  async function duplicateClient(id) {
    const data = await request(`api/clients/${id}/duplicate`, { method: "POST", csrf: true, body: {} });
    toast(t("common.saved"), "success");
    await refreshAll();
    go("clients", data.client.id);
  }

  async function deleteClient(id) {
    const c = (S.status.clients || []).find((x) => x.id === id);
    if (!(await confirmDialog({ title: t("delete"), message: `${c ? c.name : ""}. ${t("common.confirm_delete")}`, danger: true, confirmText: t("delete") }))) return;
    await request(`api/clients/${id}`, { method: "DELETE", csrf: true });
    delete S.revealed[id];
    toast(t("success"), "success");
    if (S.route.name === "clients" && S.route.param === id) go("clients");
    await refreshAll();
  }

  function openImportKey(id) {
    openModal({
      title: t("client.import_key"),
      body: `<form class="form" id="import-key-form">
        <p class="muted">${esc(t("client.import_key_hint"))}</p>
        <label>${esc(t("client.private_key"))}<input name="private_key" required autocomplete="off" spellcheck="false"></label>
        <label>${esc(t("client.psk"))} (${esc(t("common.auto"))})<input name="psk" autocomplete="off"></label>
        <div class="row gap"><button class="btn primary" type="submit">${esc(t("save"))}</button>
          <button class="btn" type="button" data-close>${esc(t("cancel"))}</button></div></form>`,
      onMount(m) {
        m.querySelector("#import-key-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const fd = new FormData(ev.target);
          const body = { private_key: (fd.get("private_key") || "").trim() };
          const psk = (fd.get("psk") || "").trim();
          if (psk) body.psk = psk;
          try {
            await request(`api/clients/${id}/key`, { method: "POST", csrf: true, body });
            closeModal();
            toast(t("common.saved"), "success");
            await refreshAll();
          } catch (err) { fail(err); }
        });
      },
    });
  }

  async function bulk(mode) {
    const ids = Array.from(S.selected);
    if (!ids.length) return;
    if (mode === "delete" && !(await confirmDialog({ title: t("delete"), message: `×${ids.length}. ${t("common.confirm_delete")}`, danger: true, confirmText: t("delete") }))) return;
    await request("api/clients/bulk", { method: "POST", csrf: true, body: { action: mode, ids } });
    S.selected.clear();
    toast(t("common.applied"), "success");
    await refreshAll();
  }

  function openImport() {
    openModal({
      title: t("clients.import"), wide: true,
      body: `<form class="form" id="import-form">
        <p class="muted">JSON (список клиентов) или CSV (name,ip,public_key,private_key,psk,allowed_ips,dns,...).</p>
        <label>Файл<input type="file" id="import-file" accept=".json,.csv,text/csv,application/json"></label>
        <label>Или вставьте текст<textarea name="data" rows="10" spellcheck="false"></textarea></label>
        <div class="row gap"><button class="btn primary" type="submit">${esc(t("clients.import"))}</button>
          <button class="btn" type="button" data-close>${esc(t("cancel"))}</button></div></form>`,
      onMount(m) {
        m.querySelector("#import-file").addEventListener("change", async (ev) => {
          const f = ev.target.files[0];
          if (f) m.querySelector("textarea").value = await f.text();
        });
        m.querySelector("#import-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const raw = new FormData(ev.target).get("data") || "";
          try {
            const data = await request("api/import", { method: "POST", csrf: true, body: { format: "auto", data: raw } });
            closeModal();
            toast(`${t("success")}: +${data.created}, skip ${data.skipped}, err ${data.errors.length}`, data.errors.length ? "warn" : "success", 6000);
            await refreshAll();
          } catch (err) { fail(err); }
        });
      },
    });
  }

  async function exportClients() {
    const fmt = await chooseExportFormat();
    if (!fmt) return;
    const res = await fetch(eUrl(`api/export?format=${fmt}`), { headers: { "Accept": "application/json", "X-WireGuard-CSRF": S.auth.csrf } });
    if (!res.ok) throw new ApiError(res.status, "export", t("err.internal"));
    const blob = await res.blob();
    downloadBlob(blob, `wireguard-clients.${fmt}`);
  }

  function chooseExportFormat() {
    return new Promise((resolve) => {
      const m = openModal({
        title: t("clients.export"),
        body: `<p class="muted">Приватные ключи не включаются. Для полного бэкапа используйте «Настройки → Резервная копия».</p>
          <div class="row gap"><button class="btn primary" data-fmt="json">JSON</button><button class="btn" data-fmt="csv">CSV</button>
          <button class="btn ghost" data-cancel>${esc(t("cancel"))}</button></div>`,
        onMount(el) {
          el.querySelectorAll("[data-fmt]").forEach((b) => b.addEventListener("click", () => { closeModal(); resolve(b.dataset.fmt); }));
          el.querySelector("[data-cancel]").addEventListener("click", () => { closeModal(); resolve(null); });
        },
      });
    });
  }

  // ── настройки / бэкап ──────────────────────────────────────────────
  async function downloadBackup() {
    const keys = document.getElementById("backup-keys") && document.getElementById("backup-keys").checked;
    const data = await request("api/backup", { method: "POST", csrf: true, body: { include_secrets: !!keys } });
    downloadBlob(new Blob([JSON.stringify(data, null, 1)], { type: "application/json" }), `wireguard-backup-${new Date().toISOString().slice(0, 10)}.json`);
    toast(t("success"), "success");
  }

  function openRestore() {
    openModal({
      title: t("settings.restore"),
      body: `<form class="form" id="restore-form">
        <p class="muted">${esc(t("settings.restore_hint"))}</p>
        <input type="file" id="restore-file" accept=".json,application/json">
        <div class="row gap"><button class="btn primary" type="submit">${esc(t("settings.restore_apply"))}</button>
          <button class="btn" type="button" data-close>${esc(t("cancel"))}</button></div></form>`,
      onMount(m) {
        m.querySelector("#restore-form").addEventListener("submit", async (ev) => {
          ev.preventDefault();
          const f = m.querySelector("#restore-file").files[0];
          if (!f) { toast(t("common.required"), "warn"); return; }
          let data;
          try { data = JSON.parse(await f.text()); } catch (e) { toast(t("err.bad_backup"), "error"); return; }
          if (!(await confirmDialog({ title: t("settings.restore"), message: t("settings.restore_hint"), danger: true, confirmText: t("settings.restore_apply") }))) return;
          try {
            await request("api/restore", { method: "POST", csrf: true, body: { data } });
            closeModal();
            toast(t("common.applied"), "success");
            await refreshAll();
          } catch (err) { fail(err); }
        });
      },
    });
  }

  async function factoryReset() {
    const ok = await new Promise((resolve) => {
      openModal({
        title: t("settings.factory"),
        body: `<p class="muted">${esc(t("settings.factory_hint"))}</p>
          <label>RESET<input id="factory-word" autocomplete="off"></label>
          <div class="row gap"><button class="btn danger" id="factory-go">${esc(t("settings.factory_do"))}</button>
          <button class="btn" data-close>${esc(t("cancel"))}</button></div>`,
        onMount(m) { m.querySelector("#factory-go").addEventListener("click", () => { const v = m.querySelector("#factory-word").value; closeModal(); resolve(v === "RESET"); }); },
      });
    });
    if (!ok) return;
    await request("api/factory-reset", { method: "POST", csrf: true, body: { confirm: "RESET" } });
    toast(t("common.applied"), "success");
    S.wizard = null;
    await refreshAll();
  }

  // ── мастер ──────────────────────────────────────────────────────────
  function readWizardInputs() {
    const w = wizardData();
    const map = { "w-endpoint": "endpoint", "w-port": "port", "w-subnet": "subnet", "w-address": "address",
      "w-dns": "dns", "w-mtu": "mtu", "w-lan": "lan_routes" };
    Object.entries(map).forEach(([id, key]) => {
      const el = document.getElementById(id);
      if (el) w.data[key] = el.value;
    });
    const nat = document.getElementById("w-nat");
    const auto = document.getElementById("w-autostart");
    if (nat) w.data.nat = nat.checked;
    if (auto) w.data.autostart = auto.checked;
  }

  function wizardNext() {
    readWizardInputs();
    if (S.wizard.step < 5) { S.wizard.step += 1; render(); }
  }

  function wizardBack() {
    readWizardInputs();
    if (S.wizard.step > 1) { S.wizard.step -= 1; render(); }
  }

  async function wizardRun() {
    const w = wizardData();
    const d = w.data;
    const body = { server: {
      endpoint: d.endpoint, port: Number(d.port), subnet: d.subnet, address: d.address,
      dns: splitList(d.dns), mtu: Number(d.mtu), nat: !!d.nat, autostart: !!d.autostart,
      lan_routes: splitList(d.lan_routes),
    } };
    const out = document.getElementById("wizard-result");
    try {
      if (out) out.innerHTML = `<p class="muted">${esc(t("loading"))}</p>`;
      await request("api/settings", { method: "PUT", csrf: true, body });
      await request("api/server/start", { method: "POST", csrf: true, body: {} });
      await request("api/wizard", { method: "POST", csrf: true, body: { done: true } });
      toast(t("wizard.done"), "success");
      if (out) out.innerHTML = `<div class="banner ok">${icon("check")}<span>${esc(t("wizard.done"))}. ${esc(t("wizard.finish_hint"))}</span></div>`;
      await refreshAll();
      setTimeout(() => go("overview"), 800);
    } catch (e) {
      if (out) out.innerHTML = `<div class="banner err">${icon("alert")}<span>${esc(errText(e))}</span></div>`;
      throw e;
    }
  }

  async function wizardSkip() {
    await request("api/wizard", { method: "POST", csrf: true, body: { done: true } });
    await refreshAll();
  }

  // ── логи ────────────────────────────────────────────────────────────
  async function loadLogs() {
    if (S.logs.source === "audit") {
      const data = await request("api/audit?limit=200");
      S.audit = data.items;
      S.logs.loadedFor = "audit";
    } else {
      const data = await request(`api/logs?source=${S.logs.source}&lines=300`);
      S.logs.lines = data.lines;
      S.logs.loadedFor = S.logs.source;
    }
    render();
  }

  function downloadLogs() {
    const text = S.logs.lines.join("\n");
    downloadBlob(new Blob([text], { type: "text/plain" }), `wireguard-${S.logs.source}.log`);
  }

  // ── после рендера ───────────────────────────────────────────────────
  async function afterRender() {
    try {
      if (S.route.name === "server") {
        if (!S.network) {
          S.network = await request("api/network");
          if (S.route.name === "server") { render(); return; }
        }
        if (!S.checks) { S.checks = (await request("api/diagnostics")).checks; }
        const box = document.getElementById("diag-box");
        if (box) box.innerHTML = renderChecks(S.checks);
        const nets = (S.network && S.network.networks) || [];
        const list = document.querySelector(".netlist");
        if (list && !list.children.length && nets.length) {
          list.innerHTML = nets.map((n) => `<li><code>${esc(n.network)}</code><span class="muted">${esc(n.dev)}</span>
            <button class="btn tiny ghost" data-action="add-lan" data-net="${esc(n.network)}">+ LAN</button></li>`).join("");
        }
      } else if (S.route.name === "stats") {
        if (!S.statsClient && S.status.clients.length) S.statsClient = S.status.clients[0].id;
        if (!S.stats || S.stats.cid !== S.statsClient || S.stats.range !== S.range) {
          if (S.statsClient) {
            const data = await request(`api/clients/${S.statsClient}/stats?range=${S.range}`);
            S.stats = { ...data, cid: S.statsClient };
          }
        }
        const box = document.getElementById("stats-chart");
        if (box && S.stats) {
          chart(box, S.stats.points);
          const totals = document.getElementById("stats-totals");
          if (totals) totals.innerHTML = `↓ ${fmtBytes(S.stats.totals.rx)} · ↑ ${fmtBytes(S.stats.totals.tx)}`;
        }
      } else if (S.route.name === "clients" && S.route.param) {
        const c = (S.status.clients || []).find((x) => x.id === S.route.param);
        if (c && S.tab === "stats") {
          const key = S.route.param + ":" + S.clientStatsRange;
          if (!S.clientStats[key]) {
            S.clientStats[key] = await request(`api/clients/${c.id}/stats?range=${S.clientStatsRange}`);
          }
          const box = document.getElementById("client-chart");
          if (box) chart(box, S.clientStats[key].points);
        }
        if (c && S.tab === "config" && c.has_private && !S.revealed[c.id]) {
          const data = await request(`api/clients/${c.id}/config`);
          const pre = document.getElementById("masked-config");
          if (pre && data.available) pre.textContent = data.config;
          else if (pre && !data.available) pre.textContent = data.message || t("client.no_private");
        }
      } else if (S.route.name === "wizard") {
        if (S.wizard && S.wizard.step === 1 && !S.checks) {
          S.checks = (await request("api/diagnostics")).checks;
          const box = document.getElementById("diag-box");
          if (box) box.innerHTML = renderChecks(S.checks);
        }
      } else if (S.route.name === "logs") {
        const need = S.logs.source === "audit" ? S.logs.loadedFor !== "audit" : S.logs.loadedFor !== S.logs.source;
        if (need) await loadLogs();
      }
    } catch (e) {
      if (!e || e.status !== 401) console.warn(e);
    }
  }

  // ── live ────────────────────────────────────────────────────────────
  function connectSSE() {
    if (S.es) { try { S.es.close(); } catch (e) { /* noop */ } }
    const es = new EventSource(eUrl("api/events"));
    S.es = es;
    es.onopen = () => { S.connected = true; updateHeader(); if (S.pollTimer) { clearInterval(S.pollTimer); S.pollTimer = null; } };
    es.onerror = () => {
      S.connected = false; updateHeader();
      if (!S.pollTimer) S.pollTimer = setInterval(async () => {
        try { const st = await request("api/status"); applyStatus(st); } catch (e) { /* keep trying */ }
      }, 5000);
      if (es.readyState === EventSource.CLOSED) {
        setTimeout(connectSSE, 5000);
      }
    };
    es.addEventListener("hello", (ev) => { try { applyStatus(JSON.parse(ev.data)); } catch (e) { /* noop */ } });
    es.addEventListener("stats.tick", (ev) => { try { applyTick(JSON.parse(ev.data)); } catch (e) { /* noop */ } });
    es.addEventListener("peer.update", (ev) => { try { applyPeer(JSON.parse(ev.data)); } catch (e) { /* noop */ } });
    es.addEventListener("server.state", () => { refreshStatus(); });
    es.addEventListener("audit.append", () => {
      if (S.route.name === "logs" && S.logs.source === "audit") loadLogs();
    });
    es.addEventListener("ping", () => { S.connected = true; updateHeader(); });
  }

  async function refreshStatus() {
    try { applyStatus(await request("api/status")); } catch (e) { /* noop */ }
  }

  function signature() {
    if (!S.status) return "";
    return [S.status.server.running, S.status.server.helper_ok, S.status.clients.length,
      S.status.server.pending_apply].join("|");
  }

  function applyStatus(payload) {
    const before = signature();
    S.status = payload;
    if (S.settings && payload.server) {
      // сохраняем актуальные публичные поля сервера, не затирая черновик формы
    }
    if (signature() !== before) { render(); return; }
    updateHeader();
    updateLiveDom();
  }

  function applyTick(d) {
    if (!S.status) return;
    S.status.server.running = d.server.running;
    S.status.server.helper_ok = d.server.helper_ok;
    S.status.server.uptime = d.server.uptime;
    S.status.server.listen_port = d.server.listen_port;
    (S.status.clients || []).forEach((c) => {
      const p = d.peers[c.id];
      if (p) {
        c.live.online = p.online; c.live.handshake = p.handshake;
        c.live.rx = p.rx; c.live.tx = p.tx;
        c.live.rx_rate = p.rx_rate; c.live.tx_rate = p.tx_rate;
      } else {
        c.live.online = false; c.live.rx_rate = 0; c.live.tx_rate = 0;
      }
    });
    const sum = S.status.summary;
    sum.online = S.status.clients.filter((c) => c.live.online).length;
    sum.rx = S.status.clients.reduce((a, c) => a + c.live.rx, 0);
    sum.tx = S.status.clients.reduce((a, c) => a + c.live.tx, 0);
    sum.rx_rate = S.status.clients.reduce((a, c) => a + c.live.rx_rate, 0);
    sum.tx_rate = S.status.clients.reduce((a, c) => a + c.live.tx_rate, 0);
    updateHeader();
    updateLiveDom();
  }

  function applyPeer(p) {
    if (!S.status) return;
    S.status.clients.forEach((c) => {
      if (c.id === p.id) {
        c.live.online = p.online; c.live.handshake = p.handshake;
        c.live.endpoint = p.endpoint; c.live.rx = p.rx; c.live.tx = p.tx;
      }
    });
    updateLiveDom();
  }

  function updateLiveDom() {
    const sum = S.status.summary;
    document.querySelectorAll('[data-live="online"]').forEach((e) => { e.textContent = `${sum.online} / ${sum.clients}`; });
    document.querySelectorAll('[data-live="rx"]').forEach((e) => { e.textContent = fmtBytes(sum.rx); });
    document.querySelectorAll('[data-live="tx"]').forEach((e) => { e.textContent = fmtBytes(sum.tx); });
    document.querySelectorAll('[data-live="online-badge"]').forEach((e) => { e.textContent = `${sum.online} ${t("online")}`; });
    (S.status.clients || []).forEach((c) => {
      const row = document.getElementById("client-row-" + c.id);
      if (row) {
        const hs = row.querySelector('[data-live="hs"]');
        if (hs) hs.textContent = c.live.handshake ? fmtAgo(c.live.handshake) : "—";
        const rate = row.querySelector('[data-live="rate"]');
        if (rate) rate.textContent = fmtRate(c.live.rx_rate + c.live.tx_rate);
        const dot = row.querySelector(".online-dot");
        if (dot) dot.classList.toggle("on", !!c.live.online);
      }
    });
    if (S.route.name === "clients" && S.route.param) {
      const c = (S.status.clients || []).find((x) => x.id === S.route.param);
      if (c) {
        document.querySelectorAll('[data-client-live="rx"]').forEach((e) => { e.textContent = fmtBytes(c.live.rx); });
        document.querySelectorAll('[data-client-live="tx"]').forEach((e) => { e.textContent = fmtBytes(c.live.tx); });
      }
    }
  }

  function splitList(value) {
    return String(value || "").split(",").map((x) => x.trim()).filter(Boolean);
  }
  function tsToDate(ts) {
    if (!ts) return "";
    const d = new Date(ts * 1000);
    const p = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  }
  function dateToTs(value) {
    if (!value) return 0;
    return Math.floor(new Date(value + "T23:59:59").getTime() / 1000);
  }

  // ── формы ───────────────────────────────────────────────────────────
  async function onSubmit(e) {
    const form = e.target;
    if (!form.dataset || !form.dataset.form) return;
    e.preventDefault();
    const fd = new FormData(form);
    try {
      if (form.dataset.form === "client-edit") {
        const id = form.dataset.id;
        const body = {
          name: fd.get("name"), ip: fd.get("ip") || undefined,
          config_mode: fd.get("config_mode"), keepalive: Number(fd.get("keepalive") || 25),
          allowed_ips: splitList(fd.get("allowed_ips")), config_allowed: splitList(fd.get("config_allowed")),
          dns: splitList(fd.get("dns")), enabled: !!fd.get("enabled"),
          expires_at: dateToTs(fd.get("expires_at")), note: fd.get("note") || "",
        };
        if (fd.get("psk_clear")) body.psk = "";
        else if (fd.get("psk_generate")) body.psk = "generate";
        else if ((fd.get("psk") || "").trim()) body.psk = (fd.get("psk") || "").trim();
        Object.keys(body).forEach((k) => body[k] === undefined && delete body[k]);
        await request(`api/clients/${id}`, { method: "PATCH", csrf: true, body });
        toast(t("common.saved"), "success");
        await refreshAll();
      } else if (form.dataset.form === "server") {
        await saveServer(false);
        toast(t("common.applied"), "success");
      } else if (form.dataset.form === "app-settings") {
        const body = { app: {
          online_threshold: Number(fd.get("online_threshold")), retention_days: Number(fd.get("retention_days")),
          raw_hours: Number(fd.get("raw_hours")), lang: fd.get("lang"),
        } };
        await request("api/settings", { method: "PUT", csrf: true, body });
        toast(t("common.saved"), "success");
        await refreshAll();
      }
    } catch (err) { fail(err); }
  }

  // ── старт ───────────────────────────────────────────────────────────
  document.addEventListener("DOMContentLoaded", () => {
    const saved = localStorage.getItem("sv.lang");
    const auto = (navigator.language || "ru").toLowerCase().startsWith("en") ? "en" : "ru";
    I18N.setLang(saved || auto);
    applyTheme(localStorage.getItem("sv.theme") || "auto");
    loadAll();
  });
})();
