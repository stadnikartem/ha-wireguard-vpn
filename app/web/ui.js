/* WireGuard VPN 1.0 — DOM/UI-хелперы без внешних библиотек. */
(function () {
  const t = window.SV_I18N.t;
  const root = () => document.getElementById("modal-root");
  const toasts = () => document.getElementById("toasts");

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function h(tag, attrs, children) {
    const node = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => {
      if (v === null || v === undefined || v === false) return;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "html") node.innerHTML = v;
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (v === true) node.setAttribute(k, "");
      else node.setAttribute(k, v);
    });
    (Array.isArray(children) ? children : children ? [children] : []).forEach((c) => {
      if (c === null || c === undefined) return;
      node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function fmtBytes(value) {
    let n = Number(value) || 0;
    const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? Math.round(n) : n.toFixed(n >= 100 ? 0 : 1)) + " " + units[i];
  }

  function fmtRate(value) {
    return fmtBytes(value) + "/с";
  }

  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(sec / 86400), hh = Math.floor((sec % 86400) / 3600),
      mm = Math.floor((sec % 3600) / 60), ss = sec % 60;
    if (d) return d + " " + t("days") + " " + hh + " " + t("hours");
    if (hh) return hh + " " + t("hours") + " " + mm + " " + t("minutes");
    if (mm) return mm + " " + t("minutes");
    return ss + " " + t("seconds");
  }

  function fmtAgo(ts) {
    if (!ts) return "—";
    const diff = Math.max(0, Math.floor(Date.now() / 1000 - Number(ts)));
    if (diff < 5) return "только что";
    if (diff < 60) return diff + " " + t("seconds") + " " + (window.SV_I18N.lang === "en" ? "ago" : "назад");
    if (diff < 3600) return Math.floor(diff / 60) + " " + t("minutes") + " " + (window.SV_I18N.lang === "en" ? "ago" : "назад");
    if (diff < 86400) return Math.floor(diff / 3600) + " " + t("hours") + " " + (window.SV_I18N.lang === "en" ? "ago" : "назад");
    return fmtDate(ts);
  }

  function fmtDate(ts) {
    if (!ts) return "—";
    const d = new Date(Number(ts) * 1000);
    return d.toLocaleString(window.SV_I18N.lang === "en" ? "en-GB" : "ru-RU",
      { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
  }

  function fmtExpires(ts) {
    if (!ts) return t("common.unlimited");
    const d = new Date(Number(ts) * 1000);
    return d.toLocaleDateString(window.SV_I18N.lang === "en" ? "en-GB" : "ru-RU",
      { day: "2-digit", month: "2-digit", year: "numeric" });
  }

  function toast(message, kind, timeout) {
    const box = toasts();
    if (!box) return;
    const node = h("div", { class: "toast " + (kind || "info"), role: "status" }, [
      h("span", { text: message }),
      h("button", { class: "toast-x", type: "button", "aria-label": t("close"), text: "×" }),
    ]);
    node.querySelector("button").addEventListener("click", () => node.remove());
    box.appendChild(node);
    setTimeout(() => { node.classList.add("leaving"); setTimeout(() => node.remove(), 250); }, timeout || 4200);
  }

  function openModal(opts) {
    closeModal();
    const overlay = h("div", { class: "overlay", role: "dialog", "aria-modal": "true" });
    overlay.innerHTML = `
      <div class="modal ${opts.wide ? "wide" : ""}">
        <header class="modal-head">
          <h2>${esc(opts.title || "")}</h2>
          <button type="button" class="icon-btn" data-close aria-label="${esc(t("close"))}">×</button>
        </header>
        <div class="modal-body">${opts.body || ""}</div>
        ${opts.footer ? `<footer class="modal-foot">${opts.footer}</footer>` : ""}
      </div>`;
    root().appendChild(overlay);
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay || e.target.closest("[data-close]")) closeModal();
    });
    const focusable = overlay.querySelector("input,select,textarea,button");
    if (focusable) setTimeout(() => focusable.focus(), 30);
    if (opts.onMount) opts.onMount(overlay);
    return overlay;
  }

  function closeModal() {
    const r = root();
    if (r) r.innerHTML = "";
  }

  function confirmDialog(opts) {
    return new Promise((resolve) => {
      const overlay = openModal({
        title: opts.title || t("confirm"),
        body: `<p class="modal-text">${esc(opts.message || "")}</p>`,
        footer: `<button type="button" class="btn" data-cancel>${esc(opts.cancelText || t("cancel"))}</button>
                 <button type="button" class="btn ${opts.danger ? "danger" : "primary"}" data-ok>${esc(opts.confirmText || t("confirm"))}</button>`,
      });
      overlay.querySelector("[data-cancel]").addEventListener("click", () => { closeModal(); resolve(false); });
      overlay.querySelector("[data-ok]").addEventListener("click", () => { closeModal(); resolve(true); });
      overlay.addEventListener("click", (e) => {
        if (e.target === overlay) resolve(false);
      });
    });
  }

  function copyText(text) {
    const done = () => toast(t("copied"), "success");
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); done(); } catch (e) { /* noop */ }
    area.remove();
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 500);
  }

  function icon(name) {
    const paths = {
      overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
      clients: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
      subs: '<path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="2"/><path d="M19 14v2"/>',
      server: '<rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 6.5h.01M6 17.5h.01"/>',
      stats: '<path d="M3 3v18h18"/><path d="M7 15l4-5 3 3 5-7"/>',
      logs: '<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/>',
      settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
      wizard: '<path d="M12 2l2.4 7.4H22l-6.2 4.5 2.4 7.4L12 16.8 5.8 21.3l2.4-7.4L2 9.4h7.6z"/>',
      back: '<path d="M19 12H5"/><path d="M12 19l-7-7 7-7"/>',
      add: '<path d="M12 5v14M5 12h14"/>',
      copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
      refresh: '<path d="M23 4v6h-6"/><path d="M1 20v-6h6"/><path d="M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15"/>',
      trash: '<path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>',
      edit: '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.1 2.1 0 0 1 3 3L12 15l-4 1 1-4z"/>',
      key: '<circle cx="7.5" cy="15.5" r="5.5"/><path d="M21 2l-9.6 9.6"/><path d="M15.5 7.5l3 3L21 8l-3-3"/>',
      download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
      qr: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM21 14v3M14 21h3M21 21h.01"/>',
      check: '<path d="M20 6L9 17l-5-5"/>',
      alert: '<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
      play: '<path d="M5 3l14 9-14 9z"/>',
      stop: '<rect x="5" y="5" width="14" height="14" rx="1"/>',
      restart: '<path d="M23 4v6h-6"/><path d="M1 20v-6h6"/><path d="M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15"/>',
    };
    return `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name] || ""}</svg>`;
  }

  function chart(container, points, opts) {
    opts = opts || {};
    if (!container) return;
    const width = Math.max(320, container.clientWidth || 640);
    const height = opts.height || 220;
    const pad = { l: 54, r: 14, t: 16, b: 26 };
    const innerW = width - pad.l - pad.r;
    const innerH = height - pad.t - pad.b;
    if (!points || points.length < 2) {
      container.innerHTML = `<div class="chart-empty">${esc(opts.empty || t("stats.empty"))}</div>`;
      return;
    }
    const max = Math.max(1, ...points.map((p) => Math.max(p.rx || 0, p.tx || 0)));
    const xs = (i) => pad.l + (innerW * i) / (points.length - 1);
    const ys = (v) => pad.t + innerH - (innerH * v) / max;
    const line = (key) => points.map((p, i) => `${i ? "L" : "M"}${xs(i).toFixed(1)},${ys(p[key] || 0).toFixed(1)}`).join(" ");
    const area = (key) => `${line(key)} L${xs(points.length - 1)},${pad.t + innerH} L${pad.l},${pad.t + innerH} Z`;
    const grid = [0, 0.25, 0.5, 0.75, 1].map((f) => {
      const y = pad.t + innerH * f;
      return `<line x1="${pad.l}" y1="${y}" x2="${width - pad.r}" y2="${y}" class="grid"/>` +
        `<text x="${pad.l - 8}" y="${y + 4}" text-anchor="end" class="axis">${esc(fmtBytes(max * (1 - f)))}</text>`;
    }).join("");
    const ticks = [0, Math.floor(points.length / 2), points.length - 1].map((i) => {
      const d = new Date(points[i].ts * 1000);
      const label = d.toLocaleTimeString(window.SV_I18N.lang === "en" ? "en-GB" : "ru-RU", { hour: "2-digit", minute: "2-digit" });
      return `<text x="${xs(i)}" y="${height - 8}" text-anchor="middle" class="axis">${esc(label)}</text>`;
    }).join("");
    container.innerHTML = `<svg class="chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(t("traffic"))}">
      ${grid}
      <path d="${area("rx")}" class="area rx"/>
      <path d="${line("rx")}" class="line rx"/>
      <path d="${line("tx")}" class="line tx"/>
      ${ticks}
    </svg>
    <div class="chart-legend"><span class="dot rx"></span>${esc(t("stats.rx"))}<span class="dot tx"></span>${esc(t("stats.tx"))}</div>`;
  }

  function badge(text, kind) {
    return `<span class="badge ${kind || ""}">${esc(text)}</span>`;
  }

  window.SVUI = { esc, h, fmtBytes, fmtRate, fmtDuration, fmtAgo, fmtDate, fmtExpires, toast,
    openModal, closeModal, confirmDialog, copyText, downloadBlob, icon, chart, badge };
})();
