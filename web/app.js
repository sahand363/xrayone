"use strict";
let lang = localStorage.getItem("xo_lang") || "en";
if (!T[lang]) lang = "en";
const langMeta = (c) => XO_LANGS.find((l) => l[0] === c) || XO_LANGS[0];
const locale = () => ({ fa: "fa-IR", en: "en-GB", zh: "zh-CN" }[lang] || lang);
const sep = () => t("listSep");
const t = (k) => (T[lang] && T[lang][k]) || T.en[k] || k;
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let state = { status: null, inbounds: [], host: "", job: null, view: "overview", sel: new Set() };

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = langMeta(lang)[3] ? "rtl" : "ltr";
  document.querySelectorAll("[data-t]").forEach((el) => (el.textContent = t(el.dataset.t)));
  document.querySelectorAll("[data-qm]").forEach((el) => (el.innerHTML = qm(el.dataset.qm)));
  $("#themeBtn").title = t("themeT");
  langPickers.forEach((p) => p.set(lang, t("langT"), t("langQ")));
  render();
}

async function api(method, url, body) {
  const r = await fetch(url, {
    method, credentials: "same-origin",
    headers: { "X-XO": "1", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (r.status === 401 && url !== "api/login") { showLogin(); throw new Error("login"); }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.error) || r.statusText);
  return data;
}

function toast(msg) {
  const el = $("#toast"); el.textContent = msg; el.classList.remove("hidden");
  clearTimeout(toast._t); toast._t = setTimeout(() => el.classList.add("hidden"), 2600);
}
const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { if (e.message !== "login") toast(e.message); } };

function fmtBytes(n) {
  n = Number(n || 0); const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(n < 10 ? 2 : 1) : n) + " " + u[i];
}

// a "?" that shows a short explanation on hover or tap
document.addEventListener("click", (e) => { const q = e.target.closest(".qm"); if (q) { e.preventDefault(); q.focus(); } });
// explanations live behind a "?" next to the card's title: an element
// <p data-hint="key"> becomes that "?" (MutationObserver, so modals and
// re-rendered cards get it too)
function hintify(root) {
  if (!root || !root.querySelectorAll) return;
  const els = root.matches && root.matches("[data-hint]") ? [root] : [...root.querySelectorAll("[data-hint]")];
  els.forEach((el) => {
    const k = el.dataset.hint, box = el.closest(".card, #modalBody, .view"), h = box && box.querySelector(box.matches(".view") ? "h2" : "h3");
    const q = document.createElement("span"); q.className = "hq"; q.dataset.qm = k; q.innerHTML = qm(k);
    if (h) { if (!h.querySelector(`[data-qm="${k}"]`)) h.appendChild(q); el.remove(); } else el.replaceWith(q);
  });
}
new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => n.nodeType === 1 && hintify(n)))).observe(document.documentElement, { childList: true, subtree: true });
function qm(key) { return `<span class="qm" tabindex="0" role="note" aria-label="${esc(t(key))}" data-tip="${esc(t(key))}">?</span>`; }

// ---------- login ----------
function showLogin() { $("#app").classList.add("hidden"); $("#login").classList.remove("hidden"); }
$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api("POST", "api/login", { user: f.get("user"), pass: f.get("pass") });
    $("#loginErr").textContent = ""; e.target.reset(); boot();
  } catch (err) { $("#loginErr").textContent = err.message; }
});
$("#logoutBtn").onclick = guard(async () => { await api("POST", "api/logout"); showLogin(); });
// ---------- theme picker (palette, mode, high contrast; kept in this browser) ----------
function renderThemePop() {
  const c = xoTheme.get(), pop = $("#thPop");
  pop.innerHTML = `<div class="lbl">${t("thPal")}</div>
    <div class="thsw">${XO_PALS.map(([k, col]) => `<button type="button" data-pal="${k}" title="${esc(t("thP_" + k))}" class="${c.pal === k && !c.acc ? "on" : ""}" style="background:${col}"></button>`).join("")}</div>
    <div class="lbl">${t("thMode")}</div>
    <div class="thmode">${["auto", "light", "dark", "black"].map((m) => `<button type="button" data-mode="${m}" class="${c.mode === m ? "on" : ""}">${t("thM_" + m)}</button>`).join("")}</div>
    <div class="throw"><label><input type="checkbox" id="thHc"${c.hc ? " checked" : ""}> ${t("thHc")}</label></div>`;
}
$("#themeBtn").onclick = (e) => { e.stopPropagation(); const pop = $("#thPop"); if (pop.classList.toggle("hidden")) return; renderThemePop(); };
$("#thPop").addEventListener("click", (e) => {
  e.stopPropagation();
  const b = e.target.closest("button"); if (!b) return;
  if (b.dataset.pal) xoTheme.set({ pal: b.dataset.pal, acc: "" });
  else if (b.dataset.mode) xoTheme.set({ mode: b.dataset.mode });
  renderThemePop();
});
$("#thPop").addEventListener("change", (e) => { if (e.target.id === "thHc") xoTheme.set({ hc: e.target.checked }); });
document.addEventListener("click", () => $("#thPop").classList.add("hidden"));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#thPop").classList.add("hidden"); });
// charts are drawn with the theme's colours: draw them again when it changes
xoTheme.onChange(() => { if (live.pts.length) { drawLive(); drawSpark(); } if (daily.last) drawDaily(daily.last); });
const langPickers = [...document.querySelectorAll(".lang-slot")].map((slot) => XOLang.mount(slot, XO_LANGS, lang, (l) => { lang = l; localStorage.setItem("xo_lang", l); applyLang(); }, t("langT")));

// ---------- navigation ----------
// the open tab lives in the address (#tunnels), so a refresh stays on it
const views = ["overview", "inbounds", "users", "tunnels", "unblock", "settings"];
function goView(v) {
  state.view = views.includes(v) ? v : "overview";
  if (location.hash.slice(1) !== state.view) history.replaceState(null, "", state.view === "overview" ? location.pathname + location.search : "#" + state.view);
  render();
  let p;
  if (state.view === "settings") p = loadSettings();
  if (state.view === "tunnels") p = loadTunnels();
  if (state.view === "users") p = loadUsers();
  if (state.view === "unblock") p = loadSni();
  if (state.view === "overview" && daily.loaded) p = loadDaily();
  return Promise.resolve(p).catch(() => {});
}
document.querySelectorAll("#tabs button, [data-go]").forEach((b) => (b.onclick = () => { sessionStorage.removeItem("xoScroll"); goView(b.dataset.view || b.dataset.go); scrollTo(0, 0); }));
window.addEventListener("hashchange", () => { if (location.hash.slice(1) !== state.view) goView(location.hash.slice(1)); });
// and the scroll position, once the tab's content has loaded
window.addEventListener("beforeunload", () => sessionStorage.setItem("xoScroll", JSON.stringify({ v: state.view, y: scrollY })));
if ("scrollRestoration" in history) history.scrollRestoration = "manual";

async function boot() {
  try {
    state.status = await api("GET", "api/status");
  } catch { return; }
  const v = location.hash.slice(1);
  if (views.includes(v)) state.view = v; // show the tab from the address at once, not the overview first
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden");
  await refreshInbounds();
  await (views.includes(v) && v !== "overview" ? goView(v) : Promise.resolve(render()));
  try {
    const sc = JSON.parse(sessionStorage.getItem("xoScroll") || "null");
    sessionStorage.removeItem("xoScroll");
    if (sc && sc.v === state.view && sc.y > 0) requestAnimationFrame(() => scrollTo(0, sc.y));
  } catch {}
  pollJob();
  loadXray().catch(() => {});
  checkOffer().catch(() => {});
}

// ---------- moving to a new main server (snapshot.go) ----------
async function checkOffer() {
  const o = await api("GET", "api/snapshot/offer");
  const bar = $("#offerBar");
  if (!o) { bar.classList.add("hidden"); return; }
  const when = o.made ? new Date(o.made * 1000).toLocaleString() : "";
  $("#offerText").textContent = t("snapOffer").replace("{from}", o.from || "?").replace("{n}", o.clients).replace("{when}", when);
  bar.classList.remove("hidden");
}
async function afterSnapRestore(res) {
  toast(res && res.warn ? res.warn : t("snapDone").replace("{n}", res ? res.clients : 0));
  $("#offerBar").classList.add("hidden");
  await refreshStatus(); refreshInbounds(); if (state.view === "settings") loadSettings();
}
$("#offerYes").onclick = guard(async () => {
  if (!confirm(t("snapConfirm"))) return;
  await afterSnapRestore(await api("POST", "api/snapshot/restore?offer=1"));
});
$("#offerNo").onclick = guard(async () => {
  if (!confirm(t("snapDismiss"))) return;
  await api("DELETE", "api/snapshot/offer"); $("#offerBar").classList.add("hidden");
});
$("#snapDl").onclick = guard(async () => {
  const r = await fetch("api/snapshot", { credentials: "same-origin", headers: { "X-XO": "1" } });
  if (r.status === 401) { showLogin(); return; }
  if (!r.ok) throw new Error((await r.text()) || r.statusText);
  const url = URL.createObjectURL(await r.blob());
  const a = document.createElement("a");
  a.href = url; a.download = "xray-one-backup-" + new Date().toISOString().slice(0, 10) + ".json";
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 5000);
});
$("#snapFile").onchange = guard(async (e) => {
  const f = e.target.files[0]; e.target.value = ""; if (!f) return;
  let body; try { body = JSON.parse(await f.text()); } catch { throw new Error(t("snapBad")); }
  if (!confirm(t("snapConfirm"))) return;
  await afterSnapRestore(await api("POST", "api/snapshot/restore", body));
});

async function refreshStatus() { state.status = await api("GET", "api/status"); render(); }
async function refreshInbounds() {
  try {
    const r = await api("GET", "api/inbounds"); state.inbounds = r.inbounds; state.host = r.host; state.folders = r.folders || []; state.exits = r.exits || [];
    const ids = new Set(r.inbounds.map((i) => i.id)); [...state.sel].forEach((x) => ids.has(x) || state.sel.delete(x));
  }
  catch (e) { state.inbounds = []; }
  render();
  // a middle server is still applying a change: check again shortly
  clearTimeout(refreshInbounds.timer);
  if (state.inbounds.some((ib) => (ib.tunnels || []).some((x) => x.state === "pending")))
    refreshInbounds.timer = setTimeout(() => state.view === "inbounds" && refreshInbounds(), 3000);
}

// ---------- render ----------
// ---------- live + daily traffic (live stream only while Overview is on screen) ----------
const live = { es: null, pts: [] };
const fmtRate = (n) => fmtBytes(n) + "/s";
function liveWanted() { return state.view === "overview" && document.visibilityState === "visible" && !$("#app").classList.contains("hidden"); }
function liveSync() {
  if (liveWanted() && !live.es) {
    live.es = new EventSource("api/live");
    live.es.onmessage = (e) => {
      const d = JSON.parse(e.data); live.pts.push(d); if (live.pts.length > 90) live.pts.shift();
      $("#liveRx").textContent = fmtRate(d.rx); $("#liveTx").textContent = fmtRate(d.tx); drawLive(); drawSpark(); liveDetail(d); liveRes(d);
    };
  } else if (!liveWanted() && live.es) { live.es.close(); live.es = null; }
}
document.addEventListener("visibilitychange", liveSync);
// per-inbound / per-client speed rows [name, down, up] (off in Settings = none sent)
function liveDetail(d) {
  const box = $("#liveDet"); if (!d.in) { box.classList.add("hidden"); return; }
  box.classList.remove("hidden");
  const ibName = (tag) => { const ib = (state.inbounds || []).find((x) => x.tag === tag || x.id === tag); return ib && ib.port ? `${tag} · ${ib.port}` : tag; };
  const tbl = (rows, nm) => { if (!rows.length) return `<p class="muted">${t("liveIdle")}</p>`;
    rows = rows.sort((a, b) => b[1] + b[2] - a[1] - a[2]).slice(0, 20); const top = Math.max(1, rows[0][1] + rows[0][2]);
    return `<table class="livetbl"><tbody>${rows.map((r) =>
    `<tr><td class="nm">${esc(nm(r[0]))}<i class="bar" style="width:${Math.max(2, Math.round((r[1] + r[2]) / top * 100))}%"></i></td><td class="n dl">↓ ${fmtRate(r[1])}</td><td class="n ul">↑ ${fmtRate(r[2])}</td></tr>`).join("")}</tbody></table>`; };
  $("#liveIn").innerHTML = tbl(d.in, ibName); $("#liveCl").innerHTML = tbl(d.cl, (x) => x);
}
// y-axis scale in KB/MB/GB with round steps (1, 2, 2.5, 5 × 10^n), 4 lines
function niceScale(max) {
  const units = [["B", 1], ["KB", 1024], ["MB", 1024 ** 2], ["GB", 1024 ** 3], ["TB", 1024 ** 4]];
  max = Math.max(max, 1024);
  let u = units[0]; for (const x of units) if (max >= x[1]) u = x;
  const v = max / u[1] / 4, p = 10 ** Math.floor(Math.log10(v));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * p).find((m) => m >= v);
  const fmt = (i) => { if (!i) return "0"; const n = step * i; return (Number.isInteger(n) ? n : +n.toFixed(2)) + " " + u[0]; };
  return { top: step * 4 * u[1], ticks: [0, 1, 2, 3, 4].map((i) => ({ v: step * i * u[1], label: fmt(i) })) };
}
const cDL = () => xoTheme.v("--dl", "#27ae60"), cUL = () => xoTheme.v("--ul", "#e5484d"), cMut = () => xoTheme.v("--muted", "#888");
// "#rrggbb" or "rgb(..)" with an alpha, for gradients
function alpha(col, a) {
  const m = /^#([0-9a-f]{6})$/i.exec(col);
  if (m) { const n = parseInt(m[1], 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; }
  return `color-mix(in srgb, ${col} ${Math.round(a * 100)}%, transparent)`;
}
function drawLive() {
  const c = $("#liveChart"), r = devicePixelRatio, W = c.clientWidth, H = c.clientHeight || 150;
  if (!W) return;
  c.width = W * r; c.height = H * r; const x = c.getContext("2d"); x.scale(r, r); x.clearRect(0, 0, W, H);
  const padL = 58, padR = 58, padT = 8, padB = 8, w = W - padL - padR, h = H - padT - padB;
  const sc = niceScale(Math.max(0, ...live.pts.map((p) => Math.max(p.rx, p.tx))));
  x.font = "11px Vazirmatn, sans-serif"; x.textBaseline = "middle";
  for (const tk of sc.ticks) {
    const Y = padT + h - (tk.v / sc.top) * h;
    x.strokeStyle = "rgba(128,128,128,.16)"; x.lineWidth = 1; x.setLineDash(tk.v ? [3, 4] : []); x.beginPath(); x.moveTo(padL, Y); x.lineTo(padL + w, Y); x.stroke();
    x.fillStyle = cMut(); x.textAlign = "right"; x.fillText(tk.label + "/s", padL - 6, Y); x.textAlign = "left"; x.fillText(tk.label + "/s", padL + w + 6, Y);
  }
  x.setLineDash([]);
  const step = w / 89, X = (i) => padL + w - (live.pts.length - 1 - i) * step, Y = (v) => padT + h - (v / sc.top) * h;
  live.geo = { padL, w, step, n: live.pts.length };
  const path = (k) => { x.beginPath(); live.pts.forEach((p, i) => {
    if (!i) return x.moveTo(X(i), Y(p[k]));
    const px = X(i - 1), py = Y(live.pts[i - 1][k]), cx = (px + X(i)) / 2; x.bezierCurveTo(cx, py, cx, Y(p[k]), X(i), Y(p[k])); }); };
  const line = (k, col) => {
    if (!live.pts.length) return;
    path(k); x.lineTo(X(live.pts.length - 1), padT + h); x.lineTo(X(0), padT + h); x.closePath();
    const g = x.createLinearGradient(0, padT, 0, padT + h); g.addColorStop(0, alpha(col, .28)); g.addColorStop(1, alpha(col, 0));
    x.fillStyle = g; x.fill();
    path(k); x.strokeStyle = col; x.lineWidth = 2; x.lineJoin = "round"; x.shadowColor = alpha(col, .45); x.shadowBlur = 8; x.stroke(); x.shadowBlur = 0;
    const last = live.pts[live.pts.length - 1]; x.beginPath(); x.arc(X(live.pts.length - 1), Y(last[k]), 3, 0, 7); x.fillStyle = col; x.fill();
  };
  line("rx", cDL()); line("tx", cUL());
  if (live.hover != null && live.pts[live.hover]) {
    const hx = X(live.hover); x.strokeStyle = alpha(cMut().startsWith("#") ? cMut() : "#888888", .5); x.lineWidth = 1; x.beginPath(); x.moveTo(hx, padT); x.lineTo(hx, padT + h); x.stroke();
    for (const [k, col] of [["rx", cDL()], ["tx", cUL()]]) { x.beginPath(); x.arc(hx, Y(live.pts[live.hover][k]), 4, 0, 7); x.fillStyle = col; x.fill(); }
  }
}
// hover on the live chart: a line and the two speeds at that second
(() => {
  const c = $("#liveChart"), tip = $("#liveTip");
  const off = () => { live.hover = null; tip.classList.add("hidden"); if (live.pts.length) drawLive(); };
  c.addEventListener("mousemove", (e) => {
    const g = live.geo; if (!g || !g.n) return off();
    const rc = c.getBoundingClientRect(), mx = e.clientX - rc.left;
    const i = Math.round(g.n - 1 - (g.padL + g.w - mx) / g.step);
    if (i < 0 || i >= g.n || mx < g.padL || mx > g.padL + g.w) return off();
    live.hover = i; drawLive();
    const p = live.pts[i], ago = g.n - 1 - i;
    tip.innerHTML = `<span class="dl">↓ ${fmtRate(p.rx)}</span> · <span class="ul">↑ ${fmtRate(p.tx)}</span>${ago ? ` <span class="muted">−${ago}s</span>` : ""}`;
    tip.classList.remove("hidden");
    const tx = Math.min(Math.max(mx - tip.offsetWidth / 2, 0), rc.width - tip.offsetWidth); tip.style.left = tx + "px";
  });
  c.addEventListener("mouseleave", off);
})();
// small total-speed line in the traffic card
function drawSpark() {
  const c = $("#sSpark"); if (!c || !c.clientWidth) return;
  const r = devicePixelRatio, W = c.clientWidth, H = c.clientHeight; c.width = W * r; c.height = H * r;
  const x = c.getContext("2d"); x.scale(r, r);
  const pts = live.pts.slice(-40).map((p) => p.rx + p.tx); if (pts.length < 2) return;
  const mx = Math.max(1, ...pts), X = (i) => (i / (pts.length - 1)) * W, Y = (v) => H - 2 - (v / mx) * (H - 4);
  x.beginPath(); pts.forEach((v, i) => (i ? x.lineTo(X(i), Y(v)) : x.moveTo(X(i), Y(v))));
  const col = xoTheme.v("--accent", "#2f6f5e"); x.strokeStyle = col; x.lineWidth = 1.6; x.lineJoin = "round"; x.stroke();
  x.lineTo(W, H); x.lineTo(0, H); x.closePath(); const g = x.createLinearGradient(0, 0, 0, H); g.addColorStop(0, alpha(col, .25)); g.addColorStop(1, alpha(col, 0)); x.fillStyle = g; x.fill();
}
addEventListener("resize", () => { if (live.pts.length) { drawLive(); drawSpark(); drawRes(); } });
// ---------- server resources (CPU / RAM), from the same live stream ----------
const cCPU = () => xoTheme.v("--cpu", "#3d8bfd"), cRAM = () => xoTheme.v("--ram", "#f0902a");
const memPct = (p) => (p.memT ? (p.mem / p.memT) * 100 : 0);
// "1.2 / 7.8 GB": one unit for both, short enough for the ring
function memPair(u, t) {
  const [n, d] = t >= 1024 ** 3 ? ["GB", 1024 ** 3] : ["MB", 1024 ** 2];
  const f = (v) => { v /= d; return v >= 100 ? Math.round(v) : v.toFixed(1); };
  return `${f(u)} / ${f(t)} ${n}`;
}
function liveRes(d) {
  if (d.cpu == null && d.mem == null) return; // an older server or not Linux: keep the card hidden
  $("#resCard").classList.remove("hidden");
  const gauge = (el, pct, sub) => {
    const v = Math.max(0, Math.min(100, pct || 0));
    el.querySelector(".val").style.strokeDasharray = `${v} 100`;
    el.querySelector("b").textContent = (v < 10 ? v.toFixed(1) : Math.round(v)) + "%";
    el.classList.toggle("hot", v >= 90);
    if (sub != null) el.querySelector("small").textContent = sub;
  };
  if (d.cpu != null) gauge($("#gCpu"), d.cpu);
  if (d.memT) gauge($("#gRam"), memPct(d), memPair(d.mem, d.memT));
  drawRes();
}
function drawRes() {
  const c = $("#resChart"), r = devicePixelRatio, W = c.clientWidth, H = c.clientHeight || 150;
  if (!W) return;
  const pts = live.pts.filter((p) => p.cpu != null || p.memT);
  c.width = W * r; c.height = H * r; const x = c.getContext("2d"); x.scale(r, r); x.clearRect(0, 0, W, H);
  const padL = 40, padR = 40, padT = 8, padB = 8, w = W - padL - padR, h = H - padT - padB;
  x.font = "11px Vazirmatn, sans-serif"; x.textBaseline = "middle";
  for (const v of [0, 25, 50, 75, 100]) {
    const Y = padT + h - (v / 100) * h;
    x.strokeStyle = "rgba(128,128,128,.16)"; x.lineWidth = 1; x.setLineDash(v ? [3, 4] : []); x.beginPath(); x.moveTo(padL, Y); x.lineTo(padL + w, Y); x.stroke();
    x.fillStyle = cMut(); x.textAlign = "right"; x.fillText(v + "%", padL - 6, Y); x.textAlign = "left"; x.fillText(v + "%", padL + w + 6, Y);
  }
  x.setLineDash([]);
  const step = w / 89, X = (i) => padL + w - (pts.length - 1 - i) * step, Y = (v) => padT + h - (Math.max(0, Math.min(100, v)) / 100) * h;
  live.rgeo = { padL, w, step, n: pts.length, pts };
  const val = { cpu: (p) => p.cpu || 0, ram: memPct };
  const path = (f) => { x.beginPath(); pts.forEach((p, i) => {
    if (!i) return x.moveTo(X(i), Y(f(p)));
    const px = X(i - 1), py = Y(f(pts[i - 1])), cx = (px + X(i)) / 2; x.bezierCurveTo(cx, py, cx, Y(f(p)), X(i), Y(f(p))); }); };
  const line = (f, col) => {
    if (!pts.length) return;
    path(f); x.lineTo(X(pts.length - 1), padT + h); x.lineTo(X(0), padT + h); x.closePath();
    const g = x.createLinearGradient(0, padT, 0, padT + h); g.addColorStop(0, alpha(col, .24)); g.addColorStop(1, alpha(col, 0));
    x.fillStyle = g; x.fill();
    path(f); x.strokeStyle = col; x.lineWidth = 2; x.lineJoin = "round"; x.shadowColor = alpha(col, .45); x.shadowBlur = 8; x.stroke(); x.shadowBlur = 0;
    const last = pts[pts.length - 1]; x.beginPath(); x.arc(X(pts.length - 1), Y(f(last)), 3, 0, 7); x.fillStyle = col; x.fill();
  };
  line(val.ram, cRAM()); line(val.cpu, cCPU());
  if (live.rhover != null && pts[live.rhover]) {
    const hx = X(live.rhover); x.strokeStyle = "rgba(128,128,128,.5)"; x.lineWidth = 1; x.beginPath(); x.moveTo(hx, padT); x.lineTo(hx, padT + h); x.stroke();
    for (const [f, col] of [[val.cpu, cCPU()], [val.ram, cRAM()]]) { x.beginPath(); x.arc(hx, Y(f(pts[live.rhover])), 4, 0, 7); x.fillStyle = col; x.fill(); }
  }
}
(() => {
  const c = $("#resChart"), tip = $("#resTip");
  const off = () => { live.rhover = null; tip.classList.add("hidden"); if (live.pts.length) drawRes(); };
  c.addEventListener("mousemove", (e) => {
    const g = live.rgeo; if (!g || !g.n) return off();
    const rc = c.getBoundingClientRect(), mx = e.clientX - rc.left;
    const i = Math.round(g.n - 1 - (g.padL + g.w - mx) / g.step);
    if (i < 0 || i >= g.n || mx < g.padL || mx > g.padL + g.w) return off();
    live.rhover = i; drawRes();
    const p = g.pts[i], ago = (g.n - 1 - i) * 2;
    tip.innerHTML = `<span class="cpu">CPU ${(p.cpu || 0).toFixed(1)}%</span> · <span class="ram">RAM ${Math.round(memPct(p))}%${p.memT ? ` (${fmtBytes(p.mem)})` : ""}</span>${ago ? ` <span class="muted">−${ago}s</span>` : ""}`;
    tip.classList.remove("hidden");
    const tx = Math.min(Math.max(mx - tip.offsetWidth / 2, 0), rc.width - tip.offsetWidth); tip.style.left = tx + "px";
  });
  c.addEventListener("mouseleave", off);
})();
xoTheme.onChange(() => { if (live.pts.length) drawRes(); });
const daily = { month: "", mode: localStorage.getItem("xoDailyMode") || "month" };
async function loadDaily(shift) {
  if (shift && daily.month) { const [y, m] = daily.month.split("-").map(Number); const d = new Date(y, m - 1 + shift, 1); daily.month = d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0"); }
  const wk = daily.mode === "week";
  document.querySelectorAll("#dMode button").forEach((b) => b.classList.toggle("primary", b.dataset.m === daily.mode));
  $("#dNav").classList.toggle("hidden", wk);
  const r = await api("GET", "api/traffic/daily" + (wk ? "?days=7" : daily.month ? "?month=" + daily.month : ""));
  if (!wk) { daily.month = r.month; $("#dMonth").textContent = r.month; }
  daily.last = r; drawDaily(r);
}
// one column a day: download at the bottom, upload on top
function drawDaily(r) {
  const DL = cDL(), UL = cUL();
  $("#dSum").innerHTML = `<span style="color:${DL}">↓ ${t("dlLbl")} ${fmtBytes(r.rx)}</span> · <span style="color:${UL}">↑ ${t("ulLbl")} ${fmtBytes(r.tx)}</span> · ${t("traffic")} ${fmtBytes(r.rx + r.tx)}` + (r.since ? ` · ${t("dSince")} ${r.since}` : "");
  const W = 760, H = 230, padL = 62, padR = 8, padT = 10, padB = 24, w = W - padL - padR, h = H - padT - padB;
  const sc = niceScale(Math.max(0, ...r.days.map((d) => d.rx + d.tx))), n = r.days.length, slot = w / n;
  const bw = Math.min(slot * 0.62, 34);
  let g = `<defs><linearGradient id="gDl" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${DL}"/><stop offset="1" stop-color="${DL}" stop-opacity=".55"/></linearGradient>
    <linearGradient id="gUl" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${UL}"/><stop offset="1" stop-color="${UL}" stop-opacity=".7"/></linearGradient></defs>`;
  g += sc.ticks.map((tk) => { const Y = padT + h - (tk.v / sc.top) * h;
    return `<line x1="${padL}" x2="${W - padR}" y1="${Y}" y2="${Y}" stroke="rgba(128,128,128,.18)"${tk.v ? ' stroke-dasharray="3 4"' : ""}/><text x="${padL - 6}" y="${Y + 4}" text-anchor="end" class="ax">${tk.label}</text>`; }).join("");
  g += r.days.map((d, i) => {
    const cx = padL + slot * i + slot / 2, hr = (d.rx / sc.top) * h, ht = (d.tx / sc.top) * h, today = d.date === r.today;
    const yb = padT + h - hr, yt = yb - ht, rad = Math.min(4, bw / 3);
    return `<g><title>${d.date}\n↓ ${t("dlLbl")} ${fmtBytes(d.rx)}\n↑ ${t("ulLbl")} ${fmtBytes(d.tx)}</title>
      <rect x="${cx - slot / 2}" y="${padT}" width="${slot}" height="${h}" fill="${today ? "rgba(128,128,128,.10)" : "transparent"}"/>
      ${hr > 0 ? `<rect class="b" x="${cx - bw / 2}" y="${yb}" width="${bw}" height="${hr}" rx="${ht > 0.5 ? 0 : rad}" fill="url(#gDl)"/>` : ""}
      ${ht > 0 ? `<path class="b" d="M${cx - bw / 2},${yb}v${-Math.max(0, ht - rad)}q0,${-rad} ${rad},${-rad}h${bw - 2 * rad}q${rad},0 ${rad},${rad}v${Math.max(0, ht - rad)}z" fill="url(#gUl)"/>` : ""}
      <text x="${cx}" y="${H - 7}" text-anchor="middle" class="ax${today ? " today" : ""}">${d.day}</text></g>`;
  }).join("");
  $("#dailyChart").innerHTML = `<svg viewBox="0 0 ${W} ${H}">${g}</svg>`;
}
$("#dPrev").onclick = guard(() => loadDaily(-1)); $("#dNext").onclick = guard(() => loadDaily(1));
document.querySelectorAll("#dMode button").forEach((b) => (b.onclick = guard(() => { daily.mode = b.dataset.m; localStorage.setItem("xoDailyMode", daily.mode); return loadDaily(); })));

function render() {
  liveSync(); if (state.view === "overview" && !daily.loaded && !$("#app").classList.contains("hidden")) { daily.loaded = true; loadDaily().catch(() => (daily.loaded = false)); }
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.view === state.view));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("hidden", v.id !== "view-" + state.view));
  if (!state.status) return;
  renderSubBar(); renderOverview(); renderInbounds();
}

function baseURL() {
  const s = state.status.settings;
  return (s.subBase || s.panelURL || (location.origin + location.pathname.replace(/[^/]*$/, ""))).replace(/\/$/, "");
}
function renderSubBar() {
  const n = state.sel.size;
  $("#relaySelBtn").textContent = t("relaySel") + (n ? " (" + n + ")" : "");
  $("#relaySelBtn").disabled = !n;
  $("#tunSelBtn").textContent = t("tunSel") + (n ? " (" + n + ")" : "");
  $("#tunSelBtn").disabled = !n;
  $("#delSelBtn").textContent = t("delSel") + (n ? " (" + n + ")" : "");
  $("#delSelBtn").disabled = !n;
  $("#moveSelBtn").textContent = "📁 " + t("moveSel") + (n ? " (" + n + ")" : "");
  $("#moveSelBtn").disabled = !n;
  $("#selActs").classList.toggle("hidden", !n);
  syncSelBoxes();
}
function syncSelBoxes() {
  const all = visibleInbounds(), k = all.filter((i) => state.sel.has(i.id)).length;
  $("#selAll").checked = all.length > 0 && k === all.length;
  $("#selAll").indeterminate = k > 0 && k < all.length;
  document.querySelectorAll("input[data-fsel]").forEach((b) => {
    const ins = folderInbounds(b.dataset.fsel), m = ins.filter((i) => state.sel.has(i.id)).length;
    b.checked = ins.length > 0 && m === ins.length; b.indeterminate = m > 0 && m < ins.length; b.disabled = !ins.length;
  });
}
// inbounds in a folder, and inbounds the user can see (loose ones plus those in open folders)
function folderInbounds(fid) { return state.inbounds.filter((i) => !i.system && i.folder === fid); }
function visibleInbounds() {
  const known = new Set((state.folders || []).map((f) => f.id));
  return state.inbounds.filter((i) => !i.system && (!i.folder || !known.has(i.folder) || openFolders.has("in:" + i.folder)));
}
async function copyText(v) {
  try { await navigator.clipboard.writeText(v); }
  catch { const i = document.createElement("textarea"); i.value = v; document.body.appendChild(i); i.select(); document.execCommand("copy"); i.remove(); }
  toast(t("copied"));
}

function renderOverview() {
  const c = state.status.core;
  const active = c.active === "active";
  $("#sStatus").textContent = !c.installed ? t("notInstalled") : active ? t("running") : t("stopped");
  $("#sStatus").style.color = c.installed && active ? "var(--ok)" : "var(--warn)";
  $("#sDot").classList.toggle("bad", !(c.installed && active));
  $("#sService").textContent = c.installed ? "systemd: " + (c.active || "?") : "";
  $("#sVersion").textContent = c.version || "—";
  $("#panelVer").textContent = state.status.version ? "v" + state.status.version : "";
  const dot = $("#coreDot");
  dot.classList.toggle("bad", !(c.installed && active));
  dot.title = "Xray: " + (!c.installed ? t("notInstalled") : active ? t("running") : t("stopped"));
  $("#sPath").textContent = c.configPath || "";
  let n = 0, up = 0, down = 0;
  const users = state.inbounds.filter((i) => !i.system);
  const seen = new Set();
  users.forEach((i) => i.clients.forEach((cl) => {
    n++;
    if (cl.meta && !seen.has(cl.email)) { seen.add(cl.email); up += cl.meta.up; down += cl.meta.down; }
  }));
  countTo($("#sClients"), String(n));
  $("#sInbounds").textContent = users.length + " " + t("inbounds");
  countTo($("#sTraffic"), fmtBytes(up + down));
  renderGlance();
  $("#sApi").textContent = c.apiAddr ? t("apiOn") + " · " + c.apiAddr : t("apiOff");
  $("#coreHint").textContent = c.installed ? t("hintOk") : t("hintMissing");
  const ver = $("#verInput").value.trim();
  $("#installBtn").textContent = !c.installed ? t("install") : ver ? t("updateTo") : t("update");
  $("#installBtn").disabled = !!(state.job && state.job.running);
  $("#restartBtn").classList.toggle("hidden", !c.installed);
  $("#apiBtn").classList.toggle("hidden", !c.installed || !c.configOk || !!c.apiAddr);
}
$("#verInput").oninput = renderOverview;
// a number in a card rolls to its new value instead of jumping ("2.81 GB" → "2.89 GB")
function countTo(el, text) {
  const num = (s) => { const m = /^([\d.]+)(.*)$/.exec(s || ""); return m ? [parseFloat(m[1]), m[2], (m[1].split(".")[1] || "").length] : null; };
  const a = num(el.textContent), b = num(text);
  cancelAnimationFrame(el._raf);
  if (!a || !b || a[1] !== b[1] || a[0] === b[0] || matchMedia("(prefers-reduced-motion: reduce)").matches) { el.textContent = text; return; }
  const t0 = performance.now(), dur = 700;
  const step = (now) => { const k = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - k, 3);
    el.textContent = k < 1 ? (a[0] + (b[0] - a[0]) * e).toFixed(b[2]) + b[1] : text; if (k < 1) el._raf = requestAnimationFrame(step); };
  el._raf = requestAnimationFrame(step);
}
// overview: middle servers and WARP at a glance (only when there is something to show)
const glance = { at: 0, tun: null, warp: null };
async function loadGlance() {
  if (Date.now() - glance.at < 14000) return; glance.at = Date.now();
  const [tn, wp] = await Promise.allSettled([api("GET", "api/tunnels"), api("GET", "api/warp")]);
  if (tn.status === "fulfilled") glance.tun = tn.value;
  if (wp.status === "fulfilled") glance.warp = wp.value;
  renderGlance(true);
}
function renderGlance(fresh) {
  if (!fresh && state.view === "overview") loadGlance().catch(() => {});
  const srv = (glance.tun && glance.tun.servers) || [], w = glance.warp;
  const hasW = !!(w && (w.on || w.addr));
  $("#glance").classList.toggle("hidden", !srv.length && !hasW);
  $("#gTun").classList.toggle("hidden", !srv.length);
  $("#gWarp").classList.toggle("hidden", !hasW);
  const now = Date.now() / 1000;
  $("#gTunList").innerHTML = srv.slice(0, 6).map((s) => `<div class="gsrv"><span class="dot${s.online ? "" : " bad"}"></span><b>${esc(s.name)}</b>
    <span class="muted small mono">${esc((s.method || "").toUpperCase())}</span>
    <span dir="auto" class="pill ${s.online ? "" : "warn"}">${s.online ? t("tnOnline") : t("tnOffline")}${s.lastSeen ? " · " + ago(Math.max(0, Math.round(now - s.lastSeen))) : ""}</span></div>`).join("")
    + (srv.length > 6 ? `<div class="muted small">+${srv.length - 6}</div>` : "");
  if (hasW) {
    const ok = !!(w.on && w.addr);
    $("#gWarpSt").innerHTML = `<span class="sdot${ok ? "" : " bad"}"></span>${ok ? t("gWarpOn") : w.on ? t("warpWait") : t("gWarpOff")}`;
    $("#gWarpSub").textContent = ok ? (w.inbounds || []).length + " " + t("inbounds") + ((w.domains || "").trim() ? " · " + t("gWarpDom").replace("{n}", w.domains.split(/[\s,]+/).filter(Boolean).length) : "") : "";
  }
}

function clientStatus(cl) {
  const m = cl.meta || {};
  if (cl.disabled) return `<span dir="auto" class="pill warn">${esc(m.reason === "traffic" ? t("overLimit") : m.reason === "expired" ? t("expired") : t("paused"))}</span>`;
  if (!m.expiry) return `<span dir="auto" class="pill gray">${t("never")}</span>`;
  const d = Math.ceil((m.expiry * 1000 - Date.now()) / 86400000);
  return d <= 0 ? `<span dir="auto" class="pill warn">${t("expired")}</span>` : `<span dir="auto" class="pill ${d <= 3 ? "warn" : ""}">${d} ${t("daysLeft")}</span>`;
}

// ---------- exit per inbound: Direct / an ipsiphon exit (ipsiphon.go) ----------
const ccFlag = (cc) => (cc || "").toLowerCase().replace(/[a-z]/g, (c) => String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 97));
const ccName = (cc) => { try { return new Intl.DisplayNames([lang, "en"], { type: "region" }).of(cc.toUpperCase()) || cc.toUpperCase(); } catch (e) { return cc.toUpperCase(); } };
const ipsModel = (id) => (id.startsWith("wg-") ? "WireGuard·hide.me" : id.startsWith("pv-") ? "WireGuard·Proton" : "Psiphon");
const ipsName = (id) => `${ccFlag(id.slice(-2))} ${ccName(id.slice(-2))} · ${ipsModel(id)}`;
function exitLabel(o) {
  if (o.id === "direct") return t("exDirect");
  if (o.id === "warp") return "WARP";
  return ipsName(o.id.slice(4)) + (o.missing ? " · " + t("exGone") : o.on === false ? " · " + t("exOffBlocked") : o.state && o.state !== "active" ? " · " + t("exDown") : "");
}
function exitOpts(cur) {
  const opts = (state.exits || []).filter((o) => o.on !== false || o.id === cur);
  if (cur && !opts.some((o) => o.id === cur)) opts.push({ id: cur, missing: cur !== "warp" });
  return opts.map((o) => `<option value="${esc(o.id)}"${o.id === (cur || "direct") ? " selected" : ""}>${esc(exitLabel(o))}</option>`).join("");
}
function exitRow(ib, idx) {
  if (ib.system) return "";
  if (!ib.tag) return `<div class="relays"><span class="muted">${t("exitT")}:</span><span class="muted small">${t("exNeedTag")}</span></div>`;
  const cur = ib.exit || "direct", o = (state.exits || []).find((x) => x.id === cur) || { missing: cur !== "direct" && cur !== "warp" };
  const bad = cur.startsWith("ips:") && (o.missing || o.on === false || o.state !== "active");
  return `<div class="relays exitrow"><span class="muted">${t("exitT")} ${qm("exitQ")}:</span><select class="exitsel" data-exit="${idx}">${exitOpts(cur)}</select>${bad ? `<span class="pill bad" title="${esc(t("exKill"))}">${t("exBlocked")}</span>` : ""}</div>`;
}
async function setExit(tag, exit) { await api("POST", "api/exit", { tag, exit }); }

function renderInbounds() {
  const list = $("#inboundList");
  if (!state.status.core.installed) { list.innerHTML = `<div class="card empty">${esc(t("hintMissing"))}</div>`; return; }
  const ibs = state.inbounds;
  if (!ibs.length && !(state.folders || []).length) { list.innerHTML = `<div class="card empty">${t("noInbounds")}</div>`; return; }
  const card = (ib, idx) => {
    const pills = [ib.protocol, ib.network, ib.security].filter(Boolean).map((p) => `<span dir="auto" class="pill gray">${esc(p)}</span>`).join("");
    const clients = "";
    return `<div class="card">
      <div class="ib-head">
        <div class="ib-title"><span class="ibnum" dir="ltr">${idx + 1}</span>${ib.system ? "" : `<input type="checkbox" data-sel="${esc(ib.id)}" ${state.sel.has(ib.id) ? "checked" : ""}>`}<b>${esc(ib.tag || ib.id)}</b>${pills}<span dir="auto" class="pill">:${esc(ib.port)}</span>
          ${ib.system ? `<span dir="auto" class="pill gray">${t("system")}</span>` : !ib.managed ? `<span dir="auto" class="pill gray">${t("unmanaged")}</span>` : ""}</div>
        <div class="actions">
          ${ib.system ? "" : `<button class="btn small" data-act="relay" data-i="${idx}">+ ${t("relay")}</button>`}
          ${ib.system ? "" : `<button class="btn small" data-act="tunnel" data-i="${idx}">⇄ ${t("tnUse")}</button>`}
          ${ib.system ? "" : `<button class="btn small" data-act="editInbound" data-i="${idx}">✎ ${t("edit")}</button>`}
          ${ib.system ? "" : `<button class="btn small danger" data-act="delInbound" data-i="${idx}">${t("del")}</button>`}
        </div>
      </div>
      ${exitRow(ib, idx)}
      ${(ib.relays || []).some((r) => !r.tunnel) ? `<div class="relays"><span class="muted">${t("relay")}:</span>${ib.relays.map((r, ri) => r.tunnel ? "" :
        `<span class="chip">${esc((r.name ? r.name + " · " : "") + r.address + (r.port ? ":" + r.port : ""))}<button title="${t("del")}" data-act="delRelay" data-i="${idx}" data-r="${ri}">×</button></span>`).join("")}</div>` : ""}
      ${ib.tunnels && ib.tunnels.length ? `<div class="relays"><span class="muted">${t("tunnels")}:</span>${ib.tunnels.map((x) => {
        const cls = x.state === "ok" ? "ok" : ["busy", "down", "offline"].includes(x.state) ? "bad" : "tun";
        const label = { ok: t("stOk"), busy: t("stBusy"), down: t("stDown"), offline: t("stOffline"), unknown: t("stUnknown"), pending: t("stPending") }[x.state] || x.state;
        return `<span class="chip ${cls}" title="${esc(label)}">⇄ ${esc(x.name + " · " + (x.address || "?") + ":" + x.port)} <small>${esc(label)}</small></span>`;
      }).join("")}</div>` : ""}
      ${ib.singleLink ? `<div class="clients"><p class="muted">${t("singleUser")} ${qm("qSingle")}</p>${copyRow(ib.singleLink)}</div>` : ""}
      ${clients}</div>`;
  };
  // system inbounds (API, tunnel, WARP probe) always sit in their own folder, closed by default
  const sysF = ibs.some((ib) => ib.system) ? [{ id: "__sys", name: t("sysFolder"), sys: true }] : [];
  list.innerHTML = folderTree("in", (state.folders || []).concat(sysF), ibs.map((ib, idx) => ({ folder: ib.system ? "__sys" : ib.folder, html: card(ib, idx) })));
  syncSelBoxes();
}

// ---------- folders (inbounds and clients) ----------
const openFolders = new Set((() => { try { return JSON.parse(localStorage.getItem("xo_open_folders") || "[]"); } catch (e) { return []; } })());
function folderTree(kind, folders, items) {
  const known = new Set(folders.map((f) => f.id));
  const blocks = folders.map((f) => {
    const inside = items.filter((x) => x.folder === f.id);
    const open = openFolders.has(kind + ":" + f.id);
    return `<div class="folder${open ? " open" : ""}">
      <div class="fhead${f.sys ? " sys" : ""}" data-ftoggle="${esc(kind + ":" + f.id)}">
        ${kind === "in" && !f.sys ? `<input type="checkbox" data-fsel="${esc(f.id)}" title="${t("selectAll")}">` : ""}<span class="fic">${f.sys ? "⚙️" : open ? "📂" : "📁"}</span><b dir="auto">${esc(f.name)}</b><span class="pill gray" dir="ltr">${inside.length}</span>
        ${f.sys ? qm("sysFolderQ") : ""}<span class="actions${f.sys ? " hidden" : ""}"><button class="btn small" data-fact="rename" data-kind="${kind}" data-id="${esc(f.id)}" title="${t("renameFolder")}">✎</button><button class="btn small danger" data-fact="del" data-kind="${kind}" data-id="${esc(f.id)}" title="${t("delFolder")}">✕</button></span>
      </div>
      ${open ? `<div class="fbody stack">${inside.map((x) => x.html).join("") || `<p class="muted">${t("folderEmpty")}</p>`}</div>` : ""}
    </div>`;
  }).join("");
  return blocks + items.filter((x) => !x.folder || !known.has(x.folder)).map((x) => x.html).join("");
}
async function folderReload() { await refreshInbounds(); if (userData) await loadUsers(); }
document.addEventListener("click", guard(async (e) => {
  const b = e.target.closest("button[data-fact]");
  if (b) {
    e.stopPropagation();
    const kind = b.dataset.kind, id = b.dataset.id;
    const list = kind === "cl" ? (userData ? userData.clFolders : []) : state.folders;
    const f = (list || []).find((x) => x.id === id) || {};
    if (b.dataset.fact === "rename") {
      const name = prompt(t("folderName"), f.name || ""); if (!name || !name.trim()) return;
      await api("POST", "api/folders/rename", { kind, id, name: name.trim() });
    } else {
      if (!confirm(t("confirmDelFolder"))) return;
      await api("POST", "api/folders/delete", { kind, id });
    }
    toast(t("done")); folderReload(); return;
  }
  if (e.target.closest("input[data-fsel]")) return;
  const h = e.target.closest("[data-ftoggle]"); if (!h) return;
  const k = h.dataset.ftoggle; openFolders.has(k) ? openFolders.delete(k) : openFolders.add(k);
  try { localStorage.setItem("xo_open_folders", JSON.stringify([...openFolders])); } catch (err) {}
  k.startsWith("in:") ? renderInbounds() : renderUsers();
}));
async function newFolder(kind) {
  const name = prompt(t("folderName")); if (!name || !name.trim()) return;
  const f = await api("POST", "api/folders", { kind, name: name.trim() });
  openFolders.add(kind + ":" + f.id); try { localStorage.setItem("xo_open_folders", JSON.stringify([...openFolders])); } catch (err) {}
  toast(t("done")); folderReload();
}
$("#addInFolderBtn").onclick = guard(() => newFolder("in"));
$("#addClFolderBtn").onclick = guard(async () => { if (!userData) await loadUsers(); return newFolder("cl"); });
const folderOpts = (folders, cur) => `<option value="">${t("noFolder")}</option>` + (folders || []).map((f) => `<option value="${esc(f.id)}" ${f.id === cur ? "selected" : ""}>${esc(f.name)}</option>`).join("");
$("#moveSelBtn").onclick = guard(async () => {
  const ids = [...state.sel]; if (!ids.length) return;
  openModal(`<h3>${t("moveSel")} (${ids.length})</h3>
  <form class="form" id="mvForm"><label>${t("folder")}<select name="folder">${folderOpts(state.folders, "")}</select></label></form>
  <p id="mvErr" class="err"></p>
  <div class="actions"><button class="btn primary" id="mvGo">${t("save")}</button><button class="btn" data-close>${t("cancel")}</button></div>`);
  $("#mvGo").onclick = async () => {
    try { await api("POST", "api/folders/move", { kind: "in", folder: $("#mvForm").folder.value, ids }); closeModal(); toast(t("done")); folderReload(); }
    catch (err) { $("#mvErr").textContent = err.message; }
  };
});

$("#inboundList").addEventListener("change", guard(async (e) => {
  const s = e.target.closest("select[data-exit]"); if (!s) return;
  const ib = state.inbounds[+s.dataset.exit]; s.disabled = true;
  try { await setExit(ib.tag, s.value); toast(t("saved")); } finally { s.disabled = false; refreshInbounds(); }
}));
$("#inboundList").addEventListener("change", (e) => {
  const id = e.target.dataset.sel; if (id === undefined) return;
  e.target.checked ? state.sel.add(id) : state.sel.delete(id); renderSubBar();
});
$("#inboundList").addEventListener("click", guard(async (e) => {
  const cp = e.target.closest("[data-copy]"); if (cp) { copyText(cp.dataset.copy); return; }
  const b = e.target.closest("button[data-act]"); if (!b) return;
  const ib = state.inbounds[+b.dataset.i];
  if (b.dataset.act === "delInbound") {
    if (!confirm(t("confirmDelInbound"))) return;
    await api("DELETE", "api/inbounds?id=" + encodeURIComponent(ib.id)); toast(t("done")); refreshInbounds();
  } else if (b.dataset.act === "editInbound") {
    const ed = await api("GET", "api/inbounds/detail?id=" + encodeURIComponent(ib.id));
    await openInboundForm(ed);
  } else if (b.dataset.act === "addClient") openAddClient(ib);
  else if (b.dataset.act === "client") openClient(ib, ib.clients[+b.dataset.c]);
  else if (b.dataset.act === "relay") openRelay([ib.id]);
  else if (b.dataset.act === "tunnel") openTunnelPick(ib);
  else if (b.dataset.act === "delRelay") {
    const r = ib.relays[+b.dataset.r];
    if (!confirm(t("confirmDelRelay"))) return;
    await api("DELETE", `api/relays?tag=${encodeURIComponent(ib.id)}&address=${encodeURIComponent(r.address)}&port=${r.port || 0}`);
    toast(t("done")); refreshInbounds();
  }
}));

// ---------- modals ----------
function openModal(html, wide) { $("#modalBody").innerHTML = html; $("#modalBody").classList.toggle("wide", !!wide); $("#modal").classList.remove("hidden"); }
function closeModal() { $("#modal").classList.add("hidden"); $("#modalBody").innerHTML = ""; }
$("#modal").addEventListener("click", (e) => {
  const cp = e.target.closest("[data-copy]"); if (cp) { copyText(cp.dataset.copy); return; }
  if (e.target.id === "modal" || e.target.dataset.close !== undefined) closeModal();
});

$("#addInboundBtn").onclick = guard(() => openInboundForm(null));
async function openInboundForm(ed) {
  const [fp, certs] = await Promise.all([ed ? { port: ed.form.port } : api("GET", "api/freeport"), api("GET", "api/certs")]);
  const certOpts = (certs || []).map((c, i) => `<option value="${i}">${esc(c.domain)} · ${esc(c.source)}</option>`).join("");
  openModal(`<h3>${ed ? t("editInbound") + ` · <span class="mono">${esc(ed.id)}</span>` : t("addInbound")}</h3>
  <div class="ibtabs" id="ibTabs">${["basic", "stream", "security", "adv"].map((k, i) => `<button type="button" data-tab="${k}"${i ? "" : ' class="on"'}>${t("ibTab_" + k)}</button>`).join("")}</div>
  <form id="ibForm">
   <div class="form ibpane" data-pane="basic">
    <label>${t("protocol")}<select name="protocol"><option>vless</option><option>vmess</option><option>trojan</option><option value="shadowsocks">shadowsocks 2022</option><option value="hysteria">hysteria2</option><option>socks</option><option>http</option><option>wireguard</option></select></label>
    <label>${t("port")}<input name="port" inputmode="numeric" dir="ltr" value="${fp.port || ""}" required></label>
    <label>${t("tag")}<input name="tag"></label>
    <label>${t("folder")}<select name="folder">${folderOpts(state.folders, ed ? ((state.inbounds.find((x) => x.id === ed.id) || {}).folder || "") : "")}</select></label>
    <label><span>${t("exitT")} ${qm("exitQ")}</span><select name="exit">${exitOpts(ed ? ((state.inbounds.find((x) => x.id === ed.id) || {}).exit || "direct") : "direct")}</select></label>
   </div>
   <div class="form ibpane hidden" data-pane="stream">
    <label data-show="netsel">${t("network")}<select name="network"><option>tcp</option><option>ws</option><option>grpc</option><option>xhttp</option><option>httpupgrade</option><option>kcp</option></select></label>
    <label data-show="path">${t("path")}<input name="path" placeholder="/"></label>
    <label data-show="grpc">${t("serviceName")}<input name="serviceName"></label>
   </div>
   <div class="form ibpane hidden" data-pane="security">
    <label data-show="net">${t("security")}<select name="security"><option>reality</option><option>tls</option><option>none</option></select></label>
    <label data-show="hy" style="grid-column:1/-1"><span>${t("hyObfs")} ${qm("qHyObfs")}</span><span class="inrow"><input name="obfs" dir="ltr" class="mono" autocomplete="off" spellcheck="false" placeholder="${t("hyObfsPh")}"><button type="button" class="btn small" id="hyObfsRnd">${t("hyObfsRnd")}</button></span></label>
    <label data-show="tls">${t("serverName")}<input name="serverName" placeholder="www.microsoft.com"></label>
    ${certs.length ? `<label data-show="tls">${t("pickCert")}<select name="certPick"><option value="">—</option>${certOpts}</select></label>` : ""}
    <label data-show="tls">${t("certFile")}<input name="certFile" placeholder="/etc/letsencrypt/live/…/fullchain.pem"></label>
    <label data-show="tls">${t("keyFile")}<input name="keyFile" placeholder="/etc/letsencrypt/live/…/privkey.pem"></label>
    <div data-show="reality" class="rgrid">
      <label class="rck"><input type="checkbox" name="r_show"> Show</label>
      <label>Xver<input name="r_xver" type="number" min="0" max="2" value="0"></label>
      <label>uTLS<select name="r_fp">${["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"].map((x) => `<option>${x}</option>`).join("")}</select></label>
      <label class="wide">Target<span class="inrow"><input name="r_target" value="www.microsoft.com:443" dir="ltr"><button type="button" class="btn small" id="rCheck">${t("rsCheck")}</button><button type="button" class="btn small" id="ibScan">🔍 ${t("rsFind")}</button></span><small id="rCheckOut" class="muted"></small></label>
      <label class="wide">SNI <small class="muted">(${t("rCommas")})</small><input name="r_sni" value="www.microsoft.com" dir="ltr"></label>
      <label>Max Time Diff (ms)<input name="r_mtd" type="number" min="0" value="0"></label>
      <label>Min Client Ver<input name="r_minv" placeholder="26.3.27" dir="ltr"></label>
      <label>Max Client Ver<input name="r_maxv" placeholder="x.y.z" dir="ltr"></label>
      <label class="wide">Short IDs <small class="muted">(${t("rCommas")})</small><span class="inrow"><input name="r_sids" dir="ltr"><button type="button" class="btn small" id="rSids" title="${t("rNew")}">↻</button></span></label>
      <label class="wide">SpiderX<span class="inrow"><input name="r_spx" dir="ltr"><button type="button" class="btn small" id="rSpx" title="${t("rNew")}">↻</button></span></label>
      <label class="wide">Public Key<input name="r_pub" readonly dir="ltr" class="mono"></label>
      <label class="wide">Private Key<input name="r_priv" dir="ltr" class="mono"></label>
      <div class="actions wide"><button type="button" class="btn small primary" id="rKeys">${t("rNewKeys")}</button><button type="button" class="btn small danger" id="rClear">${t("rClear")}</button></div>
    </div>
   </div>
   <div class="form ibpane hidden" data-pane="adv">
    <div data-show="proto" class="rgrid">
      <label class="wide" data-show="venc">Decryption <small class="muted">(server)</small><input name="pv_dec" dir="ltr" class="mono" value="none"></label>
      <label class="wide" data-show="venc">Encryption <small class="muted">(client links)</small><input name="pv_enc" readonly dir="ltr" class="mono" value="none"></label>
      <label data-show="venc">Auth key<select name="pv_auth"><option value="x25519">X25519</option><option value="mlkem768">ML-KEM-768</option></select></label>
      <label data-show="venc">Mode<select name="pv_mode"><option>native</option><option>xorpub</option><option>random</option></select></label>
      <div class="actions wide" data-show="venc"><button type="button" class="btn small primary" id="pvGen">Generate</button><button type="button" class="btn small danger" id="pvClear">${t("rClear")}</button></div>
      <label class="wide" data-show="vision">Vision testseed<span class="inrow">${[0, 1, 2, 3].map((i) => `<input name="pv_ts${i}" type="number" min="0" max="65535" value="${[900, 500, 900, 256][i]}">`).join("")}</span><small class="muted">xtls-rprx-vision</small></label>
      <div class="wide" data-show="fb"><div class="row-between"><b>Fallbacks</b><button type="button" class="btn small" id="fbAdd">+ Fallback</button></div><div id="fbList" class="stack"></div></div>
    </div>
   </div>
  </form>
  <p id="ibErr" class="err"></p>
  ${ed ? `<p data-hint="editIbNote"></p>` : ""}
  <div class="actions"><button class="btn primary" id="ibCreate">${ed ? t("save") : t("create")}</button><button class="btn" data-close>${t("cancel")}</button></div>`, true);
  const f = $("#ibForm");
  $("#ibScan").onclick = () => openRealityScan((r) => { f.r_target.value = r.target; f.r_sni.value = r.sni; }, true);
  const rhex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, "0")).join("");
  const newSids = () => { f.r_sids.value = [8, 2, 1, 3, 4, 7, 5, 6].map(rhex).join(","); };
  const newSpx = () => { const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"; f.r_spx.value = "/" + [...crypto.getRandomValues(new Uint8Array(15))].map((b) => a[b % a.length]).join(""); };
  const newKeys = async () => { try { const k = await api("GET", "api/reality/keys"); f.r_priv.value = k.privateKey; f.r_pub.value = k.publicKey; } catch (e) { $("#ibErr").textContent = e.message; } };
  const fbRow = (x = {}) => {
    const row = document.createElement("div"); row.className = "fbrow";
    row.innerHTML = `<input data-k="name" placeholder="SNI (name)" dir="ltr"><input data-k="alpn" placeholder="alpn" dir="ltr"><input data-k="path" placeholder="/path" dir="ltr"><input data-k="dest" placeholder="80 / 127.0.0.1:8080" dir="ltr"><input data-k="xver" type="number" min="0" max="2" placeholder="xver"><button type="button" class="btn small danger">✕</button>`;
    row.querySelectorAll("input").forEach((i) => { i.value = x[i.dataset.k] ?? ""; });
    row.querySelector("button").onclick = () => row.remove();
    $("#fbList").appendChild(row);
  };
  $("#fbAdd").onclick = () => fbRow();
  const encOf = async (dec) => { f.pv_enc.value = "none"; if (dec && dec !== "none") try { f.pv_enc.value = (await api("GET", "api/vless/enc?dec=" + encodeURIComponent(dec))).encryption; } catch (e) { $("#ibErr").textContent = e.message; } };
  $("#pvGen").onclick = async () => { try { const k = await api("GET", `api/vless/enc?auth=${f.pv_auth.value}&mode=${f.pv_mode.value}`); f.pv_dec.value = k.decryption; f.pv_enc.value = k.encryption; sync(); } catch (e) { $("#ibErr").textContent = e.message; } };
  $("#pvClear").onclick = () => { f.pv_dec.value = "none"; f.pv_enc.value = "none"; sync(); };
  f.pv_dec.onchange = () => encOf(f.pv_dec.value.trim());
  if (ed) {
    const v = ed.form, r = v.reality, pv = v.proto;
    if (pv) {
      f.pv_dec.value = pv.decryption || "none"; f.pv_enc.value = pv.encryption || "none";
      (pv.testseed || []).forEach((n, i) => { if (f["pv_ts" + i]) f["pv_ts" + i].value = n; });
      (pv.fallbacks || []).forEach(fbRow);
      const parts = (pv.decryption || "").split(".");
      if (parts.length > 3) { f.pv_mode.value = parts[1]; f.pv_auth.value = parts[parts.length - 1].length > 60 ? "mlkem768" : "x25519"; }
    }
    f.protocol.value = v.protocol; f.protocol.disabled = true;
    f.tag.value = v.tag || ""; f.tag.readOnly = true;
    f.network.value = v.network; f.security.value = v.security;
    f.path.value = v.path || ""; f.serviceName.value = v.serviceName || ""; f.serverName.value = v.serverName || "";
    f.certFile.value = v.certFile || ""; f.keyFile.value = v.keyFile || ""; f.obfs.value = v.obfs || "";
    if (r) {
      f.r_show.checked = !!r.show; f.r_xver.value = r.xver || 0; f.r_fp.value = r.fingerprint || "chrome";
      f.r_target.value = r.target || ""; f.r_sni.value = (r.serverNames || []).join(",");
      f.r_mtd.value = r.maxTimeDiff || 0; f.r_minv.value = r.minClientVer || ""; f.r_maxv.value = r.maxClientVer || "";
      f.r_sids.value = (r.shortIds || []).join(","); f.r_spx.value = r.spiderX || "/";
      f.r_priv.value = r.privateKey || ""; f.r_pub.value = ed.publicKey || "";
    } else { newSids(); newSpx(); newKeys(); }
  } else { newSids(); newSpx(); newKeys(); }
  $("#hyObfsRnd").onclick = () => { f.obfs.value = rhex(16); };
  $("#rSids").onclick = newSids; $("#rSpx").onclick = newSpx; $("#rKeys").onclick = newKeys;
  $("#rClear").onclick = () => { f.r_priv.value = ""; f.r_pub.value = ""; };
  f.r_priv.onchange = async () => {
    const v = f.r_priv.value.trim(); f.r_pub.value = "";
    if (v) try { f.r_pub.value = (await api("GET", "api/reality/keys?priv=" + encodeURIComponent(v))).publicKey; } catch (e) { $("#ibErr").textContent = e.message; }
  };
  $("#rCheck").onclick = async () => {
    const out = $("#rCheckOut"); out.textContent = t("rsWait");
    try {
      const r = (await api("POST", "api/reality/scan", { q: f.r_target.value.trim() })).results[0];
      out.innerHTML = !r ? "—" : r.feasible ? `<span dir="auto" class="pill ok">${t("rsOk")}</span> TLS ${esc(r.tls)} · ${esc(r.alpn)} · ${esc(r.keyEx)} · ${esc(r.cert)} · ${r.latency} ms`
        : `<span dir="auto" class="pill bad">${esc(r.reason || t("rsNo"))}</span>`;
      if (r && r.feasible && !f.r_sni.value.trim()) f.r_sni.value = r.sni;
    } catch (e) { out.textContent = e.message; }
  };
  const sync = () => {
    const net = f.network.value, sec = f.security.value, proto = f.protocol.value;
    const wg = proto === "wireguard", fixed = wg || proto === "socks" || proto === "http";
    f.network.disabled = fixed; f.security.disabled = fixed;
    // Hysteria2 is TLS only: fix the security choice before deciding what shows
    [...f.security.options].forEach((o) => (o.disabled = (o.value === "reality" && !["vless", "trojan"].includes(proto)) || (proto === "hysteria" && o.value !== "tls")));
    if (f.security.selectedOptions[0].disabled) f.security.value = "tls";
    const sec2 = f.security.value;
    const show = { net: !fixed, netsel: !fixed && proto !== "hysteria", path: !fixed && ["ws", "xhttp", "httpupgrade"].includes(net), grpc: !fixed && net === "grpc", sni: !fixed && sec2 !== "none", reality: !fixed && sec2 === "reality", tls: !fixed && sec2 === "tls", hy: proto === "hysteria", venc: proto === "vless", proto: ["vless", "trojan"].includes(proto),
      vision: proto === "vless" && net === "tcp" && (sec !== "none" || (f.pv_dec.value.trim() || "none") !== "none"),
      fb: ["vless", "trojan"].includes(proto) && net === "tcp" && (proto === "trojan" || (f.pv_dec.value.trim() || "none") === "none") };
    f.querySelectorAll("[data-show]").forEach((l) => l.classList.toggle("hidden", !show[l.dataset.show]));
    // a tab with nothing to set for this protocol is hidden
    let cur = "";
    f.querySelectorAll(".ibpane").forEach((p) => {
      const has = p.dataset.pane === "basic" || [...p.children].some((c) => !c.classList.contains("hidden"));
      const tb = $(`#ibTabs [data-tab="${p.dataset.pane}"]`); tb.classList.toggle("hidden", !has);
      if (!p.classList.contains("hidden")) cur = has ? p.dataset.pane : "basic";
    });
    ibTab(cur || "basic");
  };
  const ibTab = (k) => {
    f.querySelectorAll(".ibpane").forEach((p) => p.classList.toggle("hidden", p.dataset.pane !== k));
    $("#ibTabs").querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.dataset.tab === k));
  };
  $("#ibTabs").onclick = (e) => { const b = e.target.closest("[data-tab]"); if (b) ibTab(b.dataset.tab); };
  f.addEventListener("change", (e) => {
    if (e.target.name === "certPick" && e.target.value !== "") {
      const c = certs[+e.target.value];
      f.certFile.value = c.certFile; f.keyFile.value = c.keyFile; f.serverName.value = c.domain;
    }
    sync();
  });
  sync();
  const nonce = rhex(8); // the same add sent twice (a retry after a dropped connection) creates one inbound
  $("#ibCreate").onclick = async () => {
    const btn = $("#ibCreate"); if (btn.disabled) return;
    const d = Object.fromEntries(new FormData(f)); try { d.port = portNum(d.port); } catch (e) { d.port = 0; } delete d.certPick;
    if (!d.port) { $("#ibErr").textContent = t("tpBadNum"); ibTab("basic"); return; }
    btn.disabled = true;
    const list = (v) => (v || "").split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
    const sidList = (v) => { const a = (v || "").split(",").map((x) => x.trim()); const out = a.filter(Boolean); if (a.length > 1 && a.some((x) => !x)) out.push(""); return out; };
    if (d.security === "reality") d.reality = { show: !!f.r_show.checked, xver: +d.r_xver || 0, fingerprint: d.r_fp, target: (d.r_target || "").trim(),
      serverNames: list(d.r_sni), maxTimeDiff: +d.r_mtd || 0, minClientVer: (d.r_minv || "").trim(), maxClientVer: (d.r_maxv || "").trim(),
      shortIds: sidList(d.r_sids), spiderX: (d.r_spx || "").trim(), privateKey: (d.r_priv || "").trim() };
    if (["vless", "trojan"].includes(f.protocol.value)) {
      d.proto = { decryption: (d.pv_dec || "none").trim() || "none", testseed: [0, 1, 2, 3].map((i) => +d["pv_ts" + i] || 0),
        fallbacks: !$("#fbList").parentElement.classList.contains("hidden") ? [...$("#fbList").children].map((row) => { const o = {}; row.querySelectorAll("input").forEach((i) => { o[i.dataset.k] = i.value.trim(); }); o.xver = +o.xver || 0; return o; }).filter((o) => o.dest) : [] };
      if (f.protocol.value === "trojan") { delete d.proto.decryption; delete d.proto.testseed; }
    }
    if (f.protocol.value === "hysteria") d.obfs = (d.obfs || "").trim(); else delete d.obfs;
    Object.keys(d).filter((k) => k.startsWith("r_") || k.startsWith("pv_")).forEach((k) => delete d[k]);
    try {
      if (ed && d.network === ed.form.network) d.headerType = ed.form.headerType;
      const exit = d.exit || "direct"; delete d.exit;
      if (ed) {
        const folder = d.folder || ""; delete d.folder;
        await api("POST", "api/inbounds/edit", { ...d, id: ed.id });
        const was = state.inbounds.find((x) => x.id === ed.id) || {};
        if (folder !== (was.folder || "")) await api("POST", "api/folders/move", { kind: "in", folder, ids: [ed.id] });
        if (exit !== (was.exit || "direct") && !ed.id.startsWith("#")) await setExit(ed.id, exit);
      } else {
        const res = await api("POST", "api/inbounds", { ...d, nonce });
        if (exit !== "direct" && res && res.id && !res.id.startsWith("#")) await setExit(res.id, exit);
      }
      closeModal(); toast(ed ? t("saved") : t("done")); refreshInbounds();
    } catch (e) { $("#ibErr").textContent = e.message; } finally { btn.disabled = false; }
  };
}

function openAddClient(ib) {
  openModal(`<h3>${t("addClient")} · <span class="mono">${esc(ib.tag || ib.id)}</span></h3>
  <form id="clForm" class="form">
    <label>${t("name")}<input name="email" required pattern="[A-Za-z0-9._@+\\-]{1,64}" placeholder="ali"></label>
    <label>${t("expiryDays")}<input name="expiryDays" type="number" min="0" step="1" value="30"></label>
    <label>${t("limitGB")}<input name="limitGB" type="number" min="0" step="0.5" value="0"></label>
  </form>
  <p id="clErr" class="err"></p>
  <div class="actions"><button class="btn primary" id="clCreate">${t("create")}</button><button class="btn" data-close>${t("cancel")}</button></div>`);
  $("#clCreate").onclick = async () => {
    const d = Object.fromEntries(new FormData($("#clForm")));
    try {
      await api("POST", "api/clients", { inbound: ib.id, email: d.email.trim(), expiryDays: +d.expiryDays, limitGB: +d.limitGB });
      closeModal(); toast(t("done")); refreshInbounds();
    } catch (e) { $("#clErr").textContent = e.message; }
  };
}

function subURL(m) {
  return baseURL() + "/sub/" + m.subToken;
}
// the same subscription on the mirrors (middle servers, Cloudflare)
function subAltURLs(m) {
  const s = (state.status && state.status.settings) || {};
  return (s.subMirrors || "").split(",").filter(Boolean).map((b) => b.replace(/\/$/, "") + "/sub/" + m.subToken).filter((u) => u !== subURL(m));
}

function copyRow(val) {
  return `<div class="copy"><input readonly value="${esc(val)}"><button class="btn small" data-copy="${esc(val)}">${t("copy")}</button></div>`;
}

// WireGuard: turn a wireguard:// link into a .conf for the official app
function wgConf(link) {
  const u = new URL(link.replace(/^wireguard:/, "http:"));
  const q = u.searchParams, name = decodeURIComponent(u.hash.slice(1)) || "wg";
  const host = u.hostname, ep = (host.includes(":") ? "[" + host + "]" : host) + ":" + (u.port || "51820");
  const conf = ["[Interface]", "PrivateKey = " + decodeURIComponent(u.username), "Address = " + (q.get("address") || "10.0.0.2/32"),
    "DNS = 1.1.1.1, 8.8.8.8", "MTU = " + (q.get("mtu") || "1420"), "", "[Peer]", "PublicKey = " + q.get("publickey"),
    "AllowedIPs = 0.0.0.0/0, ::/0", "Endpoint = " + ep, "PersistentKeepalive = 25", ""].join("\n");
  const file = (name.replace(/[^A-Za-z0-9_=+.-]/g, "").slice(0, 15) || "wg") + ".conf";
  return { name, conf, file };
}
async function wgFill(box, token) {
  if (!box || !token) return;
  const links = await api("GET", "api/wg?token=" + encodeURIComponent(token)).catch(() => []);
  if (!links || !links.length) return;
  box.innerHTML = `<label>${t("wgTitle")}</label><p data-hint="wgHint"></p>` + links.map((l) => {
    const w = wgConf(l);
    return `<div class="wgrow"><span class="mono">${esc(w.name)}</span><span class="actions"><button type="button" class="btn small primary" data-wgdl="${esc(l)}">${t("wgFile")}</button><button type="button" class="btn small" data-wgqr="${esc(l)}">QR</button></span><img class="qr hidden" alt="QR"></div>`;
  }).join("");
}
document.addEventListener("click", (e) => {
  const d = e.target.closest("[data-wgdl]");
  if (d) {
    const w = wgConf(d.dataset.wgdl);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([w.conf], { type: "text/plain" })); a.download = w.file;
    document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    return;
  }
  const qb = e.target.closest("[data-wgqr]");
  if (qb) {
    const img = qb.closest(".wgrow").querySelector("img");
    if (!img.getAttribute("src")) img.src = "api/qr?text=" + encodeURIComponent(wgConf(qb.dataset.wgqr).conf);
    img.classList.toggle("hidden");
  }
});

function openClient(ib, cl) {
  const m = cl.meta || {};
  const sub = m.subToken ? subURL(m) : "";
  openModal(`<div class="row-between"><h3 class="mono">${esc(cl.email)}</h3>${clientStatus(cl)}</div>
    <p class="muted">${t("up")} ${fmtBytes(m.up)} · ${t("down")} ${fmtBytes(m.down)} · ${m.limitBytes ? fmtBytes(m.limitBytes) : t("unlimited")}</p>
    <label>${t("link")}</label>${copyRow(cl.link)}
    ${sub ? `<label>${t("sub")}</label>${copyRow(sub)}` : ""}
    ${cl.relayLinks && cl.relayLinks.length ? `<label>${t("relayLinks")}</label><div class="links-list">${cl.relayLinks.map(copyRow).join("")}</div>` : ""}
    <img class="qr" alt="QR" src="api/qr?text=${encodeURIComponent(sub || cl.link)}">
    <div id="wgBox"></div>
    <form id="edForm" class="form">
      <label>${t("setExpiry")}<input name="expiryDays" type="number" min="0" step="1" placeholder="${t("expiryDays")}"></label>
      <label>${t("setLimit")}<input name="limitGB" type="number" min="0" step="0.5" placeholder="${t("limitGB")}"></label>
    </form>
    <p id="edErr" class="err"></p>
    <div class="actions">
      <button class="btn primary" id="edSave">${cl.disabled ? t("save") + " + " + t("enable") : t("save")}</button>
      <button class="btn" id="edReset">${t("resetTraffic")}</button>
      <button class="btn danger" id="edDel">${t("del")}</button>
      <button class="btn ghost" data-close>${t("cancel")}</button>
    </div>`);
  wgFill($("#wgBox"), m.subToken);
  const upd = async (extra) => {
    const d = Object.fromEntries(new FormData($("#edForm")));
    const body = { email: cl.email, ...extra };
    if (d.expiryDays !== "") { body.setExpiry = true; body.expiryDays = +d.expiryDays; }
    if (d.limitGB !== "") { body.setLimit = true; body.limitGB = +d.limitGB; }
    try { await api("POST", "api/clients/update", body); closeModal(); toast(t("saved")); refreshInbounds(); }
    catch (e) { $("#edErr").textContent = e.message; }
  };
  $("#edSave").onclick = () => upd({ enable: !!cl.disabled });
  $("#edReset").onclick = () => upd({ resetTraffic: true, enable: !!cl.disabled && cl.meta && cl.meta.reason === "traffic" });
  $("#edDel").onclick = guard(async () => {
    if (!confirm(t("confirmDelClient"))) return;
    await api("DELETE", `api/clients?inbound=${encodeURIComponent(ib.id)}&email=${encodeURIComponent(cl.email)}`);
    closeModal(); toast(t("done")); refreshInbounds();
  });
}

function swapAddr(link, addr, port) {
  if (!link) return "";
  if (link.startsWith("vmess://")) {
    try {
      const j = JSON.parse(atob(link.slice(8)));
      if (addr) j.add = addr; if (port) j.port = String(port); j.ps = (j.ps || "") + "-alt";
      return "vmess://" + btoa(JSON.stringify(j));
    } catch { return link; }
  }
  return link.replace(/@(\[[^\]]+\]|[^:/?#@]+):(\d+)/, (m, h, p) => "@" + (addr || h) + ":" + (port || p));
}
function openRelay(ids) {
  const ib = state.inbounds.find((x) => x.id === ids[0]);
  const sample = ib && ib.clients && ib.clients[0] ? ib.clients[0].link : (ib && ib.singleLink) || "";
  openModal(`<h3>${t("addRelay")}</h3>
  <p class="muted">${esc(ids.join(" · "))}</p>
  <p data-hint="relayHint"></p>
  <p data-hint="relayEx"></p>
  <form id="rlForm" class="form">
    <label>${t("relayAddr")}<input name="address" required placeholder="cdn.example.com"></label>
    <label>${t("relayPort")}<input name="port" type="number" min="1" max="65535"></label>
    <label>${t("relayName")}<input name="name" placeholder="cdn"></label>
  </form>
  ${sample ? `<label>${t("relayBefore")}</label><pre class="log mono wrap">${esc(sample)}</pre>
  <label>${t("relayAfter")}</label><pre id="rlPrev" class="log mono wrap">${esc(sample)}</pre>` : `<p class="muted">${t("relayNoClient")}</p>`}
  <p id="rlErr" class="err"></p>
  <div class="actions"><button class="btn primary" id="rlSave">${t("save")}</button><button class="btn" data-close>${t("cancel")}</button></div>`, true);
  const prev = () => {
    if (!sample) return;
    const d = Object.fromEntries(new FormData($("#rlForm")));
    $("#rlPrev").innerHTML = esc(swapAddr(sample, d.address.trim(), +d.port || 0)).replace(/@([^:]+):(\d+)/, '@<mark>$1</mark>:<mark>$2</mark>');
  };
  $("#rlForm").addEventListener("input", prev);
  $("#rlSave").onclick = async () => {
    const d = Object.fromEntries(new FormData($("#rlForm")));
    try {
      await api("POST", "api/relays", { tags: ids, address: d.address.trim(), port: +d.port || 0, name: d.name.trim() });
      closeModal(); toast(t("done")); refreshInbounds();
    } catch (e) { $("#rlErr").textContent = e.message; }
  };
}
$("#tunSelBtn").onclick = guard(async () => {
  const ids = [...state.sel]; if (!ids.length) return;
  const d = await api("GET", "api/tunnels");
  if (!d.servers.length) { toast(d.ready ? t("tnNoSrv") : t("tnNeedSSL")); return; }
  openModal(`<h3>${t("tbTitle")} (${ids.length})</h3>
  <p data-hint="tbHint"></p>
  <div class="stack" id="tbList">${d.servers.map((s, i) => {
    const busy = ids.filter((id) => { const ib = state.inbounds.find((x) => x.id === id); return ib && (s.busy || []).includes(+ib.port) && !s.inbounds.includes(id); });
    return `<label class="pitem"><input type="radio" name="tbsrv" value="${esc(s.id)}" ${i === 0 ? "checked" : ""}><span class="dot${s.online ? "" : " bad"}"></span><b>${esc(s.name)}</b><small class="mono">${esc(s.publicIP || s.host || "")}</small>${busy.length ? `<small class="err">${esc(busy.join(", "))}: ${t("stBusy")}</small>` : ""}</label>`;
  }).join("")}</div>
  <div id="tbOut"></div>
  <p id="tbErr" class="err"></p>
  <div class="actions"><button class="btn primary" id="tbAdd">${t("tbAdd")}</button><button class="btn" id="tbRm">${t("tbRemove")}</button><button class="btn ghost" data-close>${t("cancel")}</button></div>`, true);
  const go = async (remove) => {
    const server = ($("#tbList").querySelector("input:checked") || {}).value;
    try {
      const r = await api("POST", "api/tunnels/bulk", { ids, server, remove });
      const skipped = r.skipped.length ? `<label>${t("tbSkipped")}</label>` + r.skipped.map((x) => `<p class="err mono">${esc(x.id)}: ${esc(x.reason)}</p>`).join("") : "";
      $("#tbAdd").disabled = $("#tbRm").disabled = true;
      // progress: wait until the middle server reports every port
      const want = ids.filter((id) => !r.skipped.some((x) => x.id === id));
      const t0 = Date.now();
      for (;;) {
        await refreshInbounds();
        let ready = 0;
        want.forEach((id) => {
          const ib = state.inbounds.find((x) => x.id === id);
          const tl = ib && (ib.tunnels || []).find((x) => x.server === server);
          if (remove ? !tl : tl && tl.state !== "pending") ready++;
        });
        const pct = want.length ? Math.round(ready * 100 / want.length) : 100;
        if (!$("#tbOut")) break;
        $("#tbOut").innerHTML = `<p>${t("tbProgress").replace("{a}", ready).replace("{b}", want.length)} · ${pct}%</p><div class="bar"><i style="width:${pct}%"></i></div>` + skipped;
        if (pct >= 100) { toast(t("tbDone").replace("{n}", r.done)); if (!skipped) setTimeout(closeModal, 800); break; }
        if (Date.now() - t0 > 120000) { $("#tbOut").insertAdjacentHTML("afterbegin", `<p class="err">${t("tbSlow")}</p>`); break; }
        await new Promise((ok) => setTimeout(ok, 2000));
      }
    } catch (e) { $("#tbErr").textContent = e.message; }
  };
  $("#tbAdd").onclick = () => go(false);
  $("#tbRm").onclick = () => go(true);
});
$("#delSelBtn").onclick = guard(async () => {
  const ids = [...state.sel]; if (!ids.length) return;
  if (!confirm(t("confirmDelSel").replace("{n}", ids.length))) return;
  await api("POST", "api/inbounds/delete", { ids }); state.sel.clear(); toast(t("done")); refreshInbounds();
});

// ---------- clients tab ----------
let userData = null;
async function loadUsers() {
  try { userData = await api("GET", "api/users"); } catch (e) { $("#userList").innerHTML = `<div class="card empty">${esc(e.message)}</div>`; return; }
  renderUsers();
}
function ibLabel(id) {
  const x = userData.inbounds.find((i) => i.id === id);
  return x ? `${x.tag || x.id} · ${x.protocol}${x.network ? "/" + x.network : ""} · :${x.port}` : id;
}
function renderUsers() {
  const d = userData; if (!d) return;
  if (!d.clients.length && !(d.clFolders || []).length) { $("#userList").innerHTML = `<div class="card empty">${t("noUsers")}</div>`; return; }
  const card = (u, i) => {
    const used = (u.up || 0) + (u.down || 0);
    const pct = u.limitBytes ? Math.min(100, (used / u.limitBytes) * 100) : 0;
    const cl = { meta: u, disabled: u.disabled };
    return `<div class="card">
      <div class="ib-head">
        <div class="ib-title"><b class="mono">${esc(u.email)}</b>${clientStatus(cl)}
          <span dir="auto" class="pill gray">${fmtBytes(used)} / ${u.limitBytes ? fmtBytes(u.limitBytes) : t("unlimited")}</span>
          <span dir="auto" class="pill gray">${u.inbounds.length ? u.inbounds.length + " " + t("ibCount") : t("noInboundsYet")}</span>
          ${u.startDays ? `<span dir="auto" class="pill gray">${u.startDays} ${t("daysLeft")} · ${t("waitFirst")}</span>` : ""}
          ${u.monthly && u.resetAt ? `<span dir="auto" class="pill gray">${t("resetOn").replace("{date}", new Date(u.resetAt * 1000).toLocaleDateString())}</span>` : ""}</div>
        <div class="actions">
          <button class="btn small primary" data-u="edit" data-i="${i}">${t("editUser")}</button>
          <button class="btn small" data-u="qr" data-i="${i}">QR</button>
          <button class="btn small danger" data-u="del" data-i="${i}">${t("del")}</button>
        </div>
      </div>
      ${u.limitBytes ? `<div class="bar"><i style="width:${pct}%"></i></div>` : ""}
      ${copyRow(subURL(u))}
    </div>`;
  };
  $("#userList").innerHTML = folderTree("cl", d.clFolders || [], d.clients.map((u, i) => ({ folder: u.folder || "", html: card(u, i) })));
}
$("#userList").addEventListener("click", guard(async (e) => {
  const cp = e.target.closest("[data-copy]"); if (cp) { copyText(cp.dataset.copy); return; }
  const b = e.target.closest("button[data-u]"); if (!b) return;
  const u = userData.clients[+b.dataset.i];
  if (b.dataset.u === "del") {
    if (!confirm(t("confirmDelUser"))) return;
    await api("DELETE", "api/users?email=" + encodeURIComponent(u.email)); toast(t("done")); loadUsers(); refreshInbounds();
  } else if (b.dataset.u === "qr") {
    const v6 = state.status?.settings?.subV6 === "true" ? subURL(u) + "?v6=1" : "";
    openModal(`<h3 class="mono">${esc(u.email)}</h3>${copyRow(subURL(u))}<img class="qr" alt="QR" src="api/qr?text=${encodeURIComponent(subURL(u))}">${subAltURLs(u).map((x) => copyRow(x)).join("")}${v6 ? `<p class="muted small">${esc(t("subV6Row"))}</p>${copyRow(v6)}<img class="qr" alt="QR IPv6" src="api/qr?text=${encodeURIComponent(v6)}">` : ""}<div id="wgBox"></div><div class="actions"><button class="btn" data-close>${t("cancel")}</button></div>`);
    wgFill($("#wgBox"), u.subToken);
  } else openUser(u);
}));
$("#addUserBtn").onclick = guard(async () => { if (!userData) await loadUsers(); openUser(null); });
function openUser(u) {
  const isNew = !u;
  const follow = new Set((u && u.follow) || []);
  const inFolders = userData.inFolders || [];
  const known = new Set(inFolders.map((f) => f.id));
  const ibBox = (x) => `<label class="pitem"><input type="checkbox" data-ib="${esc(x.id)}" ${u && u.inbounds.includes(x.id) ? "checked" : ""}><span class="mono">${esc(ibLabel(x.id))}</span></label>`;
  const loose = userData.inbounds.filter((x) => !x.folder || !known.has(x.folder));
  const boxes = inFolders.map((f) => {
    const inside = userData.inbounds.filter((x) => x.folder === f.id);
    return `<div class="fpick"><label class="pitem fall"><input type="checkbox" data-follow="${esc(f.id)}" ${follow.has(f.id) ? "checked" : ""}><span>📁 <b dir="auto">${esc(f.name)}</b></span><small>${t("followFolder")}</small></label>
      <div class="pgrid fsub" data-in="${esc(f.id)}">${inside.map(ibBox).join("") || `<p class="muted">${t("folderEmpty")}</p>`}</div></div>`;
  }).join("") + (loose.length ? `<div class="pgrid">${loose.map(ibBox).join("")}</div>` : "");
  openModal(`<h3>${isNew ? t("addUser") : esc(u.email)}</h3>
  <form id="usForm" class="form">
    <label>${t("name")}<input name="email" required pattern="[A-Za-z0-9._@+\\-]{1,64}" ${isNew ? 'placeholder="ali"' : `value="${esc(u.email)}"`}></label>
    <label>${t("folder")}<select name="folder">${folderOpts(userData.clFolders, u ? u.folder || "" : "")}</select></label>
    <label>${isNew ? t("expiryDays") : t("setExpiry")}<input name="expiryDays" type="number" min="0" step="1" ${isNew ? 'value="30"' : `placeholder="${t("expiryDays")}"`}></label>
    <label class="chk"><input type="checkbox" name="fromFirstUse" ${u && u.startDays ? "checked" : ""}> ${t("firstUse")}</label>
    <label>${isNew ? t("limitGB") : t("setLimit")}<input name="limitGB" type="number" min="0" step="0.5" ${isNew ? 'value="0"' : `placeholder="${t("limitGB")}"`}></label>
    <label class="chk"><input type="checkbox" name="monthly" ${u && u.monthly ? "checked" : ""}> ${t("monthly")}</label>
    <label class="chk"><input type="checkbox" name="countryExits" ${u && u.countryExits ? "checked" : ""}> ${t("cxT")} ${qm("cxH")}</label>
  </form>
  ${isNew ? "" : `<div class="udaily"><div class="muted small">${t("dailyUse")} <span id="usDayTot" dir="ltr"></span></div><div class="uchart" id="usChart" dir="ltr"></div></div>`}
  <div class="pickhead"><label>${t("pickInbounds")}</label>${boxes ? `<span><button type="button" class="btn small" id="usAll">${t("selAll")}</button> <button type="button" class="btn small" id="usNone">${t("selNone")}</button></span>` : ""}</div>
  <div class="ftree" id="usIbs">${boxes || `<p class="muted">${t("noInbounds")}</p>`}</div>
  <p id="usErr" class="err"></p>
  <div class="actions">
    <button class="btn primary" id="usSave">${isNew ? t("create") : u.disabled ? t("save") + " + " + t("enable") : t("save")}</button>
    ${isNew ? "" : `<button class="btn" id="usReset">${t("resetTraffic")}</button>`}
    <button class="btn ghost" data-close>${t("cancel")}</button>
  </div>`, true);
  const collect = (extra) => {
    const d = Object.fromEntries(new FormData($("#usForm")));
    const inbounds = [...$("#usIbs").querySelectorAll("input[data-ib]:checked")].map((x) => x.dataset.ib);
    const follow = [...$("#usIbs").querySelectorAll("input[data-follow]:checked")].map((x) => x.dataset.follow);
    const fromFirstUse = !!d.fromFirstUse, monthly = !!d.monthly, countryExits = !!d.countryExits;
    if (isNew) return { email: d.email.trim(), expiryDays: +d.expiryDays, limitGB: +d.limitGB, fromFirstUse, monthly, countryExits, inbounds, follow, folder: d.folder || "" };
    const body = { email: (d.email || "").trim() || u.email, inbounds, follow, folder: d.folder || "", setInbounds: true, enable: !!u.disabled, fromFirstUse, monthly, countryExits, ...extra };
    if (d.expiryDays !== "") { body.setExpiry = true; body.expiryDays = +d.expiryDays; }
    if (d.limitGB !== "") { body.setLimit = true; body.limitGB = +d.limitGB; }
    return body;
  };
  const go = async (extra) => {
    try {
      const body = collect(extra);
      if (!isNew && body.email !== u.email) { await api("POST", "api/users/rename", { from: u.email, to: body.email }); u.email = body.email; }
      await api("POST", isNew ? "api/users" : "api/users/edit", body);
      closeModal(); toast(t("saved")); loadUsers(); refreshInbounds();
    } catch (e) { $("#usErr").textContent = e.message; }
  };
  $("#usSave").onclick = () => go({});
  // following a folder ticks its inbounds (later ones join on their own);
  // single ones can still be unticked and the panel keeps them off
  const inside = (fid) => $("#usIbs").querySelectorAll(`.fsub[data-in="${CSS.escape(fid)}"] input[data-ib]`);
  const syncFollow = () => $("#usIbs").querySelectorAll("input[data-follow]").forEach((fb) => {
    const bs = [...inside(fb.dataset.follow)], c = bs.filter((x) => x.checked).length;
    fb.indeterminate = fb.checked && bs.length > 0 && c < bs.length;
  });
  if (boxes) {
    $("#usIbs").addEventListener("change", (e) => {
      if (e.target.dataset.follow !== undefined) inside(e.target.dataset.follow).forEach((x) => (x.checked = e.target.checked));
      syncFollow();
    });
    const setAll = (v) => { $("#usIbs").querySelectorAll("input[type=checkbox]").forEach((x) => (x.checked = v)); syncFollow(); };
    $("#usAll").onclick = () => setAll(true); $("#usNone").onclick = () => setAll(false);
    syncFollow();
  }
  if (!isNew) {
    $("#usReset").onclick = () => go({ resetTraffic: true });
    api("GET", "api/users/daily?days=30&email=" + encodeURIComponent(u.email)).then((r) => {
      const days = r.days || [], max = Math.max(0, ...days.map((x) => x.up + x.down));
      $("#usDayTot").textContent = "· " + fmtBytes(r.total || 0);
      $("#usChart").innerHTML = days.map((x, i) => {
        const v = x.up + x.down, h = max && v ? Math.max(3, Math.round((v * 100) / max)) : 0;
        return `<div class="ucol" title="${esc(x.date)} · ${esc(fmtBytes(v))}"><i style="height:${h}%"></i><span>${i % 2 ? x.date.slice(8) : ""}</span></div>`;
      }).join("");
    }).catch(() => {});
  }
}
$("#relaySelBtn").onclick = () => openRelay([...state.sel]);
$("#selAll").onchange = (e) => {
  // only what is visible: loose inbounds and those inside open folders
  visibleInbounds().forEach((i) => e.target.checked ? state.sel.add(i.id) : state.sel.delete(i.id));
  render();
};
document.addEventListener("change", (e) => {
  const b = e.target.closest("input[data-fsel]"); if (!b) return;
  folderInbounds(b.dataset.fsel).forEach((i) => b.checked ? state.sel.add(i.id) : state.sel.delete(i.id));
  render();
});

$("#quickBtn").onclick = guard(async () => {
  const r = await api("GET", "api/presets");
  const groups = [["reality", t("gReality")], ["tls", t("gTls") + (r.certDomain ? " · " + r.certDomain : "")], ["plain", t("gPlain")], ["ss", t("gSS")], ["proxy", t("gProxy")]];
  const item = (p) => {
    const dis = !p.available;
    const on = !dis && !p.exists;
    const tag = dis ? t("needCert") : p.exists ? t("exists") : p.note || "";
    return `<label class="pitem ${dis ? "off" : ""}"><input type="checkbox" value="${p.id}" ${on ? "checked" : ""} ${dis ? "disabled" : ""}>${esc(p.label)}<small>${esc(tag)}</small></label>`;
  };
  openModal(`<h3>${t("quickTitle")}</h3>
    <p data-hint="quickHint"></p>
    <div class="actions"><button class="btn small" id="qAll">${t("all")}</button><button class="btn small" id="qNone">${t("none")}</button></div>
    <div class="presets" id="qList">${groups.map(([g, title]) => `<div class="pgroup"><h4><label class="gall"><input type="checkbox" data-gall> ${esc(title)}</label></h4><div class="pgrid">${r.presets.filter((p) => p.group === g).map(item).join("")}</div></div>`).join("")}</div>
    <form id="qForm" class="form" style="grid-template-columns:2fr 1fr 1fr">
      <label>${t("clientName")}<input name="client" value="user1" pattern="[A-Za-z0-9._@+\\-]{1,64}"></label>
      <label>${t("expiryDays")}<input name="expiryDays" type="number" min="0" value="30"></label>
      <label>${t("limitGB")}<input name="limitGB" type="number" min="0" step="0.5" value="0"></label>
      <label style="grid-column:1/-1">${t("dest")} (REALITY)<span class="inrow"><input name="dest" placeholder="www.microsoft.com:443"><input name="sni" placeholder="SNI" style="max-width:40%"><button type="button" class="btn small" id="qScan">🔍 ${t("rsFind")}</button></span></label>
    </form>
    <p id="qErr" class="err"></p>
    <div class="actions"><button class="btn primary" id="qCreate"></button><button class="btn" data-close>${t("cancel")}</button></div>`, true);
  const boxes = (root) => [...(root || $("#qList")).querySelectorAll(".pgrid input:not(:disabled)")];
  const syncAll = () => $("#qList").querySelectorAll(".pgroup").forEach((g) => { const bs = boxes(g), c = bs.filter((b) => b.checked).length, a = g.querySelector("[data-gall]"); a.checked = bs.length > 0 && c === bs.length; a.indeterminate = c > 0 && c < bs.length; a.disabled = !bs.length; });
  const count = () => { syncAll(); $("#qCreate").textContent = t("createN") + " (" + boxes().filter((b) => b.checked).length + ")"; };
  $("#qList").onchange = (e) => { if (e.target.matches("[data-gall]")) boxes(e.target.closest(".pgroup")).forEach((b) => (b.checked = e.target.checked)); count(); }; count();
  $("#qScan").onclick = () => openRealityScan((x) => { $("#qForm").dest.value = x.target; $("#qForm").sni.value = x.sni; }, true);
  $("#qAll").onclick = () => { boxes().forEach((b) => (b.checked = true)); count(); };
  $("#qNone").onclick = () => { boxes().forEach((b) => (b.checked = false)); count(); };
  $("#qCreate").onclick = async () => {
    const ids = boxes().filter((b) => b.checked).map((b) => b.value);
    const d = Object.fromEntries(new FormData($("#qForm")));
    $("#qCreate").disabled = true;
    try {
      const res = await api("POST", "api/presets", { ids, client: d.client.trim(), expiryDays: +d.expiryDays, limitGB: +d.limitGB, dest: d.dest.trim(), sni: d.sni.trim() });
      closeModal(); toast(t("done") + " · " + res.created.length); refreshInbounds();
    } catch (e) { $("#qErr").textContent = e.message; $("#qCreate").disabled = false; }
  };
});

// ---------- core actions ----------
$("#installBtn").onclick = guard(async () => {
  const c = state.status.core;
  await api("POST", "api/core/install", { action: c.installed ? "update" : "install", version: $("#verInput").value.trim() });
  pollJob(true);
});
$("#restartBtn").onclick = guard(async () => { await api("POST", "api/core/restart"); toast(t("done")); refreshStatus(); });
$("#apiBtn").onclick = guard(async () => {
  if (!confirm(t("confirmApi"))) return;
  await api("POST", "api/core/enable-api"); toast(t("done")); await refreshStatus(); refreshInbounds();
});

async function pollJob(force) {
  let j;
  try { j = await api("GET", "api/core/job"); } catch { return; }
  state.job = j;
  const log = $("#jobLog");
  if (j.running || force || j.log) {
    log.classList.remove("hidden");
    log.textContent = (j.running ? t("jobRunning") : j.ok ? t("jobOk") : t("jobFail")) + "\n\n" + (j.log || "");
    log.scrollTop = log.scrollHeight;
  }
  renderOverview();
  if (j.running || force) setTimeout(() => pollJob(false), 1200);
  else if (j.action) { await refreshStatus(); refreshInbounds(); }
}

// ---------- settings ----------
async function loadXray(now) {
  const x = await api("GET", "api/xray/latest" + (now ? "?now=1" : ""));
  const newer = x.latest && x.current && versionLess(x.current, x.latest);
  const mids = (tunnelData?.servers || []).filter((s) => s.xrayVer && x.latest && versionLess(s.xrayVer, x.latest));
  $("#xuBox").innerHTML = `<p>${t("xuCur")}: <b class="mono">${esc(x.current || "?")}</b> · ${t("xuNew")}: <b class="mono">${esc(x.latest || "?")}</b> ${newer || !x.current ? "" : x.latest ? `<span class="muted">(${t("xuOk")})</span>` : ""}</p>
    ${x.err ? `<p class="err">${esc(x.err)}</p>` : ""}
    ${newer ? `<button class="btn primary small" id="xuUpd">${esc(t("xuUpd").replace("{v}", x.latest))}</button>` : ""}
    ${mids.length ? `<p class="muted small">${t("xuMid")}: ${mids.map((s) => esc(s.name) + " (" + esc(s.xrayVer) + ")").join(sep())}<br>${t("xuMidHint")}</p>` : ""}`;
  $("#xuBox").closest(".card")?.classList.toggle("hidden", !x.current);
  document.querySelector('nav [data-view="overview"]')?.classList.toggle("badge", !!newer);
  const u = $("#xuUpd");
  if (u) u.onclick = guard(async () => {
    u.disabled = true;
    try { await api("POST", "api/xray/update", {}); }
    catch (e) {
      if (!String(e.message).startsWith("TEST: ")) { u.disabled = false; throw e; }
      if (!confirm(t("xuWarn").replace("{e}", e.message.slice(6)))) { u.disabled = false; return; }
      await api("POST", "api/xray/update", { force: true });
    }
    toast(t("done")); refreshStatus(); loadXray();
  });
}
$("#xuCheck").onclick = guard(() => loadXray(true));
function bkTime(n) {
  const m = /config-(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)/.exec(n);
  if (!m) return esc(n);
  const d = new Date(Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  return esc(d.toLocaleString(locale(), { dateStyle: "medium", timeStyle: "medium" }));
}
async function loadSettings() {
  const s = state.status.settings, f = $("#settingsForm");
  f.publicHost.value = s.publicHost || ""; f.subBase.value = s.subBase || "";
  f.subExtra.value = (s.subExtra || "").split(",").filter(Boolean).join("\n"); f.subListen.value = s.subListen || "";
  $("#subCFOnly").checked = s.subCFOnly === "true";
  $("#subV6").checked = s.subV6 === "true";
  $("#subTheme").innerHTML = XO_PALS.map(([k]) => `<option value="${k === "classic" ? "" : k}">${esc(t("thP_" + k))}</option>`).join("");
  $("#subTheme").value = s.subTheme || "";
  const auto = (s.subAuto || "").split(",").filter(Boolean);
  $("#subAutoBox").textContent = auto.length ? t("subAuto") + " " + auto.join(" · ") : "";
  $("#liveOpt").checked = s.liveDetail !== "false";
  loadXray().catch(() => {});
  loadWarp().catch(() => {});
  loadIps().catch(() => {});
  loadBBR().catch(() => {});
  const list = await api("GET", "api/backups");
  $("#backupList").innerHTML = list.length ? list.map((n) => `<div class="item"><span title="${esc(n)}">${bkTime(n)}</span><button class="btn small" data-restore="${esc(n)}">${t("restore")}</button></div>`).join("") : `<p class="muted">—</p>`;
}
$("#settingsForm").addEventListener("submit", guard(async (e) => {
  e.preventDefault();
  const d = Object.fromEntries(new FormData(e.target));
  d.subCFOnly = $("#subCFOnly").checked;
  d.subV6 = $("#subV6").checked;
  await api("POST", "api/settings", d); toast(t("saved")); await refreshStatus(); refreshInbounds();
}));
function showBBR(b) {
  const st = $("#bbrSt"), btn = $("#bbrOn");
  st.innerHTML = (b.on ? `<span class="pill ok">BBR ✓</span> ` : `<span class="pill warn">BBR ✕</span> `) + esc(t("bbrNow").replace("{cc}", b.cc || "?").replace("{q}", b.qdisc || "?"));
  btn.classList.toggle("hidden", b.on || !b.can);
  if (!b.on && !b.can) st.innerHTML += ` <span class="err">${esc(t("bbrNo"))}</span>`;
}
async function loadBBR() { showBBR(await api("GET", "api/net/bbr")); }
$("#bbrOn").addEventListener("click", guard(async () => {
  if (!confirm(t("bbrAsk"))) return;
  showBBR(await api("POST", "api/net/bbr")); toast(t("done"));
}));
function showWarp(w) {
  const f = $("#warpForm");
  $("#warpOn").checked = !!w.on;
  f.domains.value = w.domains || "";
  f.license.value = ""; f.license.placeholder = w.license ? "••••••" : "";
  const sel = new Set(w.inbounds || []);
  const ready = !!(w.on && w.addr);
  $("#warpIns").innerHTML = (w.tags || []).map((g) => `<label class="chk"><input type="checkbox" value="${esc(g)}"${sel.has(g) ? " checked" : ""}${ready ? "" : " disabled"}> ${esc(g)}</label>`).join("") || "—";
  $("#warpSt").textContent = ready ? t("warpAcct").replace("{addr}", w.addr) : t("warpWait");
  $("#warpRenew").classList.toggle("hidden", !w.addr);
  $("#warpCheck").classList.toggle("hidden", !ready);
  const ex = $("#warpExit");
  if (w.trace) { ex.textContent = t("warpExit").replace("{ip}", w.trace.ip || "?").replace("{loc}", w.trace.loc || "?").replace("{colo}", w.trace.colo || "?") + (w.trace.warp === "plus" ? " · WARP+" : ""); ex.classList.remove("hidden"); }
  else if (w.traceErr) { ex.textContent = w.traceErr + (/trace|timeout|deadline|reset|refused|EOF/i.test(w.traceErr) ? " — " + t("warpRetry") : ""); ex.classList.remove("hidden"); }
  else ex.classList.add("hidden");
}
async function loadWarp(trace) { showWarp(await api("GET", "api/warp" + (trace ? "?trace=1" : ""))); }
async function saveWarp(renew) {
  const btns = $("#warpForm").querySelectorAll("button"); btns.forEach((b) => (b.disabled = true));
  try {
    showWarp(await api("POST", "api/warp", { on: $("#warpOn").checked, domains: $("#warpForm").domains.value, renew,
      inbounds: [...$("#warpIns").querySelectorAll("input:checked")].map((i) => i.value),
      ...($("#warpForm").license.value.trim() ? { license: $("#warpForm").license.value.trim() } : {}) }));
    toast(t("saved"));
    loadIps().catch(() => {}); // Calls (UDP) follows WARP
    if ($("#warpOn").checked) loadWarp(true).catch(() => {});
  } catch (e) {
    if (/trace|timeout|deadline|reset by peer|answer/i.test(e.message || "")) e.message += " — " + t("warpRetry");
    throw e;
  } finally { btns.forEach((b) => (b.disabled = false)); }
}
$("#warpForm").addEventListener("submit", guard(async (e) => { e.preventDefault(); await saveWarp(false); }));
$("#warpCheck").onclick = guard(async () => { const b = $("#warpCheck"); b.disabled = true; try { await loadWarp(true); } finally { b.disabled = false; } });
$("#warpRenew").onclick = guard(async () => { if (confirm(t("warpRenewQ"))) await saveWarp(true); });

// ---------- ipsiphon: Exits card: Psiphon, WireGuard·hide.me, WireGuard·Proton (ipsiphon*.go) ----------
let ipsData = null, pvLoginState = null;
const swHTML = (attr, on, dis) => `<label class="sw"><input type="checkbox" ${attr}${on ? " checked" : ""}${dis ? " disabled" : ""}><span></span></label>`;
function ipsStatus(id, on, st) {
  const tr = (ipsData.traces || {})[id];
  if (!on) return `<span class="ipsst muted"><i class="dot off"></i>${t("ipsOff")}</span>`;
  if (st !== "active") return `<span class="ipsst err"><i class="dot bad"></i>${esc(st || "?")}</span>`;
  if (tr && tr.err) return `<span class="ipsst err"><i class="dot bad"></i>${t("ipsFail")}</span>`;
  return `<span class="ipsst ok-text"><i class="dot"></i>${t("ipsUp")}</span>`;
}
function ipsTraceLine(id, cc) {
  const tr = (ipsData.traces || {})[id];
  if (!tr) return "";
  if (tr.err) return `<div class="small err" dir="ltr">${esc(tr.err)}</div>`;
  const other = tr.cc && tr.cc.toLowerCase() !== cc && !(cc === "gb" && tr.cc === "UK") ? ` <span class="pill warn">${t("ipsOther").replace("{cc}", esc(tr.cc))}</span>` : "";
  const dns = tr.dnsIP ? (tr.leak ? `<span class="err">${esc(t("ipsDNSleak").replace("{ip}", tr.dnsIP))}</span>` : `<span class="ok-text">${esc(t("ipsDNSok").replace("{ip}", tr.dnsIP).replace("{geo}", tr.dnsGeo || ""))}</span>`) : tr.dnsErr ? `<span class="warn-text">DNS: ${esc(tr.dnsErr)}</span>` : "";
  return `<div class="small" dir="ltr">${esc(tr.ip)} · ${esc([tr.city, tr.country || tr.cc].filter(Boolean).join(", "))}${tr.ms ? " · " + tr.ms + " ms" : ""}${other}</div><div class="small">${dns}</div>`;
}
function ipsUse(id) {
  const e = (ipsData.exits || []).find((x) => x.id === id) || {};
  const ins = e.inbounds || [], doms = (e.domains || "").split(/\s+/).filter(Boolean).length;
  const both = (e.alsoWarp || []).length ? ` · <span class="warn-text">${esc(t("ipsWarpBoth").replace("{tags}", e.alsoWarp.join(", ")))}</span>` : "";
  return ins.length || doms ? `<div class="muted small">${t("inbounds")}: ${ins.length ? ins.map(esc).join(", ") : "—"}${doms ? " · " + t("ipsSitesN").replace("{n}", doms) : ""}${both}</div>` : "";
}
function ipsRow(id, cc, name, sub, on, st, extra, disSw) {
  return `<div class="item ipsrow2"><div class="ipsl">${swHTML(`data-sw="${id}"`, on, disSw)}<span class="pill gray" dir="ltr">${cc.toUpperCase()}</span>
    <div><b>${ccFlag(cc)} ${esc(name)}</b><div class="muted small" dir="ltr">${sub}</div>${ipsTraceLine(id, cc)}${ipsUse(id)}</div></div>
    <div class="ipsr">${ipsStatus(id, on, st)}${extra || ""}<button class="btn small" type="button" data-test="${id}"${on ? "" : " disabled"}>${t("ipsTest")}</button><button class="btn small ghost" type="button" data-ipsdom="${id}"${on ? "" : " disabled"}>${t("ipsSites")}</button></div></div>`;
}
function ipsHead(model, title, hint) {
  const on = (ipsData.models || {})[model] !== false;
  return `<div class="ipshead"><div><h4 class="ipssub">${esc(title)}</h4><p class="muted small">${esc(hint)}</p></div>${swHTML(`data-model="${model}"`, on)}</div>`;
}
function showIps(p) {
  ipsData = p;
  const psi = p.psiphon || {}, wg = p.wireguard || {}, pv = p.proton || {}, mod = p.models || {};
  // Psiphon
  let h = ipsHead("psi", t("ipsPsiT"), t("ipsPsiH"));
  if (!psi.archOK) h += `<p class="err small">${esc(psi.archMsg || "")}</p>`;
  else h += `<div class="stack${mod.psi === false ? " ipsdim" : ""}">${(psi.countries || []).map((c) => ipsRow(c.id, c.cc, ccName(c.cc), `127.0.0.1:${c.port}`, c.on, c.state,
    c.installed && !c.on ? `<button class="btn small danger" type="button" data-psidel="${c.cc}" title="${esc(t("ipsDelQ").replace("{cc}", ccName(c.cc)))}">×</button>` : "", mod.psi === false)).join("")}</div>`;
  $("#ipsPsi").innerHTML = h;
  // hide.me
  const j = p.job || {};
  h = ipsHead("wg", t("ipsHmT"), t("ipsHmH")) + `<p class="small warn-text">${esc(t("wgSpeed"))}</p>`;
  h += `<p class="small">${!wg.installed ? `${esc(t("wgNotInst").replace("{c}", wg.commit || ""))} <button class="btn small primary" type="button" id="wgInstall"${j.running ? " disabled" : ""}>${t("wgInstall")}</button>`
    : wg.patched ? `<span class="pill ok">✓</span> ${esc(t("wgOK").replace("{d}", wg.dir || ""))}` : `<span class="err">${esc(wg.patchErr || "")}</span>`}</p>`;
  if (wg.installed) h += `<div class="stack${mod.wg === false ? " ipsdim" : ""}">${(wg.locations || []).map((l) => {
    const acc = l.account;
    if (!acc) return `<div class="item ipsrow2"><div class="ipsl">${swHTML("", false, true)}<span class="pill gray" dir="ltr">${l.cc.toUpperCase()}</span><div><b>${ccFlag(l.cc)} ${esc(ccName(l.cc))}</b><div class="muted small">${t("wgNoAcc")}</div></div></div>
      <div class="ipsr">${wg.patched ? `<button class="btn small primary" type="button" data-wgacc="${l.cc}">${t("wgAccount")}</button>` : ""}</div></div>`;
    const exp = l.expiry ? t("wgExp").replace("{d}", esc(l.expiry)) : t("wgExpUnk");
    const sub = `127.0.0.1:${l.port} · ${esc(l.username || acc)} · ${exp}${l.owned ? "" : " · " + esc(t("ipsShared"))}`;
    return ipsRow(l.id, l.cc, ccName(l.cc), sub, l.on && mod.wg !== false, l.state,
      `<button class="btn small ghost" type="button" data-wgexp="${l.cc}">${t("wgSetExp")}</button>${l.owned ? `<button class="btn small danger" type="button" data-wgdel="${l.cc}">×</button>` : ""}`, mod.wg === false);
  }).join("")}</div>`;
  $("#ipsHM").innerHTML = h;
  // Proton
  h = ipsHead("pv", t("ipsPvT"), t("ipsPvH"));
  h += `<div class="stack${mod.pv === false ? " ipsdim" : ""}">${(pv.accounts || []).map((a) => `<div class="pvacct"><div class="row-between"><b dir="ltr">${esc(a.username)} · Proton ${esc(a.plan || "")}</b>
      <span><button class="btn small" type="button" data-pvedit="${a.id}">${t("pvEdit")}</button> <button class="btn small danger" type="button" data-pvdel="${a.id}">${t("pvDel")}</button></span></div>
      <div class="muted small">${esc(t("pvPick").replace("{n}", (a.countries || []).length).replace("{max}", a.max || 4))}${a.maxConnect && (a.countries || []).length > a.maxConnect ? ` · <span class="warn-text">${esc(t("pvMaxWarn").replace("{m}", a.maxConnect))}</span>` : ""}</div>
      ${(a.countries || []).map((c) => ipsRow(c.id, c.cc, ccName(c.cc), `127.0.0.1:${c.port} · ${esc(c.server || "")}${c.city ? " · " + esc(c.city) : ""}`, c.on && mod.pv !== false, c.state, "", mod.pv === false)).join("")}</div>`).join("")}</div>`;
  h += `<div id="pvForm" class="pvform"></div>`;
  $("#ipsPV").innerHTML = h;
  pvRenderForm();
  // Calls (UDP): block or WARP
  const calls = p.calls === "warp" ? "warp" : "block", wOn = !!p.warpOn;
  $("#ipsCalls").innerHTML = `<div class="ipshead"><div><h4 class="ipssub">${esc(t("ipsCallsT"))}</h4><p class="muted small">${esc(t("ipsCallsH"))}</p></div>
    <select id="ipsCallsSel" aria-label="${esc(t("ipsCallsT"))}"><option value="block"${calls === "block" ? " selected" : ""}>${esc(t("ipsCallsBlock"))}</option><option value="warp"${calls === "warp" ? " selected" : ""}${wOn || calls === "warp" ? "" : " disabled"}>${esc(t("ipsCallsWarp"))}</option></select></div>
    ${calls === "warp" && wOn ? `<p class="small warn-text">${esc(t("ipsCallsNote"))}</p>` : ""}${calls === "warp" && !wOn ? `<p class="small err">${esc(t("ipsCallsOffW"))}</p>` : ""}${!wOn && calls !== "warp" ? `<p class="muted small">${esc(t("ipsCallsNeedW"))}</p>` : ""}`;
  const bl = p.blocked || [];
  $("#ipsBlocked").classList.toggle("hidden", !bl.length);
  $("#ipsBlocked").textContent = bl.length ? t("ipsBlockedL").replace("{list}", bl.join(", ")) : "";
  $("#ipsJob").textContent = j.running ? t("ipsInstalling") : j.log || "";
  $("#ipsJob").classList.toggle("hidden", !j.running && !j.log);
  clearTimeout(showIps.timer);
  if (j.running) showIps.timer = setTimeout(() => state.view === "settings" && loadIps().then(() => { if (!ipsData.job.running) refreshInbounds(); }).catch(() => {}), 4000);
}
// Proton add-account / country picker
function pvRenderForm() {
  const box = $("#pvForm"); if (!box) return;
  const s = pvLoginState;
  if (!s) { box.innerHTML = `<button class="btn small" type="button" id="pvOpen">${esc((ipsData.proton?.accounts || []).length ? t("pvAnother") : "+ " + t("pvAdd"))}</button>`; return; }
  if (s.step === "pick") {
    const max = s.max || 4, mine = new Set(s.mine || []);
    box.innerHTML = `<h4 class="ipssub" dir="ltr">${esc(s.username)} · Proton ${esc(s.plan || "")}</h4>
      <p class="small" id="pvCount"></p>
      <div class="pvgrid">${(s.countries || []).map((c) => {
        const taken = c.usedBy && c.usedBy !== s.account && !(s.login && mine.has(c.cc));
        return `<label class="pitem${taken ? " muted" : ""}"><input type="checkbox" data-pvcc="${c.cc}"${(s.sel || mine).has(c.cc) ? " checked" : ""}${taken || c.servers === 0 ? " disabled" : ""}>
        <span>${ccFlag(c.cc)} ${esc(ccName(c.cc))} <span class="pill gray" dir="ltr">${c.cc.toUpperCase()}</span>${taken ? ` <small>${esc(t("pvTaken").replace("{u}", c.usedByName || ""))}</small>` : c.servers != null ? ` <small dir="ltr">${esc(t("pvServers").replace("{n}", c.servers).replace("{l}", c.load ?? "—"))}</small>` : ""}</span></label>`;
      }).join("")}</div>
      <p class="err small" id="pvErr">${esc(s.err || "")}</p>
      <div class="actions"><button class="btn primary" type="button" id="pvSave">${t("pvSave")}</button><button class="btn" type="button" id="pvCancel">${t("cancel")}</button></div>`;
    const upd = () => {
      const n = box.querySelectorAll("input[data-pvcc]:checked").length;
      $("#pvCount").innerHTML = esc(t("pvPick").replace("{n}", n).replace("{max}", max)) + (s.maxConnect && n > s.maxConnect ? ` · <span class="warn-text">${esc(t("pvMaxWarn").replace("{m}", s.maxConnect))}</span>` : "");
      $("#pvCount").classList.toggle("err", n > max);
      box.querySelectorAll("input[data-pvcc]").forEach((x) => { if (!x.checked && !x.dataset.lock) x.disabled = n >= max || x.closest(".muted") != null; });
    };
    box.querySelectorAll("input[data-pvcc]").forEach((x) => { if (x.disabled) x.dataset.lock = "1"; });
    box.addEventListener("change", upd); upd();
    return;
  }
  box.innerHTML = `<h4 class="ipssub">${t("pvAdd")}</h4>
    <form class="form" id="pvLoginForm" autocomplete="off">
    <label>${t("pvUser")}<input name="username" dir="ltr" autocomplete="off" placeholder="user@proton.me" value="${esc(s.username || "")}" required></label>
    <label>${t("pvPass")}<input name="password" type="password" dir="ltr" autocomplete="new-password" required></label>
    <label>${t("pvCode")}<input name="code" dir="ltr" inputmode="numeric" autocomplete="one-time-code" placeholder="${esc(t("pvOptional"))}"></label></form>
    ${s.hv ? `<p class="small warn-text">${esc(t("pvHV"))}</p><p class="small" dir="ltr"><a href="${esc(s.hv.url)}" target="_blank" rel="noopener noreferrer">${esc(s.hv.url)}</a></p>` : ""}
    ${s.need2fa ? `<p class="small warn-text">${esc(t("pvNeed2FA"))}</p>` : ""}
    <p class="muted small">${esc(t("pvPassH"))}</p><p class="err small" id="pvErr">${esc(s.err || "")}</p>
    <div class="actions"><button class="btn primary" type="button" id="pvGo">${s.hv ? t("pvRetry") : t("pvLogin")}</button><button class="btn" type="button" id="pvCancel">${t("cancel")}</button></div>`;
}
$("#ipsPV").addEventListener("click", guard(async (e) => {
  if (e.target.closest("#pvOpen")) { pvLoginState = { step: "login" }; pvRenderForm(); return; }
  if (e.target.closest("#pvCancel")) { pvLoginState = null; pvRenderForm(); return; }
  const ed = e.target.closest("[data-pvedit]");
  if (ed) {
    const a = (ipsData.proton.accounts || []).find((x) => x.id === ed.dataset.pvedit); if (!a) return;
    pvLoginState = { step: "pick", account: a.id, username: a.username, plan: a.plan, maxConnect: a.maxConnect, max: a.max,
      countries: ipsData.proton.countries || [], mine: (a.countries || []).map((c) => c.cc) };
    pvRenderForm(); $("#pvForm").scrollIntoView({ block: "nearest" }); return;
  }
  const dl = e.target.closest("[data-pvdel]");
  if (dl) {
    const a = (ipsData.proton.accounts || []).find((x) => x.id === dl.dataset.pvdel) || {};
    if (!confirm(t("pvDelQ").replace("{u}", a.username || ""))) return;
    showIps(await api("POST", "api/ipsiphon/proton/remove", { account: dl.dataset.pvdel })); refreshInbounds(); toast(t("done")); return;
  }
  if (e.target.closest("#pvGo")) {
    const f = $("#pvLoginForm"), b = $("#pvGo"), s = pvLoginState;
    const body = { username: f.username.value.trim(), password: f.password.value, code: f.code.value.trim() };
    if (s.hv) { body.hvToken = s.hv.token; body.hvType = (s.hv.methods || [])[0] || "captcha"; }
    b.disabled = true; $("#pvErr").textContent = t("wgLoggingIn").replace("hide.me", "Proton");
    try {
      const r = await api("POST", "api/ipsiphon/proton/login", body);
      body.password = ""; f.password.value = "";
      if (r.hv) pvLoginState = { step: "login", username: body.username, hv: r.hv };
      else if (r.need2fa) pvLoginState = { step: "login", username: body.username, need2fa: true, err: r.error || "" };
      else pvLoginState = { step: "pick", login: r.login, username: r.username, plan: r.plan, maxConnect: r.maxConnect, max: r.max, countries: r.countries, mine: r.mine };
    } catch (err) { body.password = ""; f.password.value = ""; s.err = err.message; s.username = body.username; }
    pvRenderForm(); return;
  }
  if (e.target.closest("#pvSave")) {
    const s = pvLoginState, b = $("#pvSave");
    const countries = [...$("#pvForm").querySelectorAll("input[data-pvcc]:checked")].map((x) => x.dataset.pvcc);
    s.sel = new Set(countries);
    if (countries.length > (s.max || 4)) { $("#pvErr").textContent = t("pvPick").replace("{n}", countries.length).replace("{max}", s.max || 4); return; }
    b.disabled = true; $("#pvErr").textContent = t("pvSaving");
    try {
      const r = await api("POST", "api/ipsiphon/proton/save", s.login ? { login: s.login, countries } : { account: s.account, countries });
      pvLoginState = null; showIps(r); refreshInbounds(); toast(t("done"));
    } catch (err) { s.err = err.message; pvRenderForm(); loadIps().catch(() => {}); }
  }
}));
async function loadIps() { showIps(await api("GET", "api/ipsiphon")); }
$("#ipsCalls").addEventListener("change", guard(async (e) => {
  const sel = e.target.closest("#ipsCallsSel"); if (!sel) return;
  sel.disabled = true;
  try { showIps(await api("POST", "api/ipsiphon/calls", { mode: sel.value })); refreshInbounds(); toast(t("saved")); }
  catch (err) { loadIps().catch(() => {}); throw err; }
}));
$("#ipsCard").addEventListener("change", guard(async (e) => {
  const m = e.target.closest("input[data-model]");
  const s = e.target.closest("input[data-sw]");
  if (!m && !s) return;
  const x = m || s; x.disabled = true;
  try {
    if (m) showIps(await api("POST", "api/ipsiphon/model", { model: m.dataset.model, on: m.checked }));
    else {
      if (s.dataset.sw.startsWith("psi-") && s.checked) toast(t("ipsStarting"));
      showIps(await api("POST", "api/ipsiphon/switch", { id: s.dataset.sw, on: s.checked }));
    }
    refreshInbounds();
  } catch (err) { x.checked = !x.checked; x.disabled = false; throw err; }
}));
$("#ipsCard").addEventListener("click", guard(async (e) => {
  const tb = e.target.closest("[data-test]");
  if (tb) { tb.disabled = true; tb.textContent = t("ipsTesting"); try { showIps(await api("POST", "api/ipsiphon/test", { id: tb.dataset.test })); } finally { tb.disabled = false; tb.textContent = t("ipsTest"); } return; }
  const d = e.target.closest("[data-psidel]");
  if (d) { if (!confirm(t("ipsDelQ").replace("{cc}", ipsName("psi-" + d.dataset.psidel)))) return; showIps(await api("POST", "api/ipsiphon/psiphon/remove", { cc: d.dataset.psidel })); toast(t("done")); return; }
  const s = e.target.closest("[data-ipsdom]"); if (!s) return;
  const id = s.dataset.ipsdom, ex = (ipsData.exits || []).find((x) => x.id === id) || {};
  openModal(`<h3>${esc(ipsName(id))} · ${t("ipsSites")}</h3><p class="muted small">${esc(t("ipsSitesH"))}</p>
  <form class="form" id="ipsDomForm"><label>${t("warpDoms")}<textarea name="domains" rows="7" dir="ltr" placeholder="openai.com&#10;geosite:netflix">${esc(ex.domains || "")}</textarea></label></form>
  <p id="ipsDomErr" class="err"></p><div class="actions"><button class="btn primary" id="ipsDomGo">${t("save")}</button><button class="btn" data-close>${t("cancel")}</button></div>`);
  $("#ipsDomGo").onclick = async () => {
    try { showIps(await api("POST", "api/ipsiphon/domains", { id, domains: $("#ipsDomForm").domains.value })); closeModal(); toast(t("saved")); }
    catch (err) { $("#ipsDomErr").textContent = err.message; }
  };
}));
$("#ipsCheck").onclick = guard(async () => { const b = $("#ipsCheck"); b.disabled = true; b.textContent = t("ipsTesting"); try { showIps(await api("POST", "api/ipsiphon/test", {})); } finally { b.disabled = false; b.textContent = t("ipsTestAll"); } });
$("#ipsHM").addEventListener("click", guard(async (e) => {
  if (e.target.closest("#wgInstall")) { showIps({ ...ipsData, job: await api("POST", "api/ipsiphon/wg/install", {}) }); return; }
  const a = e.target.closest("[data-wgacc]"); if (a) return wgAccountForm(a.dataset.wgacc);
  const d = e.target.closest("[data-wgdel]");
  if (d) { if (!confirm(t("wgDelQ").replace("{cc}", ipsName("wg-" + d.dataset.wgdel)))) return; showIps(await api("POST", "api/ipsiphon/wg/remove", { cc: d.dataset.wgdel })); refreshInbounds(); toast(t("done")); return; }
  const x = e.target.closest("[data-wgexp]"); if (!x) return;
  const cur = ((ipsData.wireguard || {}).locations || []).find((l) => l.cc === x.dataset.wgexp) || {};
  const v = prompt(t("wgExpiry"), cur.expiry || ""); if (v === null) return;
  showIps(await api("POST", "api/ipsiphon/wg/expiry", { cc: x.dataset.wgexp, expiry: v.trim() })); toast(t("saved"));
}));
function wgAccountForm(cc) {
  openModal(`<h3>${esc(ipsName("wg-" + cc))} · ${t("wgAccount")}</h3><p class="small warn-text">${esc(t("wgSpeed"))}</p>
  <form class="form" id="wgAccForm" autocomplete="off"><label>${t("wgUser")}<input name="username" dir="ltr" autocomplete="off" required></label>
  <label>${t("wgPass")}<input name="password" type="password" dir="ltr" autocomplete="new-password" required></label>
  <label>${t("wgExpiry")}<input name="expiry" dir="ltr" placeholder="2027-01-21"></label></form>
  <p class="muted small">${esc(t("wgPassH"))}</p><p id="wgAccErr" class="err"></p>
  <div class="actions"><button class="btn primary" id="wgAccGo">${t("save")}</button><button class="btn" data-close>${t("cancel")}</button></div>`);
  $("#wgAccGo").onclick = async () => {
    const f = $("#wgAccForm"), b = $("#wgAccGo"); b.disabled = true; $("#wgAccErr").textContent = t("wgLoggingIn");
    try {
      const body = { cc, username: f.username.value.trim(), password: f.password.value, expiry: f.expiry.value.trim() };
      f.password.value = "";
      showIps(await api("POST", "api/ipsiphon/wg/account", body)); body.password = ""; closeModal(); toast(t("done")); refreshInbounds();
    } catch (err) { $("#wgAccErr").textContent = err.message; } finally { b.disabled = false; }
  };
}
$("#liveOpt").addEventListener("change", guard(async (e) => {
  await api("POST", "api/settings/live", { on: e.target.checked }); toast(t("saved")); await refreshStatus();
}));
$("#backupList").addEventListener("click", guard(async (e) => {
  const b = e.target.closest("[data-restore]"); if (!b) return;
  if (!confirm(t("confirmRestore"))) return;
  const res = await api("POST", "api/backups/restore", { name: b.dataset.restore }); toast(res && res.warn ? res.warn : t("done")); loadSettings(); refreshInbounds();
}));
$("#loadRaw").onclick = guard(async () => {
  const pre = $("#rawConfig"); pre.textContent = await api("GET", "api/config"); pre.classList.remove("hidden");
});

hintify(document.body);
applyLang();
boot();
setInterval(async () => {
  if ($("#app").classList.contains("hidden") || !state.status) return;
  try { state.status = await api("GET", "api/status"); renderOverview(); } catch {}
}, 15000);

// ---------- tunnels ----------
let tunnelData = null;
function ago(sec) {
  if (sec < 60) return sec + "s";
  if (sec < 3600) return Math.floor(sec / 60) + "m";
  if (sec < 86400) return Math.floor(sec / 3600) + "h";
  return Math.floor(sec / 86400) + "d";
}
async function loadTunnels() {
  try { tunnelData = await api("GET", "api/tunnels"); } catch (e) { return; }
  renderTunnels();
  loadGuard().catch(() => {});
}
// dead UDP guard: what it watches and what it closed
async function loadGuard() {
  const g = await api("GET", "api/udpguard"), el = $("#ugLine");
  if (!el) return;
  if (g.err) { el.innerHTML = `${esc(t("ugTitle"))} · <span class="err">${esc(g.err)}</span>`; return; }
  const last = (g.last || [])[0];
  el.textContent = t("ugTitle") + " · " + t("ugLine").replace("{p}", (g.ports || []).length).replace("{n}", g.oneWay || 0).replace("{c}", g.closed || 0)
    + (last ? " · " + t("ugLast").replace("{p}", last.port).replace("{t}", new Date(last.at * 1000).toLocaleTimeString()) + (last.err ? " (" + last.err + ")" : "") : "");
  el.title = t("ugHint").replace("{m}", Math.round((g.every || 120) * (g.dead || 3) / 60));
}
const tnTestRes = {}; let tnPoll;
// port fields accept Persian/Arabic digits too; "" keeps the current port
function portNum(v) {
  v = String(v || "").trim().replace(/[۰-۹]/g, (c) => "۰۱۲۳۴۵۶۷۸۹".indexOf(c)).replace(/[٠-٩]/g, (c) => "٠١٢٣٤٥٦٧٨٩".indexOf(c));
  if (!v) return 0;
  const n = /^\d+$/.test(v) ? +v : NaN;
  if (!(n >= 1 && n <= 65535)) throw new Error(t("tpBadNum"));
  return n;
}
let portEdit = ""; // "<server index>:<field>" being edited on a card
$("#tunnelPorts").addEventListener("submit", guard(async (e) => {
  e.preventDefault();
  const f = e.target;
  await api("POST", "api/tunnels/settings", { port: portNum(f.port.value), xport: portNum(f.xport.value), rport: portNum(f.rport.value), rtarget: f.rtarget.value.trim() });
  toast(t("done")); document.activeElement?.blur(); loadTunnels();
}));
// REALITY site of the tunnel: pick one with the scanner, or check it here and on the middle servers
$("#tunnelPorts").addEventListener("click", guard(async (e) => {
  const b = e.target.closest("[data-rc]"); if (!b) return;
  const f = $("#tunnelPorts");
  if (b.dataset.rc === "scan") { openRealityScan((x) => { f.rtarget.value = x.target; rcheck(); }); return; }
  await rcheck();
}));
let rcSeq = 0;
async function rcheck() {
  const f = $("#tunnelPorts"), out = $("#rcOut"), seq = ++rcSeq;
  const pill = (r) => !r ? `<span class="muted">${t("rcNoAns")}</span>` : r.feasible ? `<span dir="auto" class="pill ok">${t("rsOk")}</span> ${r.latency} ms`
    : `<span dir="auto" class="pill bad">${esc(r.reason || t("rsNo"))}</span>`;
  out.classList.remove("hidden"); out.innerHTML = `<span class="muted">${t("rcWait")}</span>`;
  let r;
  try { r = await api("POST", "api/tunnels/rcheck", { target: f.rtarget.value.trim() }); } catch (e) { out.innerHTML = `<span class="err">${esc(e.message)}</span>`; return; }
  const draw = (servers) => {
    if (seq !== rcSeq) return;
    out.innerHTML = `<b class="mono" dir="ltr">${esc(r.target)}</b><span>${t("rcHere")}: ${pill(r.here)}</span>` + (servers || []).map((s) =>
      `<span>${esc(s.name)}: ${s.off ? `<span class="muted">${t("rcOff")}</span>` : s.old ? `<span class="muted">${t("rcOld")}</span>` : s.busy ? `<span class="muted">${t("rcWait")}</span>` : pill(s.res)}</span>`).join("");
  };
  for (let i = 0; i < 25 && seq === rcSeq; i++) {
    let v; try { v = await api("GET", "api/tunnels/rcheck?id=" + r.id); } catch { break; }
    draw(v.servers);
    if (!v.servers.some((s) => s.busy)) break;
    await new Promise((ok) => setTimeout(ok, 1500));
  }
}
$("#dtPorts").addEventListener("submit", guard(async (e) => {
  e.preventDefault();
  const f = e.target;
  await api("POST", "api/tunnels/dtsettings", { wghost: f.wghost.value.trim() });
  toast(t("done")); document.activeElement?.blur(); loadTunnels();
}));
function renderTunnels() {
  const d = tunnelData; if (!d) return;
  $("#tunnelInfo").textContent = d.ready ? t("tnInfo").replace("{x}", (d.xport ? ", XHTTP " + d.xport : "") + (d.rport ? ", REALITY " + d.rport : "")).replace("{port}", d.port || "—").replace("{domain}", d.domain) : t("tnNeedSSL");
  $("#addTunnelBtn").disabled = !d.ready;
  const tp = $("#tunnelPorts");
  if (d.ready && document.activeElement?.form !== tp) tp.innerHTML = `
    <label>${t("tpWs")}<input name="port" inputmode="numeric" dir="ltr" value="${d.port || ""}" placeholder="${t("tpAuto")}"></label>
    <label>${t("tpXh")}<input name="xport" inputmode="numeric" dir="ltr" value="${d.xport || ""}" placeholder="${t("tpAuto")}"></label>
    <label>${t("tpRt")}<input name="rport" inputmode="numeric" dir="ltr" value="${d.rport || ""}" placeholder="${t("tpAuto")}"></label>
    <label><span>${t("tpRtT")} ${qm("qRtT")}</span><input name="rtarget" dir="ltr" value="${esc(d.rtarget || "")}" placeholder="www.microsoft.com:443"></label>
    <button class="btn" type="button" data-rc="scan">${t("rsScan")}</button><button class="btn" type="button" data-rc="check">${t("rcCheck")}</button>
    <button class="btn" type="submit">${t("tpSave")}</button><small data-hint="tpHint"></small>`;
  else if (!d.ready) tp.innerHTML = "";
  const dp = $("#dtPorts");
  if (d.ready && d.servers.length && document.activeElement?.form !== dp) dp.innerHTML = `
    <b class="dthead">${t("udpTitle")}</b>
    <label>${t("udpHost")}<input name="wghost" dir="ltr" value="${esc(d.wghost || "")}" placeholder="${t("tpAuto")}"></label>
    <button class="btn" type="submit">${t("dtSave")}</button><small data-hint="udpHint"></small>
    <p class="muted small" id="ugLine"></p>`;
  else if (!d.ready || !d.servers.length) dp.innerHTML = "";
  if (!d.servers.length) { $("#tunnelList").innerHTML = `<div class="card empty">${t("tnNoSrv")}</div>`; return; }
  const now = Date.now() / 1000;
  clearTimeout(tnPoll); if (d.servers.some((s) => s.prevMethod || (s.domain && !s.certOk && !s.certErr)) || spActive()) tnPoll = setTimeout(() => { if (state.view === "tunnels" && !tnTyping()) loadTunnels(); }, spActive() ? 1500 : 3000);
  $("#tunnelList").innerHTML = d.servers.map((s, i) => {
    const seen = s.lastSeen ? ago(Math.max(0, Math.round(now - s.lastSeen))) + " " + t("tnAgo") : t("tnNever");
    return `<div class="card">
      <div class="ib-head">
        <div class="ib-title"><span class="dot${s.online ? "" : " bad"}"></span><b>${esc(s.name)}</b>
          <span dir="auto" class="pill ${runOf(s) !== s.method ? "warn" : "gray"}">${esc(mName(runOf(s)))}${runOf(s) !== s.method ? " · " + esc(t("mPickedShort").replace("{m}", mName(s.method))) : ""}</span>
          <span dir="auto" class="pill ${s.online ? "" : "warn"}">${s.online ? t("tnOnline") : t("tnOffline")} · ${esc(seen)}</span>
          ${s.publicIP || s.host ? `<span dir="auto" class="pill gray mono">${esc(s.publicIP || s.host)}</span>` : ""}
          ${s.publicIP6 && state.status?.settings?.subV6 === "true" ? `<span dir="auto" class="pill gray mono" title="IPv6">${esc(s.publicIP6)}</span>` : ""}
          ${s.agentVer ? `<span dir="auto" class="pill gray">v${esc(s.agentVer)}</span>` : ""}
          ${s.cc ? `<span dir="auto" class="pill ${s.cc === "bbr" ? "gray" : "warn"}" title="${esc(t("tnCCHint"))}">TCP: ${esc(s.cc)}</span>` : ""}
          <span dir="auto" class="pill gray">${s.inbounds.length} ${t("ibCount")}</span></div>
        <div class="actions">
          ${s.host ? `<button class="btn small primary" data-tn="deploy" data-i="${i}">${t("tnDeploy")}</button>` : ""}
          <button class="btn small" data-tn="test" data-i="${i}">${t("tnTest")}</button>
          ${tunnelData.ready && s.agentVer && !versionLess(s.agentVer, tunnelData.testVer || "0.7.0") ? `<button class="btn small" data-tn="speedall" data-i="${i}" title="${esc(t("spAllTitle"))}" ${!s.online || spActiveOn(s) || (s.speedAll && s.speedAll.length) ? "disabled" : ""}>${t("spAll")}</button>` : ""}
          <button class="btn small" data-tn="join" data-i="${i}">${t("tnNewCmd")}</button>
          <button class="btn small danger" data-tn="del" data-i="${i}">${t("del")}</button>
        </div>
      </div>
      ${s.lastSeen ? "" : `<p data-hint="mStartHint"></p>`}
      ${methodCards(s, i)}
      ${revBlock(s, i)}
      ${s.methodErr ? `<p class="err">${esc(t("mBack").replace("{x}", s.methodErr))}</p>` : ""}
      ${s.speedAll && s.speedAll.length ? `<p class="muted small">${esc(t("spAllRun").replace("{m}", mName(s.speedAll[0])).replace("{n}", s.speedAll.length))}</p>` : ""}
      ${tnTestRes[s.id] ? `<p class="${tnTestRes[s.id].ok ? "okmsg" : "err"}">${esc(tnTestRes[s.id].text)}</p>` : ""}
      ${s.lastFail ? `<p class="muted small">${t("tnLastFail")}: ${esc(s.failAt ? ago(Math.max(0, Math.round(now - s.failAt))) + " " + t("tnAgo") : "")} · ${t("tnFails").replace("{n}", s.fails || 0)} · <span class="mono">${esc(s.lastFail)}</span></p>` : ""}
      ${s.xrayErr ? `<p class="err">${t("tnXrayErr")}: ${esc(s.xrayErr)}</p>` : ""}
      ${s.command ? `<div class="clients"><p data-hint="tnQuick"></p>${copyRow(s.command)}</div>` : ""}
      <details class="muted small-details"><summary>${t("tnRemove").replace(/[:：]$/, "")}</summary>${copyRow(s.remove)}</details>
    </div>`;
  }).join("");
}
// ready domain lists for the game unblocker: a starting point, test them.
// Only login, store and account hosts on ports 80/443 belong here. Big
// downloads and hosts on other ports (chat, game servers) are left out or
// excepted with "!" so they keep their real address and go direct.
const sniPresets = {
  Steam: ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamusercontent.com", "steam-chat.com", "steamgames.com", "steam-api.com", "s.team", "steam.tv", "steamdeck.com", "valvesoftware.com", "counter-strike.net", "dota2.com",
    "steamcdn-a.akamaihd.net", "steamcommunity-a.akamaihd.net", "steamstore-a.akamaihd.net", "steamuserimages-a.akamaihd.net", "steamusercontent-a.akamaihd.net"],
  "EA · FC": ["ea.com", "eafc.com", "easports.com", "electronicarts.com", "origin.com", "tnt-ea.com", "eaassets-a.akamaihd.net", "eaaccounts.akamaized.net", "origin-a.akamaihd.net", "apexlegends.com", "battlefield.com", "respawn.com", "!cdn.ea.com"],
  Epic: ["epicgames.com", "epicgames.dev", "unrealengine.com", "fortnite.com", "fallguys.com", "rocketleague.com", "psyonix.com", "easyanticheat.net", "eac-cdn.com", "hcaptcha.com", "challenges.cloudflare.com", "statsigapi.net", "featureassets.org",
    "!download.epicgames.com", "!download2.epicgames.com", "!download3.epicgames.com", "!download4.epicgames.com", "!fastly-download.epicgames.com"],
  Riot: ["riotgames.com", "riotcdn.net", "pvp.net", "rgpub.io", "leagueoflegends.com", "playvalorant.com", "teamfighttactics.com", "playruneterra.com", "lolesports.com", "valorantesports.com", "lolstatic-a.akamaihd.net", "launchdarkly.com", "!chat.si.riotgames.com"],
  "Battle.net": ["battle.net", "blizzard.com", "battlenet.com.cn", "blzstatic.com", "worldofwarcraft.com", "diablo.com", "diablo4.com", "playoverwatch.com", "overwatch2.com", "hearthstone.com", "starcraft2.com",
    "blzmedia-a.akamaihd.net", "bnetcmsus-a.akamaihd.net", "bnetproduct-a.akamaihd.net", "blznav.akamaized.net", "blzprofile.akamaized.net", "!actual.battle.net", "!level3.blizzard.com"],
  "Call of Duty": ["activision.com", "callofduty.com", "demonware.net", "atvi.com", "infinityward.com", "treyarch.com", "sledgehammergames.com", "ravensoftware.com"],
  Ubisoft: ["ubi.com", "ubisoft.com", "ubisoftconnect.com", "uplay.com", "ubistatic-a.akamaihd.net", "rainbow6.com", "assassinscreed.com", "thedivisiongame.com", "trackmania.com", "!uplaypc-s-ubisoft.cdn.ubi.com"],
  Rockstar: ["rockstargames.com", "rsg.sc", "gtaonline.com", "reddeadonline.com", "media-rockstargames-com.akamaized.net", "fivem.net", "cfx.re", "cfx-services.net", "redm.net"],
  "2K · Bethesda": ["2k.com", "take2games.com", "bethesda.net", "bethsoft.com", "elderscrollsonline.com", "zenimax.com"],
  PlayStation: ["playstation.com", "playstation.net", "playstationnetwork.com", "sonyentertainmentnetwork.com", "account.sony.com", "sie.com", "!dl.playstation.net"],
  Xbox: ["xbox.com", "xboxlive.com", "xboxservices.com", "mp.microsoft.com", "login.live.com", "halowaypoint.com", "forzamotorsport.net", "seaofthieves.com",
    "!assets1.xboxlive.com", "!assets2.xboxlive.com", "!dlassets.xboxlive.com", "!dlassets2.xboxlive.com", "!xvcf1.xboxlive.com", "!xvcf2.xboxlive.com", "!d1.xboxlive.com", "!d2.xboxlive.com"],
  Minecraft: ["minecraft.net", "minecraftservices.com", "mojang.com"],
  Nintendo: ["nintendo.com", "nintendoswitch.com"],
  "PUBG · Krafton": ["pubg.com", "pubgmobile.com", "krafton.com", "playbattlegrounds.com", "levelinfinite.com", "intlgame.com", "midasbuy.com", "igamebuy.com"],
  Mobile: ["supercell.com", "clashofclans.com", "clashroyale.com", "brawlstars.com", "!game.clashofclans.com", "!gamea.clashofclans.com", "garena.com", "freefiremobile.com", "mobilelegends.com", "moonton.com", "moontontech.com", "king.com", "candycrushsaga.com"],
  Roblox: ["roblox.com", "rbxcdn.com", "rbx.com", "arkoselabs.com"],
  "Other games": ["bungie.net", "bungie.com", "escapefromtarkov.com", "bhvr.com", "bhvrdbd.com", "deadbydaylight.com", "wargaming.net", "worldoftanks.com", "worldofwarships.com", "gaijin.net", "gaijinent.com", "warthunder.com",
    "hoyoverse.com", "mihoyo.com", "hoyolab.com", "capcom.com", "capcom-games.com", "bandainamcoid.com", "wbgames.com", "mortalkombat.com", "gog.com", "cdprojektred.com", "faceit.com", "faceit-cdn.net", "battleye.com", "unity.com", "unity3d.com"],
  NVIDIA: ["nvidia.com", "geforcenow.com", "gfn.am", "nvidiagrid.net"],
  Discord: ["discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discordcdn.com", "discord.co", "discordstatus.com"],
  AI: ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com", "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "gemini.google.com", "aistudio.google.com", "ai.google.dev", "generativelanguage.googleapis.com", "notebooklm.google.com", "perplexity.ai", "x.ai", "grok.com"],
  "Android · Dev": ["developer.android.com", "dl.google.com", "dl-ssl.google.com", "maven.google.com", "firebase.google.com", "console.firebase.google.com", "flutter.dev", "pub.dev", "docker.com", "docker.io"],
  "Speed test": ["speed.cloudflare.com"],
};
// ---------- unblocker tab ----------
let sniData = null, sniPoll;
async function loadSni() {
  clearTimeout(sniPoll);
  try { sniData = await api("GET", "api/sni"); } catch (e) { return; }
  renderSni();
  sniPoll = setTimeout(() => { if (state.view === "unblock" && document.visibilityState === "visible") loadSni(); }, 5000);
}
function sniBase(n) {
  const p = n.split(".");
  const two = /^(co|com|net|org|gov|ac|edu)$/.test(p[p.length - 2] || "") && p.length > 2;
  return p.slice(two ? -3 : -2).join(".");
}
// sniPut replaces a block that refreshes every few seconds without moving
// the list the admin is reading: unchanged HTML is left alone, and the
// table's scroll position is put back.
function sniPut(el, html) {
  if (el._h === html) return;
  const w = el.querySelector(".rsWrap"), top = w ? w.scrollTop : 0, left = w ? w.scrollLeft : 0;
  el.innerHTML = html; el._h = html;
  const n = el.querySelector(".rsWrap");
  if (n && (top || left)) { n.scrollTop = top; n.scrollLeft = left; }
}
function sniTime(ts) { return new Date(ts * 1000).toLocaleString(locale(), { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); }
function renderSni() {
  const d = sniData; if (!d) return;
  const f = $("#sniForm");
  if (document.activeElement?.form !== f) f.innerHTML = `
    <label class="wide">${t("sniDoms")}<textarea name="domains" spellcheck="false">${esc((d.domains || []).join("\n"))}</textarea></label>
    <div class="snipre"><span class="muted small">${t("sniPre")}</span>${Object.keys(sniPresets).map((k) => `<button class="btn small" type="button" data-sp="${esc(k)}">${esc(k)}</button>`).join("")}</div>
    <label>${t("sniHours")}<input name="hours" inputmode="numeric" dir="ltr" value="${d.hours || 24}"></label>
    <button class="btn primary" type="submit">${t("sniSave")}</button><small data-hint="sniHint"></small>`;
  const noDom = !(d.domains || []).length;
  const row = (key, name, ip, on, st) => `<div class="snirow"><label class="chk"><input type="checkbox" data-sent="${esc(key)}"${on ? " checked" : ""}${noDom && !on ? " disabled" : ""}> <b>${esc(name)}</b></label><span class="mono" dir="ltr">${esc(ip || "—")}</span>${st}</div>`;
  let mst = "";
  if (d.main) mst = d.mainErr ? `<span class="err">${esc(d.mainErr)}</span>` : `<span class="okmsg">${esc(t("sniActive").replace("{n}", d.mainN || 0).replace("{ip}", d.mainIP || "—"))}</span>`;
  let ent = row("main", t("sniMainSrv"), d.mainIP, d.main, mst);
  for (const s of d.servers || []) {
    let st = "";
    if (s.on) {
      if (s.agentVer && versionLess(s.agentVer, d.sniVer)) st = `<span class="err">${esc(t("sniOld").replace("{v}", d.sniVer))}</span>`;
      else if (!s.ip) st = `<span class="muted">${t("sniNoIP")}</span>`;
      else if (s.err) st = `<span class="err">${esc(s.err)}</span>`;
      else if (!s.online) st = `<span class="muted">${t("sniOffline")}</span>`;
      else st = `<span class="okmsg">${esc(t("sniActive").replace("{n}", s.n || 0).replace("{ip}", s.ip))}</span>`;
      if (s.agentVer && versionLess(s.agentVer, d.sniLogVer) && !versionLess(s.agentVer, d.sniVer)) st += ` <small class="muted">${esc(t("sniSeenOld").replace("{v}", d.sniLogVer))}</small>`;
    }
    ent += row(s.id, s.name, s.ip, s.on, st);
  }
  sniPut($("#sniEntries"), (noDom ? `<p class="muted small">${t("sniNeedDom")}</p>` : "") + ent);
  const act = d.active || [];
  sniPut($("#sniActive"), act.length ? `<div class="rsWrap"><table class="rsTable snitbl"><thead><tr><th>IP</th><th>${t("sniUser")}</th><th>${t("sniEntry")}</th><th>${t("sniUntil")}</th><th></th></tr></thead><tbody>${act.map((x) =>
    `<tr><td class="mono">${esc(x.ip)}</td><td>${esc(x.user || "—")}</td><td>${esc(x.entry === "main" ? t("sniMainSrv") : x.entry)}</td><td>${esc(sniTime(x.until))}</td><td><button class="btn small danger" data-srev="${esc(x.ip)}">${t("sniRemove")}</button></td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">${t("sniNoAct")}</p>`);
  const only = $("#sniOnlyNew").checked, now = d.now || Date.now() / 1000;
  const q = ($("#sniFind")?.value || "").trim().toLowerCase();
  const seen = (d.seen || []).filter((x) => (!only || !x.listed) && (!q || x.name.includes(q) || (x.ip || "").includes(q) || (x.user || "").toLowerCase().includes(q)));
  sniPut($("#sniSeen"), seen.length ? `<div class="rsWrap"><table class="rsTable snitbl"><thead><tr><th>${t("sniName")}</th><th>${t("sniCount")}</th><th>${t("sniLast")}</th><th>IP</th><th>${t("sniUser")}</th><th></th></tr></thead><tbody>${seen.map((x) => {
    const b = sniBase(x.name);
    return `<tr><td class="mono">${esc(x.name)}</td><td>${x.n}</td><td>${esc(ago(Math.max(0, Math.round(now - x.last))))}</td><td class="mono">${esc(x.ip)}</td><td>${esc(x.user || "—")}</td><td>${x.listed ? `<span class="okmsg">${t("sniInList")}</span>` : `<span class="sadd"><button class="btn small" data-sadd="${esc(b)}" title="${esc(t("sniAddAll"))}">+ ${esc(b)}</button>${b !== x.name ? `<button class="btn small ghost" data-sadd="${esc(x.name)}" title="${esc(t("sniAddOne"))}">${t("sniOnlyThis")}</button>` : ""}</span>`}</td></tr>`;
  }).join("")}</tbody></table></div>` : `<p class="muted">${t("sniNoSeen")}</p>`);
}
$("#sniOnlyNew").addEventListener("change", renderSni);
$("#sniFind").addEventListener("input", renderSni);
$("#sniForm").addEventListener("click", (e) => {
  const b = e.target.closest("[data-sp]"); if (!b) return;
  const ta = $("#sniForm textarea"), have = new Set(ta.value.split(/[\s,]+/).filter(Boolean));
  sniPresets[b.dataset.sp].forEach((x) => have.add(x));
  ta.value = [...have].join("\n"); ta.focus();
});
$("#sniForm").addEventListener("submit", guard(async (e) => {
  e.preventDefault();
  const f = e.target;
  await api("POST", "api/sni", { domains: f.domains.value, main: !!sniData?.main, hours: +f.hours.value || 24 });
  toast(t("done")); document.activeElement?.blur(); loadSni();
}));
$("#sniEntries").addEventListener("change", guard(async (e) => {
  const c = e.target.closest("input[data-sent]"); if (!c) return;
  try {
    if (c.dataset.sent === "main") await api("POST", "api/sni", { domains: (sniData.domains || []).join("\n"), main: c.checked, hours: sniData.hours || 24 });
    else await api("POST", "api/tunnels/" + c.dataset.sent + "/sni", { on: c.checked });
    toast(t("done"));
  } finally { loadSni(); }
}));
$("#view-unblock").addEventListener("click", guard(async (e) => {
  const r = e.target.closest("[data-srev]");
  if (r) { r.disabled = true; try { await api("POST", "api/sni/revoke", { ip: r.dataset.srev }); toast(t("sniRemoved")); } finally { loadSni(); } return; }
  const a = e.target.closest("[data-sadd]");
  if (a) { a.disabled = true; try { await api("POST", "api/sni/domains", { add: [a.dataset.sadd] }); toast(t("sniAdded").replace("{d}", a.dataset.sadd)); } finally { loadSni(); } }
}));
function revBlock(s, i) {
  const d = tunnelData;
  if (!s.agentVer || versionLess(s.agentVer, d.revVer)) return s.lastSeen ? `<p class="muted small">${esc(t("rvOld").replace("{v}", d.revVer))}</p>` : "";
  const mn = (m) => ({ wss: "WS", xhttp: "XHTTP", reality: "REALITY" })[m] || m || "REALITY";
  let rv = "";
  if (s.revPort) {
    const ports = [s.revPort, s.domain && s.certOk ? s.revPortW : 0, s.domain && s.certOk ? s.revPortX : 0].filter(Boolean).join(sep());
    if (s.search === "search") rv = t("rvSearch").replace("{m}", s.searchN.split(" ").map((x, k) => k ? x : mn(x)).join(" "));
    else if (s.search === "cool") rv = t("rvCool").replace("{t}", new Date(s.searchAt * 1000).toLocaleTimeString());
    else if (s.mode === "rev") rv = t("rvRevVia").replace("{m}", mn(s.bridgeVia));
    else if (s.via) rv = t("rvVia").replace("{m}", mn(s.via));
    else rv = t("rvFwd") + " · " + t("rvReady").replace("{p}", ports);
  }
  const labels = (d.domain || "").split("."), base = labels.length > 2 ? labels.slice(1).join(".") : d.domain || "example.com";
  let st = "";
  if (s.domain) {
    if (s.certOk) st = `<span class="okmsg">${esc(t("dmOk").replace("{d}", new Date(s.certExp * 1000).toLocaleDateString()))}</span>`;
    else if (s.certErr) st = `<span class="err">${esc(t("dmErr"))}: ${esc(s.certErr)}</span>`;
    else st = `<span class="muted">${s.certBusy ? t("dmBusy") : t("dmWait")}</span>`;
  }
  const rp = s.revPort ? `<details class="muted small-details"><summary>${t("rpTitle")} ${qm("qRevPorts")} · ${esc(s.revSet ? t("rpManual") : t("rpAuto"))}</summary>
      <div class="dmrow">REALITY <input id="rpR-${i}" class="w6" dir="ltr" value="${s.revPort || ""}"> WS <input id="rpW-${i}" class="w6" dir="ltr" value="${s.revPortW || ""}"> XHTTP <input id="rpX-${i}" class="w6" dir="ltr" value="${s.revPortX || ""}">
      <button class="btn small" data-tn="rpsave" data-i="${i}">${t("dmSave")}</button> <button class="btn small ghost" data-tn="rpauto" data-i="${i}">${t("rpAutoBtn")}</button></div></details>` : "";
  return `${rv ? `<p class="muted small">↔ ${esc(rv)}</p>` : ""}${rp}${s.bridgeErr ? `<p class="err">${esc(s.bridgeErr)}</p>` : ""}
    <div class="dmrow"><label><span>${t("dmLabel")} ${qm("qDomain")}</span> <input id="tnDom-${i}" dir="ltr" value="${esc(s.domain || "")}" placeholder="mid.${esc(base)}"></label>
      <button class="btn small" data-tn="domain" data-i="${i}">${t("dmSave")}</button> ${st}</div>
    ${s.domain && s.certOk ? "" : `<p class="muted small">${esc(t("dmHint").replace("{ip}", s.publicIP || s.host || "IP"))}</p>`}`;
}
$("#tunnelList").addEventListener("keydown", guard(async (e) => {
  const inp = e.target.closest(".pedit input");
  if (inp && e.key === "Enter") { e.preventDefault(); const [, i, k] = inp.id.split("-"); await savePort(i, k); return; }
  if (inp && e.key === "Escape") { portEdit = ""; renderTunnels(); return; }
  if ((e.key === "Enter" || e.key === " ") && e.target.matches("[role=button]")) { e.preventDefault(); e.target.click(); }
}));
const tnTyping = () => !!document.activeElement?.closest?.("#tunnelList input:not([type=checkbox]), #tunnelList select");
function versionLess(a, b) {
  const pa = String(a).split(".").map(Number), pb = String(b).split(".").map(Number);
  for (let i = 0; i < 3; i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x < y; }
  return false;
}
const cap = (m) => (m === "wss" ? "Wss" : m.charAt(0).toUpperCase() + m.slice(1));
const methodPort = { wss: "port", xhttp: "xport", reality: "rport", direct: "dport", wg: "wgport", kcp: "kport", hy2: "hport", frp: "frpport", backhaul: "bhport", ssh: "sshport" };
const mName = (m) => (m && T.en["m" + cap(m)] ? t("m" + cap(m)) : m || "?");
// the method a middle server really runs: the admin's, or the fallback its
// agent found when the admin's did not connect (reverse path: the admin's)
const runOf = (s) => (s.mode !== "rev" && s.via ? s.via : s.method);
const carrierKeys = { frp: ["frpproto", "frpgre"], backhaul: ["bhproto", "bhgre"] };
// why a method cannot run between this server and middle server s ("" = it can)
function methodBlock(s, m) {
  const d = tunnelData;
  if (m === "wg" && !d.wgOn) return t("mNoUdp");
  if (m === "kcp" && !d.kOn) return d.wghost ? t("mNoKcp").replace("{v}", d.kcpXray) : t("mNoUdp");
  if (m === "direct" && !d.dOn) return d.wghost ? t("mNoKcp").replace("{v}", d.kcpXray) : t("mNoUdp");
  if (m === "hy2" && !d.hOn) return d.wghost ? t("mNoKcp").replace("{v}", d.hyXray) : t("mNoUdp");
  if (m === "gre" && s.greBusy) return t("mGreBusy");
  if (["gre", "frp", "backhaul", "ssh"].includes(m) && !d.wgOn) return t("mNoUdp");
  if (m === "gre" && (!d.greIP || (s.lastSeen && !s.publicIP))) return t("mNoGre");
  if (s.capable && s.capable[m] === false && s.lastSeen) return t("mOldMid");
  if (m === "ssh" && s.lastSeen && !s.sshHost) return t("mNoSshKey");
  return "";
}
// "Port: N ✎" on a card, or its inline editor
function portLine(i, k) {
  const v = tunnelData[k];
  if (portEdit === i + ":" + k) return `<span class="pedit"><input id="pe-${i}-${k}" inputmode="numeric" dir="ltr" value="${esc(v || "")}" aria-label="${t("pePort")}">
    <button type="button" class="btn small primary" data-pe-save="${k}" data-i="${i}" title="${t("peSave")}">✓</button><button type="button" class="btn small" data-pe-cancel="1" title="${t("peCancel")}">✕</button></span>`;
  return `<span class="pport" role="button" tabindex="0" data-pe="${k}" data-i="${i}" title="${t("peEdit")}">${t("pePort")}: <b class="mono">${esc(v || t("tpAuto"))}</b> ✎</span>`;
}
// protocol and "over GRE" of FRP / Backhaul (the same for every middle server)
function carrierOpts(m, i) {
  const [pk, gk] = carrierKeys[m.id], d = tunnelData;
  return `<div class="mopt"><span>${t("cProto")}</span><select data-copt="${pk}" data-i="${i}" dir="ltr">${m.protos.map((p) => `<option ${d[pk] === p ? "selected" : ""}>${p}</option>`).join("")}</select></div>
    <label class="mopt"><input type="checkbox" data-copt="${gk}" data-i="${i}" ${d[gk] ? "checked" : ""}><span>${t("cOverGre")}</span>${qm("cOverGreHint")}</label>`;
}
// what each end of a carrier reports (only problems)
function carrierState(s, m) {
  const mid = (s.cstate || {})[m], main = (s.cmain || {})[m];
  return (mid ? `<small class="err" dir="auto">${t("cMid")}: ${esc(mid)}</small>` : "") + (main ? `<small class="err" dir="auto">${t("cMain")}: ${esc(main)}</small>` : "");
}
function methodCards(s, i) {
  const ms = tunnelData.methods || [];
  const off = s.off || [];
  return `<div class="mcards">${ms.map((m) => {
    const on = s.method === m.id, trying = on && s.prevMethod, why = m.ready ? methodBlock(s, m.id) : "";
    const run = runOf(s) === m.id, picked = on && !run; // picked by the admin, not connecting
    const can = m.ready && !on && !why;
    const inPool = !off.includes(m.id);
    const cls = "mcard" + (run ? " on" : "") + (picked ? " picked" : "") + (m.ready ? "" : " soon") + (m.ready && !on && !run && !inPool ? " out" : "");
    return `<div class="${cls}" data-tn="method" data-i="${i}" data-m="${m.id}" ${can ? `role="button" tabindex="0"` : ""}>
      <div class="mhead"><b>${esc(t("m" + cap(m.id)))}</b>${m.id === "gre" ? qm("qGre") : ""}</div><small>${esc(t("m" + cap(m.id) + "D"))}</small>
      ${(() => {
        const port = m.ready && methodPort[m.id] && tunnelData.ready && !(m.udp && why === t("mNoUdp")) ? `<div class="mopt mport">${portLine(i, methodPort[m.id])}${m.carrier ? qm("qCPort") : ""}</div>` : "";
        const opts = [
          m.protos ? carrierOpts(m, i) : "",
          (m.id === "wss" || m.id === "xhttp") && m.ready ? `<label class="mopt"><input type="checkbox" data-copt="frag" data-i="${i}" ${tunnelData.frag ? "checked" : ""}><span>${t("cFrag")}</span>${qm("qFrag")}</label>` : "",
          (m.id === "wss" || m.id === "direct") && m.ready ? `<label class="mopt"><input type="checkbox" data-copt="mux" data-i="${i}" ${tunnelData.mux ? "checked" : ""}><span>${t("cMux")}</span>${qm("qMux")}</label>` : "",
          m.ready ? `<label class="mopt"><input type="checkbox" data-pool="${m.id}" data-i="${i}" ${inPool || on ? "checked" : ""} ${on || trying ? "disabled" : ""}><span>${t("poolIn")}</span>${qm("poolHint")}</label>` : "",
        ].join("");
        return `<div class="mbottom">${port}${opts ? `<div class="mopts">${opts}</div>` : ""}`;
      })()}
      ${m.carrier ? carrierState(s, m.id) : ""}
      ${m.id === "backhaul" ? `<small class="err" dir="auto">⚠ ${esc(t("mNoEnc"))}</small>` : ""}
      ${picked ? `<small class="err" dir="auto">${esc(t("mPickedWhy").replace("{x}", s.viaWhy || "—"))}</small>` : ""}
      ${why ? `<small class="muted" dir="auto">${esc(why)}</small>` : ""}</div>
      <div class="mfoot"><em>${trying ? t("mTrying") : run ? "✓ " + t("mActive") : picked ? "⚠ " + t("mPicked") : m.ready ? "" : t("mSoon")}</em>
      ${m.ready && tunnelData.ready && !why ? spButton(s, i, m.id) + spLine(s, m.id) : ""}</div></div>`;
  }).join("")}</div>`;
}
// manual test of one card's path: ping + speed, run by the middle server
const spActive = () => (tunnelData?.servers || []).some((s) => (s.speedAll && s.speedAll.length) || Object.values(s.speed || {}).some((x) => x.state === "queued" || x.state === "running"));
// rank of each card's last test on a middle server: fresh (24 h) results only,
// most download first; within 5% the lower ping wins
function spRanks(s) {
  const now = Date.now() / 1000, fresh = (v) => v && v.done && now - v.done < 86400;
  const ok = Object.entries(s.speed || {}).filter(([, v]) => fresh(v) && v.state === "done" && v.res && v.res.down > 0);
  ok.sort(([, a], [, b]) => {
    const x = a.res.down, y = b.res.down;
    return Math.abs(x - y) <= 0.05 * Math.max(x, y) ? a.res.ms - b.res.ms : y - x;
  });
  const out = {};
  ok.forEach(([k], n) => { out[k] = n + 1; });
  for (const [k, v] of Object.entries(s.speed || {})) if (!fresh(v)) out[k] = "old";
  return out;
}
function spButton(s, i, k) {
  const old = !s.agentVer || versionLess(s.agentVer, k === "wg" ? tunnelData.wgTestVer || "0.8.0" : tunnelData.testVer || "0.7.0");
  const cur = (s.speed || {})[k], busy = cur && (cur.state === "queued" || cur.state === "running");
  if (old) return `<button type="button" class="btn small sbtn" disabled title="${esc(t("spUpd").replace("{v}", k === "wg" ? tunnelData.wgTestVer || "0.8.0" : tunnelData.testVer || "0.7.0"))}">${t("spTest")}</button>`;
  return `<button type="button" class="btn small sbtn" data-sp="${k}" data-i="${i}" title="${esc(t("spTitle"))}" ${busy || spActiveOn(s) || !s.online ? "disabled" : ""}>${t("spTest")}</button>`;
}
const spActiveOn = (s) => Object.values(s.speed || {}).some((x) => x.state === "queued" || x.state === "running");
function spLine(s, k) {
  const v = (s.speed || {})[k], rank = spRanks(s)[k];
  if (!s.agentVer || versionLess(s.agentVer, tunnelData.testVer || "0.7.0")) return s.lastSeen ? `<small class="spres muted">${esc(t("spUpd").replace("{v}", tunnelData.testVer || "0.7.0"))}</small>` : "";
  if (!v) return "";
  if (v.state === "queued") return `<small class="spres muted">${t("spQueued")}</small>`;
  if (v.state === "running") return `<small class="spres muted">${t("spRunning")}</small>`;
  const when = v.done ? ago(Math.max(0, Math.round(Date.now() / 1000 - v.done))) + " " + t("tnAgo") : "";
  if (v.state === "failed" || !v.res) return `<small class="spres err${rank === "old" ? " old" : " rfail"}" dir="auto">${esc(t("spFail").replace("{e}", v.err || "?"))} · ${esc(when)}</small>`;
  const r = v.res, num = (x) => (x >= 100 ? Math.round(x) : Math.round(x * 10) / 10).toString();
  const tip = [t("spPing").replace("{ms}", num(r.ms)).replace("{min}", num(r.min)).replace("{max}", num(r.max)).replace("{j}", num(r.jitter)), r.dlErr, r.ulErr, r.err].filter(Boolean).join(" · ");
  const dl = r.down ? "↓ " + num(r.down) : "↓ ✕", ul = r.up ? "↑ " + num(r.up) : "↑ ✕";
  const rc = rank === "old" ? " old" : rank === 1 ? " r1" : rank === 2 || rank === 3 ? " r2" : "";
  const badge = rank === 1 ? `<b class="spbadge">${t("spFastest")}</b>` : rank === 2 || rank === 3 ? `<b class="spbadge">${t("spRank").replace("{n}", rank)}</b>` : "";
  return `<small class="spres ok${rc}" title="${esc(tip)}">${badge}<span>${t("spPingL")} <bdi dir="ltr" class="mono">${num(r.ms)} ms</bdi></span>
    <bdi dir="ltr" class="mono">${num(r.min)}–${num(r.max)} ms · ±${num(r.jitter)}</bdi>
    <bdi dir="ltr" class="mono">${dl}  ${ul} Mbps</bdi><span class="muted">${esc(when)}</span></small>`;
}
async function startSpeed(s, k) {
  if (!s) return;
  await api("POST", "api/tunnels/" + s.id + "/speed", { kind: k });
  s.speed = s.speed || {}; s.speed[k] = { kind: k, state: "queued" };
  renderTunnels();
}
async function savePort(i, k) {
  const n = portNum($(`#pe-${i}-${k}`).value), d = tunnelData;
  if (!n || n === d[k]) { portEdit = ""; renderTunnels(); return; }
  if (k === "frpport" || k === "bhport" || k === "sshport") {
    await api("POST", "api/tunnels/csettings", { [k]: n });
    toast(t("done"));
  } else if (k === "wgport" || k === "kport" || k === "dport" || k === "hport") {
    const m = { wgport: "wg", kport: "kcp", dport: "direct", hport: "hy2" }[k];
    const ask = m === "hy2" ? t("peAskUsed").replace("{m}", t("mHy2")) : t(m === "direct" ? "peAskDr" : m === "wg" ? "peAskWg" : "peAskKcp");
    if (d.servers.some((x) => x.method === m || x.prevMethod === m) && !confirm(ask.replace("{p}", n))) return;
    await api("POST", "api/tunnels/dtsettings", { [k]: n });
    toast(t("done"));
  } else {
    const m = Object.keys(methodPort).find((x) => methodPort[x] === k);
    if (d.servers.some((x) => x.method === m || x.prevMethod === m) && !confirm(t("peAskUsed").replace("{m}", t("m" + cap(m))).replace("{p}", n))) return;
    const r = await api("POST", "api/tunnels/settings", { [k]: n });
    toast(r && r.moved && r.moved.length ? t("peMoved") : t("done"));
  }
  portEdit = ""; document.activeElement?.blur(); loadTunnels();
}
$("#tunnelList").addEventListener("click", guard(async (e) => {
  const cp = e.target.closest("[data-copy]"); if (cp) { copyText(cp.dataset.copy); return; }
  const pe = e.target.closest("[data-pe]");
  if (pe) { portEdit = pe.dataset.i + ":" + pe.dataset.pe; renderTunnels(); const inp = $(`#pe-${pe.dataset.i}-${pe.dataset.pe}`); inp?.focus(); inp?.select(); return; }
  const ps = e.target.closest("[data-pe-save]"); if (ps) { await savePort(ps.dataset.i, ps.dataset.peSave); return; }
  if (e.target.closest("[data-pe-cancel]")) { portEdit = ""; renderTunnels(); return; }
  if (e.target.closest(".pedit")) return;
  const sb = e.target.closest("button[data-sp]");
  if (sb) { await startSpeed(tunnelData.servers[+sb.dataset.i], sb.dataset.sp); return; }
  if (e.target.closest(".spres") || e.target.closest(".pool") || e.target.closest(".copt") || e.target.closest(".mopt") || e.target.closest(".qm")) return;
  const mb = e.target.closest("[data-tn=method][role=button]");
  if (mb) {
    const s = tunnelData.servers[+mb.dataset.i], m = mb.dataset.m;
    if (!s.lastSeen) {
      // never connected: start over on this method, same card, new install command
      const why = methodBlock(s, m); if (why) { alert(why); return; }
      if (!confirm(t("mAskStart").replace("{m}", t("m" + cap(m))))) return;
      let ip = "";
      if (["gre", "frp", "backhaul", "ssh"].includes(m) && !s.publicIP && !s.host) {
        ip = (prompt(t("mAskIP")) || "").trim(); if (!ip) return;
      }
      await api("POST", "api/tunnels/" + s.id + "/method", { method: m, ip }); await loadTunnels();
      const ns = tunnelData.servers.find((x) => x.id === s.id); if (ns && ns.command) openJoin(ns);
      return;
    }
    if (!s.agentVer || versionLess(s.agentVer, tunnelData.methodVer)) { alert(t("mNeedAgent").replace("{v}", tunnelData.methodVer)); return; }
    const why = methodBlock(s, m); if (why) { alert(why); return; }
    if (!confirm(t("mAsk").replace("{m}", t("m" + cap(m))))) return;
    await api("POST", "api/tunnels/" + s.id + "/method", { method: m }); toast(t("done")); loadTunnels(); return;
  }
  const b = e.target.closest("button[data-tn]"); if (!b) return;
  const s = tunnelData.servers[+b.dataset.i];
  if (b.dataset.tn === "del") {
    if (!confirm(t("tnConfirmDel"))) return;
    await api("DELETE", "api/tunnels/" + s.id); toast(t("done")); loadTunnels(); refreshInbounds();
  } else if (b.dataset.tn === "join") {
    await api("POST", "api/tunnels/" + s.id + "/join"); await loadTunnels();
    const ns = tunnelData.servers.find((x) => x.id === s.id); if (ns && ns.command) openJoin(ns);
  } else if (b.dataset.tn === "domain") {
    await api("POST", "api/tunnels/" + s.id + "/domain", { domain: $("#tnDom-" + b.dataset.i).value.trim() });
    document.activeElement?.blur(); toast(t("done")); loadTunnels();
  } else if (b.dataset.tn === "rpsave" || b.dataset.tn === "rpauto") {
    const v = (k) => +$("#rp" + k + "-" + b.dataset.i).value.trim();
    await api("POST", "api/tunnels/" + s.id + "/revports", b.dataset.tn === "rpauto" ? { auto: true } : { r: v("R"), w: v("W"), x: v("X") });
    toast(t("done")); loadTunnels();
  } else if (b.dataset.tn === "deploy") openDeploy(s);
  else if (b.dataset.tn === "speedall") {
    await api("POST", "api/tunnels/" + s.id + "/speedall");
    toast(t("spAllStarted")); loadTunnels();
  } else if (b.dataset.tn === "test") {
    tnTestRes[s.id] = { ok: true, text: t("tnTesting") }; renderTunnels();
    try {
      const r = await api("POST", "api/tunnels/" + s.id + "/test");
      tnTestRes[s.id] = r.ok ? { ok: r.xrayOk !== false, text: t("tnTestOk").replace("{ms}", r.ms) + (r.xrayErr ? " · " + r.xrayErr : "") }
        : { ok: false, text: t("tnTestBad") + (r.lastFail ? " · " + r.lastFail : "") };
    } catch (err) { tnTestRes[s.id] = { ok: false, text: err.message }; }
    loadTunnels();
  }
}));
// a method in or out of a middle server's rotation
$("#tunnelList").addEventListener("change", guard(async (e) => {
  const co = e.target.closest("[data-copt]");
  if (co) {
    const v = co.type === "checkbox" ? co.checked : co.value;
    try { await api("POST", "api/tunnels/csettings", { [co.dataset.copt]: v }); toast(t("done")); } finally { co.blur(); loadTunnels(); }
    return;
  }
  const cb = e.target.closest("input[data-pool]"); if (!cb) return;
  const s = tunnelData.servers[+cb.dataset.i];
  try { await api("POST", "api/tunnels/" + s.id + "/pool", { method: cb.dataset.pool, on: cb.checked }); toast(t("done")); }
  finally { loadTunnels(); }
}));
function openDeploy(s) {
  openModal(`<h3>${t("tnDeploy")} · ${esc(s.name)}</h3>
  <p class="muted mono">${esc(s.sshUser)}@${esc(s.host)}:${s.sshPort}</p>
  <form id="dpForm" class="form">
    ${s.keyInstalled ? `<p data-hint="tnPassKey"></p>` : ""}
    <label>${t("tnPass")}<input name="password" type="password" autocomplete="off"></label>
  </form>
  <p id="dpErr" class="err"></p><pre id="dpLog" class="log hidden"></pre>
  <div class="actions"><button class="btn primary" id="dpGo">${t("tnDeploy")}</button><button class="btn" data-close>${t("cancel")}</button></div>`, true);
  $("#dpForm").addEventListener("submit", (e) => { e.preventDefault(); $("#dpGo").click(); });
  $("#dpGo").onclick = async () => {
    const pw = $("#dpForm").password.value;
    $("#dpGo").disabled = true; $("#dpErr").textContent = ""; $("#dpLog").classList.remove("hidden"); $("#dpLog").textContent = t("tnDeploying");
    try {
      const r = await api("POST", "api/tunnels/" + s.id + "/deploy", { password: pw });
      $("#dpLog").textContent = r.log || ""; toast(t("done")); loadTunnels();
    } catch (e) { $("#dpErr").textContent = e.message; $("#dpLog").textContent = ""; }
    $("#dpForm").password.value = ""; $("#dpGo").disabled = false;
  };
}
$("#addTunnelBtn").onclick = () => {
  openModal(`<h3>${t("addTunnel")}</h3>
  <form id="tnForm" class="form">
    <label>${t("tnName")}<input name="name" placeholder="iran-1"></label>
    <label><span>${t("tnStart")} ${qm("qStart")}</span><select name="method"><option value="wss">Xray WS (WebSocket + TLS)</option><option value="xhttp">Xray XHTTP (HTTP/2 + TLS)</option><option value="reality">Xray REALITY</option><option value="direct">${t("mDirect")} (TCP)</option><option value="wg">WireGuard (UDP)</option><option value="kcp">mKCP (UDP)</option><option value="hy2">Hysteria 2 (UDP)</option><option value="gre">GRE</option><option value="frp">FRP</option><option value="backhaul">Backhaul</option><option value="ssh">SSH</option></select></label>
    <label id="tnIPRow" class="hidden"><span>${t("tnPubIP")} ${qm("qPubIP")}</span><input name="ip" placeholder="1.2.3.4" inputmode="decimal"></label>
    <details><summary>${t("tnSshOpt")}</summary>
    <label>${t("tnHost")}<input name="host" placeholder="1.2.3.4"></label>
    <label>${t("tnSshPort")}<input name="sshPort" type="number" min="1" max="65535" value="22"></label>
    <label>${t("tnSshUser")}<input name="sshUser" value="root"></label>
    </details>
  </form>
  <p id="tnErr" class="err"></p>
  <div class="actions"><button class="btn primary" id="tnSave">${t("create")}</button><button class="btn" data-close>${t("cancel")}</button></div>`);
  $("#tnForm").addEventListener("submit", (e) => { e.preventDefault(); $("#tnSave").click(); });
  const tf = $("#tnForm"), isIP = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v.trim());
  const needIP = (m) => ["gre", "frp", "backhaul", "ssh"].includes(m);
  const ipRow = () => $("#tnIPRow").classList.toggle("hidden", !needIP(tf.method.value));
  tf.method.onchange = ipRow;
  tf.host.oninput = () => { if (isIP(tf.host.value) && (!tf.ip.value || tf.ip.dataset.auto)) { tf.ip.value = tf.host.value.trim(); tf.ip.dataset.auto = "1"; } };
  tf.ip.oninput = () => { delete tf.ip.dataset.auto; };
  $("#tnSave").onclick = async () => {
    const d = Object.fromEntries(new FormData($("#tnForm"))); d.sshPort = +d.sshPort || 22;
    if (!needIP(d.method)) delete d.ip;
    const before = new Set((tunnelData?.servers || []).map((x) => x.id));
    const btn = $("#tnSave"); btn.disabled = true; btn.textContent = t("tnCreating"); $("#tnErr").textContent = "";
    let id = "";
    try { id = (await api("POST", "api/tunnels", d)).id; }
    catch (e) {
      // the answer can get lost while xray restarts (when the panel is reached
      // through xray): look for the new server before calling it a failure
      if (e.message === "login") return;
      for (let k = 0; k < 4 && !id; k++) {
        await new Promise((res) => setTimeout(res, 2500));
        try { tunnelData = await api("GET", "api/tunnels"); } catch { continue; }
        id = (tunnelData.servers.find((x) => !before.has(x.id) && x.name === (d.name.trim() || d.host.trim() || "tunnel")) || {}).id || "";
      }
      if (!id) { if ($("#tnErr")) { $("#tnErr").textContent = e.message; btn.disabled = false; btn.textContent = t("create"); } return; }
    }
    closeModal(); await loadTunnels(); refreshInbounds();
    const s = tunnelData.servers.find((x) => x.id === id);
    if (s && s.host) openDeploy(s);
    else if (s && s.command) openJoin(s);
  };
};
// the one-time install command of a middle server, ready to copy
function openJoin(s) {
  openModal(`<h3>${t("tnCmdTitle")} · ${esc(s.name)}</h3><p data-hint="tnQuick"></p>${copyRow(s.command)}<div class="actions"><button class="btn" data-close>${t("close")}</button></div>`, true);
}
// a free port on a middle server: not busy there, not used by another
// tunneled inbound, from the range it suggests when it serves several main servers
function freeMidPort(s, ibId) {
  const bad = new Set([...(s.busy || []), 53, 80, 443]);
  (s.inbounds || []).forEach((k) => { if (k !== ibId) bad.add(+((s.ports || {})[k] || (state.inbounds.find((x) => x.id === k) || {}).port)); });
  let [from, to] = s.portHint || [0, 0];
  if (!(from > 0 && to >= from)) { from = 20000; to = 29999; }
  for (let p = from; p <= to; p++) if (!bad.has(p)) return p;
  return 0;
}
async function openTunnelPick(ib) {
  const d = await api("GET", "api/tunnels"); tunnelData = d;
  if (!d.servers.length) { toast(d.ready ? t("tnNoSrv") : t("tnNeedSSL")); return; }
  const row = (s) => {
    const on = s.inbounds.includes(ib.id);
    const port = on && s.ports[ib.id] ? s.ports[ib.id] : "";
    return `<div class="tnrow" data-id="${esc(s.id)}">
      <label class="pitem"><input type="checkbox" ${on ? "checked" : ""}><span class="dot${s.online ? "" : " bad"}"></span><b>${esc(s.name)}</b><small class="mono">${esc(s.publicIP || s.host || "")}</small></label>
      <label class="tnport">${t("tnPortHere")}<input type="number" min="1" max="65535" placeholder="${esc(ib.port)}" value="${port}"></label>
      <small class="err tnbusy"></small></div>`;
  };
  openModal(`<h3>${t("tnUse")} · <span class="mono">${esc(ib.tag || ib.id)}</span></h3>
  <p class="muted">${t("tnPick")}</p>
  <div class="stack">${d.servers.map(row).join("")}</div>
  <p id="tpErr" class="err"></p>
  <div class="actions"><button class="btn primary" id="tpSave">${t("save")}</button><button class="btn" data-close>${t("cancel")}</button></div>`, true);
  const check = (el) => {
    const s = d.servers.find((x) => x.id === el.dataset.id);
    const inp = el.querySelector(".tnport input");
    const p = +(inp.value || ib.port);
    const mine = s.inbounds.includes(ib.id) && (s.ports[ib.id] || +ib.port) === p;
    const out = el.querySelector(".tnbusy");
    if (mine || !(s.busy || []).includes(p)) { out.textContent = ""; return; }
    const f = freeMidPort(s, ib.id);
    out.innerHTML = `${p}: ${esc(t("tnBusy"))}` + (f ? ` · <a href="#" class="tnfree">${esc(t("tnFree").replace("{p}", f))}</a>` : "");
    const a = out.querySelector(".tnfree");
    if (a) a.onclick = (e) => { e.preventDefault(); inp.value = f; check(el); };
  };
  $("#modalBody").querySelectorAll(".tnrow").forEach((el) => { check(el); el.querySelector(".tnport input").oninput = () => check(el); });
  $("#tpSave").onclick = async () => {
    const uses = [...$("#modalBody").querySelectorAll(".tnrow")].filter((el) => el.querySelector("input[type=checkbox]").checked)
      .map((el) => ({ server: el.dataset.id, port: +el.querySelector(".tnport input").value || 0 }));
    try { await api("POST", "api/tunnels/assign", { id: ib.id, uses }); closeModal(); toast(t("done")); refreshInbounds(); }
    catch (e) { $("#tpErr").textContent = e.message; }
  };
}
setInterval(() => { if (state.view === "tunnels" && !tnTyping() && !$("#app").classList.contains("hidden")) loadTunnels(); }, 15000);

// ---------- REALITY target scanner ----------
function openRealityScan(use) {
  const box = document.createElement("div");
  box.className = "rsOverlay";
  box.innerHTML = `<div class="card rsCard"><h3>${t("rsTitle")}</h3><p data-hint="rsHint"></p>
    <div class="inrow"><input id="rsQ" placeholder="${t("rsPh")}" dir="ltr"><button class="btn primary" id="rsGo">${t("rsScan")}</button></div>
    <p id="rsMsg" class="muted"></p>
    <div class="rsWrap"><table class="rsTable"><thead><tr><th>Target</th><th>${t("rsStatus")}</th><th>TLS</th><th>ALPN</th><th>Key</th><th>${t("rsCert")}</th><th>${t("rsLatency")}</th><th></th></tr></thead><tbody id="rsBody"></tbody></table></div>
    <div class="actions"><button class="btn" id="rsClose">${t("close")}</button></div></div>`;
  document.body.appendChild(box);
  const close = () => box.remove();
  box.querySelector("#rsClose").onclick = close;
  box.onclick = (e) => { if (e.target === box) close(); };
  let rows = [];
  const go = async () => {
    const q = box.querySelector("#rsQ").value.trim();
    box.querySelector("#rsGo").disabled = true;
    box.querySelector("#rsMsg").textContent = t("rsWait");
    box.querySelector("#rsBody").innerHTML = "";
    try {
      const r = await api("POST", "api/reality/scan", { q });
      rows = r.results;
      box.querySelector("#rsMsg").textContent = t("rsCount").replace("{a}", rows.filter((x) => x.feasible).length).replace("{b}", r.scanned);
      box.querySelector("#rsBody").innerHTML = rows.map((x, i) => `<tr>
        <td class="mono">${esc(x.sni && !x.target.startsWith(x.sni) ? x.target + " · " + x.sni : x.target)}</td>
        <td>${x.feasible ? `<span dir="auto" class="pill ok">${t("rsOk")}</span>` : `<span dir="auto" class="pill bad" title="${esc(x.reason || "")}">${esc(x.reason || t("rsNo"))}</span>`}</td>
        <td>${esc(x.tls || "—")}</td><td>${esc(x.alpn || "—")}</td><td>${esc(x.keyEx || "—")}</td>
        <td class="mono">${esc(x.cert || "—")}</td><td>${x.latency ? x.latency + " ms" : "—"}</td>
        <td>${x.feasible ? `<button class="btn small" data-use="${i}">${t("rsUse")}</button>` : ""}</td></tr>`).join("");
    } catch (e) { box.querySelector("#rsMsg").textContent = e.message; }
    box.querySelector("#rsGo").disabled = false;
  };
  box.querySelector("#rsGo").onclick = go;
  box.querySelector("#rsQ").onkeydown = (e) => { if (e.key === "Enter") go(); };
  box.querySelector("#rsBody").onclick = (e) => {
    const b = e.target.closest("[data-use]"); if (!b) return;
    use(rows[+b.dataset.use]); close(); toast(t("done"));
  };
  go();
}
