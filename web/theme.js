// Theme: palette (xo_pal), mode (xo_theme: auto|light|dark|black), own accent (xo_acc), high contrast (xo_hc).
// Loaded in <head> so the first paint already has the right colours. Kept in this browser only.
"use strict";
var XO_PALS = [
  ["classic", "#2f6f5e"], ["x1", "#d6b278"], ["x1v", "#a68bfa"], ["x1m", "#3ccfb4"]
];
var xoTheme = (function () {
  var d = document.documentElement, mq = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  function get(k, def) { try { return localStorage.getItem(k) || def; } catch (e) { return def; } }
  function put(k, v) { try { v ? localStorage.setItem(k, v) : localStorage.removeItem(k); } catch (e) {} }
  var cur = {
    mode: get("xo_theme", "auto"),
    pal: get("xo_pal", "classic"),
    acc: get("xo_acc", ""),
    hc: get("xo_hc", "") === "1"
  };
  // palettes dropped in 0.28.2 (and an own accent colour) fall back to classic
  if (!XO_PALS.some(function (p) { return p[0] === cur.pal; })) { cur.pal = "classic"; put("xo_pal", ""); }
  if (cur.acc) { cur.acc = ""; put("xo_acc", ""); }
  if (cur.mode !== "light" && cur.mode !== "dark" && cur.mode !== "black") cur.mode = "auto";
  var listeners = [];
  function dark() { return cur.mode === "dark" || cur.mode === "black" || (cur.mode === "auto" && !!(mq && mq.matches)); }
  function apply() {
    d.dataset.theme = dark() ? "dark" : "light";
    d.dataset.pal = cur.pal;
    if (cur.mode === "black") d.dataset.black = "1"; else delete d.dataset.black;
    if (cur.hc) d.dataset.hc = "1"; else delete d.dataset.hc;
    if (/^#[0-9a-f]{6}$/i.test(cur.acc)) { d.style.setProperty("--accent", cur.acc); d.style.setProperty("--dl", cur.acc); }
    else { d.style.removeProperty("--accent"); d.style.removeProperty("--dl"); }
    var m = document.querySelector('meta[name="theme-color"]');
    if (m && document.body) m.content = getComputedStyle(document.body).backgroundColor;
    for (var i = 0; i < listeners.length; i++) try { listeners[i](); } catch (e) {}
  }
  if (mq) (mq.addEventListener ? mq.addEventListener("change", function () { if (cur.mode === "auto") apply(); }) : mq.addListener(function () { if (cur.mode === "auto") apply(); }));
  apply();
  return {
    get: function () { return { mode: cur.mode, pal: cur.pal, acc: cur.acc, hc: cur.hc }; },
    set: function (o) {
      if (o.mode !== undefined) { cur.mode = o.mode; put("xo_theme", o.mode === "auto" ? "" : o.mode); }
      if (o.pal !== undefined) { cur.pal = o.pal; put("xo_pal", o.pal === "classic" ? "" : o.pal); }
      if (o.acc !== undefined) { cur.acc = o.acc; put("xo_acc", o.acc); }
      if (o.hc !== undefined) { cur.hc = !!o.hc; put("xo_hc", o.hc ? "1" : ""); }
      apply();
    },
    onChange: function (f) { listeners.push(f); },
    // a CSS variable as the page has it now (charts draw with these)
    v: function (name, def) { var s = getComputedStyle(d).getPropertyValue(name).trim(); return s || def; }
  };
})();
