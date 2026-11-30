// App shell: session check, navigation, hash router, auto refresh.
import { GET, POST, esc, html, icon, session, setTZ, toast } from "./lib.js";
import * as A from "./pages-a.js";
import * as B from "./pages-b.js";

const NAV = [
  ["Watch", [
    ["overview", "Overview", "overview", A.overview],
    ["traffic", "Traffic analytics", "traffic", B.traffic],
    ["alerts", "Alerts & events", "alerts", B.events],
    ["reports", "Reports", "reports", B.reports],
  ]],
  ["Control", [
    ["devices", "Devices", "devices", A.devices],
    ["people", "People & groups", "people", A.people],
    ["internet", "Internet access", "internet", A.internet],
    ["apps", "App / service control", "apps", B.apps],
    ["content", "Content filtering", "content", B.content],
    ["schedules", "Schedules", "schedules", B.schedules],
  ]],
  ["System", [
    ["settings", "Settings", "settings", B.settings],
    ["health", "System health", "health", B.health],
  ]],
];
const ROUTES = Object.fromEntries(NAV.flatMap(([, items]) => items.map((i) => [i[0], i])));

const main = document.getElementById("main");
const side = document.getElementById("sidebar");
let timer = null;
let current = null;

function buildNav() {
  document.getElementById("nav").innerHTML = html`${NAV.map(([g, items]) => html`
    <div class="nav-group"><div>${g}</div><nav class="nav">
      ${items.map(([id, label, ic]) => html`<a href="#/${id}" data-id="${id}">${icon(ic)}<span>${label}</span>${id === "alerts" ? html`<span class="count hidden" id="alert-count"></span>` : ""}</a>`)}
    </nav></div>`)}`.s;
  document.getElementById("who").textContent = `${session.me.username} (${session.me.role})`;
}

async function route() {
  clearInterval(timer);
  const [, name = "overview", ...rest] = location.hash.split("/");
  const r = ROUTES[name] || ROUTES.overview;
  document.querySelectorAll(".nav a").forEach((a) => { if (a.dataset.id === r[0]) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
  side.classList.remove("open");
  document.title = `${r[1]} | Family Firewall`;
  const token = Symbol();
  current = token;
  main.innerHTML = `<div class="loading">Loading ${esc(r[1].toLowerCase())}</div>`;
  const ctx = {
    main, args: rest.map(decodeURIComponent),
    // pages call refresh(fn, seconds) to poll; marks content stale while loading
    refresh(fn, sec) {
      clearInterval(timer);
      timer = setInterval(async () => {
        if (current !== token || document.hidden) return;
        try { await fn(); } catch (e) { /* shown on next interaction */ }
      }, sec * 1000);
    },
    alive: () => current === token,
  };
  try {
    await r[3](ctx);
  } catch (e) {
    if (current === token) main.innerHTML = html`<div class="panel"><h2>This page could not load</h2><p class="muted">${e.message}</p>
      <a class="btn" href="">Reload</a></div>`.s;
  }
  main.focus({ preventScroll: true });
}

async function alertBadge() {
  try {
    const r = await GET("/api/events?level=critical&per_page=10");
    const recent = r.events.filter((e) => !e.acknowledged && Date.now() / 1000 - e.ts < 86400).length;
    const el = document.getElementById("alert-count");
    if (el) { el.textContent = recent; el.classList.toggle("hidden", !recent); }
  } catch { /* ignore */ }
}

async function boot() {
  try {
    session.me = await GET("/api/auth/me");
  } catch { return; }
  session.csrf = session.me.csrf;
  setTZ(session.me.tz);
  buildNav();
  if (session.me.demo) document.getElementById("demo-flag").classList.remove("hidden");
  document.getElementById("logout").addEventListener("click", async () => {
    try { await POST("/api/auth/logout"); } finally { location.href = "/login"; }
  });
  document.getElementById("menu").addEventListener("click", () => side.classList.toggle("open"));
  side.addEventListener("click", (e) => { if (e.target === side) side.classList.remove("open"); });
  window.addEventListener("hashchange", route);
  route();
  alertBadge();
  setInterval(alertBadge, 60000);
}

window.addEventListener("unhandledrejection", (e) => { if (e.reason?.message && e.reason.message !== "Signed out") console.warn(e.reason); });
export { toast };
boot();
