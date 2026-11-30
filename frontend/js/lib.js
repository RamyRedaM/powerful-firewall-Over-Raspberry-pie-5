// Shared helpers: safe HTML templating, API calls with CSRF, formatting, dialogs, toasts.

const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ESC[c]);

class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
export const raw = (s) => new Raw(s);

// Tagged template: every interpolation is escaped unless wrapped in raw() or is an array of html``.
export function html(strings, ...vals) {
  let out = "";
  strings.forEach((s, i) => {
    out += s;
    if (i < vals.length) out += render(vals[i]);
  });
  return new Raw(out);
}
function render(v) {
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(render).join("");
  if (v === null || v === undefined || v === false) return "";
  return esc(v);
}

// ---------------- API ----------------
export const session = { csrf: null, me: null };

export async function api(method, path, body, opts = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined && !(body instanceof Blob)) headers["Content-Type"] = "application/json";
  if (method !== "GET" && session.csrf) headers["X-CSRF-Token"] = session.csrf;
  const res = await fetch(path, {
    method, headers, credentials: "same-origin",
    body: body === undefined ? undefined : body instanceof Blob ? body : JSON.stringify(body),
  });
  if (res.status === 401 && !opts.allow401) {
    location.href = "/login";
    throw new Error("Signed out");
  }
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    let msg = data?.detail ?? data;
    if (Array.isArray(msg)) msg = msg.map((d) => `${(d.loc || []).slice(-1)[0]}: ${d.msg}`).join("; ");
    throw new Error(typeof msg === "string" ? msg : `Request failed (${res.status})`);
  }
  return data;
}
export const GET = (p) => api("GET", p);
export const POST = (p, b = {}) => api("POST", p, b);
export const PUT = (p, b = {}) => api("PUT", p, b);
export const PATCH = (p, b = {}) => api("PATCH", p, b);
export const DEL = (p) => api("DELETE", p);

// ---------------- formatting ----------------
export function bytes(n) {
  n = Number(n) || 0;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
export function bps(n) {
  n = Number(n) || 0;
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)} Gb/s`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)} Mb/s`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(0)} kb/s`;
  return `${n.toFixed(0)} b/s`;
}
export function splitUnit(s) { const i = s.lastIndexOf(" "); return [s.slice(0, i), s.slice(i + 1)]; }

let TZ = undefined;
export const setTZ = (tz) => { TZ = tz; };
export function time(ts, withDay = false) {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  const now = new Date();
  const sameDay = d.toDateString() === now.toDateString();
  const opt = { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: TZ };
  if (!sameDay || withDay) Object.assign(opt, { weekday: "short" });
  if (Math.abs(now - d) > 6 * 86400e3) Object.assign(opt, { day: "numeric", month: "short", weekday: undefined });
  return d.toLocaleString("en-GB", opt);
}
export function ago(ts) {
  if (!ts) return "never";
  const s = Date.now() / 1000 - ts;
  if (s < 0) return `in ${dur(-s)}`;
  if (s < 60) return "just now";
  return `${dur(s)} ago`;
}
export function dur(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) { const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60); return m ? `${h} h ${m} min` : `${h} h`; }
  const d = Math.floor(s / 86400), h = Math.round((s % 86400) / 3600);
  return h ? `${d} d ${h} h` : `${d} d`;
}

// ---------------- UI bits ----------------
export function toast(msg, bad = false) {
  let box = document.querySelector(".toasts");
  if (!box) { box = document.createElement("div"); box.className = "toasts"; box.setAttribute("role", "status"); document.body.append(box); }
  const t = document.createElement("div");
  t.className = "toast" + (bad ? " bad" : "");
  t.textContent = msg;
  box.append(t);
  setTimeout(() => t.remove(), bad ? 7000 : 3500);
}

// Run an async action from a button, with disabled state and error toast.
export async function act(btn, fn, okMsg) {
  if (btn) btn.disabled = true;
  try {
    const r = await fn();
    if (okMsg) toast(okMsg);
    return r;
  } catch (e) {
    toast(e.message, true);
    throw e;
  } finally {
    if (btn) btn.disabled = false;
  }
}

/** Modal dialog. body is html``; onSubmit(form) returns truthy to close. */
export function modal({ title, body, submit = "Save", danger = false, onSubmit, onOpen, wide = false }) {
  return new Promise((resolve) => {
    const d = document.createElement("dialog");
    if (wide) d.style.width = "min(820px, 94vw)";
    d.innerHTML = html`<form method="dialog" novalidate>
      <div class="dlg-head"><h2>${title}</h2><button type="button" class="btn ghost sm" data-close aria-label="Close">Close</button></div>
      <div class="dlg-body">${body}<p class="err" data-err></p></div>
      <div class="dlg-foot"><button type="button" class="btn ghost" data-close>Cancel</button>
      ${submit ? html`<button class="btn ${danger ? "danger" : "primary"}" data-ok>${submit}</button>` : ""}</div></form>`.s;
    document.body.append(d);
    const form = d.querySelector("form");
    const close = (v) => { d.close(); d.remove(); resolve(v); };
    d.querySelectorAll("[data-close]").forEach((b) => b.addEventListener("click", () => close(null)));
    d.addEventListener("cancel", (e) => { e.preventDefault(); close(null); });
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const ok = d.querySelector("[data-ok]");
      ok.disabled = true;
      d.querySelector("[data-err]").textContent = "";
      try {
        const r = onSubmit ? await onSubmit(form, d) : true;
        if (r !== false) close(r ?? true);
      } catch (err) {
        d.querySelector("[data-err]").textContent = err.message;
      } finally { ok.disabled = false; }
    });
    d.showModal();
    if (onOpen) onOpen(d);
    const first = d.querySelector("input:not([type=checkbox]),select,textarea");
    if (first) first.focus();
  });
}

export const confirmBox = (title, text, submit = "Confirm", danger = true) =>
  modal({ title, body: html`<p>${text}</p>`, submit, danger });

export function formData(form) {
  const o = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === "checkbox") {
      if (el.dataset.multi !== undefined) { (o[el.name] ||= []); if (el.checked) o[el.name].push(el.value); }
      else o[el.name] = el.checked;
    } else if (el.type === "number") o[el.name] = el.value === "" ? null : Number(el.value);
    else o[el.name] = el.value.trim();
  }
  return o;
}

// Table sorting for <th data-sort="key">; rows re-rendered by caller.
export function sortable(table, rows, renderRows, initial) {
  let key = initial?.key, dir = initial?.dir ?? -1;
  const apply = () => {
    const sorted = [...rows].sort((a, b) => {
      const x = typeof key === "function" ? key(a) : a[key], y = typeof key === "function" ? key(b) : b[key];
      return (x > y ? 1 : x < y ? -1 : 0) * dir;
    });
    renderRows(key ? sorted : rows);
  };
  table.querySelectorAll("th[data-sort]").forEach((th) => {
    th.setAttribute("tabindex", "0");
    const go = () => { const k = th.dataset.sort; dir = key === k ? -dir : -1; key = k; apply(); };
    th.addEventListener("click", go);
    th.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  });
  apply();
}

// ---------------- icons (simple line drawings, 18px) ----------------
const P = {
  phone: '<rect x="6" y="2.5" width="12" height="19" rx="2.5"/><path d="M10.5 18.5h3"/>',
  tablet: '<rect x="3.5" y="3" width="17" height="18" rx="2.5"/><path d="M10.5 18h3"/>',
  laptop: '<rect x="4.5" y="5" width="15" height="10" rx="1.5"/><path d="M2.5 18.5h19"/>',
  desktop: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M9 20h6M12 16v4"/>',
  tv: '<rect x="2.5" y="5" width="19" height="12" rx="1.5"/><path d="M8 20.5h8"/>',
  console: '<path d="M7 8h10a4 4 0 0 1 4 4v1.5a3.5 3.5 0 0 1-6.3 2.1L14 14.5h-4l-.7 1.1A3.5 3.5 0 0 1 3 13.5V12a4 4 0 0 1 4-4z"/><path d="M7.5 11v3M6 12.5h3"/>',
  iot: '<circle cx="12" cy="12" r="3"/><path d="M6.3 6.3a8 8 0 0 0 0 11.4M17.7 6.3a8 8 0 0 1 0 11.4"/>',
  unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.8 9.5a2.3 2.3 0 1 1 3.2 2.1c-.6.3-1 .8-1 1.5v.4M12 16.8v.2"/>',
  overview: '<path d="M3 11.5 12 4l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/>',
  devices: '<rect x="2.5" y="5" width="13" height="9" rx="1.5"/><path d="M1.5 17h15"/><rect x="17.5" y="8" width="5" height="11" rx="1.2"/>',
  people: '<circle cx="9" cy="8" r="3.2"/><path d="M3 20c.6-3.5 3-5.3 6-5.3s5.4 1.8 6 5.3"/><circle cx="17" cy="9" r="2.4"/><path d="M16.5 14.3c2.4.1 4 1.6 4.5 4.7"/>',
  internet: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.7 3.8 5.7 3.8 9s-1.2 6.3-3.8 9c-2.6-2.7-3.8-5.7-3.8-9S9.4 5.7 12 3z"/>',
  apps: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
  content: '<path d="M4 5h16l-6 7.5V19l-4 2v-8.5z"/>',
  schedules: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
  traffic: '<path d="M7 20V9M12 20V4M17 20v-7"/>',
  alerts: '<path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
  reports: '<path d="M6 3h9l4 4v14H6z"/><path d="M14.5 3v4.5H19M9 12h7M9 16h7"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/>',
  health: '<path d="M3 12h4l2.5-6 4 12 2.5-6h5"/>',
  shield: '<path d="M12 2.8 4.5 5.6v6.1c0 4.6 3.1 8.2 7.5 9.6 4.4-1.4 7.5-5 7.5-9.6V5.6z"/><path d="m8.8 12 2.3 2.3 4.3-4.6"/>',
};
export function icon(name, size = 18, color = "currentColor") {
  return raw(`<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[name] || P.unknown}</svg>`);
}

export const CHART_COLORS = { down: "#7aa7ff", up: "#c49bff", grid: "rgba(176,181,220,.12)", tick: "#8389b8", block: "#f0706a", ok: "#4cc9a6", amber: "#f2b544" };
