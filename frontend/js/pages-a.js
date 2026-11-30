// Overview, Devices (+ detail), People & groups, Internet access.
import { CHART_COLORS, DEL, GET, PATCH, POST, PUT, act, ago, bps, bytes, confirmBox, dur, esc, formData, html, icon, modal, raw, session, sortable, splitUnit, time, toast } from "./lib.js";
import { ACTIONS, invalidate, lookups, pauseDialog, ruleEditor, ruleRows, wireRuleRows } from "./rules.js";

const TYPES = ["phone", "tablet", "laptop", "desktop", "tv", "console", "iot", "unknown"];
const isAdmin = () => session.me.role === "admin";

// ---------------------------------------------------------------- shared bits
export function stateOf(d) {
  const e = d.effective;
  if (!e) return { cls: "idle", text: "Checking" };
  if (d.direct) return { cls: "idle", text: "Direct to router" };
  if (e.internet === "blocked") return { cls: "bad", text: e.reason.startsWith("Paused") ? e.reason : "Internet blocked" };
  if (d.protected) return { cls: "info", text: "Admin device" };
  // whole-network house rules apply to everyone, so only device/group rules count as "filtered"
  const n = (e.sources || []).filter((s) => s.level !== "all").length;
  if (n) return { cls: "warn", text: `Filtered by ${n} rule${n > 1 ? "s" : ""}` };
  return { cls: "ok", text: "Internet allowed" };
}
function nextText(nc) {
  if (!nc) return "";
  const what = nc.internet === "blocked" ? "internet off" : "internet on";
  return `${time(nc.at)}: ${what}${nc.apps?.length ? `, ${nc.apps.length} apps blocked` : ""}`;
}
function chart(canvas, cfg) {
  if (canvas._chart) canvas._chart.destroy();
  canvas._chart = new Chart(canvas, cfg);
  return canvas._chart;
}
export function chartDefaults() {
  Chart.defaults.color = CHART_COLORS.tick;
  Chart.defaults.font.family = "Manrope, system-ui, sans-serif";
  Chart.defaults.borderColor = CHART_COLORS.grid;
  Chart.defaults.animation = matchMedia("(prefers-reduced-motion: reduce)").matches ? false : { duration: 350 };
}
chartDefaults();

function metric(label, val, max = 100, suffix = "%") {
  const v = Number(val) || 0;
  const cls = v / max > 0.85 ? "crit" : v / max > 0.65 ? "hot" : "";
  return html`<div class="meter ${cls}"><div class="split small"><span class="muted">${label}</span><span>${val == null ? "n/a" : `${v}${suffix}`}</span></div>
    <div class="bar"><i style="width:${Math.min(100, (v / max) * 100)}%"></i></div></div>`;
}
export function sysPanel(sys, extra = "") {
  return html`<div class="stack" style="gap:10px">
    ${metric("CPU", sys.cpu)}${metric("Memory", sys.memory?.percent)}${metric("SSD used", sys.disk?.percent)}${metric("Temperature", sys.temp_c, 85, " C")}
    <div class="small faint">Up ${dur(sys.uptime || 0)}${sys.throttled?.flags?.length ? html`, <span class="conf-low">${sys.throttled.flags.join(", ")}</span>` : ", no throttling"}${extra}</div></div>`;
}

// ---------------------------------------------------------------- Overview
export async function overview(ctx) {
  const draw = async () => {
    const [o, live] = await Promise.all([GET("/api/overview"), GET("/api/traffic/live")]);
    if (!ctx.alive()) return;
    const wanUp = o.wan.up !== false;
    const [nowDn, nowDnU] = splitUnit(bps(o.now.down_bps));
    const [todayV, todayU] = splitUnit(bytes(o.today.down + o.today.up));
    ctx.main.innerHTML = html`
      ${o.default_password ? html`<div class="banner"><div><b>You are still using the default password.</b> <span class="muted">Anyone on your Wi-Fi who knows it can change your rules.</span></div><a class="btn primary" href="#/settings">Change password</a></div>` : ""}
      ${o.emergency ? html`<div class="banner danger"><div><b>Emergency lockdown is on.</b> Only protected admin devices have internet.</div><a class="btn" href="#/internet">Manage</a></div>` : ""}
      ${o.ipv6?.bypass_risk ? html`<div class="banner danger"><div><b>IPv6 bypass risk.</b> Your router is handing out IPv6 addresses, so devices can skip the firewall. Turn IPv6 off on the router.</div></div>` : ""}
      <div class="page-head"><div><h1>Your home network</h1><p>${o.devices.online} of ${o.devices.total} devices online. Updated ${time(Date.now() / 1000)}.</p></div>
        <div class="actions"><a class="btn" href="#/internet">Pause a device</a><a class="btn primary" href="#/devices">Manage devices</a></div></div>
      <section class="strip" aria-label="Network status">
        <div><div class="lbl">Internet</div><div class="val ${wanUp ? "state-ok" : "state-bad"}">${wanUp ? "Online" : "Down"}</div>
          <div class="sub">${o.wan.availability_24h != null ? `${o.wan.availability_24h}% up in 24 h` : "Checking"}</div></div>
        <div><div class="lbl">Download now</div><div class="val">${nowDn}<small>${nowDnU}</small></div><div class="sub">Upload ${bps(o.now.up_bps)}</div></div>
        <div><div class="lbl">Used today</div><div class="val">${todayV}<small>${todayU}</small></div><div class="sub">${bytes(o.today.down)} down, ${bytes(o.today.up)} up</div></div>
        <div><div class="lbl">Blocked lookups, 24 h</div><div class="val">${o.dns.blocked != null ? o.dns.blocked.toLocaleString() : "n/a"}</div>
          <div class="sub">${o.dns.queries ? `${Math.round((100 * o.dns.blocked) / o.dns.queries)}% of ${o.dns.queries.toLocaleString()} queries` : esc(o.dns.error || "")}</div></div>
        <div><div class="lbl">Restricted right now</div><div class="val">${o.devices.paused}<small>devices</small></div>
          <div class="sub">${o.restrictions.policies} rule${o.restrictions.policies === 1 ? "" : "s"} active, ${o.restrictions.overrides} pause${o.restrictions.overrides === 1 ? "" : "s"}</div></div>
      </section>
      <div class="grid g-main">
        <section class="panel"><header><h2>Household</h2><span class="small faint">Tap a device for details</span></header>
          <div class="house">
            ${o.household.map((m) => member(m.person, m.devices))}
            ${o.unassigned.length ? member({ name: "Not assigned", color: "#545b94" }, o.unassigned) : ""}
          </div></section>
        <div class="stack">
          <section class="panel"><header><h2>Coming up</h2><a class="small" href="#/schedules">Schedules</a></header>
            ${o.upcoming.length ? html`<div class="list">${o.upcoming.map((u) => html`<div><div><b>${u.device}</b><span class="sub small faint">${u.internet === "blocked" ? "Internet turns off" : "Internet turns on"}${u.reason && u.internet === "blocked" ? `: ${u.reason}` : ""}</span></div><span class="pill ${u.internet === "blocked" ? "bad" : "ok"}">${time(u.at)}</span></div>`)}</div>`
              : html`<div class="empty">No scheduled changes in the next week.</div>`}</section>
          <section class="panel"><header><h2>Recent alerts</h2><a class="small" href="#/alerts">All events</a></header>
            ${o.alerts.length ? html`<div class="list">${o.alerts.map((a) => html`<div class="ev"><span class="pill ${a.level === "critical" ? "bad" : "warn"}">${a.level === "critical" ? "Critical" : "Warning"}</span><span class="small">${a.message}</span><span class="ev-time">${ago(a.ts)}</span></div>`)}</div>`
              : html`<div class="empty">Nothing needs your attention.</div>`}</section>
          <section class="panel"><header><h2>Raspberry Pi</h2><a class="small" href="#/health">Details</a></header>${sysPanel(o.system)}
            <div class="pipeline" style="margin-top:12px"><span class="${o.firewall.ok ? "done" : "fail"}">Firewall ${o.firewall.ok ? "applied" : "error"}</span><span class="${o.dns_health.ok ? "done" : "fail"}">DNS filter ${o.dns_health.ok ? "running" : "down"}</span><span class="${o.scheduler.ok ? "done" : "fail"}">Scheduler ${o.scheduler.last_run ? ago(o.scheduler.last_run) : "starting"}</span></div></section>
        </div>
      </div>
      <section class="panel" style="margin-top:16px"><header><h2>Live bandwidth</h2><span class="small faint">Last ${Math.max(1, Math.round((live.points.length * 10) / 60))} min, 10 second samples from firewall counters</span></header>
        <div class="chart-box"><canvas id="live" aria-label="Live bandwidth chart" role="img"></canvas></div></section>`.s;
    liveChart(document.getElementById("live"), live.points);
    wireTiles(ctx.main, draw);
  };
  await draw();
  ctx.refresh(draw, 15);
}

function member(p, devices) {
  const initials = p.id ? p.name.split(/\s+/).map((s) => s[0]).join("").slice(0, 2) : "?";
  const online = devices.filter((d) => d.online).length;
  return html`<div class="member"><div class="who"><span class="dot" style="background:${p.color}">${initials}</span><div><b>${p.name}</b><span>${online} of ${devices.length} online</span></div></div>
    <div class="tiles">${devices.length ? devices.map(tile) : html`<span class="faint small" style="padding-top:12px">No devices assigned yet.</span>`}</div></div>`;
}
function tile(d) {
  const st = stateOf(d);
  const rate = d.rate.down_bps + d.rate.up_bps;
  return html`<a class="tile ${st.cls === "bad" ? "blocked" : ""} ${d.online ? "" : "offline"}" href="#/devices/${d.id}">
    <div class="top">${icon(d.type)}<b>${d.name}</b></div>
    <span class="state"><span class="pill ${st.cls}">${st.text}</span></span>
    <span class="next">${d.online ? (rate > 1000 ? `Using ${bps(rate)}` : "Idle") : `Offline, seen ${ago(d.last_seen)}`}</span>
    ${d.next_change ? html`<span class="next">Next ${nextText(d.next_change)}</span>` : ""}
    ${isAdmin() && !d.protected ? html`<span class="quick"><button class="btn sm ${st.cls === "bad" ? "" : "ghost"}" data-quick="${d.id}" data-name="${d.name}" data-blocked="${st.cls === "bad" ? 1 : 0}">${st.cls === "bad" ? "Resume" : "Pause"}</button></span>` : ""}
  </a>`;
}
function wireTiles(root, redraw) {
  root.querySelectorAll("[data-quick]").forEach((b) => b.addEventListener("click", async (e) => {
    e.preventDefault(); e.stopPropagation();
    const target = { type: "device", id: b.dataset.quick, name: b.dataset.name };
    if (b.dataset.blocked === "1") await resumeDevice(b, target.id, target.name);
    else if (await pauseDialog(target)) { /* toast shown */ }
    redraw();
  }));
}
export async function resumeDevice(btn, id, name) {
  const ovs = (await GET("/api/overrides")).filter((o) => o.target_type === "device" && o.target_id === id && o.kind === "pause");
  if (ovs.length) {
    for (const o of ovs) await DEL(`/api/overrides/${o.id}`);
    toast(`${name}: pause cancelled`);
    return;
  }
  // blocked by a schedule or rule: offer a temporary exception instead of editing the rule
  await pauseDialog({ type: "device", id, name }, "allow");
}
export function liveChart(canvas, points) {
  const labels = points.map((p) => new Date(p.ts * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }));
  return chart(canvas, {
    type: "line",
    data: { labels, datasets: [
      { label: "Download", data: points.map((p) => p.down_bps / 1e6), borderColor: CHART_COLORS.down, backgroundColor: "rgba(122,167,255,.14)", fill: true, tension: .3, pointRadius: 0, borderWidth: 2 },
      { label: "Upload", data: points.map((p) => p.up_bps / 1e6), borderColor: CHART_COLORS.up, backgroundColor: "rgba(196,155,255,.08)", fill: true, tension: .3, pointRadius: 0, borderWidth: 2 },
    ] },
    options: { maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
      scales: { x: { ticks: { maxTicksLimit: 8 }, grid: { display: false } }, y: { beginAtZero: true, title: { display: true, text: "Mbit/s" } } },
      plugins: { legend: { position: "top", align: "end", labels: { boxWidth: 10, boxHeight: 10 } },
        tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${c.parsed.y.toFixed(1)} Mbit/s` } } } },
  });
}

// ---------------------------------------------------------------- Devices list
export async function devices(ctx) {
  if (ctx.args[0]) return deviceDetail(ctx, ctx.args[0]);
  let filter = { q: "", status: "all" };
  const draw = async () => {
    const list = await GET("/api/devices");
    if (!ctx.alive()) return;
    const counts = { online: list.filter((d) => d.online).length, blocked: list.filter((d) => d.effective?.internet === "blocked").length, new: list.filter((d) => !d.approved).length };
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>Devices</h1><p>Every device the firewall has seen. Confirm the ones you recognise and give them a reserved address so rules stay attached to the right device.</p></div>
      <div class="actions">${isAdmin() ? html`<button class="btn" id="add-dev">Add device by MAC</button>` : ""}<a class="btn" href="/api/export/devices.csv">Export CSV</a></div></div>
      <section class="panel"><div class="toolbar">
        <input type="search" id="q" placeholder="Search name, IP, MAC, person" value="${filter.q}" aria-label="Search devices">
        <div class="seg" role="group" aria-label="Filter">${[["all", `All ${list.length}`], ["online", `Online ${counts.online}`], ["blocked", `Restricted ${counts.blocked}`], ["new", `Unconfirmed ${counts.new}`]].map(([k, l]) => html`<button aria-pressed="${filter.status === k}" data-f="${k}">${l}</button>`)}</div>
      </div>
      <div class="table-wrap"><table id="t"><thead><tr><th data-sort="name">Device</th><th data-sort="person_name">Person / group</th><th data-sort="ip">Address</th><th data-sort="status_sort">Status</th><th data-sort="rate_sort">Now</th><th data-sort="last_seen">Last seen</th><th>Identity</th></tr></thead><tbody></tbody></table></div></section>`.s;
    list.forEach((d) => { d.person_name = d.person?.name || "~"; d.rate_sort = d.rate.down_bps + d.rate.up_bps; d.status_sort = stateOf(d).text; });
    const tb = ctx.main.querySelector("tbody");
    const rowsFor = () => list.filter((d) => {
      const q = filter.q.toLowerCase();
      if (q && ![d.name, d.ip, d.mac, d.hostname, d.person?.name, d.group?.name].some((v) => (v || "").toLowerCase().includes(q))) return false;
      if (filter.status === "online") return d.online;
      if (filter.status === "blocked") return d.effective?.internet === "blocked";
      if (filter.status === "new") return !d.approved;
      return true;
    });
    const render = (rows) => {
      tb.innerHTML = rows.length ? html`${rows.map((d) => { const st = stateOf(d); return html`<tr class="clickable" data-id="${d.id}" tabindex="0">
        <td><div class="split" style="justify-content:flex-start">${icon(d.type)}<div><b>${d.name}</b><span class="sub">${d.hostname || d.vendor || d.type}</span></div></div></td>
        <td>${d.person?.name || html`<span class="faint">None</span>`}<span class="sub">${d.group?.name || ""}</span></td>
        <td class="num">${d.ip || html`<span class="faint">No IPv4</span>`}<span class="sub">${d.mac}${d.reserved_ip ? ", reserved" : ""}</span></td>
        <td><span class="pill ${st.cls}">${st.text}</span></td>
        <td class="num">${d.online ? bps(d.rate.down_bps + d.rate.up_bps) : html`<span class="faint">Offline</span>`}</td>
        <td>${ago(d.last_seen)}</td>
        <td class="small">${d.approved ? "Confirmed" : html`<span class="conf-medium">Unconfirmed</span>`}${d.random_mac ? html`<span class="sub">Private MAC</span>` : ""}${d.protected ? html`<span class="sub">Protected admin</span>` : ""}</td></tr>`; })}`.s
        : html`<tr><td colspan="7" class="empty">No devices match. Clear the search or pick another filter.</td></tr>`.s;
      tb.querySelectorAll("tr[data-id]").forEach((tr) => {
        const go = () => { location.hash = `#/devices/${tr.dataset.id}`; };
        tr.addEventListener("click", go);
        tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      });
    };
    const rerender = () => sortable(ctx.main.querySelector("#t"), rowsFor(), render, { key: null });
    rerender();
    ctx.main.querySelector("#q").addEventListener("input", (e) => { filter.q = e.target.value; rerender(); });
    ctx.main.querySelectorAll("[data-f]").forEach((b) => b.addEventListener("click", () => { filter.status = b.dataset.f; draw(); }));
    ctx.main.querySelector("#add-dev")?.addEventListener("click", async () => {
      if (await modal({ title: "Add a device", submit: "Add device",
        body: html`<div class="form"><label class="field">Name<input type="text" name="name" required maxlength="60"></label>
          <label class="field">MAC address<input type="text" name="mac" placeholder="aa:bb:cc:dd:ee:ff" required>
          <span class="hint">On phones, use the Wi-Fi address shown for your home network (it may be a private address).</span></label>
          <label class="field">Type<select name="type">${TYPES.map((t) => html`<option>${t}</option>`)}</select></label></div>`,
        onSubmit: async (f) => { await POST("/api/devices", formData(f)); toast("Device added"); } })) draw();
    });
  };
  await draw();
  ctx.refresh(async () => { if (!document.querySelector("dialog")) await draw(); }, 30);
}

// ---------------------------------------------------------------- Device detail
async function deviceDetail(ctx, id) {
  const draw = async () => {
    const [d, L] = await Promise.all([GET(`/api/devices/${id}`), lookups()]);
    if (!ctx.alive()) return;
    const [people, groups] = await Promise.all([GET("/api/people"), GET("/api/groups")]);
    const st = stateOf(d);
    const e = d.effective || {};
    const enf = d.enforce || {};
    ctx.main.innerHTML = html`<div class="page-head"><div><a href="#/devices" class="small">All devices</a>
        <h1 style="display:flex;gap:10px;align-items:center">${icon(d.type, 26)} ${d.name}</h1>
        <p>${d.person ? `${d.person.name}'s ${d.type}` : d.type}${d.group ? `, ${d.group.name} group` : ""}. ${d.online ? "Online now" : `Offline, last seen ${ago(d.last_seen)}`}.</p></div>
      <div class="actions">${isAdmin() && !d.protected ? (e.internet === "blocked"
        ? html`<button class="btn primary" id="resume">Resume internet</button>`
        : html`<button class="btn danger" id="pause">Pause internet</button>`) : ""}
        ${isAdmin() ? html`<button class="btn" id="allow">Allow for a while</button><button class="btn" id="newrule">Add rule</button>` : ""}</div></div>
      ${!d.approved ? html`<div class="banner"><div><b>New device.</b> Confirm it is yours, assign a person and reserve its address so rules follow it.</div>${isAdmin() ? html`<button class="btn primary" id="approve">Confirm device</button>` : ""}</div>` : ""}
      <div class="grid g-main">
        <div class="stack">
          <section class="panel"><header><h2>Effective policy right now</h2><span class="pill ${st.cls}">${st.text}</span></header>
            <p>${e.reason || ""}</p>
            <dl class="kv">
              <dt>Internet</dt><dd>${e.internet === "blocked" ? html`<b class="conf-low">Blocked</b> <span class="tag method">Full device internet block</span>` : html`<b class="conf-high">Allowed</b>`}</dd>
              <dt>Apps blocked</dt><dd>${e.apps?.length ? e.apps.map((a) => html`<span class="tag">${a}</span>`) : "None"}</dd>
              <dt>Categories</dt><dd>${e.categories?.length ? e.categories.map((c) => html`<span class="tag">${c}</span>`) : "None"}</dd>
              <dt>Safe Search</dt><dd>${e.safe_search ? "Forced on (Google, Bing, DuckDuckGo, YouTube restricted)" : "Not forced"}</dd>
              <dt>DNS services</dt><dd>${enf.services?.length ? `${enf.services.length} AdGuard services blocked` : "None"}${enf.domains?.length ? `, ${enf.domains.length} extra domains` : ""}${enf.ports?.length ? html` <span class="tag method">Port rules: ${enf.ports.map((p) => p.tag).join(", ")}</span>` : ""}</dd>
              <dt>Next change</dt><dd>${d.next_change ? nextText(d.next_change) : "None in the next 8 days"}</dd>
            </dl>
            <div style="margin-top:14px"><div class="small faint" style="margin-bottom:6px">Enforcement status</div>
              <div class="pipeline" id="pipe"><span class="done">Configured</span><b>then</b><span class="${d.effective ? "done" : ""}">Applied to firewall and DNS</span><b>then</b><span id="verified">Not verified yet</span>
              <button class="btn sm" id="verify">Verify now</button></div>
              <div id="verify-out" class="small" style="margin-top:8px"></div></div>
            <p class="small faint" style="margin-top:12px">The firewall controls network access, not the device itself. A blocked app still opens; it just cannot reach its servers. Encrypted DNS, VPNs or mobile data can bypass DNS-based filters.</p>
          </section>
          <section class="panel"><header><h2>Rules that can apply</h2><span class="small faint">Device rules beat group rules, which beat whole-network rules</span></header><div id="rules"></div></section>
          <section class="panel"><header><h2>Traffic</h2><div class="seg" id="rng">${["24h", "7d", "30d"].map((r, i) => html`<button aria-pressed="${i === 0}" data-r="${r}">${r}</button>`)}</div></header>
            <p class="small muted">Today ${bytes(d.today.down)} down, ${bytes(d.today.up)} up. Last 7 days ${bytes(d.week.down + d.week.up)}.</p>
            <div class="chart-box short"><canvas id="dchart" role="img" aria-label="Device traffic"></canvas></div></section>
          <section class="panel"><header><h2>Recent DNS lookups</h2><label class="check small"><input type="checkbox" id="onlyb"> Blocked only</label></header>
            ${d.log_dns ? html`<div id="dns" class="small"><div class="loading">Loading</div></div>` : html`<div class="empty">DNS logging is off for this device (privacy setting).</div>`}</section>
        </div>
        <div class="stack">
          <section class="panel"><h2>Identity</h2>
            <form class="form" id="idf">
              <label class="field">Friendly name<input type="text" name="name" value="${d.name}" maxlength="60" ${isAdmin() ? "" : "disabled"}></label>
              <div class="form-row">
                <label class="field">Type<select name="type">${TYPES.map((t) => html`<option ${t === d.type ? "selected" : ""}>${t}</option>`)}</select></label>
                <label class="field">Person<select name="person_id"><option value="">Nobody</option>${people.map((p) => html`<option value="${p.id}" ${p.id === d.person_id ? "selected" : ""}>${p.name}</option>`)}</select></label>
                <label class="field">Group<select name="group_id"><option value="">No group</option>${groups.map((g) => html`<option value="${g.id}" ${g.id === d.group_id ? "selected" : ""}>${g.name}</option>`)}</select></label>
              </div>
              <label class="check"><input type="checkbox" name="protected" ${d.protected ? "checked" : ""}> Protected admin device (never paused, keeps dashboard access)</label>
              <label class="check"><input type="checkbox" name="log_dns" ${d.log_dns ? "checked" : ""}> Log DNS lookups for this device</label>
              ${session.me.mode === "single" ? html`<label class="check"><input type="checkbox" name="direct" ${d.direct ? "checked" : ""}> Send directly to the router (for ISP IPTV boxes that need the router's own DHCP and DNS). Not filtered and not counted.</label>` : ""}
              <label class="field">Notes<textarea name="notes" maxlength="500">${d.notes}</textarea></label>
              ${isAdmin() ? html`<div class="actions"><button class="btn primary">Save identity</button></div>` : ""}
            </form></section>
          <section class="panel"><h2>Addresses</h2>
            <dl class="kv"><dt>MAC</dt><dd class="num">${d.mac || "None"}${d.random_mac ? html`<br><span class="small conf-medium">Private (randomized) MAC. Turn off "Private Wi-Fi address" for your home network on this device so it keeps one identity.</span>` : ""}</dd>
              <dt>IPv4</dt><dd class="num">${d.ip || "None"}</dd>
              <dt>Reserved</dt><dd class="num">${d.reserved_ip || "No reservation"}</dd>
              <dt>IPv6</dt><dd class="num">${d.ipv6 || "None seen"}</dd>
              <dt>Hostname</dt><dd>${d.hostname || "None"}</dd><dt>Vendor</dt><dd>${d.vendor || "Unknown"}</dd>
              <dt>First seen</dt><dd>${time(d.first_seen, true)}</dd></dl>
            ${isAdmin() ? html`<div class="actions" style="margin-top:12px"><button class="btn" id="reserve">${d.reserved_ip ? "Change reservation" : "Reserve an address"}</button>${d.reserved_ip ? html`<button class="btn ghost" id="unreserve">Remove reservation</button>` : ""}</div>` : ""}</section>
          <section class="panel"><h2>Activity</h2>${d.events.length ? html`<div class="list">${d.events.map((ev) => html`<div class="ev"><span class="pill ${ev.level === "info" ? "info" : ev.level === "warning" ? "warn" : "bad"}">${ev.category}</span><span class="small">${ev.message}</span><span class="ev-time">${ago(ev.ts)}</span></div>`)}</div>` : html`<div class="empty">No events for this device.</div>`}</section>
          ${isAdmin() ? html`<section class="panel"><h2>Maintenance</h2><p class="small muted">Merge when the same device appears twice (for example after its private MAC changed). Traffic history and identifiers move to the kept record.</p>
            <div class="actions"><button class="btn" id="merge">Merge into another record</button><button class="btn danger" id="delete">Delete device</button></div></section>` : ""}
        </div></div>`.s;
    const m = ctx.main;
    const target = { type: "device", id: d.id, name: d.name };
    m.querySelector("#pause")?.addEventListener("click", async () => { if (await pauseDialog(target)) draw(); });
    m.querySelector("#resume")?.addEventListener("click", async (ev) => { await resumeDevice(ev.target, d.id, d.name); draw(); });
    m.querySelector("#allow")?.addEventListener("click", async () => { if (await pauseDialog(target, "allow")) draw(); });
    m.querySelector("#newrule")?.addEventListener("click", async () => { if (await ruleEditor(null, { target_type: "device", target_id: d.id, name: `${d.name}: ` })) draw(); });
    m.querySelector("#approve")?.addEventListener("click", async (ev) => { await act(ev.target, () => PATCH(`/api/devices/${d.id}`, { approved: true }), "Device confirmed"); draw(); });
    m.querySelector("#verify").addEventListener("click", async (ev) => {
      const r = await act(ev.target, () => POST(`/api/devices/${d.id}/verify`));
      const v = m.querySelector("#verified");
      v.className = r.verified ? "done" : "fail";
      v.textContent = r.verified ? `Verified ${time(r.at)}` : "Mismatch found";
      m.querySelector("#verify-out").innerHTML = html`${r.checks.map((c) => html`<div>${c.ok ? "OK" : "Problem"}: ${c.check}. Expected ${c.expected || "n/a"}, found ${c.actual}.</div>`)}`.s;
    });
    // rules
    const pols = (await GET("/api/policies")).filter((p) => d.policies.some((x) => x.id === p.id));
    m.querySelector("#rules").innerHTML = ruleRows(pols, { compact: true }).s;
    wireRuleRows(m.querySelector("#rules"), pols, draw);
    // identity form
    m.querySelector("#idf").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const f = formData(ev.target);
      const body = { name: f.name, type: f.type, protected: f.protected, log_dns: f.log_dns, notes: f.notes, direct: f.direct ?? undefined,
        person_id: f.person_id ? Number(f.person_id) : null, group_id: f.group_id ? Number(f.group_id) : null,
        clear_person: !f.person_id, clear_group: !f.group_id, approved: true };
      const r = await act(ev.submitter, () => PATCH(`/api/devices/${d.id}`, body), "Identity saved");
      if (r?.note) toast(r.note);
      invalidate();
      draw();
    });
    m.querySelector("#reserve")?.addEventListener("click", async () => {
      if (await modal({ title: "Reserve an address", submit: "Reserve",
        body: html`<div class="form"><p class="muted">The Pi's DHCP server will always give this device the same IPv4 address. That keeps DNS filtering and statistics attached to the right device.</p>
          <label class="field">IPv4 address<input type="text" name="ip" value="${d.reserved_ip || d.ip || ""}" required></label></div>`,
        onSubmit: async (f) => { const r = await POST(`/api/devices/${d.id}/reserve`, { ip: f.ip.value.trim() }); toast(r.note); } })) draw();
    });
    m.querySelector("#unreserve")?.addEventListener("click", async (ev) => { await act(ev.target, () => POST(`/api/devices/${d.id}/reserve`, { ip: null }), "Reservation removed"); draw(); });
    m.querySelector("#merge")?.addEventListener("click", async () => {
      const others = L.devices.filter((x) => x.id !== d.id);
      if (await modal({ title: `Merge ${d.name}`, submit: "Merge", danger: true,
        body: html`<div class="form"><p class="muted">This record (${d.mac}) is folded into the one you pick. The kept record takes this MAC address.</p>
          <label class="field">Keep this device<select name="into">${others.map((o) => html`<option value="${o.id}">${o.name} (${o.mac || "no MAC"})</option>`)}</select></label></div>`,
        onSubmit: async (f) => { await POST(`/api/devices/${d.id}/merge`, { into: f.into.value }); toast("Merged"); location.hash = `#/devices/${f.into.value}`; } }));
    });
    m.querySelector("#delete")?.addEventListener("click", async (ev) => {
      if (await confirmBox("Delete device", `Delete ${d.name}? Its device rules are removed. If it connects again it shows up as a new device.`, "Delete device")) {
        await act(ev.target, () => DEL(`/api/devices/${d.id}`), "Device deleted");
        location.hash = "#/devices";
      }
    });
    // traffic chart
    const loadChart = async (range) => {
      const s = await GET(`/api/traffic/series?range=${range}&device_id=${d.id}`);
      const lab = s.points.map((p) => typeof p.t === "number" ? new Date(p.t * 1000).toLocaleString("en-GB", range === "24h" ? { hour: "2-digit", minute: "2-digit" } : { weekday: "short", hour: "2-digit" }) : p.t.slice(5));
      chart(m.querySelector("#dchart"), { type: "bar", data: { labels: lab, datasets: [
        { label: "Download", data: s.points.map((p) => p.down / 1e6), backgroundColor: CHART_COLORS.down, stack: "s" },
        { label: "Upload", data: s.points.map((p) => p.up / 1e6), backgroundColor: CHART_COLORS.up, stack: "s" }] },
        options: { maintainAspectRatio: false, scales: { x: { stacked: true, ticks: { maxTicksLimit: 8 }, grid: { display: false } }, y: { stacked: true, title: { display: true, text: "MB" } } },
          plugins: { legend: { display: false } } } });
    };
    m.querySelectorAll("#rng button").forEach((b) => b.addEventListener("click", () => {
      m.querySelectorAll("#rng button").forEach((x) => x.setAttribute("aria-pressed", x === b));
      loadChart(b.dataset.r);
    }));
    loadChart("24h");
    // dns log
    const loadDns = async () => {
      const box = m.querySelector("#dns");
      if (!box) return;
      if (!isAdmin()) { box.innerHTML = html`<div class="empty">Only administrators can view DNS logs.</div>`.s; return; }
      try {
        const r = await GET(`/api/dns/log?device_id=${d.id}&limit=40&blocked=${m.querySelector("#onlyb").checked}`);
        box.innerHTML = r.entries.length ? html`<table><thead><tr><th>Time</th><th>Domain</th><th>Result</th></tr></thead><tbody>${r.entries.map((x) => html`<tr><td>${new Date(x.time).toLocaleTimeString("en-GB")}</td><td>${x.domain}</td><td>${x.blocked ? html`<span class="pill bad">Blocked</span> <span class="faint">${x.rule}</span>` : html`<span class="pill ok">Allowed</span>`}</td></tr>`)}</tbody></table>`.s
          : html`<div class="empty">No lookups recorded.</div>`.s;
      } catch (err) { box.innerHTML = html`<div class="empty">${err.message}</div>`.s; }
    };
    m.querySelector("#onlyb")?.addEventListener("change", loadDns);
    loadDns();
  };
  await draw();
}

// ---------------------------------------------------------------- People & groups
export async function people(ctx) {
  const draw = async () => {
    const [ps, gs, devs] = await Promise.all([GET("/api/people"), GET("/api/groups"), GET("/api/devices")]);
    if (!ctx.alive()) return;
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>People & groups</h1><p>People make the dashboard readable. Groups carry shared rules: put every child's device in Children and one bedtime rule covers them all.</p></div></div>
      <div class="grid g2">
        <section class="panel"><header><h2>People</h2>${isAdmin() ? html`<button class="btn primary sm" id="addp">Add person</button>` : ""}</header>
          <div class="list">${ps.length ? ps.map((p) => html`<div><div class="who" style="padding:0"><span class="dot" style="background:${p.color}">${p.name.slice(0, 2)}</span><div><b>${p.name}</b><span>${p.devices} devices${p.notes ? `, ${p.notes}` : ""}</span></div></div>
            ${isAdmin() ? html`<div class="actions"><button class="btn sm" data-ep="${p.id}">Edit</button><button class="btn sm ghost" data-dp="${p.id}">Remove</button></div>` : ""}</div>`) : html`<div class="empty">Add the people in your household.</div>`}</div></section>
        <section class="panel"><header><h2>Groups</h2>${isAdmin() ? html`<button class="btn primary sm" id="addg">Add group</button>` : ""}</header>
          <div class="list">${gs.map((g) => html`<div><div><b>${g.name}</b><span class="sub small faint">${g.description || "No description"}. ${g.devices} devices.</span>
            <span class="sub small">${devs.filter((d) => d.group_id === g.id).map((d) => html`<span class="tag">${d.name}</span>`)}</span></div>
            ${isAdmin() ? html`<div class="actions"><button class="btn sm" data-eg="${g.id}">Edit</button>${g.builtin ? "" : html`<button class="btn sm ghost" data-dg="${g.id}">Remove</button>`}</div>` : ""}</div>`)}</div></section>
      </div>
      <section class="panel" style="margin-top:16px"><header><h2>Assign devices</h2><span class="small faint">Changes save right away</span></header>
        <div class="table-wrap"><table><thead><tr><th>Device</th><th>Person</th><th>Group</th></tr></thead><tbody>
        ${devs.map((d) => html`<tr><td>${icon(d.type)} ${d.name}</td>
          <td><select data-ap="${d.id}" ${isAdmin() ? "" : "disabled"} aria-label="Person for ${d.name}"><option value="">Nobody</option>${ps.map((p) => html`<option value="${p.id}" ${p.id === d.person_id ? "selected" : ""}>${p.name}</option>`)}</select></td>
          <td><select data-ag="${d.id}" ${isAdmin() ? "" : "disabled"} aria-label="Group for ${d.name}"><option value="">No group</option>${gs.map((g) => html`<option value="${g.id}" ${g.id === d.group_id ? "selected" : ""}>${g.name}</option>`)}</select></td></tr>`)}
        </tbody></table></div></section>`.s;
    const m = ctx.main;
    const personForm = (p = { name: "", color: "#7AA7FF", notes: "" }) => html`<div class="form"><label class="field">Name<input type="text" name="name" value="${p.name}" required maxlength="40"></label>
      <div class="form-row"><label class="field">Colour<input type="color" name="color" value="${p.color}"></label><label class="field">Notes<input type="text" name="notes" value="${p.notes}" maxlength="300"></label></div></div>`;
    m.querySelector("#addp")?.addEventListener("click", async () => { if (await modal({ title: "Add person", body: personForm(), onSubmit: (f) => POST("/api/people", formData(f)) })) draw(); });
    m.querySelectorAll("[data-ep]").forEach((b) => b.addEventListener("click", async () => {
      const p = ps.find((x) => x.id === Number(b.dataset.ep));
      if (await modal({ title: "Edit person", body: personForm(p), onSubmit: (f) => PUT(`/api/people/${p.id}`, formData(f)) })) draw();
    }));
    m.querySelectorAll("[data-dp]").forEach((b) => b.addEventListener("click", async () => {
      if (await confirmBox("Remove person", "Their devices stay, just unassigned.", "Remove")) { await DEL(`/api/people/${b.dataset.dp}`); draw(); }
    }));
    const groupForm = (g = { name: "", description: "" }) => html`<div class="form"><label class="field">Name<input type="text" name="name" value="${g.name}" required maxlength="40"></label>
      <label class="field">Description<input type="text" name="description" value="${g.description}" maxlength="200"></label></div>`;
    m.querySelector("#addg")?.addEventListener("click", async () => { if (await modal({ title: "Add group", body: groupForm(), onSubmit: (f) => POST("/api/groups", formData(f)) })) { invalidate(); draw(); } });
    m.querySelectorAll("[data-eg]").forEach((b) => b.addEventListener("click", async () => {
      const g = gs.find((x) => x.id === Number(b.dataset.eg));
      if (await modal({ title: "Edit group", body: groupForm(g), onSubmit: (f) => PUT(`/api/groups/${g.id}`, formData(f)) })) { invalidate(); draw(); }
    }));
    m.querySelectorAll("[data-dg]").forEach((b) => b.addEventListener("click", async () => {
      if (await confirmBox("Remove group", "Rules that target this group are deleted too.", "Remove group")) { await DEL(`/api/groups/${b.dataset.dg}`); invalidate(); draw(); }
    }));
    m.querySelectorAll("[data-ap]").forEach((s) => s.addEventListener("change", () => act(null, () => PATCH(`/api/devices/${s.dataset.ap}`, s.value ? { person_id: Number(s.value) } : { clear_person: true }), "Saved")));
    m.querySelectorAll("[data-ag]").forEach((s) => s.addEventListener("change", () => { invalidate(); act(null, () => PATCH(`/api/devices/${s.dataset.ag}`, s.value ? { group_id: Number(s.value) } : { clear_group: true }), "Saved. Group rules now apply to this device."); }));
  };
  await draw();
}

// ---------------------------------------------------------------- Internet access
export async function internet(ctx) {
  const draw = async () => {
    const [ov, devs, pols, overview] = await Promise.all([GET("/api/overrides"), GET("/api/devices"), GET("/api/policies"), GET("/api/overview")]);
    if (!ctx.alive()) return;
    const netPols = pols.filter((p) => ["block_internet", "allow_internet"].includes(p.action));
    const blocked = devs.filter((d) => d.effective?.internet === "blocked");
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>Internet access</h1><p>Pause a device now, give a temporary exception, or set rules that switch internet on and off by schedule. Full-device blocks are enforced by the firewall for IPv4, and IPv6 forwarding is dropped so nothing slips around them.</p></div>
      <div class="actions">${isAdmin() ? html`<button class="btn primary" id="newrule">New internet rule</button>` : ""}</div></div>
      <section class="panel" style="margin-bottom:16px"><div class="split" style="flex-wrap:wrap">
        <div><h2>Emergency lockdown</h2><p class="muted small" style="margin:4px 0 0">Cuts internet for every device except protected admin devices. Use it if something is wrong and you need the house offline now.</p></div>
        ${isAdmin() ? (overview.emergency ? html`<button class="btn primary" id="emerg" data-on="0">Turn lockdown off</button>` : html`<button class="btn danger" id="emerg" data-on="1">Turn lockdown on</button>`) : ""}</div></section>
      <div class="grid g2">
        <section class="panel"><header><h2>Quick pause</h2><span class="small faint">${blocked.length} restricted now</span></header>
          <div class="list">${devs.filter((d) => !d.protected && !d.disabled).map((d) => { const st = stateOf(d); return html`<div><div class="split" style="justify-content:flex-start">${icon(d.type)}<div><b>${d.name}</b><span class="sub small faint">${d.person?.name || "Unassigned"}${d.effective?.internet === "blocked" ? `: ${d.effective.reason}` : ""}</span></div></div>
            <div class="actions"><span class="pill ${st.cls}">${d.effective?.internet === "blocked" ? "Blocked" : "Allowed"}</span>
            ${isAdmin() ? (d.effective?.internet === "blocked" ? html`<button class="btn sm" data-resume="${d.id}" data-name="${d.name}">Resume</button>` : html`<button class="btn sm danger" data-pause="${d.id}" data-name="${d.name}">Pause</button>`) : ""}</div></div>`; })}</div></section>
        <section class="panel"><header><h2>Active pauses and exceptions</h2></header>
          ${ov.length ? html`<div class="list">${ov.map((o) => html`<div><div><b>${o.target}</b><span class="sub small faint">${o.kind === "pause" ? "Paused" : "Allowed"} until ${time(o.ends_at)} (${dur(o.ends_at - Date.now() / 1000)} left)${o.reason ? `. ${o.reason}` : ""}</span></div>
            ${isAdmin() ? html`<button class="btn sm" data-cancel="${o.id}">End now</button>` : ""}</div>`)}</div>` : html`<div class="empty">No temporary pauses or exceptions.</div>`}
          <p class="small faint" style="margin-top:10px">A pause or exception beats schedules at the same level, and ends by itself. Device-level beats group-level.</p></section>
      </div>
      <section class="panel" style="margin-top:16px"><header><h2>Internet rules</h2><span class="small faint">Recurring downtime and standing exceptions</span></header><div id="rules"></div></section>`.s;
    const m = ctx.main;
    m.querySelector("#rules").innerHTML = ruleRows(netPols).s;
    wireRuleRows(m.querySelector("#rules"), netPols, draw);
    m.querySelector("#newrule")?.addEventListener("click", async () => { if (await ruleEditor(null, { action: "block_internet", only: ["block_internet", "allow_internet"] })) draw(); });
    m.querySelectorAll("[data-pause]").forEach((b) => b.addEventListener("click", async () => { if (await pauseDialog({ type: "device", id: b.dataset.pause, name: b.dataset.name })) draw(); }));
    m.querySelectorAll("[data-resume]").forEach((b) => b.addEventListener("click", async () => { await resumeDevice(b, b.dataset.resume, b.dataset.name); draw(); }));
    m.querySelectorAll("[data-cancel]").forEach((b) => b.addEventListener("click", async () => { await act(b, () => DEL(`/api/overrides/${b.dataset.cancel}`), "Ended"); draw(); }));
    m.querySelector("#emerg")?.addEventListener("click", async (ev) => {
      const on = ev.target.dataset.on === "1";
      if (on && !(await confirmBox("Turn on emergency lockdown?", "Every device except protected admin devices loses internet until you turn this off.", "Lock down now"))) return;
      await act(ev.target, () => POST("/api/emergency", { enabled: on }), on ? "Lockdown on" : "Lockdown off");
      draw();
    });
  };
  await draw();
  ctx.refresh(async () => { if (!document.querySelector("dialog")) await draw(); }, 20);
}
export { raw, esc, ACTIONS };
