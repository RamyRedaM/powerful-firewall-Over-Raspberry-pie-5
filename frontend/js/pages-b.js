// App control, Content filtering, Schedules, Traffic, Events, Reports, Settings, Health.
import { CHART_COLORS, DEL, GET, PATCH, POST, PUT, act, ago, api, bps, bytes, confirmBox, dur, formData, html, icon, modal, session, sortable, time, toast } from "./lib.js";
import { DAYS, invalidate, lookups, ruleEditor, ruleRows, wireRuleRows } from "./rules.js";
import { liveChart, sysPanel } from "./pages-a.js";

const isAdmin = () => session.me.role === "admin";
function chart(canvas, cfg) { if (canvas._chart) canvas._chart.destroy(); canvas._chart = new Chart(canvas, cfg); return canvas._chart; }
const CONF_TEXT = { high: "High confidence", medium: "Medium confidence", low: "Low confidence" };

// ---------------------------------------------------------------- Apps
export async function apps(ctx) {
  const draw = async () => {
    const [list, pols] = await Promise.all([GET("/api/apps"), GET("/api/policies")]);
    if (!ctx.alive()) return;
    const appPols = pols.filter((p) => ["block_apps", "allow_apps"].includes(p.action));
    const usage = {};
    appPols.forEach((p) => (p.params.apps || []).forEach((a) => (usage[a] ||= []).push(p)));
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>App / service control</h1>
        <p>Block online services per device or group. These are network rules: the app still opens on the device, it just cannot reach its servers. Each profile shows how it is enforced and how sure we can be.</p></div>
      <div class="actions">${isAdmin() ? html`<button class="btn" id="newapp">Add custom profile</button><button class="btn primary" id="newrule">New app rule</button>` : ""}</div></div>
      <section class="panel" style="margin-bottom:16px"><header><h2>App rules</h2></header><div id="rules"></div></section>
      <section class="panel"><header><h2>Service profiles</h2><input type="search" id="q" placeholder="Search apps" style="max-width:240px" aria-label="Search apps"></header>
        <div class="table-wrap"><table><thead><tr><th>Service</th><th>Enforced by</th><th>Confidence</th><th>Side effects</th><th>Used in</th><th></th></tr></thead><tbody id="tb"></tbody></table></div>
        <p class="small faint" style="margin-top:10px">DNS-based blocks use AdGuard Home's maintained service lists. Port blocks only stop default ports and are never proof that an app is blocked. Already-open connections can continue until the app reconnects.</p></section>`.s;
    const m = ctx.main;
    const render = (q = "") => {
      m.querySelector("#tb").innerHTML = html`${list.filter((a) => a.name.toLowerCase().includes(q.toLowerCase())).map((a) => html`<tr>
        <td><b>${a.name}</b><span class="sub">${a.category}, ${a.source}</span></td>
        <td>${a.methods.map((x) => html`<span class="tag method">${x}</span>`)}${a.missing_services.length ? html`<span class="sub conf-low">Not in your AdGuard version: ${a.missing_services.join(", ")}</span>` : ""}
          ${a.ports.length ? html`<span class="sub">${a.ports.map((p) => `${p.proto} ${p.ports}`).join(", ")}</span>` : ""}</td>
        <td><span class="conf-${a.confidence}">${CONF_TEXT[a.confidence]}</span></td>
        <td class="small muted">${a.false_positive || "None known"}</td>
        <td class="small">${(usage[a.id] || []).map((p) => html`<span class="tag">${p.name}</span>`)}</td>
        <td>${isAdmin() ? html`<button class="btn sm" data-ea="${a.id}">Edit</button>` : ""}</td></tr>`)}`.s;
      m.querySelectorAll("[data-ea]").forEach((b) => b.addEventListener("click", async () => { if (await appEditor(list.find((x) => x.id === b.dataset.ea))) draw(); }));
    };
    render();
    m.querySelector("#q").addEventListener("input", (e) => render(e.target.value));
    m.querySelector("#rules").innerHTML = ruleRows(appPols).s;
    wireRuleRows(m.querySelector("#rules"), appPols, draw);
    m.querySelector("#newrule")?.addEventListener("click", async () => { if (await ruleEditor(null, { action: "block_apps", only: ["block_apps", "allow_apps"] })) draw(); });
    m.querySelector("#newapp")?.addEventListener("click", async () => { if (await appEditor(null)) draw(); });
  };
  await draw();
}
function appEditor(a) {
  const ports = (a?.ports || []).map((p) => `${p.proto} ${p.ports}`).join("\n");
  return modal({
    title: a ? `Edit ${a.name}` : "Custom service profile", wide: true,
    body: html`<div class="form">
      <div class="form-row"><label class="field">Name<input type="text" name="name" value="${a?.name || ""}" required maxlength="60"></label>
        <label class="field">Category<input type="text" name="category" value="${a?.category || "custom"}" maxlength="30"></label>
        <label class="field">Confidence<select name="confidence">${["high", "medium", "low"].map((c) => html`<option ${c === (a?.confidence || "low") ? "selected" : ""}>${c}</option>`)}</select></label></div>
      <label class="field">AdGuard service IDs (one per line)<textarea name="svc">${(a?.adguard_services || []).join("\n")}</textarea><span class="hint">IDs from AdGuard Home's blocked services list, for example youtube or tiktok.</span></label>
      <label class="field">Extra domains (one per line)<textarea name="domains">${(a?.domains || []).join("\n")}</textarea><span class="hint">Subdomains are included automatically.</span></label>
      <label class="field">Ports (one per line, like "udp 3074" or "tcp 6881-6889")<textarea name="ports">${ports}</textarea></label>
      <label class="field">Known side effects<input type="text" name="fp" value="${a?.false_positive || ""}" maxlength="300"></label></div>`,
    onSubmit: async (f) => {
      const lines = (s) => s.split(/\s*\n\s*/).map((x) => x.trim()).filter(Boolean);
      const body = { name: f.name.value, category: f.category.value || "custom", confidence: f.confidence.value,
        adguard_services: lines(f.svc.value), domains: lines(f.domains.value).map((d) => d.toLowerCase()),
        ports: lines(f.ports.value).map((l) => { const [proto, p] = l.split(/\s+/); return { proto: (proto || "").toLowerCase(), ports: p || "" }; }),
        false_positive: f.fp.value };
      if (a) await PUT(`/api/apps/${a.id}`, body); else await POST("/api/apps", body);
      toast("Profile saved");
      invalidate();
    },
  });
}

// ---------------------------------------------------------------- Content filtering
export async function content(ctx) {
  const draw = async () => {
    const [cats, pols, rules, L] = await Promise.all([GET("/api/categories"), GET("/api/policies"), GET("/api/domain-rules"), lookups(true)]);
    if (!ctx.alive()) return;
    const catPols = pols.filter((p) => ["block_categories", "allow_categories", "safe_search"].includes(p.action));
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>Content filtering</h1>
        <p>Category filters work on domain names through the Pi's DNS filter. They cannot see inside encrypted pages, and new or shared domains may slip through. Plain DNS to other servers is redirected to the Pi, and DNS-over-TLS is blocked.</p></div>
      <div class="actions">${isAdmin() ? html`<button class="btn" id="newcat">New custom category</button><button class="btn primary" id="newrule">New content rule</button>` : ""}</div></div>
      <section class="panel" style="margin-bottom:16px"><header><h2>Content rules</h2></header><div id="rules"></div></section>
      <div class="grid g-main">
        <section class="panel"><header><h2>Categories</h2><span class="small faint">Source and method for each</span></header>
          <div class="table-wrap"><table><thead><tr><th>Category</th><th>How it works</th><th>Source</th><th>Confidence</th></tr></thead><tbody>
          ${cats.map((c) => html`<tr><td><b>${c.name}</b>${c.services?.length ? html`<span class="sub">${c.services.slice(0, 6).join(", ")}${c.services.length > 6 ? ` and ${c.services.length - 6} more` : ""}</span>` : ""}${c.custom ? html`<span class="sub">${c.domains.length} domains</span>` : ""}${!c.available ? html`<span class="sub conf-low">No list available in your AdGuard version</span>` : ""}</td>
            <td><span class="tag method">${c.method}</span></td><td class="small muted">${c.source}</td><td><span class="conf-${c.confidence}">${c.confidence}</span>
            ${c.custom && isAdmin() ? html` <button class="btn sm ghost" data-dc="${c.id.split(":")[1]}">Delete</button>` : ""}</td></tr>`)}
          </tbody></table></div>
          <p class="small faint" style="margin-top:10px">Violence and drug categories are not offered: no reliable free DNS category source exists for them. Add your own lists as custom categories.</p></section>
        <section class="panel"><header><h2>Allow and block lists</h2>${isAdmin() ? html`<button class="btn sm primary" id="adddom">Add domain</button>` : ""}</header>
          <p class="small muted">An allowed domain beats every category for that target. Use it for school sites caught by a filter.</p>
          ${rules.length ? html`<div class="list">${rules.map((r) => html`<div><div><span class="pill ${r.kind === "allow" ? "ok" : "bad"}">${r.kind === "allow" ? "Allow" : "Block"}</span> <b>${r.domain}</b><span class="sub small faint">${r.target}${r.note ? `. ${r.note}` : ""}</span></div>
            ${isAdmin() ? html`<button class="btn sm ghost" data-dd="${r.id}">Remove</button>` : ""}</div>`)}</div>` : html`<div class="empty">No custom domains yet.</div>`}</section>
      </div>`.s;
    const m = ctx.main;
    m.querySelector("#rules").innerHTML = ruleRows(catPols).s;
    wireRuleRows(m.querySelector("#rules"), catPols, draw);
    m.querySelector("#newrule")?.addEventListener("click", async () => { if (await ruleEditor(null, { action: "block_categories", only: ["block_categories", "allow_categories", "safe_search"] })) draw(); });
    m.querySelectorAll("[data-dd]").forEach((b) => b.addEventListener("click", async () => { await act(b, () => DEL(`/api/domain-rules/${b.dataset.dd}`), "Removed"); draw(); }));
    m.querySelectorAll("[data-dc]").forEach((b) => b.addEventListener("click", async () => {
      if (await confirmBox("Delete category", "Rules that use it will no longer block these domains.", "Delete")) { await DEL(`/api/custom-categories/${b.dataset.dc}`); draw(); }
    }));
    m.querySelector("#newcat")?.addEventListener("click", async () => {
      if (await modal({ title: "Custom category", body: html`<div class="form"><label class="field">Name<input type="text" name="name" required maxlength="40" placeholder="Browser games"></label>
        <label class="field">Domains, one per line<textarea name="domains" placeholder="poki.com&#10;crazygames.com"></textarea></label></div>`,
        onSubmit: (f) => POST("/api/custom-categories", { name: f.name.value, domains: f.domains.value.split(/\s+/).filter(Boolean) }) })) { invalidate(); draw(); }
    });
    m.querySelector("#adddom")?.addEventListener("click", async () => {
      if (await modal({ title: "Allow or block a domain", body: html`<div class="form">
        <div class="form-row"><label class="field">Action<select name="kind"><option value="allow">Always allow</option><option value="deny">Always block</option></select></label>
          <label class="field">Domain<input type="text" name="domain" required placeholder="khanacademy.org"></label></div>
        <div class="form-row"><label class="field">For<select name="target_type" id="dtt"><option value="all">Whole network</option><option value="group">A group</option><option value="device">One device</option></select></label>
          <label class="field">Which one<select name="target_id" id="dtid"></select></label></div>
        <label class="field">Note<input type="text" name="note" maxlength="120"></label></div>`,
        onOpen: (d) => {
          const tt = d.querySelector("#dtt"), sel = d.querySelector("#dtid");
          const fill = () => { sel.innerHTML = html`${(tt.value === "device" ? L.devices.map((x) => [x.id, x.name]) : tt.value === "group" ? L.groups.map((g) => [g.id, g.name]) : [["", "Everyone"]]).map(([v, n]) => html`<option value="${v}">${n}</option>`)}`.s; };
          tt.addEventListener("change", fill); fill();
        },
        onSubmit: (f) => { const b = formData(f); if (b.target_type === "all") b.target_id = null; return POST("/api/domain-rules", b); } })) draw();
    });
  };
  await draw();
}

// ---------------------------------------------------------------- Schedules
function weekGrid(windows, cls = "") {
  const on = Array.from({ length: 7 }, () => Array(24).fill(0));
  const mark = (d, fromMin, toMin) => { for (let h = 0; h < 24; h++) { const a = Math.max(fromMin, h * 60), b = Math.min(toMin, h * 60 + 60); if (b > a) on[d][h] = Math.max(on[d][h], (b - a) / 60); } };
  const mins = (s) => { const [h, m] = s.split(":").map(Number); return h * 60 + m; };
  windows.forEach((w) => w.days.forEach((d) => {
    const s = mins(w.start), e = mins(w.end);
    if (s === e) mark(d, 0, 1440); else if (s < e) mark(d, s, e); else { mark(d, s, 1440); mark((d + 1) % 7, 0, e); }
  }));
  return html`<div class="week ${cls}" aria-hidden="true"><span></span>${Array.from({ length: 24 }, (_, h) => html`<span style="text-align:center">${h % 6 === 0 ? h : ""}</span>`)}
    ${on.map((row, d) => html`<span>${DAYS[d]}</span>${row.map((v) => html`<i class="${v >= 0.99 ? "on" : v > 0 ? "part" : ""}"></i>`)}`)}</div>`;
}
export async function schedules(ctx) {
  const draw = async () => {
    const [list, hol] = await Promise.all([GET("/api/schedules"), GET("/api/holidays")]);
    if (!ctx.alive()) return;
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>Schedules</h1><p>Time windows that rules use. Times follow ${session.me.tz} wall-clock time. Windows that end earlier than they start run overnight (21:00 to 07:00 ends the next morning).</p></div>
      <div class="actions">${isAdmin() ? html`<button class="btn primary" id="add">New schedule</button>` : ""}</div></div>
      <div class="stack">${list.length ? list.map((s) => html`<section class="panel"><header><div><h2>${s.name}</h2><span class="small muted">${s.summary}${s.skip_holidays ? ". Off on holidays" : ""}${s.start_date ? `. From ${s.start_date}` : ""}${s.end_date ? ` to ${s.end_date}` : ""}</span></div>
          <div class="actions"><span class="pill ${s.active_now ? "bad" : "idle"}">${s.active_now ? "In effect now" : "Not in effect"}</span>${s.next_change ? html`<span class="small faint">Changes ${time(s.next_change, true)}</span>` : ""}
          ${isAdmin() ? html`<button class="btn sm" data-e="${s.id}">Edit</button><button class="btn sm ghost" data-d="${s.id}">Delete</button>` : ""}</div></header>
        ${weekGrid(s.windows)}
        <p class="small" style="margin:10px 0 0">${s.used_by.length ? html`Used by ${s.used_by.map((u) => html`<span class="tag">${u.name} (${u.target})</span>`)}` : html`<span class="faint">Not used by any rule yet.</span>`}</p></section>`)
        : html`<section class="panel"><div class="empty">No schedules yet. Create one, then pick it when making a rule.</div></section>`}
      <section class="panel"><header><h2>Holidays and special days</h2>${isAdmin() ? html`<button class="btn sm primary" id="addh">Add date</button>` : ""}</header>
        <p class="small muted">Schedules marked "off on holidays" do not run on these dates (handy for school-night rules).</p>
        ${hol.length ? html`<div class="list">${hol.map((h) => html`<div><span><b>${h.date}</b> <span class="muted">${h.note}</span></span>${isAdmin() ? html`<button class="btn sm ghost" data-dh="${h.id}">Remove</button>` : ""}</div>`)}</div>` : html`<div class="empty">No dates added.</div>`}</section></div>`.s;
    const m = ctx.main;
    m.querySelector("#add")?.addEventListener("click", async () => { if (await schedEditor()) draw(); });
    m.querySelectorAll("[data-e]").forEach((b) => b.addEventListener("click", async () => { if (await schedEditor(list.find((s) => s.id === Number(b.dataset.e)))) draw(); }));
    m.querySelectorAll("[data-d]").forEach((b) => b.addEventListener("click", async () => {
      if (await confirmBox("Delete schedule", "Delete this schedule?", "Delete")) { await act(b, () => DEL(`/api/schedules/${b.dataset.d}`), "Deleted"); invalidate(); draw(); }
    }));
    m.querySelector("#addh")?.addEventListener("click", async () => {
      if (await modal({ title: "Add a holiday", body: html`<div class="form"><label class="field">Date<input type="date" name="date" required></label><label class="field">Note<input type="text" name="note" maxlength="80"></label></div>`,
        onSubmit: (f) => POST("/api/holidays", formData(f)) })) draw();
    });
    m.querySelectorAll("[data-dh]").forEach((b) => b.addEventListener("click", async () => { await DEL(`/api/holidays/${b.dataset.dh}`); draw(); }));
  };
  await draw();
}
function windowRow(w = { days: [0, 1, 2, 3, 4], start: "21:00", end: "07:00" }, i = 0) {
  return html`<div class="panel" style="background:var(--bg);padding:12px" data-win>
    <div class="split"><div class="days">${DAYS.map((d, k) => html`<label><input type="checkbox" value="${k}" ${w.days.includes(k) ? "checked" : ""}>${d}</label>`)}</div>
      <button type="button" class="btn sm ghost" data-rm>Remove</button></div>
    <div class="form-row" style="margin-top:8px"><label class="field">From<input type="time" data-s value="${w.start}" required></label><label class="field">To<input type="time" data-e value="${w.end}" required></label></div></div>`;
}
function schedEditor(s) {
  const preset = (d) => { const box = d.querySelector("#wins"); box.insertAdjacentHTML("beforeend", windowRow().s); wireWins(d); };
  const wireWins = (d) => d.querySelectorAll("[data-rm]").forEach((b) => { b.onclick = () => b.closest("[data-win]").remove(); });
  return modal({
    title: s ? `Edit ${s.name}` : "New schedule", wide: true,
    body: html`<div class="form"><label class="field">Name<input type="text" name="name" value="${s?.name || ""}" required maxlength="60" placeholder="Bedtime"></label>
      <div class="field">Time windows<div id="wins" class="stack" style="gap:8px">${(s?.windows || [undefined]).map((w, i) => windowRow(w, i))}</div>
      <button type="button" class="btn sm" id="addw" style="justify-self:start">Add another window</button></div>
      <div class="form-row"><label class="field">Starts on (optional)<input type="date" name="start_date" value="${s?.start_date || ""}"></label>
        <label class="field">Ends on (optional)<input type="date" name="end_date" value="${s?.end_date || ""}"></label></div>
      <label class="check"><input type="checkbox" name="skip_holidays" ${s?.skip_holidays ? "checked" : ""}> Do not run on holidays</label></div>`,
    onOpen: (d) => { wireWins(d); d.querySelector("#addw").addEventListener("click", () => preset(d)); },
    onSubmit: async (f, d) => {
      const windows = [...d.querySelectorAll("[data-win]")].map((w) => ({
        days: [...w.querySelectorAll("input[type=checkbox]:checked")].map((c) => Number(c.value)),
        start: w.querySelector("[data-s]").value, end: w.querySelector("[data-e]").value }));
      const body = { name: f.name.value.trim(), windows, start_date: f.start_date.value || null, end_date: f.end_date.value || null, skip_holidays: f.skip_holidays.checked };
      if (s) await PUT(`/api/schedules/${s.id}`, body); else await POST("/api/schedules", body);
      toast("Schedule saved");
      invalidate();
    },
  });
}

// ---------------------------------------------------------------- Traffic analytics
export async function traffic(ctx) {
  let range = "24h", devRange = "today";
  const [k, dns] = await Promise.all([GET("/api/traffic/kpis"), GET("/api/dns/summary").catch(() => null)]);
  ctx.main.innerHTML = html`<div class="page-head"><div><h1>Traffic analytics</h1><p>Internet traffic per device, measured by firewall counters on every routed packet. Traffic between devices inside your home is not routed through the Pi and is not counted.</p></div>
    <div class="actions"><a class="btn" href="/api/reports/summary?period=week&format=csv">Export week CSV</a></div></div>
    <section class="strip">${[["Today", k.today], ["Last 7 days", k.week], ["Last 30 days", k.month]].map(([l, v]) => html`<div><div class="lbl">${l}</div><div class="val">${bytes(v.down + v.up)}</div><div class="sub">${bytes(v.down)} down, ${bytes(v.up)} up</div></div>`)}
      <div><div class="lbl">DNS queries, 24 h</div><div class="val">${dns ? dns.queries.toLocaleString() : "n/a"}</div><div class="sub">${dns ? `${dns.avg_ms} ms average answer` : "DNS filter unavailable"}</div></div>
      <div><div class="lbl">Blocked by DNS filter</div><div class="val">${dns ? (dns.blocked + dns.parental + dns.safebrowsing).toLocaleString() : "n/a"}</div><div class="sub">${dns ? `${dns.safesearch} Safe Search rewrites` : ""}</div></div></section>
    <div class="grid g-main">
      <section class="panel"><header><h2>Usage over time</h2><div class="seg" id="rng">${["24h", "7d", "30d", "12m"].map((r) => html`<button aria-pressed="${r === range}" data-r="${r}">${r}</button>`)}</div></header>
        <div class="chart-box tall"><canvas id="series" role="img" aria-label="Traffic over time"></canvas></div></section>
      <section class="panel"><header><h2>Live</h2><span class="small faint">10 s samples</span></header><div class="chart-box tall"><canvas id="live" role="img" aria-label="Live bandwidth"></canvas></div></section>
    </div>
    <section class="panel" style="margin-top:16px"><header><h2>By device</h2><div class="seg" id="drng">${[["today", "Today"], ["week", "7 days"], ["month", "30 days"]].map(([r, l]) => html`<button aria-pressed="${r === devRange}" data-r="${r}">${l}</button>`)}</div></header>
      <div class="grid g2"><div class="chart-box tall"><canvas id="bars" role="img" aria-label="Usage by device"></canvas></div>
      <div class="table-wrap"><table id="dt"><thead><tr><th data-sort="name">Device</th><th data-sort="down">Down</th><th data-sort="up">Up</th><th data-sort="share">Share</th><th data-sort="ratesort">Now</th></tr></thead><tbody></tbody></table></div></div></section>
    <div class="grid g2" style="margin-top:16px">
      <section class="panel"><header><h2>Busy hours</h2><span class="small faint">Average per hour, last 4 weeks</span></header><div id="heat"></div></section>
      <section class="panel"><header><h2>Top domains, 24 h</h2><span class="small faint">From DNS lookups, where visible</span></header>
        ${dns ? html`<div class="grid g2" style="gap:20px"><div><h3 class="small muted" style="margin-bottom:6px">Most requested</h3>${dns.top_domains.map((x) => html`<div class="split small"><span>${x.key}</span><span class="num faint">${x.count}</span></div>`)}</div>
          <div><h3 class="small muted" style="margin-bottom:6px">Most blocked</h3>${dns.top_blocked.map((x) => html`<div class="split small"><span>${x.key}</span><span class="num faint">${x.count}</span></div>`)}</div></div>` : html`<div class="empty">DNS statistics unavailable.</div>`}</section>
    </div>`.s;
  const m = ctx.main;
  const loadSeries = async () => {
    const s = await GET(`/api/traffic/series?range=${range}`);
    const fmt = (t) => typeof t === "number" ? new Date(t * 1000).toLocaleString("en-GB", range === "24h" ? { hour: "2-digit", minute: "2-digit" } : { weekday: "short", hour: "2-digit" }) : t;
    chart(m.querySelector("#series"), { type: range === "24h" || range === "7d" ? "line" : "bar",
      data: { labels: s.points.map((p) => fmt(p.t)), datasets: [
        { label: "Download", data: s.points.map((p) => p.down / 1e9), borderColor: CHART_COLORS.down, backgroundColor: range === "24h" || range === "7d" ? "rgba(122,167,255,.15)" : CHART_COLORS.down, fill: true, tension: .3, pointRadius: 0, borderWidth: 2 },
        { label: "Upload", data: s.points.map((p) => p.up / 1e9), borderColor: CHART_COLORS.up, backgroundColor: range === "24h" || range === "7d" ? "rgba(196,155,255,.1)" : CHART_COLORS.up, fill: true, tension: .3, pointRadius: 0, borderWidth: 2 }] },
      options: { maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        scales: { x: { ticks: { maxTicksLimit: 10 }, grid: { display: false } }, y: { beginAtZero: true, title: { display: true, text: "GB" } } },
        plugins: { legend: { align: "end", labels: { boxWidth: 10, boxHeight: 10 } }, tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${bytes(c.parsed.y * 1e9)}` } } } } });
  };
  const loadDevices = async () => {
    const r = await GET(`/api/traffic/devices?range=${devRange}`);
    const top = r.devices.slice(0, 10);
    chart(m.querySelector("#bars"), { type: "bar", data: { labels: top.map((d) => d.name), datasets: [
      { label: "Download", data: top.map((d) => d.down / 1e9), backgroundColor: CHART_COLORS.down, stack: "s" },
      { label: "Upload", data: top.map((d) => d.up / 1e9), backgroundColor: CHART_COLORS.up, stack: "s" }] },
      options: { indexAxis: "y", maintainAspectRatio: false, scales: { x: { stacked: true, title: { display: true, text: "GB" } }, y: { stacked: true, grid: { display: false } } },
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${bytes(c.parsed.x * 1e9)}` } } } } });
    r.devices.forEach((d) => { d.ratesort = d.rate.down_bps + d.rate.up_bps; });
    sortable(m.querySelector("#dt"), r.devices, (rows) => {
      m.querySelector("#dt tbody").innerHTML = html`${rows.map((d) => html`<tr class="clickable" data-id="${d.device_id}"><td><b>${d.name}</b><span class="sub">${d.person || d.group || ""}</span></td>
        <td class="num">${bytes(d.down)}</td><td class="num">${bytes(d.up)}</td><td><div class="split" style="gap:8px"><div class="bar" style="flex:1"><i style="width:${d.share}%"></i></div><span class="num small">${d.share}%</span></div></td>
        <td class="num">${bps(d.ratesort)}</td></tr>`)}`.s;
      m.querySelectorAll("#dt tr[data-id]").forEach((tr) => tr.addEventListener("click", () => { location.hash = `#/devices/${tr.dataset.id}`; }));
    }, { key: "down", dir: -1 });
  };
  const loadHeat = async () => {
    const h = await GET("/api/traffic/heatmap");
    const max = Math.max(1, ...h.grid.flat());
    m.querySelector("#heat").innerHTML = html`<div class="week heat"><span></span>${Array.from({ length: 24 }, (_, i) => html`<span style="text-align:center">${i % 6 === 0 ? i : ""}</span>`)}
      ${h.grid.map((row, d) => html`<span>${DAYS[d]}</span>${row.map((v, hr) => html`<i title="${DAYS[d]} ${hr}:00, ${bytes(v)} per hour" style="background:rgba(122,167,255,${(0.08 + 0.92 * (v / max)).toFixed(2)})"></i>`)}`)}</div>`.s;
  };
  const loadLive = async () => { const l = await GET("/api/traffic/live"); if (ctx.alive()) liveChart(m.querySelector("#live"), l.points); };
  m.querySelectorAll("#rng button").forEach((b) => b.addEventListener("click", () => { range = b.dataset.r; m.querySelectorAll("#rng button").forEach((x) => x.setAttribute("aria-pressed", x === b)); loadSeries(); }));
  m.querySelectorAll("#drng button").forEach((b) => b.addEventListener("click", () => { devRange = b.dataset.r; m.querySelectorAll("#drng button").forEach((x) => x.setAttribute("aria-pressed", x === b)); loadDevices(); }));
  await Promise.all([loadSeries(), loadDevices(), loadHeat(), loadLive()]);
  ctx.refresh(loadLive, 10);
}

// ---------------------------------------------------------------- Events & audit
export async function events(ctx) {
  let tab = "events", page = 1, level = "", cat = "", q = "";
  const draw = async () => {
    const isEv = tab === "events";
    const data = isEv ? await GET(`/api/events?page=${page}&level=${level}&category=${cat}&q=${encodeURIComponent(q)}`) : await GET(`/api/audit?page=${page}`).catch(() => ({ entries: [], total: 0, per_page: 50 }));
    if (!ctx.alive()) return;
    const pages = Math.max(1, Math.ceil(data.total / data.per_page));
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>Alerts & events</h1><p>Everything the firewall noticed or changed, newest first.</p></div></div>
      <div class="tabs" role="tablist"><button role="tab" aria-selected="${isEv}" data-t="events">Events and alerts</button>${isAdmin() ? html`<button role="tab" aria-selected="${!isEv}" data-t="audit">Admin activity log</button>` : ""}</div>
      <section class="panel">${isEv ? html`<div class="toolbar"><input type="search" id="q" placeholder="Search messages" value="${q}" aria-label="Search events">
          <select id="lv" aria-label="Level"><option value="">All levels</option>${["critical", "warning", "info"].map((l) => html`<option ${l === level ? "selected" : ""}>${l}</option>`)}</select>
          <select id="ct" aria-label="Category"><option value="">All categories</option>${["device", "policy", "firewall", "dns", "dhcp", "wan", "scheduler", "system", "security"].map((c) => html`<option ${c === cat ? "selected" : ""}>${c}</option>`)}</select></div>
        <div class="table-wrap"><table><thead><tr><th>When</th><th>Level</th><th>Category</th><th>What happened</th><th></th></tr></thead><tbody>
        ${data.events.length ? data.events.map((e) => html`<tr><td class="num">${time(e.ts, true)}<span class="sub">${ago(e.ts)}</span></td><td><span class="pill ${e.level === "critical" ? "bad" : e.level === "warning" ? "warn" : "info"}">${e.level}</span></td><td>${e.category}</td>
          <td>${e.message}${e.device_id ? html` <a class="small" href="#/devices/${e.device_id}">Device</a>` : ""}</td><td>${e.level !== "info" && !e.acknowledged && isAdmin() ? html`<button class="btn sm ghost" data-ack="${e.id}">Dismiss</button>` : ""}</td></tr>`) : html`<tr><td colspan="5" class="empty">No events match.</td></tr>`}</tbody></table></div>`
      : html`<div class="table-wrap"><table><thead><tr><th>When</th><th>Who</th><th>From</th><th>Action</th><th>Target</th><th>Result</th></tr></thead><tbody>
        ${data.entries.map((a) => html`<tr><td class="num">${time(a.ts, true)}</td><td>${a.username || "unknown"}</td><td class="num">${a.ip || ""}</td><td>${a.action}</td><td>${a.target || ""}${a.new_value ? html`<span class="sub" title="${a.old_value || ""}">${String(a.new_value).slice(0, 90)}</span>` : ""}</td><td>${a.result === "ok" ? html`<span class="pill ok">OK</span>` : html`<span class="pill bad">${a.result}</span>`}</td></tr>`)}</tbody></table></div>`}
      <div class="pager"><span>Page ${page} of ${pages}, ${data.total} entries</span><button class="btn sm" id="prev" ${page <= 1 ? "disabled" : ""}>Newer</button><button class="btn sm" id="next" ${page >= pages ? "disabled" : ""}>Older</button></div></section>`.s;
    const m = ctx.main;
    m.querySelectorAll("[data-t]").forEach((b) => b.addEventListener("click", () => { tab = b.dataset.t; page = 1; draw(); }));
    m.querySelector("#prev").addEventListener("click", () => { page--; draw(); });
    m.querySelector("#next").addEventListener("click", () => { page++; draw(); });
    m.querySelector("#lv")?.addEventListener("change", (e) => { level = e.target.value; page = 1; draw(); });
    m.querySelector("#ct")?.addEventListener("change", (e) => { cat = e.target.value; page = 1; draw(); });
    let deb;
    m.querySelector("#q")?.addEventListener("input", (e) => { clearTimeout(deb); deb = setTimeout(() => { q = e.target.value; page = 1; draw().then(() => { const i = ctx.main.querySelector("#q"); i.focus(); i.setSelectionRange(q.length, q.length); }); }, 350); });
    m.querySelectorAll("[data-ack]").forEach((b) => b.addEventListener("click", async () => { await POST(`/api/events/${b.dataset.ack}/ack`); draw(); }));
  };
  await draw();
}

// ---------------------------------------------------------------- Reports
export async function reports(ctx) {
  let period = "day";
  const draw = async () => {
    const r = await GET(`/api/reports/summary?period=${period}`);
    if (!ctx.alive()) return;
    const u = r.usage;
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>Reports</h1><p>${period === "day" ? "Today so far" : "The last 7 days"}, generated ${time(r.generated_at)}.</p></div>
      <div class="actions"><div class="seg">${[["day", "Daily"], ["week", "Weekly"]].map(([k, l]) => html`<button aria-pressed="${k === period}" data-p="${k}">${l}</button>`)}</div>
        <a class="btn" href="/api/reports/summary?period=${period}&format=csv">Download CSV</a><a class="btn" href="/api/reports/summary?period=${period}" download="ff-report-${period}.json">Download JSON</a></div></div>
      <section class="strip"><div><div class="lbl">Downloaded</div><div class="val">${bytes(u.total.down)}</div></div><div><div class="lbl">Uploaded</div><div class="val">${bytes(u.total.up)}</div></div>
        <div><div class="lbl">DNS lookups blocked</div><div class="val">${r.dns ? r.dns.blocked.toLocaleString() : "n/a"}</div><div class="sub">last 24 h</div></div>
        <div><div class="lbl">New devices</div><div class="val">${r.new_devices.length}</div></div><div><div class="lbl">Alerts</div><div class="val">${r.alerts.length}</div></div></section>
      <div class="grid g2">
        <section class="panel"><h2>Per-device usage</h2><div class="table-wrap"><table><thead><tr><th>Device</th><th>Person</th><th>Total</th><th>Share</th></tr></thead><tbody>
          ${u.devices.map((d) => html`<tr><td>${d.name}</td><td>${d.person || ""}</td><td class="num">${bytes(d.total)}</td><td class="num">${d.share}%</td></tr>`)}</tbody></table></div></section>
        <div class="stack">
          <section class="panel"><h2>Most blocked domains</h2>${r.dns ? html`<div class="list">${r.dns.top_blocked.map((x) => html`<div><span>${x.key}</span><span class="num faint">${x.count}</span></div>`)}</div>` : html`<div class="empty">Unavailable</div>`}</section>
          <section class="panel"><h2>Policy activity</h2>${r.policy_activity.length ? html`<div class="list">${r.policy_activity.slice(0, 12).map((e) => html`<div class="ev"><span class="ev-time">${time(e.ts, true)}</span><span class="small">${e.message}</span><span></span></div>`)}</div>` : html`<div class="empty">No rule changes took effect.</div>`}</section>
          <section class="panel"><h2>New and unknown devices</h2>${r.new_devices.length ? html`<div class="list">${r.new_devices.map((d) => html`<div><span>${d.name}</span><span class="small faint">${d.ip || d.mac}, ${time(d.first_seen, true)}</span></div>`)}</div>` : html`<div class="empty">No new devices.</div>`}</section>
          <section class="panel"><h2>System</h2><p class="small">Internet availability ${r.wan?.availability_24h ?? "n/a"}% over 24 h. CPU ${r.system?.cpu ?? "n/a"}%, temperature ${r.system?.temp_c ?? "n/a"} C, SSD ${r.system?.disk?.percent ?? "n/a"}% used.</p></section>
        </div></div>`.s;
    ctx.main.querySelectorAll("[data-p]").forEach((b) => b.addEventListener("click", () => { period = b.dataset.p; draw(); }));
  };
  await draw();
}

// ---------------------------------------------------------------- Settings
export async function settings(ctx) {
  const draw = async () => {
    const [s, users] = await Promise.all([GET("/api/settings"), isAdmin() ? GET("/api/users") : Promise.resolve([])]);
    if (!ctx.alive()) return;
    const me = session.me;
    const n = s.network;
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>Settings</h1><p>Signed in as ${me.username}.</p></div></div>
      <div class="grid g2">
        <section class="panel"><h2>Your password</h2>${me.must_change_pw ? html`<p class="conf-medium small">You are using the default password. Change it now.</p>` : ""}
          <form class="form" id="pw"><label class="field">Current password<input type="password" name="current" autocomplete="current-password" required></label>
          <label class="field">New password<input type="password" name="new" autocomplete="new-password" required minlength="10"><span class="hint">At least 10 characters, with three of: lowercase, uppercase, digits, symbols.</span></label>
          <label class="field">Repeat new password<input type="password" name="again" autocomplete="new-password" required></label>
          <div class="actions"><button class="btn primary">Change password</button></div></form></section>
        <section class="panel"><h2>Two-step sign-in</h2><p class="small muted">Adds a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password) to every sign-in.</p>
          ${me.totp_enabled ? html`<p><span class="pill ok">On</span></p><button class="btn danger" id="totp-off">Turn off</button>` : html`<button class="btn" id="totp-on">Set up two-step sign-in</button>`}</section>
        ${isAdmin() ? html`<section class="panel"><h2>Rules and protection</h2><form class="form" id="pol">
          <label class="field">New devices that nobody has confirmed<select name="unknown_device_policy"><option value="allow" ${s.unknown_device_policy === "allow" ? "selected" : ""}>Allow internet, alert me</option><option value="block" ${s.unknown_device_policy === "block" ? "selected" : ""}>Block internet until I confirm them</option></select></label>
          <label class="check"><input type="checkbox" name="malware_protection" ${s.malware_protection ? "checked" : ""}> Malware and phishing protection for every device</label>
          <label class="check"><input type="checkbox" name="kiosk_show_names" ${s.kiosk_show_names ? "checked" : ""}> Show paused device names on the Pi's screen</label>
          <label class="field">Always-allowed domains during lockdown and filtering (one per line)<textarea name="emergency_allowlist">${(s.emergency_allowlist || []).join("\n")}</textarea></label>
          <div class="actions"><button class="btn primary">Save</button></div></form></section>
        <section class="panel"><h2>Data retention</h2><p class="small muted">DNS logs can reveal which sites people visit. Keep only what you need. Retention applies automatically.</p><form class="form" id="ret">
          <div class="form-row">${[["samples_days", "Minute traffic (days)"], ["hourly_days", "Hourly traffic (days)"], ["daily_days", "Daily totals (days)"], ["events_days", "Events (days)"], ["audit_days", "Admin log (days)"]].map(([k, l]) => html`<label class="field">${l}<input type="number" name="${k}" min="1" max="3650" value="${s.retention[k]}"></label>`)}</div>
          <p class="hint">DNS query log retention is set in AdGuard Home (installer default: 7 days). Per-device DNS logging can be switched off on each device's page.</p>
          <div class="actions"><button class="btn primary">Save retention</button></div></form></section>
        <section class="panel"><h2>Users</h2><div class="list">${users.map((u) => html`<div><div><b>${u.username}</b><span class="sub small faint">${u.role}${u.totp_enabled ? ", two-step on" : ""}. Last sign-in ${ago(u.last_login)}</span></div>${u.username !== me.username ? html`<button class="btn sm ghost" data-du="${u.id}">Remove</button>` : ""}</div>`)}</div>
          <button class="btn" id="adduser" style="margin-top:10px">Add user</button><p class="hint" style="margin-top:8px">Viewers can see dashboards but cannot change rules or read DNS logs.</p></section>
        <section class="panel"><h2>Backup and restore</h2><p class="small muted">Backups hold devices, people, rules, schedules and settings (not traffic history or two-step secrets). A backup is saved every night at 03:00 and before every restore.</p>
          <div class="actions"><a class="btn" href="/api/backup">Download backup</a><button class="btn" id="bnow">Save backup on the Pi</button><label class="btn">Restore from file<input type="file" id="rfile" accept="application/json" class="hidden"></label></div>
          ${s.backups.length ? html`<div class="list" style="margin-top:10px">${s.backups.map((b) => html`<div class="small"><span>${b.filename}</span><span class="faint">${bytes(b.size)}, ${b.note}</span></div>`)}</div>` : ""}</section>` : ""}
        <section class="panel"><h2>Network</h2><p class="small muted">Set during installation in /etc/family-firewall/firewall.env. Change with <code>sudo ff-configure</code>.</p>
          <dl class="kv"><dt>Topology</dt><dd>${n.mode === "single" ? "Single port (Pi on existing LAN, hands out DHCP and acts as gateway)" : "Gateway (Pi between modem and Wi-Fi)"}</dd><dt>Pi address</dt><dd>${n.pi_ip}</dd><dt>LAN</dt><dd>${n.lan_cidr} on ${n.lan_if}</dd>
          ${n.wan_if ? html`<dt>WAN</dt><dd>${n.wan_if}</dd>` : html`<dt>Upstream router</dt><dd>${n.upstream_gw}</dd>`}<dt>DHCP pool</dt><dd>${n.dhcp_range}</dd><dt>Timezone</dt><dd>${n.tz}</dd>
          <dt>If rules fail to load</dt><dd>${n.fail_mode === "closed" ? "Fail closed (managed devices offline until fixed)" : "Fail open (internet stays up without restrictions)"}</dd><dt>Dashboard access</dt><dd>${n.mgmt_access === "lan" ? "Any device on the LAN, with sign-in" : "Protected admin devices only"}</dd></dl>
          <p class="small" style="margin-top:10px"><a href="/api/docs">API documentation</a></p></section>
      </div>`.s;
    const m = ctx.main;
    m.querySelector("#pw").addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = formData(e.target);
      if (f.new !== f.again) return toast("The new passwords do not match.", true);
      await act(e.submitter, () => POST("/api/auth/password", { current: f.current, new: f.new }), "Password changed. Other sessions were signed out.");
      session.me.must_change_pw = false;
      e.target.reset();
    });
    m.querySelector("#totp-on")?.addEventListener("click", async () => {
      const r = await POST("/api/auth/totp/setup");
      if (await modal({ title: "Set up two-step sign-in", submit: "Turn on",
        body: html`<div class="form"><p>In your authenticator app choose "Add account", then "Enter a setup key", and type:</p>
          <p style="font-size:1.2rem;font-weight:800;letter-spacing:.08em;word-break:break-all">${r.secret.match(/.{1,4}/g).join(" ")}</p>
          <p class="small muted">Account: Family Firewall (${me.username}). Type: time based. Or paste this link into a password manager: <span style="word-break:break-all">${r.uri}</span></p>
          <label class="field">Code shown in the app<input type="text" name="code" inputmode="numeric" maxlength="6" required></label></div>`,
        onSubmit: (f) => POST("/api/auth/totp/enable", { code: f.code.value }) })) { session.me.totp_enabled = true; toast("Two-step sign-in is on"); draw(); }
    });
    m.querySelector("#totp-off")?.addEventListener("click", async () => {
      if (await modal({ title: "Turn off two-step sign-in", submit: "Turn off", danger: true, body: html`<label class="field">Current code<input type="text" name="code" maxlength="6" required></label>`,
        onSubmit: (f) => POST("/api/auth/totp/disable", { code: f.code.value }) })) { session.me.totp_enabled = false; draw(); }
    });
    m.querySelector("#pol")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = formData(e.target);
      f.emergency_allowlist = f.emergency_allowlist.split(/\s+/).filter(Boolean);
      await act(e.submitter, () => PUT("/api/settings", f), "Settings saved");
    });
    m.querySelector("#ret")?.addEventListener("submit", async (e) => { e.preventDefault(); await act(e.submitter, () => PUT("/api/settings", { retention: formData(e.target) }), "Retention saved"); });
    m.querySelector("#adduser")?.addEventListener("click", async () => {
      if (await modal({ title: "Add user", body: html`<div class="form"><label class="field">Username<input type="text" name="username" required pattern="[A-Za-z0-9_.-]{3,32}"></label>
        <label class="field">Password<input type="password" name="password" required minlength="10" autocomplete="new-password"></label>
        <label class="field">Role<select name="role"><option value="viewer">Viewer (read only)</option><option value="admin">Administrator</option></select></label></div>`,
        onSubmit: (f) => POST("/api/users", formData(f)) })) draw();
    });
    m.querySelectorAll("[data-du]").forEach((b) => b.addEventListener("click", async () => { if (await confirmBox("Remove user", "Remove this account?", "Remove")) { await act(b, () => DEL(`/api/users/${b.dataset.du}`), "Removed"); draw(); } }));
    m.querySelector("#bnow")?.addEventListener("click", async (e) => { await act(e.target, () => POST("/api/backup/now"), "Backup saved on the Pi"); draw(); });
    m.querySelector("#rfile")?.addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      if (!(await confirmBox("Restore backup", `Replace current devices, rules, schedules and settings with ${file.name}? A backup of the current state is saved first.`, "Restore"))) return;
      const text = await file.text();
      const r = await act(null, () => api("POST", "/api/restore", new Blob([text], { type: "application/json" })));
      toast(`Restored ${Object.values(r.restored).reduce((a, b) => a + b, 0)} records`);
      draw();
    });
  };
  await draw();
}

// ---------------------------------------------------------------- System health
export async function health(ctx) {
  const draw = async () => {
    const h = await GET("/api/system/health");
    if (!ctx.alive()) return;
    const H = h.health, fw = h.firewall;
    const svc = [
      ["Firewall policy daemon", fw.ok && fw.table_loaded, fw.ok ? `Rules loaded. Last apply ${ago(fw.last_apply?.ts)} in ${fw.last_apply?.duration_ms ?? "?"} ms` : fw.error],
      ["Scheduler", H.scheduler?.ok, H.scheduler?.last_run ? `Last check ${ago(H.scheduler.last_run)}, ${H.scheduler.duration_ms} ms, ${H.scheduler.devices} devices` : H.scheduler?.error || "Starting"],
      ["DNS filter (AdGuard Home)", H.dns?.ok, H.dns?.ok ? `${H.dns.version || ""}, API ${H.dns.api_ms} ms` : H.dns?.error],
      ["DNS filter sync", H.adguard?.ok, H.adguard?.ok ? `${H.adguard.clients} device profiles, ${H.adguard.rules} custom rules, synced ${ago(H.adguard.last_sync)}` : H.adguard?.error || "Waiting"],
      ["DHCP (dnsmasq)", H.dhcp?.ok, `${h.leases} active leases`],
      ["Internet", H.wan?.up, H.wan?.up ? `Up since ${time(H.wan.since, true)}, ${H.wan.availability_24h}% in 24 h` : "No route to the internet"],
      ["IPv6 bypass check", !H.ipv6?.bypass_risk, H.ipv6?.bypass_risk ? `Global IPv6 on LAN: ${H.ipv6.lan_global_ipv6.join(", ")}` : "No IPv6 bypass detected"],
    ];
    const rc = fw.rule_counters || {};
    ctx.main.innerHTML = html`<div class="page-head"><div><h1>System health</h1><p>${h.mode === "single" ? "Single-port mode" : "Gateway mode"}, fail-${h.fail_mode}. Database ${bytes(h.db_size)}.</p></div>
      ${isAdmin() ? html`<div class="actions"><button class="btn" id="reapply">Re-apply all rules</button><button class="btn danger" id="rollback">Roll back to last good ruleset</button></div>` : ""}</div>
      <div class="grid g-main"><section class="panel"><h2>Services</h2><div class="list">${svc.map(([n, ok, d]) => html`<div><div><b>${n}</b><span class="sub small faint">${d || ""}</span></div><span class="pill ${ok ? "ok" : ok === null || ok === undefined ? "idle" : "bad"}">${ok ? "OK" : ok === null || ok === undefined ? "Unknown" : "Problem"}</span></div>`)}</div></section>
        <section class="panel"><h2>Raspberry Pi</h2>${sysPanel(H.system || {}, `, load ${(H.system?.load || []).join(" / ")}`)}</section></div>
      <div class="grid g2" style="margin-top:16px">
        <section class="panel"><h2>Firewall counters</h2><p class="small muted">Packets matched since the rules were last loaded.</p>
          <dl class="kv">${[["blocked_out", "Blocked device, outgoing"], ["blocked_in", "Blocked device, incoming"], ["blocked_mac", "Blocked by MAC"], ["dns_redirect_udp", "DNS redirected to the Pi"], ["dot_block", "Encrypted DNS (DoT) refused"], ["ipv6_drop", "IPv6 forwarding dropped"], ["forward_drop", "Other forwarded traffic dropped"], ["input_drop", "Connections to the Pi refused"], ["lockdown", "Lockdown drops"]].map(([k, l]) => html`<dt>${l}</dt><dd class="num">${(rc[k]?.packets ?? rc[k] ?? 0).toLocaleString()}</dd>`)}</dl></section>
        <section class="panel"><h2>Network interfaces</h2>${h.interfaces.map((i) => html`<dl class="kv" style="margin-bottom:12px"><dt>${i.name}</dt><dd>${i.present ? `${i.operstate}, ${i.speed_mbps ? `${i.speed_mbps} Mb/s` : "speed unknown"}` : "Not present"}</dd>
          <dt>MAC</dt><dd class="num">${i.mac || ""}</dd><dt>Received</dt><dd>${bytes(i.rx_bytes)} (${i.rx_dropped} dropped)</dd><dt>Sent</dt><dd>${bytes(i.tx_bytes)}</dd></dl>`)}
          <p class="small faint">Recovery without the dashboard: see docs/recovery.md (<code>sudo ff-recover open</code>).</p></section></div>`.s;
    ctx.main.querySelector("#reapply")?.addEventListener("click", async (e) => { await act(e.target, () => POST("/api/system/reapply"), "Rules re-applied"); draw(); });
    ctx.main.querySelector("#rollback")?.addEventListener("click", async (e) => {
      if (await confirmBox("Roll back firewall", "Load the last ruleset that applied successfully? The scheduler re-applies current rules at its next check.", "Roll back")) { await act(e.target, () => POST("/api/system/rollback"), "Rolled back"); draw(); }
    });
  };
  await draw();
  ctx.refresh(draw, 30);
}
