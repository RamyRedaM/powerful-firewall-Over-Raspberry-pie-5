// Shared rule (policy) editor, rule table, pause / exception dialogs.
import { DEL, GET, POST, PUT, act, confirmBox, formData, html, modal, time, toast } from "./lib.js";

export const ACTIONS = {
  block_internet: "Block internet",
  allow_internet: "Allow internet (exception)",
  block_apps: "Block apps / services",
  allow_apps: "Allow apps (exception)",
  block_categories: "Block content categories",
  allow_categories: "Allow categories (exception)",
  safe_search: "Force Safe Search and YouTube restricted mode",
};
export const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

let cache = null;
export async function lookups(force = false) {
  if (cache && !force) return cache;
  const [devices, groups, schedules, apps, categories] = await Promise.all([
    GET("/api/devices"), GET("/api/groups"), GET("/api/schedules"), GET("/api/apps"), GET("/api/categories"),
  ]);
  cache = { devices, groups, schedules, apps, categories };
  setTimeout(() => { cache = null; }, 15000);
  return cache;
}
export const invalidate = () => { cache = null; };

function targetPicker(L, tt = "device", tid = "", allowAll = true) {
  return html`<div class="form-row">
    <label class="field">Applies to
      <select name="target_type" data-tt>
        <option value="device" ${tt === "device" ? "selected" : ""}>One device</option>
        <option value="group" ${tt === "group" ? "selected" : ""}>A group</option>
        ${allowAll ? html`<option value="all" ${tt === "all" ? "selected" : ""}>Whole network</option>` : ""}
      </select></label>
    <label class="field" data-tid-wrap>Which one
      <select name="target_id" data-tid></select></label></div>`;
}
function wireTarget(dlg, L, tid) {
  const tt = dlg.querySelector("[data-tt]"), sel = dlg.querySelector("[data-tid]"), wrap = dlg.querySelector("[data-tid-wrap]");
  const fill = () => {
    const v = tt.value;
    wrap.classList.toggle("hidden", v === "all");
    const opts = v === "device"
      ? L.devices.map((d) => [d.id, `${d.name}${d.person ? ` (${d.person.name})` : ""}${d.protected ? ", protected" : ""}`])
      : L.groups.map((g) => [String(g.id), `${g.name} (${g.devices} devices)`]);
    sel.innerHTML = html`${opts.map(([id, n]) => html`<option value="${id}" ${String(id) === String(tid) ? "selected" : ""}>${n}</option>`)}`.s;
  };
  tt.addEventListener("change", fill);
  fill();
}

export async function ruleEditor(existing = null, preset = {}) {
  const L = await lookups();
  const p = existing || { name: "", enabled: 1, target_type: "device", target_id: "", action: "block_internet", params: {}, schedule_id: null, priority: 0, reason: "", ...preset };
  const params = p.params || {};
  const choose = preset.only ? Object.fromEntries(Object.entries(ACTIONS).filter(([k]) => preset.only.includes(k))) : ACTIONS;
  const appsBy = {};
  L.apps.forEach((a) => (appsBy[a.category] ||= []).push(a));
  const expires = p.expires_at ? new Date(p.expires_at * 1000).toISOString().slice(0, 16) : "";
  return modal({
    title: existing ? "Edit rule" : "New rule", wide: true, submit: existing ? "Save rule" : "Create rule",
    body: html`<div class="form">
      <label class="field">Rule name<input type="text" name="name" required maxlength="80" value="${p.name}" placeholder="e.g. Bedtime for Omar's tablet"></label>
      ${targetPicker(L, p.target_type, p.target_id)}
      <label class="field">What it does
        <select name="action" data-action>${Object.entries(choose).map(([k, v]) => html`<option value="${k}" ${k === p.action ? "selected" : ""}>${v}</option>`)}</select></label>
      <div data-sec="apps"><div class="field">Apps and services
        <span class="hint">Blocking works at the network level: the app still opens, it just cannot reach its servers. Confidence is shown per app.</span>
        <div class="choices">${L.apps.map((a) => html`<label title="${a.false_positive}"><input type="checkbox" data-multi name="apps" value="${a.id}" ${(params.apps || []).includes(a.id) ? "checked" : ""}>${a.name}
          <span class="small conf-${a.confidence}">${a.confidence}</span></label>`)}</div></div></div>
      <div data-sec="categories"><div class="field">Content categories
        <div class="choices">${L.categories.filter((c) => c.available).map((c) => html`<label title="${c.method}"><input type="checkbox" data-multi name="categories" value="${c.id}" ${(params.categories || []).includes(c.id) ? "checked" : ""}>${c.name}</label>`)}</div></div></div>
      <div class="form-row">
        <label class="field">When
          <select name="schedule_id"><option value="">Always</option>
          ${L.schedules.map((s) => html`<option value="${s.id}" ${s.id === p.schedule_id ? "selected" : ""}>${s.name}: ${s.summary}</option>`)}</select>
          <span class="hint">Make new time windows on the Schedules page.</span></label>
        <label class="field">Priority<input type="number" name="priority" min="-100" max="100" value="${p.priority}">
          <span class="hint">Higher wins. Same priority: block beats allow.</span></label>
        <label class="field">Ends on (optional)<input type="datetime-local" name="expires" value="${expires}"></label>
      </div>
      <label class="field">Reason (shown in logs)<input type="text" name="reason" maxlength="200" value="${p.reason}"></label>
      <label class="check"><input type="checkbox" name="enabled" ${p.enabled ? "checked" : ""}> Rule is on</label>
    </div>`,
    onSubmit: async (form) => {
      const f = formData(form);
      const body = {
        name: f.name, enabled: f.enabled, target_type: f.target_type, target_id: f.target_type === "all" ? null : f.target_id,
        action: f.action, apps: f.apps || [], categories: f.categories || [],
        schedule_id: f.schedule_id ? Number(f.schedule_id) : null, priority: f.priority ?? 0, reason: f.reason,
        expires_at: f.expires ? new Date(f.expires).getTime() / 1000 : null,
      };
      if (!body.name) throw new Error("Give the rule a name.");
      if (existing) await PUT(`/api/policies/${existing.id}`, body); else await POST("/api/policies", body);
      toast(existing ? "Rule saved. The firewall applies it within a few seconds." : "Rule created. The firewall applies it within a few seconds.");
      invalidate();
      return true;
    },
    onOpen: (d) => setupRuleDialog(d, L, p.target_id || ""),
  });
}
function setupRuleDialog(d, L, tid) {
  wireTarget(d, L, tid);
  const act = d.querySelector("[data-action]");
  const sync = () => {
    const a = act.value;
    d.querySelector('[data-sec="apps"]').classList.toggle("hidden", !a.includes("apps"));
    d.querySelector('[data-sec="categories"]').classList.toggle("hidden", !a.includes("categories"));
  };
  act.addEventListener("change", sync);
  sync();
}

// ---------------- rule table ----------------
export function ruleRows(list, { showTarget = true, compact = false } = {}) {
  if (!list.length) return html`<div class="empty">No rules yet.</div>`;
  if (compact) return html`<div class="list">${list.map((p) => html`<div><div><b>${p.name}</b> <span class="faint small">${p.target}</span>
      <span class="sub small">${ACTIONS[p.action]}${p.params.apps ? `: ${p.params.apps.join(", ")}` : ""}${p.params.categories ? `: ${p.params.categories.join(", ")}` : ""}. ${p.schedule ? `${p.schedule.name} (${p.schedule.summary})` : "Always"}.</span>
      <span class="sub">${p.method.map((m) => html`<span class="tag method">${m}</span>`)}</span></div>
      <div class="actions">${!p.enabled ? html`<span class="pill idle">Off</span>` : p.active_now ? html`<span class="pill ${p.action.startsWith("allow") ? "ok" : "bad"}">Active</span>` : html`<span class="pill idle">Waiting</span>`}
      <button class="btn sm" data-edit="${p.id}">Edit</button><button class="btn sm ghost" data-del="${p.id}">Delete</button></div></div>`)}</div>`;
  return html`<div class="table-wrap"><table><thead><tr><th>Rule</th>${showTarget ? html`<th>Applies to</th>` : ""}<th>Does</th><th>When</th><th>How it is enforced</th><th>Now</th><th></th></tr></thead><tbody>
    ${list.map((p) => html`<tr>
      <td><b>${p.name}</b>${p.reason ? html`<span class="sub">${p.reason}</span>` : ""}</td>
      ${showTarget ? html`<td>${p.target}</td>` : ""}
      <td>${ACTIONS[p.action]}${p.params.apps ? html`<span class="sub">${p.params.apps.join(", ")}</span>` : ""}${p.params.categories ? html`<span class="sub">${p.params.categories.join(", ")}</span>` : ""}</td>
      <td>${p.schedule ? html`${p.schedule.name}<span class="sub">${p.schedule.summary}</span>` : "Always"}${p.expires_at ? html`<span class="sub">until ${time(p.expires_at, true)}</span>` : ""}</td>
      <td>${p.method.map((m) => html`<span class="tag method">${m}</span>`)}</td>
      <td>${!p.enabled ? html`<span class="pill idle">Off</span>` : p.active_now ? html`<span class="pill ${p.action.startsWith("allow") ? "ok" : "bad"}">Active</span>` : html`<span class="pill idle">Waiting</span>`}</td>
      <td class="actions"><button class="btn sm" data-edit="${p.id}">Edit</button><button class="btn sm ghost" data-del="${p.id}">Delete</button></td>
    </tr>`)}</tbody></table></div>`;
}
export function wireRuleRows(root, list, reload) {
  root.querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", async () => {
    const p = list.find((x) => x.id === Number(b.dataset.edit));
    if (await ruleEditor(p)) reload();
  }));
  root.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
    const p = list.find((x) => x.id === Number(b.dataset.del));
    if (await confirmBox("Delete rule", `Delete "${p.name}"? Devices it restricts will be released at the next check.`, "Delete rule")) {
      await act(b, () => DEL(`/api/policies/${p.id}`), "Rule deleted");
      invalidate();
      reload();
    }
  }));
}

// ---------------- pause / exception ----------------
export function untilTs(hhmm) {
  const [h, m] = hhmm.split(":").map(Number);
  const d = new Date();
  d.setHours(h, m, 0, 0);
  if (d <= new Date()) d.setDate(d.getDate() + 1);
  return d.getTime() / 1000;
}
export async function pauseDialog(target, kind = "pause") {
  const label = kind === "pause" ? "Pause internet" : "Allow internet for a while";
  const chips = [15, 30, 45, 60, 120, 240];
  return modal({
    title: `${label}: ${target.name}`, submit: kind === "pause" ? "Pause now" : "Allow now", danger: kind === "pause",
    body: html`<div class="form">
      <p class="muted">${kind === "pause"
        ? "Stops all internet traffic for this device right away. Local network and the Pi stay reachable."
        : "A temporary exception that beats schedules and rules at the same level. It ends by itself."}</p>
      <div class="field">How long<div class="choices">
        ${chips.map((m, i) => html`<label><input type="radio" name="dur" value="${m}" ${i === 1 ? "checked" : ""}>${m < 60 ? `${m} min` : `${m / 60} h`}</label>`)}
        <label><input type="radio" name="dur" value="until">Until</label></div></div>
      <label class="field">Until this time (when "Until" is picked)<input type="time" name="until" value="07:00"></label>
      <label class="field">Reason (optional)<input type="text" name="reason" maxlength="120" placeholder="${kind === "pause" ? "Dinner time" : "Homework research"}"></label>
    </div>`,
    onSubmit: async (form) => {
      const dur = form.querySelector("input[name=dur]:checked").value;
      const body = { target_type: target.type, target_id: target.id, kind, reason: form.reason.value };
      if (dur === "until") body.until = untilTs(form.until.value); else body.minutes = Number(dur);
      const r = await POST("/api/overrides", body);
      toast(`${kind === "pause" ? "Paused" : "Allowed"} until ${time(r.ends_at)}`);
      return true;
    },
  });
}
