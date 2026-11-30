// Pi screen. Polls /api/kiosk every 5 s; data is only served to the Pi itself (no login needed there).
const $ = (id) => document.getElementById(id);
let tz;
function fmtRate(bps) {
  if (bps >= 1e9) return [(bps / 1e9).toFixed(2), "Gb/s"];
  if (bps >= 1e6) return [(bps / 1e6).toFixed(bps >= 1e8 ? 0 : 1), "Mb/s"];
  return [(bps / 1e3).toFixed(0), "kb/s"];
}
function fmtBytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1000 && i < 4) { n /= 1000; i++; }
  return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
function dur(s) { const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600); return d ? `${d} d ${h} h` : `${h} h ${Math.floor((s % 3600) / 60)} min`; }
function spark(values) {
  const c = $("spark"), r = c.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
  c.width = r.width * dpr; c.height = r.height * dpr;
  const g = c.getContext("2d");
  g.scale(dpr, dpr);
  if (values.length < 2) return;
  const max = Math.max(...values, 1), w = r.width, h = r.height;
  g.beginPath();
  values.forEach((v, i) => { const x = (i / (values.length - 1)) * w, y = h - (v / max) * h * 0.55 - 4; i ? g.lineTo(x, y) : g.moveTo(x, y); });
  g.lineTo(w, h); g.lineTo(0, h); g.closePath();
  const grad = g.createLinearGradient(0, h * 0.4, 0, h);
  grad.addColorStop(0, "rgba(122,167,255,.45)"); grad.addColorStop(1, "rgba(122,167,255,0)");
  g.fillStyle = grad; g.fill();
}
function clock() {
  const now = new Date();
  $("clock").textContent = now.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", timeZone: tz });
  $("date").textContent = now.toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", timeZone: tz });
}
function chk(id, ok) { $(id).className = "chk " + (ok === true ? "ok" : ok === false ? "bad" : ""); }
async function tick() {
  try {
    const r = await fetch("/api/kiosk", { cache: "no-store" });
    if (!r.ok) throw new Error(r.status);
    const k = await r.json();
    tz = k.tz;
    document.body.classList.remove("stale");
    const up = k.wan.up !== false;
    $("led").className = "led " + (k.emergency ? "bad" : up ? "ok" : "bad");
    $("net").textContent = k.emergency ? "Lockdown on" : up ? "Internet online" : "Internet down";
    $("netsub").textContent = up && k.wan.since ? `Up ${dur(Date.now() / 1000 - k.wan.since)}, ${k.wan.availability_24h ?? "--"}% today` : "Checking the connection";
    const [d, du] = fmtRate(k.now.down_bps), [u, uu] = fmtRate(k.now.up_bps);
    $("down").textContent = d; $("downu").textContent = du; $("up").textContent = u; $("upu").textContent = uu;
    $("dev").textContent = `${k.devices_online}/${k.devices_total}`;
    $("paused").textContent = k.paused; $("paused").className = "v" + (k.paused ? " warn" : "");
    $("pnames").textContent = (k.paused_names || []).join(", ");
    $("blk").textContent = k.dns ? k.dns.blocked.toLocaleString() : "--";
    $("blkp").textContent = k.dns && k.dns.queries ? `${Math.round((100 * k.dns.blocked) / k.dns.queries)}% of lookups` : "";
    $("today").textContent = fmtBytes(k.today.down + k.today.up);
    $("cpu").textContent = `${Math.round(k.cpu ?? 0)}%`;
    $("temp").textContent = `${k.temp_c ?? "--"} °C`;
    $("cpu").className = "v" + ((k.temp_c || 0) > 80 ? " bad" : (k.temp_c || 0) > 70 ? " warn" : "");
    $("disk").textContent = `${Math.round(k.disk ?? 0)}%`;
    $("ram").textContent = `RAM ${Math.round(k.mem ?? 0)}%`;
    chk("c-fw", k.firewall_ok); chk("c-dns", k.dns_ok); chk("c-dhcp", k.dhcp_ok);
    $("alerts").classList.toggle("hidden", !k.alerts);
    $("alerts").textContent = `${k.alerts} alert${k.alerts === 1 ? "" : "s"}`;
    $("ip").textContent = `https://${k.pi_ip}`;
    spark(k.spark);
  } catch {
    document.body.classList.add("stale");
    $("net").textContent = "Dashboard service not responding";
    $("led").className = "led bad";
  }
  clock();
}
tick();
setInterval(tick, 5000);
setInterval(clock, 15000);
