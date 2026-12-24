import { attachMap } from "./map.js";
import { icons } from "./icons.js";
import { createAlertPdf, ruleTitle } from "./report.mjs";
import { loginThrottleMessage } from "./login.mjs";
import { badgeState, notificationList } from "./notifications.mjs";
import { escalationList } from "./escalations.mjs";
import { huntPreset, huntForm, buildHuntQuery, huntList, huntDetails } from "./hunting.mjs";
import { retentionForm, retentionView } from "./retention.mjs";
const $ = (s) => document.querySelector(s);
const esc = (v) =>
  String(v ?? "—").replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
const num = (n) => n.toLocaleString("en-US");
const when = (t) =>
  t
    ? new Date(t).toLocaleString("en-GB", {
        day: "2-digit",
        month: "short",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
    : "—";
const alias = {
  Overview: "LayoutDashboard",
  Events: "Activity",
  "Threat hunting": "Search",
  Alerts: "ShieldAlert",
  Notifications: "Bell",
  Escalations: "Clock3",
  Incidents: "FolderSearch",
  Assets: "Monitor",
  Collectors: "Radio",
  Analytics: "ChartNoAxesCombined",
  "ATT&CK coverage": "ShieldAlert",
  Analysts: "Users",
  Users: "Users",
  "Admin audit": "Activity",
  Retention: "FolderSearch",
  Refresh: "RefreshCw",
  Time: "Clock3",
  Network: "Network",
  "Threat intelligence": "ShieldAlert",
  "File observations": "FolderSearch",
};
const icon = (k, size = 18) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" aria-hidden="true">${icons[alias[k] || k] || ""}</svg>`;
const colors = ["#376bf6", "#8169eb", "#009e83", "#d6820e", "#df4468"];
const tag = (v) =>
  `<span class="tag ${esc(v)}">${esc(String(v).replaceAll("_", " "))}</span>`;
const pretty = (o) => "<pre>" + esc(JSON.stringify(o, null, 2)) + "</pre>";
const link = (page, label) =>
  `<button class="link" data-page="${page}">${label} ↗</button>`;
const row = (k, v) =>
  `<div class="row"><span class="muted">${k}</span><span>${v}</span></div>`;
const card = (heading, body, right = "") =>
  `<article><div class="bar"><h2>${heading}</h2>${right}</div>${body}</article>`;
const metric = (key, label, n, foot, i, warn = false) =>
  `<article class="metric" style="--color:${colors[i]}"><i>${icon(key, 23)}</i><div><p>${label}</p><b>${n}</b><footer class="${warn ? "warn" : ""}">${foot}</footer></div></article>`;
const empty = (msg) =>
  `<div class="empty">${icon("FolderSearch", 36)}<p>${msg}</p></div>`;
const table = (head, rows) =>
  `<div class="scroll"><table><thead><tr>${head.map((h) => "<th>" + h + "</th>").join("")}</tr></thead><tbody>${rows.map((r) => "<tr>" + r.map((v) => "<td>" + v + "</td>").join("") + "</tr>").join("")}</tbody></table></div>`;
const options = (arr) =>
  arr
    .map(
      (v) =>
        `<option value="${esc(v)}">${esc(v.replaceAll("_", " "))}</option>`,
    )
    .join("");
let token = "",
  user,
  page,
  offset,
  seq = 0,
  expiry,
  paused = false,
  rows = [],
  busy = false;
let hunting = null;
const isAdmin = () => user?.role === "admin";
const adminPages = ["Users", "Admin audit", "Analysts", "Retention"];
const content = $("#content"),
  dialog = $("dialog"),
  filters = $("#filters"),
  period = $("#period");
document
  .querySelectorAll(".logo")
  .forEach((el) => el.append($("#brand").content.cloneNode(true)));
$("#refresh").innerHTML = icon("Refresh");

const live = $("#live");
let channel = null;
let notifications = null;
const notificationBadge = $("#notification-badge");
const notificationPageSize = 25;
function setNotificationBadge(count, unavailable = false) {
  const state = badgeState(count, unavailable);
  notificationBadge.innerHTML = icon("Bell", 18) + '<span class="notification-count">' + state.text + '</span>';
  notificationBadge.classList.toggle("has-unread", state.active);
  notificationBadge.title = state.label;
  notificationBadge.setAttribute("aria-label", state.label);
}
setNotificationBadge(null);
async function pollNotifications() {
  const state = notifications;
  if (!state || state.running || !token || document.hidden) return;
  state.running = true;
  const epoch = state.epoch;
  try {
    const result = await api("notifications/unread-count");
    if (state !== notifications || epoch !== state.epoch) return;
    const changed = state.count !== null && state.count !== result.unread_count;
    state.count = result.unread_count;
    setNotificationBadge(state.count);
    if (changed && page === "Notifications" && !offset && !busy && !dialog.open &&
        !filters.contains(document.activeElement)) load();
  } catch {
    if (state === notifications && epoch === state.epoch) setNotificationBadge(null, true);
  } finally {
    state.running = false;
  }
}
setInterval(pollNotifications, 5000);
document.addEventListener("visibilitychange", pollNotifications);
async function markNotificationRead(button) {
  const state = notifications;
  const id = Number(button.dataset.notificationRead);
  if (!state || !Number.isSafeInteger(id) || id < 1 || !rows.some(row => row.alert_id === id)) return;
  button.disabled = true;
  try {
    await api("notifications/" + id + "/read", {});
    if (state !== notifications) return;
    state.epoch++;
    // Never change the underlying alert; refresh personal receipts from server.
    if (page === "Notifications") await load();
    else pollNotifications();
  } catch (error) {
    if (state === notifications && page === "Notifications") {
      $("#error").hidden = false;
      $("#error").textContent = error.message;
    }
  } finally {
    button.disabled = false;
  }
}

function alertIP(a) {
  return a.origin ? a.origin.ip : a.source_ip;
}
function sourceText(a) {
  const ip = alertIP(a),
    o = a.origin;
  if (o?.basis === "conflict") return "Conflicting IPs · check evidence";
  if (!ip)
    return o?.workstation
      ? "Caller · " + esc(o.workstation)
      : "IP not recorded";
  const info = ipInfo.get(ip);
  const scope = !info
    ? "Location unavailable"
    : info.scope === "Public"
      ? nation(info.cc) ? nation(info.cc) + " (estimate)" : "Public · country unavailable"
      : info.scope === "Private" ? "Private network" : info.scope;
  return ipLink(ip) + ' <span class="source-scope">' + esc(scope) + "</span>";
}
function showFeed() {
  if (!channel) return;
  const { items, error, notice, checked } = channel;
  if (page !== "Overview" && page !== "Alerts" && !notice && !error) {
    live.hidden = true;
    return;
  }
  live.hidden = false;
  const status = error
    ? "Feed unavailable · retrying"
    : !checked
      ? "Connecting…"
      : "Checked " + checked + " · 5s";
  const top = items?.[0];
  live.innerHTML =
    `<div class="feedline"><strong class="${error ? "warn" : ""}">${icon("Radio", 16)} ${notice ? "New alert" : "Latest alerts"}</strong><small>${status}</small><button class="link" data-page="Alerts">Queue ↗</button></div>` +
    (top
      ? `<div class="feedline"><strong>${esc(top.rule_id)}</strong>${tag(top.severity)} ${tag(top.status)}<span>Source &nbsp;${sourceText(top)}</span><span>→ ${esc(top.origin?.endpoint || "Asset #" + top.asset_id)} · ${esc(top.target)}</span><button class="link" data-latest="${top.id}">${when(top.detected_at)} · Review →</button></div>`
      : checked
        ? "No alerts recorded yet."
        : "");
  if (items?.length > 1) {
    live.insertAdjacentHTML(
      "beforeend",
      `<details ${channel.expanded ? "open" : ""}><summary>Show ${items.length - 1} earlier</summary>` +
        items
          .slice(1)
          .map(
            (x) =>
              `<div class="feedline"><strong>${esc(x.rule_id)}</strong>${tag(x.severity)} ${tag(x.status)}<span>Source &nbsp;${sourceText(x)}</span><span>→ ${esc(x.origin?.endpoint || "Asset #" + x.asset_id)} · ${esc(x.target)}</span><button class="link" data-latest="${x.id}">${when(x.detected_at)} · Review →</button></div>`,
          )
          .join("") +
        "</details>",
    );
    const group = live.querySelector("details"),
      state = channel;
    group.ontoggle = () => {
      if (group.isConnected) state.expanded = group.open;
    };
  }
  live.classList.toggle("fresh", !!notice);
}
async function poll() {
  const c = channel;
  if (!c || c.running || !token || document.hidden) return;
  c.running = true;
  try {
    const items = await api("alerts?limit=5&offset=0");
    if (c !== channel) return;
    await enrich(items.map(alertIP));
    if (c !== channel) return;
    const changed =
      c.items && JSON.stringify(items) !== JSON.stringify(c.items);
    if (c.items && items[0] && !c.items.some((x) => x.id === items[0].id))
      c.notice = true;
    c.items = items;
    c.checked = new Date().toTimeString().slice(0, 8);
    c.error = false;
    if (changed || !c.lastSync || Date.now() - c.lastSync > 30000) {
      c.dirty = true;
      c.lastSync = Date.now();
    }
    if (
      c.dirty &&
      page === "Alerts" &&
      !offset &&
      !busy &&
      !dialog.open &&
      !filters.contains(document.activeElement)
    ) {
      c.dirty = false;
      load();
    }
  } catch {
    c.error = true;
  } finally {
    c.running = false;
    if (c === channel) showFeed();
  }
}
setInterval(poll, 5000);
document.addEventListener("visibilitychange", poll);
live.addEventListener("click", (e) => {
  const btn = e.target.closest("button");
  if (!btn || !channel) return;
  channel.notice = false;
  if (btn.dataset.latest) {
    const a = channel.items.find((x) => x.id === +btn.dataset.latest);
    if (a) inspect(a, false, true);
  }
  showFeed();
});

function signout(reason = "") {
  channel = null;
  notifications = null;
  setNotificationBadge(null);
  live.hidden = true;
  live.replaceChildren();
  clearTimeout(expiry);
  seq++;
  inspection++;
  detach?.();
  detach = null;
  ipInfo = new Map();
  devices = [];
  sensors = [];
  networkEvents = [];
  filters.replaceChildren();
  hunting = null;
  machine = null;
  view = {};
  selected = null;
  exp = false;
  mode = "map";
  lastEvents = null;
  series = "events";
  $("#search").reset();
  token = "";
  user = null;
  rows = [];
  busy = false;
  dialog.close();
  $("#detail").replaceChildren();
  $("aside").classList.remove("show");
  content.replaceChildren();
  $("#profile").replaceChildren();
  $("#shell").hidden = true;
  $("#gate").hidden = false;
  $("#notice").textContent = reason;
}
async function api(path, data) {
  const session = token;
  let res;
  try {
    res = await fetch(path.startsWith("/local/") ? path : "/api/v1/" + path, {
      method: data ? "POST" : "GET",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: "Bearer " + token } : {}),
      },
      body: data ? JSON.stringify(data) : undefined,
      signal: AbortSignal.timeout(22000),
    });
  } catch {
    throw Error("Connection interrupted. Check the local console and API.");
  }
  if (session !== token) throw Error("Session ended.");
  if (res.status === 401 && session)
    signout("Your session ended. Sign in again.");
  if (res.status === 429 && path === "auth/login")
    throw Error(loginThrottleMessage(res.headers.get("Retry-After")));
  if (!res.ok)
    throw Error(
      {
        401: "Check your email and password.",
        403: "Your role or assignment does not allow this action.",
        409: path.startsWith("threat-intelligence") ? "Indicator changed or conflicting entry. Refresh and review." : path.startsWith("incidents") ? "Incident conflict, invalid transition, or alert already linked. Refresh and review." : path.startsWith("users") ? "Account conflict, unchanged access, or protected self-access. Refresh and check the request." : "Alert changed or transition unavailable. Reopen the alert to refresh.",
        422: "Check the submitted fields.",
        429: "Too many requests. Try again shortly.",
        502: "Start the API on port 8001 and retry.",
        503: "Backend service unavailable.",
      }[res.status] || "Request failed (" + res.status + ").",
    );
  return res.json();
}
$("#login").onsubmit = async (e) => {
  e.preventDefault();
  const form = e.currentTarget,
    btn = form.querySelector("button");
  btn.disabled = true;
  $("#notice").textContent = "";
  try {
    const result = await api(
      "auth/login",
      Object.fromEntries(new FormData(form)),
    );
    token = result.access_token;
    user = result.user;
    expiry = setTimeout(
      () => signout("Session expired. Sign in again."),
      result.expires_in * 1000,
    );
    $("#gate").hidden = true;
    $("#shell").hidden = false;
    $("#profile").innerHTML =
      "<span>" +
      esc(
        user.full_name
          .split(" ")
          .slice(0, 2)
          .map((x) => x[0])
          .join(""),
      ) +
      "</span><div>" +
      esc(user.full_name) +
      "<p>" +
      esc(user.role === "viewer" ? "viewer · read only" : user.role) +
      "</p></div>";
    $("nav").innerHTML = Object.entries({
      Monitor: ["Overview", "Events", "Threat hunting", "Alerts", "Notifications", "Escalations", "Incidents", "Threat intelligence", "File observations"],
      Infrastructure: ["Network", "Assets", "Collectors"],
      Insights:
        isAdmin() ? ["Analytics", "ATT&CK coverage", "Analysts"] : ["Analytics", "ATT&CK coverage"],
      ...(isAdmin() ? { Administration: ["Users", "Admin audit", "Retention"] } : {}),
    })
      .map(
        ([title, items]) =>
          "<small>" +
          title +
          "</small>" +
          items
            .map((k) => `<button data-page="${k}">${icon(k)}${k}</button>`)
            .join(""),
      )
      .join("");
    paused = false;
    period.value = "24";
    channel = { items: null };
    notifications = { count: null, running: false, epoch: 0 };
    go("Overview");
    poll();
    pollNotifications();
  } catch (err) {
    $("#notice").textContent = err.message;
  } finally {
    btn.disabled = false;
    form.reset();
  }
};
$("#logout").onclick = () => signout();
$("#menu").onclick = () => $("aside").classList.toggle("show");
$("#close").onclick = () => dialog.close();
$("#refresh").onclick = () => page === "Threat hunting" ? runHunt() : load();
$("#pause").onclick = () => {
  paused = !paused;
  pauseLabel();
  if (!paused) load();
};
function pauseLabel() {
  $("#pause").innerHTML = paused
    ? icon("Play", 14) + " Resume"
    : icon("Pause", 14) + " 30s";
  $("#pause").title = paused
    ? "Resume automatic refresh"
    : "Pause automatic refresh";
}
period.onchange = () => {
  content.replaceChildren();
  load();
};
setInterval(() => {
  if (
    !exp &&
    !document.activeElement?.matches(".graph, #pick, .atlas canvas, #series") &&
    token &&
    !paused &&
    !busy &&
    !dialog.open &&
    !document.hidden &&
    ["Overview", "Analytics", "ATT&CK coverage", "Analysts"].includes(page)
  )
    load();
}, 30000);
const statuses = [
    "open",
    "acknowledged",
    "investigating",
    "resolved",
    "closed",
  ],
  levels = ["low", "medium", "high", "critical"];
function go(next, fields = {}) {
  if (!user || (adminPages.includes(next) && !isAdmin())) return;
  exp = false;
  detach?.();
  detach = null;
  page = next;
  hunting = null;
  if (page === "Alerts") {
    channel.notice = false;
    channel.dirty = false;
  }
  showFeed();
  offset = 0;
  rows = [];
  content.replaceChildren();
  $("aside").classList.remove("show");
  document
    .querySelectorAll("nav button")
    .forEach((btn) => btn.classList.toggle("on", btn.dataset.page === page));
  $("#crumb").textContent = page;
  $("#title").textContent =
    {
      Overview: "Security overview",
      Network: "Network atlas",
      Events: "Event explorer",
      "Threat hunting": "Threat hunting & advanced search",
      Alerts: "Alert queue",
      Notifications: "Alert notifications",
      Escalations: "Alert escalation & SLA",
      Incidents: "Incident management",
      "Threat intelligence": "Threat intelligence",
      "File observations": "File hash observations",
      Analytics: "Response analytics",
      Analysts: "Analyst activity",
      Users: "User management",
      "Admin audit": "Account administration audit",
      Retention: "Event retention & archival",
    }[page] || page;
  period.hidden = $("#pause").hidden = ![
    "Overview",
    "Analytics",
    "ATT&CK coverage",
    "Analysts",
  ].includes(page);
  pauseLabel();
  filters.innerHTML =
    page === "Retention" ? retentionForm() : page === "Threat hunting" ? huntForm() : page === "Events" || page === "Alerts"
      ? `<form class="tools">${page === "Events" ? '<select name="channel" aria-label="Channel"><option value="">All channels</option><option>Security</option><option>System</option><option>CYBERNEX/Network</option><option>CYBERNEX/File</option><option>Microsoft-Windows-DNS-Client/Operational</option></select><input name="event_id" aria-label="Event ID" type="number" min="0" max="65535" placeholder="Event ID">' : '<select name="status" aria-label="Status"><option value="">All statuses</option>' + options(statuses) + '</select><select name="severity" aria-label="Severity"><option value="">All severities</option>' + options(levels) + "</select>"}<input type="number" name="asset_id" min="1" placeholder="Asset ID" aria-label="Asset ID"><button>Apply</button><button type="button" id="reset">Reset</button></form>`
      : page === "Escalations" ? `<form class="tools"><select name="state" aria-label="SLA state"><option value="">All SLA states</option><option value="overdue">Overdue</option><option value="due_soon">Due soon</option><option value="on_track">On track</option><option value="unavailable">Unavailable</option></select><select name="severity" aria-label="Severity"><option value="">All severities</option>${options(levels)}</select><button>Apply</button><button type="button" id="reset">Reset</button></form>`
      : page === "Notifications" ? '<form class="tools"><select name="unread_only" aria-label="Notification read status"><option value="">All notifications</option><option value="true">Unread only</option></select><button>Apply</button><button type="button" id="reset">Reset</button></form>' : page === "Network" ? `<form class="tools"><select name="kind" aria-label="Network observation type"><option value="">All network observations</option><option value="tcp">TCP connections</option><option value="firewall">Firewall audit</option><option value="dns">DNS queries</option><option value="ids">IDS alerts</option></select><input name="asset_id" type="number" min="1" placeholder="Asset ID" aria-label="Asset ID"><button>Apply</button><button type="button" id="reset">Reset</button></form>` : page === "File observations" ? `<form class="tools"><input name="asset_id" type="number" min="1" placeholder="Asset ID" aria-label="Asset ID"><button>Apply</button><button type="button" id="reset">Reset</button></form>` : page === "Incidents" ? `<form class="tools"><select name="status" aria-label="Incident status"><option value="">All statuses</option>${options(["open","investigating","resolved","closed"])}</select><select name="severity" aria-label="Incident severity"><option value="">All severities</option>${options(levels)}</select><button>Apply</button><button type="button" id="reset">Reset</button></form>` : "";
  if (page === "Threat hunting") {
    const form = filters.firstChild;
    form.elements.window.onchange = () => {
      const custom = form.elements.window.value === "custom";
      form.querySelector(".hunt-custom").hidden = !custom;
      for (const name of ["start","end"]) {
        form.elements[name].disabled = !custom;
        form.elements[name].required = custom;
      }
    };
    form.elements.preset.onchange = () => {
      for (const [key,value] of Object.entries(huntPreset(form.elements.preset.value)))
        form.elements[key].value = value;
    };
    for (const key of ["channel","provider","event_id"]) form.elements[key].oninput = () => {
      form.elements.preset.value = "";
    };
    form.onsubmit = e => { e.preventDefault(); runHunt(); };
    $("#reset").onclick = () => go(page);
    window.scrollTo(0,0);
    runHunt();
    return;
  }
  if (filters.firstChild) {
    for (const [k, v] of Object.entries(fields))
      if (v) filters.firstChild.elements[k].value = v;
    filters.firstChild.onsubmit = (e) => {
      e.preventDefault();
      offset = 0;
      load();
    };
    $("#reset").onclick = () => go(page);
  }
  window.scrollTo(0, 0);
  load();
}
function runHunt() {
  if (page !== "Threat hunting" || !token) return;
  const form = filters.firstChild;
  if (!form.reportValidity()) return;
  try {
    const query = buildHuntQuery(Object.fromEntries(new FormData(form)));
    hunting = {query, cursors:[null], index:0, next:null};
    rows = [];
    content.replaceChildren();
    load();
  } catch (err) {
    ++seq;
    busy = false;
    hunting = null;
    rows = [];
    content.replaceChildren();
    $("#refresh").disabled = false;
    $("#error").hidden = false;
    $("#error").textContent = err.message;
    $("#sync").textContent = "Search not run";
    $("#sync").className = "warn";
  }
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  if (b.dataset.page) go(b.dataset.page);
  if (b.dataset.step) {
    offset += Number(b.dataset.step);
    load();
    window.scrollTo(0, 0);
  }
  if (b.dataset.item) inspect(rows[Number(b.dataset.item)]);
  if (page === "Threat hunting") {
    if (b.hasAttribute("data-hunt-item")) {
      const item = rows[Number(b.dataset.huntItem)];
      if (item) modal("Event record / #" + item.id, huntDetails(item, titleFor(item)));
    }
    if (hunting && !busy && (b.hasAttribute("data-hunt-next") || b.hasAttribute("data-hunt-prev"))) {
      if (b.hasAttribute("data-hunt-next") && hunting.next) {
        hunting.cursors = hunting.cursors.slice(0, hunting.index+1);
        hunting.cursors.push(hunting.next);
        hunting.index++;
      } else if (b.hasAttribute("data-hunt-prev") && hunting.index>0) {
        hunting.index--;
      } else return;
      hunting.next = null;
      rows = [];
      content.replaceChildren();
      load();
    }
  }
  if (b.dataset.notificationRead && page === "Notifications") markNotificationRead(b);
  if (b.dataset.escalationReview && page === "Escalations") {
    const item = rows.find(row => row.alert_id === Number(b.dataset.escalationReview));
    if (item) inspect({id: item.alert_id}, false, true);
  }
  if (b.dataset.notificationReview && page === "Notifications") {
    const item = rows.find(row => row.alert_id === Number(b.dataset.notificationReview));
    if (item) inspect({id: item.alert_id}, false, true);
  }
  if (b.hasAttribute("data-ioc-add") && isAdmin() && page === "Threat intelligence") editIndicator(false);
  if (b.hasAttribute("data-ioc-import") && isAdmin() && page === "Threat intelligence") editIndicator(true);
  if (b.dataset.iocDetails && page === "Threat intelligence") { const item=rows.find(x=>x.id===Number(b.dataset.iocDetails)); if(item) indicatorDetails(item); }
  if (b.dataset.fileAlert && page === "File observations") inspect({id:Number(b.dataset.fileAlert)},false,true);
  if (b.dataset.networkAlert && page === "Network") inspect({id:Number(b.dataset.networkAlert)},false,true);
  if (b.hasAttribute("data-new-case") && canWriteCase() && page === "Incidents") newCase();
  if (b.dataset.case && page === "Incidents") inspectCase(Number(b.dataset.case));
  if (b.dataset.caseAlert && dialog.open) inspect({id:Number(b.dataset.caseAlert)},false,true);
  if (b.hasAttribute("data-create-user") && isAdmin() && page === "Users") editUser();
  if (b.dataset.manageUser && isAdmin() && page === "Users") {
    const account = rows.find(x => x.id === Number(b.dataset.manageUser));
    if (account) editUser(account);
  }
});
function position(data, t) {
  const start = Date.parse(data.from_utc);
  return (Date.parse(t) - start) / (Date.parse(data.to_utc) - start);
}
function middle(data, bucket) {
  return (
    (position(data, bucket.start_utc) + position(data, bucket.end_utc)) / 2
  );
}
const regions = new Intl.DisplayNames(["en"], { type: "region" });
const nation = (cc) => (cc && /^[A-Z]{2}$/.test(cc) ? regions.of(cc) : "");
const labels = {
  4624: "Successful logon",
  4625: "Failed logon",
  4672: "Special privileges assigned",
  4798: "Local group membership queried",
  4799: "Local group members listed",
  5379: "Credential Manager read",
  4720: "User account created",
  4726: "User account deleted",
  4740: "Account locked out",
  1102: "Audit log cleared",
  5152: "Firewall blocked packet",
  5156: "Firewall allowed connection",
  5157: "Firewall blocked connection",
  3008: "DNS query completed",
  65000: "Observed TCP connection",
  65001: "Suricata IDS alert",
  65002: "Observed SHA-256 file hash",
};
const titleFor = (e) =>
  (e.channel === "CYBERNEX/File" && e.provider === "CYBERNEX-FileHash" && e.event_id === 65002 && labels[e.event_id]) ||
  (e.channel === "CYBERNEX/Network" && ["CYBERNEX-TCP","Suricata-EVE"].includes(e.provider) && labels[e.event_id]) ||
  (e.channel === "Microsoft-Windows-DNS-Client/Operational" && e.provider === "Microsoft-Windows-DNS-Client" && labels[e.event_id]) ||
  (e.channel === "Security" &&
    e.provider === "Microsoft-Windows-Security-Auditing" &&
    labels[e.event_id]) ||
  e.provider.replace("Microsoft-Windows-", "");
const source = (e) => {
  if (e.rule_id) return alertIP(e);
  if (e.channel === "CYBERNEX/Network" && e.provider === "CYBERNEX-TCP") return null;
  for (const [k, v] of Object.entries(e.event_data || {})) {
    if (
      /^(ipaddress|sourceip(address)?|srcip|sourceaddress|clientip|remoteaddress|clientaddress)$/i.test(
        k.replace(/[ _-]/g, ""),
      ) &&
      typeof v === "string" &&
      v.trim() &&
      v.trim() !== "-"
    )
      return v.trim();
  }
  return e.source_ip || null;
};
let devices = [],
  networkEvents = [],
  sensors = [],
  ipInfo = new Map(),
  machine = null,
  selected,
  mode = "map",
  view = {},
  detach,
  series = "events",
  lastEvents,
  exp = false;
const local = (route, params = {}) => api("/local/" + route, params);
async function enrich(values) {
  const ips = [
    ...new Set(
      values.filter(
        (x) => x && typeof x === "string" && x.length <= 80 && !ipInfo.has(x),
      ),
    ),
  ];
  const cache = ipInfo;
  for (let i = 0; i < ips.length; i += 400) {
    const batch = ips.slice(i, i + 400);
    const result = await local("lookup", { ips: batch });
    batch.forEach((ip, j) => cache.set(ip, result[j]));
  }
}
const ipLink = (ip) =>
  ip
    ? `<button class="ip" data-ip="${esc(ip)}">${esc(ip)}</button>`
    : '<span class="muted">Not recorded</span>';
const locationOf = (ip) => {
  const x = ipInfo.get(ip);
  return x
    ? esc(nation(x.cc) || (x.scope === "Public" ? "Unknown country" : x.scope))
    : "—";
};
function modal(title, html) {
  inspection++;
  dialog.classList.remove("alert-dialog");
  $("#subject").textContent = title;
  $("#detail").innerHTML = html;
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
function ipActivity(normalized) {
  const related = networkEvents
    .map((event, index) => ({ event, index }))
    .filter(
      ({ event }) => ipInfo.get(source(event))?.normalized === normalized,
    );
  if (!related.length)
    return row(
      "As source in latest " + networkEvents.length + " events",
      "No match",
    );
  return (
    row(
      "As source in latest " + networkEvents.length + " events",
      num(related.length),
    ) +
    table(
      ["Event", "Endpoint", "Time"],
      related
        .slice(0, 5)
        .map(({ event, index }) => [
          `<button class="link" data-observed="${index}">${esc(event.event_id)} · ${esc(titleFor(event))}</button>`,
          esc(event.computer),
          when(event.event_time),
        ]),
    ) +
    (related.length > 5
      ? '<p class="note">Showing the first five matches.</p>'
      : "")
  );
}
async function showIP(ip) {
  modal("IP address", "Looking up address…");
  const id = inspection;
  try {
    await enrich([ip]);
    if (id !== inspection || !token) return;
    const info = ipInfo.get(ip);
    if (!info) {
      $("#detail").textContent = "Enter a valid IPv4 or IPv6 address.";
      return;
    }
    let intel = '<span class="muted">Watchlist unavailable for this address.</span>';
    if (info.normalized) {
      try {
        const data=await api("threat-intelligence/lookup?"+new URLSearchParams({kind:"ip",value:info.normalized}));
        intel=indicatorLookupResult(data);
      } catch { /* Preserve existing IP inspection if watchlist lookup fails. */ }
    }
    if (id !== inspection || !token || !dialog.open) return;
    const matches = devices.filter(
      (d) => ipInfo.get(d.ip)?.normalized === info.normalized,
    );
    $("#detail").innerHTML =
      `<div class="inspect">${icon("Globe2", 28)}<b>${esc(ip)}</b><button data-copy="${esc(ip)}" title="Copy address">${icon("Copy")}</button></div>` +
      row("Address family", info.family) +
      row("Scope", tag(info.scope)) +
      row(
        "Country estimate",
        esc(
          nation(info.cc) ||
            (info.scope === "Public" ? "Unavailable" : "Not applicable"),
        ),
      ) +
      row(
        "Matching inventory",
        matches
          .map(
            (a) =>
              esc(a.hostname) +
              (a.site ? " · " + esc(locationName(a.site)) : ""),
          )
          .join(", ") || "No match",
      ) +
      (page === "Network" ? ipActivity(info.normalized) : "") +
      '<h3>Local threat watchlist</h3>' + intel +
      '<p class="note">' +
      (info.scope === "Public"
        ? "Country estimates describe network allocation. VPNs, hosting and mobile gateways can obscure the actual device location."
        : "Local and special-use addresses do not identify a physical location. Assign a city to an asset to map it.") +
      '</p><a href="https://db-ip.com" rel="noreferrer" target="_blank">IP Geolocation by DB-IP</a> · June 2026 · Offline';
  } catch (err) {
    if (id === inspection) $("#detail").textContent = err.message;
  }
}
$("#search").onsubmit = (e) => {
  e.preventDefault();
  showIP($("#search input").value.trim());
};
const key = (a) => "cnx.site.v2." + user.id + "." + a.id + "." + a.hostname;
const sameMachine = (a) =>
  machine && machine.host.toLowerCase() === a.hostname.toLowerCase();
function preferredAdapter(adapters, saved) {
  if (!saved.adapter) return null;
  const candidates = adapters.filter(
    (x) => x.name === saved.adapter && x.family === saved.family,
  );
  return candidates.length === 1
    ? candidates[0]
    : candidates.find((x) => x.address === saved.address);
}
function decorate(a) {
  let saved = {};
  try {
    saved = JSON.parse(localStorage.getItem(key(a))) || {};
  } catch {}
  const adapters = sameMachine(a) ? machine.adapters : [];
  const auto = adapters.filter(
    (x) =>
      x.family === "IPv4" &&
      !/^169\.254\./.test(x.address) &&
      x.address !== "0.0.0.0",
  );
  const nic = preferredAdapter(adapters, saved);
  const observed =
    nic || (!saved.adapter && auto.length === 1 ? auto[0] : null);
  const ip = saved.ip || nic?.address || a.ip_address || observed?.address;
  return {
    ...a,
    ip,
    origin: saved.ip
      ? "Local annotation"
      : nic
        ? "Adapter · " + nic.name
        : a.ip_address
          ? "Registered IP"
          : observed
            ? "Host match · " + observed.name
            : saved.adapter
              ? "Adapter unavailable"
              : "Not configured",
    site: saved.site,
    saved,
  };
}
async function inventory(id) {
  const [assets, collectors, system] = await Promise.all([
    api("assets?limit=100"),
    api("collectors?limit=100"),
    user.role === "admin" ? local("interfaces") : null,
  ]);
  if (seq !== id) return;
  machine = system;
  sensors = collectors;
  devices = assets.map(decorate);
  await enrich(devices.map((x) => x.ip));
}
const locationName = (s) =>
  s ? [s.name, nation(s.cc)].join(", ") : "Location unset";
function edit(a) {
  if (!a || !isAdmin()) return;
  const choices = sameMachine(a) ? machine.adapters : [];
  const saved = a.saved || {};
  const chosen = preferredAdapter(choices, saved);
  let site = a.site;
  modal(
    "Endpoint settings",
    `<div class="inspect">${icon("Monitor", 23)}<b>${esc(a.hostname)}</b>${tag(a.os_family)}</div>
 <form id="site"><label>City <input id="city" placeholder="Search city, for example Bengaluru" autocomplete="off" maxlength="90"></label><div id="places"></div><div class="row"><span id="pinName"></span><button type="button" id="unpin">Remove pin</button></div>
 <label>IP address source<select id="interface"><option value="">Registered IP or single local IPv4</option>${choices.map((x, i) => `<option value="${i}" ${chosen === x ? "selected" : ""}>${esc(x.name)} · ${esc(x.address)}</option>`).join("")}<option value="manual" ${saved.ip ? "selected" : ""}>Enter manually</option></select></label>
 <label id="manual">IPv4 or IPv6 address<input id="manualIP" maxlength="80" value="${esc(saved.ip || "")}" placeholder="Enter the endpoint address"></label>
 <p class="note">Only select an adapter if this console runs on the endpoint. City pins use city centers. These annotations are saved for your account in this browser and do not change MySQL.</p>
 <p role="alert"></p><div class="bar"><button type="button" id="clear">Clear settings</button><button class="primary">Save endpoint</button></div></form>`,
  );
  const id = inspection,
    city = $("#city"),
    places = $("#places"),
    choice = $("#interface"),
    form = $("#site");
  const draw = () => {
    $("#pinName").textContent = locationName(site);
    $("#unpin").hidden = !site;
  };
  draw();
  $("#unpin").onclick = () => {
    site = null;
    draw();
  };
  choice.onchange = () => ($("#manual").hidden = choice.value !== "manual");
  choice.onchange();
  let timer;
  city.oninput = () => {
    clearTimeout(timer);
    places.replaceChildren();
    const q = city.value.trim();
    if (q.length < 2) return;
    timer = setTimeout(async () => {
      if (id !== inspection || !token) return;
      try {
        const results = await local("cities", { q });
        if (city.value.trim() !== q || id !== inspection) return;
        places.textContent = results.length ? "" : "No matching city.";
        for (const place of results) {
          const b = document.createElement("button");
          b.type = "button";
          b.textContent = [place.name, place.region, nation(place.cc)]
            .filter(Boolean)
            .join(" · ");
          b.onclick = () => {
            site = place;
            draw();
            city.value = "";
            places.replaceChildren();
          };
          places.append(b);
        }
      } catch {
        places.textContent = "City search unavailable.";
      }
    }, 200);
  };
  function reload() {
    selected = a.id;
    view = {};
    mode = "map";
    dialog.close();
    load();
  }
  $("#clear").onclick = () => {
    if (!isAdmin()) return;
    localStorage.removeItem(key(a));
    reload();
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    try {
      if (city.value.trim())
        throw Error("Choose a city from the list, or clear the search.");
      const cfg = { site };
      if (choice.value === "manual") {
        cfg.ip = $("#manualIP").value.trim();
        await enrich([cfg.ip]);
        if (!ipInfo.get(cfg.ip))
          throw Error("Enter a valid IPv4 or IPv6 address.");
      } else if (choice.value !== "") {
        const x = choices[+choice.value];
        cfg.adapter = x.name;
        cfg.family = x.family;
        cfg.address = x.address;
      }
      if (id !== inspection || !token || !isAdmin()) return;
      localStorage.setItem(key(a), JSON.stringify(cfg));
      reload();
    } catch (err) {
      form.querySelector("[role=alert]").textContent = err.message;
    }
  };
}
function current() {
  return devices.find((a) => a.id === selected) || devices[0];
}
const associated = (a) => sensors.filter((x) => x.asset_id === a?.id);
const stateOf = (a) =>
  !a.is_active
    ? "inactive"
    : associated(a).some((x) => x.status === "online")
      ? "online"
      : associated(a).some((x) => x.status === "stale")
        ? "stale"
        : "unmonitored";
function endpoint(a) {
  const group = associated(a),
    recent = group
      .filter((x) => x.last_seen_at)
      .sort(
        (a, b) => Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at),
      )[0];
  return `<section class="endpoint"><div class="bar"><small>Selected endpoint</small>${isAdmin() ? `<button class="plain" data-edit="${a.id}" aria-label="Edit endpoint">${icon("Settings2", 18)}</button>` : ""}</div>
 <div class="host"><i>${icon("Monitor", 23)}</i><select aria-label="Select endpoint" id="pick">${devices.map((d) => `<option value="${d.id}" ${a.id === d.id ? "selected" : ""}>${esc(d.hostname)}</option>`).join("")}</select>${tag(stateOf(a))}</div>
 <div class="spec">${icon("Network")}<div><p>Endpoint IP · ${esc(a.origin)}</p>${a.ip ? ipLink(a.ip) : isAdmin() ? `<button class="link" data-edit="${a.id}">Choose address +</button>` : "Not configured"}</div>${a.ip ? `<button class="plain" data-copy="${esc(a.ip)}" title="Copy IP">${icon("Copy", 16)}</button>` : ""}</div>
 <div class="spec">${icon("MapPin")}<div><p>${a.site ? "Assigned site" : ipInfo.get(a.ip)?.cc ? "IP country · estimate" : "Site location"}</p>${isAdmin() ? `<button class="link" data-edit="${a.id}">${a.site ? esc(locationName(a.site)) : ipInfo.get(a.ip)?.cc ? locationOf(a.ip) + " · Set city" : "+ Set location"}</button>` : a.site ? esc(locationName(a.site)) : locationOf(a.ip)}</div></div>
 <div class="spec">${icon("Radio")}<div><p>Last heartbeat or ingestion</p>${recent ? when(recent.last_seen_at) + " · #" + recent.id : "Never seen"}</div></div>
 <button class="endpointEvents" data-filter="${a.id}">View endpoint events ${icon("ArrowRight", 16)}</button></section>`;
}
function networkMarkup() {
  const a = current(),
    geo = mode === "map";
  const group = associated(a);
  const map = `<canvas tabindex="0" role="application" aria-label="Pan with arrow keys. Zoom with plus or minus."></canvas><div class="pins"></div>
 <div class="zoom"><button data-plus title="Zoom in">${icon("Plus")}</button><button data-minus title="Zoom out">${icon("Minus")}</button><button data-home title="Recenter">${icon("LocateFixed")}</button></div>
 <div class="legendMap"><span><i></i> ${devices.filter((d) => d.site).length} mapped &nbsp; / &nbsp; ${devices.length} assets</span><span class="coords"></span></div>`;
  const topo = `<div class="topology"><div class="root"><i>${icon("Monitor", 25)}</i><b>${esc(a?.hostname)}</b>${esc(a?.ip || "No address")}</div><div class="branches">${group.map((x) => `<button data-sensor="${x.id}">${icon("Radio")} #${x.id} ${tag(x.status)}</button>`).join("") || "<p>No collectors</p>"}</div></div>`;
  return `<div class="geoBox ${exp ? "expanded" : ""}"><section class="atlas"><div class="float"><button data-mode="map" class="${geo ? "active" : ""}">${icon("Map", 16)} Map</button><button data-mode="topology" class="${geo ? "" : "active"}">${icon("Network", 16)} Topology</button></div><button data-expand aria-label="Toggle map size">${icon(exp ? "Minimize2" : "Maximize2", 16)}</button>${geo ? map : topo}</section>${a ? endpoint(a) : empty("No registered assets.")}</div>`;
}
function select(id) {
  selected = id;
  view = {};
  mount(true);
}
function mount(redraw = false) {
  detach?.();
  detach = null;
  if (redraw && $(".geoBox")) $(".geoBox").outerHTML = networkMarkup();
  if (!$(".geoBox")) return;
  if ($("#pick")) $("#pick").onchange = (e) => select(+e.target.value);
  if (mode === "map")
    detach = attachMap($(".atlas"), devices, current(), view, select);
}
function inspectRecord(item, kind) {
  const ip = source(item),
    a = devices.find(
      (x) => x.id === (kind === "Assets" ? item.id : item.asset_id),
    );
  const host = a?.hostname || item.computer;
  modal(
    kind + " / #" + item.id,
    `<div class="inspect">${icon(kind, 24)}<b>${esc(kind === "Events" ? titleFor(item) : item.name || host)}</b></div>` +
      row("Host", esc(host)) +
      row("Endpoint IP", ipLink(a?.ip || item.ip_address)) +
      row("Assigned site", esc(locationName(a?.site))) +
      (kind === "Events"
        ? row("Event time", when(item.event_time)) +
          row("Source IP", ipLink(ip)) +
          row("Source country / scope", locationOf(ip)) +
          row("Collector", item.collector_id)
        : "") +
      (kind === "Collectors"
        ? row("Status", tag(item.status)) +
          row("Last contact", when(item.last_seen_at))
        : "") +
      (a
        ? `<div class="tools"><button data-focus="${a.id}">Locate endpoint</button>${isAdmin() ? `<button data-edit="${a.id}">Edit site & IP</button>` : ""}</div>`
        : "") +
      "<details><summary>Raw record</summary>" +
      pretty(item) +
      "</details>",
  );
}
function chart(data) {
  const a = data.timeline,
    max = Math.max(1, ...a.map((x) => x[series]));
  const labels = Array.from({ length: 5 }, (_, i) => {
    const d = new Date(
      Date.parse(data.from_utc) +
        (i * (Date.parse(data.to_utc) - Date.parse(data.from_utc))) / 4,
    );
    return data.interval === "day"
      ? d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })
      : d.toTimeString().slice(0, 5);
  });
  return `<article id="volume"><div class="bar"><h2>Event activity</h2><select id="series" aria-label="Chart series">${Object.entries(
    {
      events: "All events",
      successful_logons: "Successful logons",
      failed_logons: "Failed logons",
    },
  )
    .map(
      ([k, v]) =>
        `<option value="${k}" ${series === k ? "selected" : ""}>${v}</option>`,
    )
    .join("")}</select></div>
 <div class="plot"><div class="axisY"><span>${max}</span><span>${max > 1 ? Math.round(max / 2) : ""}</span><span>0</span></div>
 <div class="graph" tabindex="0" role="slider" aria-label="Activity, use arrow keys" aria-valuemin="1" aria-valuemax="${a.length}" aria-valuenow="1">
 <svg viewBox="0 0 1000 130" preserveAspectRatio="none"><defs><linearGradient id="fill" x2="0" y2="1"><stop stop-color="#245cf7"/><stop offset="1" stop-color="#649bfa"/></linearGradient></defs>
 ${[8, 65, 123].map((y) => `<path d="M0 ${y}H1000" stroke="var(--line)" stroke-dasharray="5 5"/>`).join("")}
 ${a
   .map((v) => {
     const dx =
         1000 * (position(data, v.end_utc) - position(data, v.start_utc)),
       height = (115 * v[series]) / max;
     return `<rect x="${1000 * position(data, v.start_utc) + dx * 0.13}" y="${123 - height}" width="${dx * 0.74}" height="${height || 1.5}" rx="3" fill="${height ? "url(#fill)" : "#aebfdb"}" />`;
   })
   .join("")}
 <path id="cursor" stroke="var(--blue)" stroke-dasharray="3 3"/></svg><div hidden class="tip"></div></div>
 <div class="axis">${labels.map((v) => "<span>" + v + "</span>").join("")}</div></div>
 <div class="sub"><button data-event="4624"><i></i>${num(data.totals.successful_logons)} successful logons</button><button data-event="4625"><i></i>${num(data.totals.failed_logons)} failed</button><span>${data.interval === "day" ? "Daily" : "Hourly"}</span></div></article>`;
}
function overview(o, e) {
  const c = o.collectors,
    a = o.assets;
  const top = e.top_events
    .slice(0, 5)
    .map(
      (x) =>
        `<button class="rank" data-event="${x.event_id}" data-channel="${esc(x.channel)}"><span>${x.event_id}</span><div><b>${esc(titleFor(x))}</b><div class="track"><i style="width:${(100 * x.count) / e.top_events[0].count}%"></i></div></div><strong>${num(x.count)}</strong>${icon("ChevronRight", 15)}</button>`,
    )
    .join("");
  return (
    '<div class="metrics">' +
    metric(
      "Activity",
      "Events",
      num(e.totals.events),
      period.selectedOptions[0].text,
      0,
    ) +
    metric(
      "Alerts",
      "Outstanding alerts",
      num(o.outstanding),
      o.critical_outstanding + " critical",
      4,
    ) +
    metric(
      "Assets",
      "Monitored assets",
      a.monitored + " / " + a.active,
      a.registered + " registered",
      1,
    ) +
    metric(
      "Collectors",
      "Collectors online",
      c.online,
      c.stale + " stale · " + c.never_seen + " unseen",
      2,
      c.stale > 0,
    ) +
    "</div>" +
    networkMarkup() +
    '<div class="pair">' +
    chart(e) +
    card(
      "Top events",
      top || empty("No events in this period."),
      link("Events", "Explore"),
    ) +
    '</div><div class="pair">' +
    card(
      "Collector health",
      Object.entries(c)
        .map(([k, v]) => row(tag(k), v))
        .join("") + row("Last event received", when(o.last_received_utc)),
      link("Collectors", "Collectors"),
    ) +
    card(
      "Channels",
      distribution(e.by_channel),
      '<span class="muted">' + num(o.stored_events) + " stored overall</span>",
    ) +
    "</div>"
  );
}
function networkObservations(items) {
  const names={tcp:"TCP observation",firewall:"Firewall audit",dns:"DNS query",ids:"IDS alert"};
  const endpoint=(ip,port,label)=>ip ? '<small>'+label+'</small><div>'+ipLink(ip)+(port==null?"":" : "+esc(port))+'</div><small>'+locationOf(ip)+'</small>' : "—";
  const body=items.length ? table(["Observed","Type / outcome","Endpoint","Address A","Address B","Details","Related alerts"],
    items.slice(0,25).map(x=>[
      when(x.event_time),
      '<b>'+esc(names[x.kind] || x.kind)+'</b><div class="muted">'+esc(x.outcome || x.protocol || "Recorded")+'</div>',
      esc(x.computer)+'<div class="muted">Asset #'+esc(x.asset_id)+'</div>',
      x.kind==="tcp"?endpoint(x.local_ip,x.local_port,"Local"):endpoint(x.source_ip,x.source_port,"Recorded source"),
      x.kind==="tcp"?endpoint(x.remote_ip,x.remote_port,"Remote"):endpoint(x.destination_ip,x.destination_port,"Recorded destination"),
      '<div>'+esc(x.detail || x.protocol || "—")+'</div>'+(x.protocol&&x.detail?'<small>'+esc(x.protocol)+'</small>':"")+(x.kind==="tcp"?'<small>Direction unknown</small>':""),
      x.related_alerts?.length ? x.related_alerts.map(a=>'<div><button class="link" data-network-alert="'+esc(a.id)+'">#'+esc(a.id)+' · '+esc(a.rule_id)+'</button><small class="muted"> '+esc(a.basis)+'</small></div>').join("") : '<span class="muted">No match</span>'
    ])) : empty("No matching network observations. Run the optional collector network mode or import an existing IDS log.");
  return card("Network observations", '<p class="note">Recorded metadata only. TCP observations show local and remote addresses, not the connection initiator. Related alerts are same-asset near-time IP matches or direct triggers; they do not establish cause.</p>'+body+teamPager(items), '<span class="muted">Recorded telemetry</span>');
}
function networkList(items, observations) {
  networkEvents = items;
  const byIP = new Map();
  for (const event of items) {
    const ip = source(event);
    if (ip && ipInfo.get(ip)) {
      const key = ipInfo.get(ip).normalized;
      if (!byIP.has(key)) byIP.set(key, { ip, n: 0, seen: event.event_time });
      const record = byIP.get(key);
      record.n++;
      if (Date.parse(event.event_time) > Date.parse(record.seen))
        record.seen = event.event_time;
    }
  }
  const stats = [...byIP.values()].sort((a, b) => b.n - a.n);
  const ips = stats.length
    ? table(
        ["Source", "Scope", "Country estimate", "Events", "Last observed"],
        stats.map((x) => [
          ipLink(x.ip),
          tag(ipInfo.get(x.ip).scope),
          esc(nation(ipInfo.get(x.ip).cc) || "—"),
          x.n,
          when(x.seen),
        ]),
      )
    : empty(
        "No source IPs recorded in these events. Local service logons often omit the network address.",
      );
  return (
    networkMarkup() +
    networkObservations(observations) +
    card(
      "Source addresses",
      ips,
      "<small>Latest " + items.length + " events</small>",
    ) +
    card(
      "Endpoint directory",
      devices.length
        ? table(
            ["Hostname", "Endpoint IP", "City / country", "Coverage", ""],
            devices.map((d) => [
              esc(d.hostname),
              ipLink(d.ip),
              d.site ? esc(locationName(d.site)) : locationOf(d.ip),
              tag(stateOf(d)),
              isAdmin() ? `<button class="link" data-edit="${d.id}">Edit site & IP</button>` : "",
            ]),
          )
        : empty("No assets."),
    )
  );
}
function listing(items) {
  const heads = {
    Events: [
      "Time",
      "Event",
      "Computer",
      "Source IP",
      "Country / scope",
      "Channel",
      "",
    ],
    Alerts: [
      "Rule",
      "Severity",
      "Target / host",
      "Source IP / location",
      "Status",
      "Detected",
      "",
    ],
    Assets: ["ID", "Host", "OS", "Endpoint IP", "Site / country", "State", ""],
    Collectors: ["ID", "Name", "Asset", "Status", "Last seen", ""],
  };
  const data = items.slice(0, 25).map((x, i) => {
    const ip = source(x);
    const cells =
      page === "Events"
        ? [
            when(x.event_time),
            tag(x.event_id) + " " + esc(titleFor(x)),
            esc(x.computer),
            ipLink(ip),
            locationOf(ip),
            esc(x.channel),
          ]
        : page === "Alerts"
          ? [
              '<strong>' + esc(x.rule_id) + '</strong><span class="rule-name">' + esc(ruleTitle(x.rule_id)) + '</span>',
              tag(x.severity),
              esc(x.target) +
                "<br>" +
                esc(x.origin?.endpoint || "Asset #" + x.asset_id),
              sourceText(x),
              tag(x.status),
              when(x.detected_at),
            ]
          : page === "Assets"
            ? [
                x.id,
                esc(x.hostname),
                esc(x.os_family),
                ipLink(x.ip),
                x.site ? esc(locationName(x.site)) : locationOf(x.ip),
                tag(x.is_active ? "active" : "inactive"),
              ]
            : [
                x.id,
                esc(x.name),
                x.asset_id,
                tag(x.status),
                when(x.last_seen_at),
              ];
    return [
      ...cells,
      `${page === "Assets" && isAdmin() ? '<button class="link" data-edit="' + x.id + '">Edit site & IP</button>' : ""}<button class="link" data-item="${i}">Details ${icon("ChevronRight", 14)}</button>`,
    ];
  });
  let heading = "";
  if (page === "Assets" && isAdmin())
    heading =
      '<p class="note">Select Edit site & IP to pin a device or associate a network interface. Site settings are local to this browser.</p>';
  if (page === "Collectors")
    heading =
      '<div class="summary">' +
      ["online", "stale", "never_seen", "revoked"]
        .map(
          (s) =>
            tag(s) +
            " <b>" +
            items.slice(0, 25).filter((x) => x.status === s).length +
            "</b>",
        )
        .join("") +
      "<small>This page</small></div>";
  if (page === "Events")
    heading =
      '<p class="note">Source IPs come from event fields. Select a row’s details to inspect the host, location and original record.</p>';
  return (
    heading +
    "<article>" +
    (data.length
      ? table(heads[page], data)
      : empty("No matching " + page.toLowerCase() + ".")) +
    (offset || items.length > 25
      ? `<div class="bar pager"><button data-step="-25" ${offset ? "" : "disabled"}>← Previous</button><span>Page ${offset / 25 + 1}</span><button data-step="25" ${items.length > 25 ? "" : "disabled"}>Next →</button></div>`
      : "") +
    "</article>"
  );
}
function frameTheme() {
  const dark = document.body.classList.contains("dark");
  $("#theme").innerHTML = icon(dark ? "Sun" : "Moon");
  $("#theme").title = dark ? "Switch to daylight" : "Switch to night";
}
try {
  if (localStorage.getItem("cnx.theme") === "dark")
    document.body.classList.add("dark");
} catch {
  /* Session-only theme in restricted browsers. */
}
frameTheme();
$("#theme").onclick = () => {
  document.body.classList.toggle("dark");
  frameTheme();
  try {
    localStorage.setItem(
      "cnx.theme",
      document.body.classList.contains("dark") ? "dark" : "light",
    );
  } catch {
    /* Session-only theme. */
  }
};
$("#search button").innerHTML = icon("Search", 17);
$("#logout").innerHTML = icon("LogOut", 17) + " Sign out";
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && exp && !dialog.open) {
    exp = false;
    mount(true);
  }
});
document.addEventListener("click", async (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  const d = b.dataset;
  if (
    d.ip &&
    dialog.open &&
    $("#act") &&
    $("#act textarea")?.value &&
    !confirm("Leave this alert and discard the unsaved note?")
  )
    return;
  if (d.ip) showIP(d.ip);
  if ("observed" in d) inspectRecord(networkEvents[+d.observed], "Events");
  if (d.copy) {
    try {
      await navigator.clipboard.writeText(d.copy);
      b.innerHTML = icon("Check", 16);
    } catch {
      b.textContent = "Select IP to copy";
    }
  }
  if (d.mode) {
    mode = d.mode;
    mount(true);
  }
  if ("expand" in d) {
    exp = !exp;
    mount(true);
  }
  if (d.edit)
    edit(
      (page === "Assets" && rows.find((a) => a.id === +d.edit)) ||
        devices.find((a) => a.id === +d.edit),
    );
  if (d.sensor)
    inspectRecord(
      sensors.find((x) => x.id === +d.sensor),
      "Collectors",
    );
  if (d.focus) {
    dialog.close();
    selected = +d.focus;
    mode = "map";
    view = {};
    go("Network");
  }
  if (d.filter || d.event) {
    dialog.close();
    go("Events", {
      asset_id: d.filter,
      event_id: d.event,
      channel: d.channel || (!d.filter ? "Security" : ""),
    });
  }
});

function bindChart(data) {
  $("#series").value = series;
  $("#series").onchange = (e) => {
    series = e.target.value;
    $("#volume").outerHTML = chart(data);
    bindChart(data);
  };

  const g = $(".graph"),
    tip = $(".tip"),
    a = data.timeline;
  let index = 0;
  function show(i) {
    index = Math.min(a.length - 1, Math.max(0, i));
    const v = a[index],
      x = middle(data, v);
    const msg = when(v.start_utc) + " – " + when(v.end_utc);
    tip.hidden = false;
    tip.innerHTML =
      msg +
      "<br><b>" +
      num(v.events) +
      " events</b> · " +
      v.successful_logons +
      " successful · " +
      v.failed_logons +
      " failed";
    tip.style.left =
      Math.max(
        0,
        Math.min(g.clientWidth - tip.offsetWidth, x * g.clientWidth + 8),
      ) + "px";
    $("#cursor").setAttribute("d", "M" + x * 1000 + " 0V124");
    g.setAttribute("aria-valuenow", index + 1);
    g.setAttribute("aria-valuetext", msg + " " + v.events + " events");
  }
  g.onpointermove = (e) => {
    const fraction =
      (e.clientX - g.getBoundingClientRect().left) / g.clientWidth;
    const i = a.findIndex((v) => position(data, v.end_utc) > fraction);
    show(i < 0 ? a.length - 1 : i);
  };
  g.onfocus = () => show(index);
  g.onkeydown = (e) => {
    if (["ArrowLeft", "ArrowRight"].includes(e.key)) {
      e.preventDefault();
      show(index + (e.key === "ArrowLeft" ? -1 : 1));
    }
  };
  g.onpointerleave = g.onblur = () => {
    tip.hidden = true;
    $("#cursor").removeAttribute("d");
  };
}
function distribution(obj) {
  const entries = Object.entries(obj).sort((a, b) => b[1] - a[1]),
    total = entries.reduce((s, [, n]) => s + n, 0);
  let angle = 0;
  const slices = entries.map(([k, n], i) => {
    const start = angle;
    angle += (360 * n) / (total || 1);
    return (
      ({
        critical: "#d8294c",
        high: "#fa742e",
        medium: "#efb02d",
        low: "#478afe",
      }[k] || colors[i % 5]) +
      " " +
      start +
      "deg " +
      angle +
      "deg"
    );
  });
  return (
    `<div class="ring" style="background:${total ? "conic-gradient(" + slices.join(",") + ")" : "#233348"}"><div><b>${num(total)}</b><small>Total</small></div></div>` +
    entries
      .map(([k, v], i) =>
        row(
          '<i class="dot" style="--color:' +
            ({
              critical: "#d8294c",
              high: "#fa742e",
              medium: "#efb02d",
              low: "#478afe",
            }[k] || colors[i % 5]) +
            '"></i>' +
            esc(k),
          num(v) +
            ' &nbsp; <span class="muted">' +
            (total ? (100 * v) / total : 0).toFixed(1) +
            "%</span>",
        ),
      )
      .join("")
  );
}

function formatDuration(seconds) {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  const n = Math.round(seconds), d = Math.floor(n / 86400),
    h = Math.floor(n / 3600) % 24, m = Math.floor(n / 60) % 60, sec = n % 60;
  if (d) return d + "d " + h + "h";
  if (h) return h + "h " + m + "m";
  if (m) return m + "m " + sec + "s";
  return sec + "s";
}
function insights(a, r) {
  const time = (k, label) =>
    metric(
      "Time",
      label,
      '<span title="' + esc(r[k].seconds == null ? "No samples" : num(r[k].seconds) + " seconds") + '">' + formatDuration(r[k].seconds) + "</span>",
      r[k].samples + (r[k].samples === 1 ? " sample" : " samples"),
      k === "mtta" ? 0 : 1,
    );
  const list = (obj) =>
    Object.entries(obj)
      .map(([k, v]) => row(esc(k), v))
      .join("") || empty("No matching alerts.");
  return (
    '<div class="metrics">' +
    metric("Alerts", "Detected", a.total, "Selected period", 3) +
    time("mtta", "Mean to acknowledge") +
    time("mttr", "Mean to resolve") +
    metric("Alerts", "Critical", a.by_severity.critical, "Selected period", 4) +
    '</div><div class="pair">' +
    card("Current status", list(a.by_status), link("Alerts", "Alert queue")) +
    card("Severity", distribution(a.by_severity)) +
    card("Detection rules", list(a.by_rule)) +
    card("Classification", list(a.by_classification)) +
    "</div><p>Response times are displayed in compact units; hover for exact seconds. First recorded actions are used per alert. False-positive closures are excluded from resolution time.</p>"
  );
}

const attackLabel = status => ({candidate:"Candidate",context_only:"Context only",unmapped:"Unmapped"}[status] || "Unavailable");
const attackTrigger = status => ({consistent:"Expected trigger recorded (not full correlation validation)",
  missing_or_mismatched:"Expected trigger missing or mismatched",not_applicable:"Not applicable"}[status] || "Unavailable");
function attackLink(t) {
  const name=esc(t.id+" · "+t.name);
  return /^T[0-9]{4}(\.[0-9]{3})?$/.test(t.id)
    ? '<a href="https://attack.mitre.org/techniques/'+t.id.replace(".","/")+'/" target="_blank" rel="noopener noreferrer">'+name+'</a>'
    : name;
}
const attackWrap = value => '<div style="white-space:normal;min-width:150px;overflow-wrap:anywhere">'+value+'</div>';
function attackSection(a) {
  if(!a) return '<h3>MITRE ATT&amp;CK context</h3><p class="note">Mapping unavailable.</p>';
  return '<h3>MITRE ATT&amp;CK context</h3>'+
    row("Catalogue", "Enterprise v"+esc(a.attack_version)+" · "+esc(a.mapping_version))+
    row("Rule association",esc(attackLabel(a.status)))+
    row("Trigger check",esc(attackTrigger(a.trigger_status)))+
    '<p class="note">'+esc(a.rationale)+'</p>'+
    (a.techniques.length ? table(["Technique","Tactic / association","Reason"], a.techniques.map(t=>[
      attackWrap(attackLink(t)),attackWrap(esc(t.tactic)+" · "+esc(attackLabel(t.association))),attackWrap(esc(t.rationale))])) : "")+
    '<p class="note">Current rule mapping at review time, not proof of an attack or adversary intent. Analyst classification is independent.</p>';
}
function attackCoverage(a) {
  const s=a.summary;
  const rules=v=>v.length?esc(v.join(", ")):"—";
  return '<div class="metrics">'+
    metric("Alerts","Candidate-associated alerts",s.candidate,"Selected period",0)+
    metric("Alerts","Context-only alerts",s.context_only,"Selected period",1)+
    metric("Alerts","Unmapped alerts",s.unmapped,"Selected period",2)+
    metric("Alerts","Distinct catalogue techniques",s.distinct_techniques,"Across known rules, not confirmed",3)+
    '</div>'+
    card("Rule catalogue",'<p class="note">Enterprise ATT&amp;CK v'+esc(a.attack_version)+' · '+esc(a.mapping_version)+
      ' · '+num(s.known_rules)+' known rules: '+num(s.candidate_rules)+' candidate, '+num(s.context_only_rules)+' context only, '+num(s.unmapped_rules)+' unmapped. '+num(s.total)+' alerts detected in this period; all classifications included. Current mappings are applied to historical alerts.</p>'+
      table(["Rule","Association","Techniques / tactics","Alerts","Rationale"],a.rules.map(r=>[
        '<strong>'+esc(r.rule_id)+'</strong><br>'+esc(r.title),esc(attackLabel(r.status)),
        r.techniques.map(t=>attackLink(t)+'<br>'+esc(t.tactic)+' · '+esc(attackLabel(t.association))).join('<hr>')||"—",
        num(r.alert_count),attackWrap(esc(r.rationale))])))+
    card("Enterprise tactics",'<p class="note">Counts include alerts associated with each tactic, not confirmed adversary activity. An alert may occur in multiple tactic rows; do not sum these counts. Unmapped tactics do not establish a detection gap or total ATT&amp;CK coverage.</p>'+
      table(["Tactic","Candidate rules","Context-only rules","Associated alerts"],a.tactics.map(t=>[
        '<strong>'+esc(t.name)+'</strong><br><span class="muted">'+esc(t.id)+'</span>',
        rules(t.candidate_rules),rules(t.context_rules),num(t.alert_count)])));
}

const teamRoles = ["admin", "analyst", "viewer"];
const providerLabel = name => ({virustotal:"VirusTotal",abuseipdb:"AbuseIPDB"}[name] || name);
function reputationSummary(c) {
  if(!c?.summary || c.status!=="ok")return esc(c?.status?.replaceAll("_"," ") || "Not checked");
  const m=c.summary;
  if(c.provider==="virustotal")return esc(m.malicious)+" malicious · "+esc(m.suspicious)+" suspicious · "+esc(m.harmless)+" harmless · "+esc(m.undetected)+" undetected"+(m.analysis_at?" · Analysis "+when(m.analysis_at):"");
  return esc(m.abuse_confidence)+"/100 abuse confidence · "+esc(m.total_reports)+" reports / "+esc(m.max_age_days)+" days";
}
function reputationDisplay(items) {
  if(!items?.length)return '<p class="note">No external report available. This does not establish safety.</p>';
  return items.map(p=>row(esc(providerLabel(p.provider)),tag(p.enabled?"active":"inactive")+" <span class=muted>"+(p.eligible?"Eligible for approval":"Not eligible")+"</span>")+
    row("Latest result",reputationSummary(p.latest))+
    (p.latest?row("Checked / started",when(p.latest.checked_at||p.latest.started_at))+row("Freshness",p.fresh?"Fresh cached report":"Not current / unavailable"):"")+
    (p.enabled&&p.next_due?row("Next eligible check",when(p.next_due)):"")+
    '<p class="note">Provider data is not a confirmed attack verdict.</p>').join("");
}
function indicatorLookupResult(data) {
  const i=data.indicator;
  return i
    ? row("Indicator",esc(i.value)) + row("Watchlist state",tag(i.active?"active":"inactive")) +
      row("Source",esc(i.source)) + row("Confidence",tag(i.confidence)) +
      '<p class="note">Exact local watchlist entry, not independent proof of malicious activity.</p><h3>External reputation (cached)</h3>'+reputationDisplay(data.reputation)
    : '<p class="note">No local indicator matches '+esc(data.value)+'. This does not establish safety.</p>';
}
function intelligenceList(items) {
  return card("Exact indicator lookup",
    '<form id="ioc-lookup" class="tools"><select name="kind" aria-label="Indicator type">'+options(["ip","domain","sha256"])+'</select><input name="value" required maxlength="254" aria-label="Indicator value" placeholder="IP address, DNS domain or SHA-256"><button>Look up</button></form><div id="ioc-result" role="status"></div>') +
    card("Threat watchlist",
      '<p class="note">Operator-supplied intelligence. Exact IP, DNS domain and SHA-256 matches. Provider lookups are disabled by default; only explicitly approved non-confidential indicators can be sent by the optional worker.</p>' +
      (items.length ? table(["Type","Indicator","Source","Confidence","State","Updated",""],items.slice(0,25).map(x=>[
        esc(x.kind.toUpperCase()),'<b>'+esc(x.value)+'</b>',esc(x.source),tag(x.confidence),tag(x.active?"active":"inactive"),when(x.updated_at),
        '<button class="link" data-ioc-details="'+esc(x.id)+'">Details →</button>'
      ])) : empty("No indicators imported. An administrator can add reviewed entries.")) + teamPager(items),
      isAdmin()?'<div class="tools"><button data-ioc-import>Import JSON</button><button class="primary" data-ioc-add>Add indicator</button></div>':"") +
    '<p class="note">CNX-008 evaluates the latest hour of recorded events against indicators that were active when the event occurred and remain active. A match requires analyst review.</p>';
}
function bindIntelLookup() {
  const form=$("#ioc-lookup"), output=$("#ioc-result");
  if(!form)return;
  form.onsubmit=async e=>{
    e.preventDefault();
    const button=form.querySelector("button");button.disabled=true;output.textContent="Checking local watchlist…";
    try{
      const result=await api("threat-intelligence/lookup?"+new URLSearchParams(new FormData(form)));
      if(form.isConnected)output.innerHTML=indicatorLookupResult(result);
    }catch(err){if(form.isConnected)output.textContent=err.message;}
    finally{button.disabled=false;}
  };
}
function editIndicator(bulk) {
  const fields=bulk
    ? '<label>JSON indicator array<textarea name="json" rows="8" maxlength="180000" required placeholder="[{&quot;kind&quot;:&quot;domain&quot;,&quot;value&quot;:&quot;example.invalid&quot;,&quot;source&quot;:&quot;Authorized validation&quot;,&quot;confidence&quot;:&quot;low&quot;}]"></textarea></label><p class="note">1–100 entries per batch; existing normalized indicators are skipped without overwriting.</p>'
    : '<label>Type<select name="kind">'+options(["ip","domain","sha256"])+'</select></label><label>Indicator<input name="value" required maxlength="254" placeholder="Exact IP, DNS domain or SHA-256"></label><label>Source / provenance<input name="source" required maxlength="160" placeholder="Reviewed feed or internal investigation"></label><label>Confidence<select name="confidence">'+options(["low","medium","high"])+'</select></label><label>Internal note<textarea name="note" maxlength="1000"></textarea></label>';
  modal(bulk?"Import reviewed indicators":"Add threat indicator",
    '<form id="ioc-form" class="account-editor">'+fields+'<p class="note">Use authorized sources. Do not enter credentials or classify an indicator as malicious based solely on its reputation or location.</p><p class="warn" role="alert"></p><button class="primary" type="submit">'+(bulk?"Import indicators":"Add indicator")+'</button></form>');
  const id=inspection,form=$("#ioc-form");
  form.onsubmit=async e=>{
    e.preventDefault();
    const button=form.querySelector("button[type=submit]");if(button.disabled)return;button.disabled=true;
    try{
      const data=Object.fromEntries(new FormData(form));
      let indicators;
      if(bulk){
        try{indicators=JSON.parse(data.json);}catch{throw Error("Enter a valid JSON array.");}
        if(!Array.isArray(indicators)||indicators.length<1||indicators.length>100)throw Error("Enter 1–100 indicators.");
      }else indicators=[data];
      const result=await api("threat-intelligence/import",{indicators});
      if(id!==inspection||!token||!dialog.open)return;
      modal("Import result",row("Added",esc(result.accepted))+row("Duplicates skipped",esc(result.duplicates))+
        '<p class="note">Existing entries were preserved. New entries are eligible for matching from their activation time.</p>');
      if(page==="Threat intelligence"){offset=0;load();}
    }catch(err){if(id===inspection&&dialog.open)form.querySelector("[role=alert]").textContent=err.message;}
    finally{button.disabled=false;}
  };
}
function indicatorDetails(i) {
  modal("Indicator #"+i.id,
    row("Type",esc(i.kind))+row("Value",esc(i.value))+row("Source",esc(i.source))+row("Confidence",tag(i.confidence))+
    row("State",tag(i.active?"active":"inactive"))+row("Created by","User #"+esc(i.created_by))+row("Created",when(i.created_at))+
    row("Last changed by","User #"+esc(i.updated_by))+row("Last changed",when(i.updated_at))+row("Active since",when(i.active_since))+
    (i.note?'<h3>Internal note</h3><p>'+esc(i.note)+'</p>':"")+
    (isAdmin()?'<form id="ioc-access" class="account-editor"><p class="note">'+(i.active?"Disable future matching and revoke external lookup permissions; existing alerts keep their original evidence.":"Re-enable local matching. External lookups require new approval.")+'</p><p class="warn" role="alert"></p><button class="primary" type="submit">'+(i.active?"Deactivate indicator":"Reactivate indicator")+'</button></form>':""));
  const form=$("#ioc-access"),id=inspection;
  const detail=$("#detail");
  detail.insertAdjacentHTML("beforeend",'<h3>External reputation</h3><div id="ioc-reputation">Loading…</div><h3>Indicator change history</h3><div id="ioc-audit">Loading…</div>');
  loadIndicatorReputation(i,id);
  loadIndicatorAudit(i,id,0);
  if(form)form.onsubmit=async e=>{
    e.preventDefault();const btn=form.querySelector("button");btn.disabled=true;
    try{
      const next=await api("threat-intelligence/"+i.id+"/access",{active:!i.active,version:i.version});
      if(id!==inspection||!token||!dialog.open)return;
      indicatorDetails(next);if(page==="Threat intelligence")load();
    }catch(err){if(id===inspection&&dialog.open)form.querySelector("[role=alert]").textContent=err.message;}
    finally{btn.disabled=false;}
  };
}
async function loadIndicatorReputation(i,id) {
  const dest=$("#ioc-reputation");
  try {
    const entries=await api("threat-intelligence/"+i.id+"/reputation");
    if(id!==inspection||!dialog.open||!dest.isConnected)return;
    dest.innerHTML=entries.map(p=>'<section class="account-editor"><h3>'+esc(providerLabel(p.provider))+'</h3>'+reputationDisplay([p])+
      (isAdmin()&&i.active&&p.eligible?
        '<form data-provider="'+esc(p.provider)+'">'+(p.enabled?'':'<label><input type="checkbox" name="consent" required> I confirm this indicator (including any file hash) is non-confidential, public, and authorized for external disclosure. VirusTotal may share queried indicators with its community. I accept the applicable provider terms.</label>')+
        '<p class="warn" role="alert"></p><button type="submit">'+(p.enabled?'Revoke approval':'Approve automatic checks')+'</button></form>':'')+'</section>').join("")+
      '<p class="note">Only the optional worker with local API credentials performs checks. A pending or unavailable report does not imply a clean result. Refresh these details after the worker runs.</p>';
    for(const p of entries) {
      const form=dest.querySelector('form[data-provider="'+p.provider+'"]');
      if(!form)continue;
      form.onsubmit=async e=>{
        e.preventDefault();const btn=form.querySelector("button");btn.disabled=true;
        try {
          await api("threat-intelligence/"+i.id+"/reputation",{provider:p.provider,enabled:!p.enabled,version:p.version,confirm_public:!p.enabled&&form.elements.consent.checked});
          if(id!==inspection||!dialog.open)return;
          indicatorDetails(i);
        } catch(err){if(id===inspection&&dialog.open)form.querySelector("[role=alert]").textContent=err.message;}
        finally{btn.disabled=false;}
      };
    }
  } catch(err){if(id===inspection&&dest.isConnected)dest.textContent=err.message;}
}
async function loadIndicatorAudit(i,id,position) {
  const dest=$("#ioc-audit");
  try {
    const entries=await api("threat-intelligence/"+i.id+"/audit?"+new URLSearchParams({limit:26,offset:position}));
    if(id!==inspection||!dialog.open||!dest.isConnected)return;
    dest.innerHTML='<p class="note">Changes since migration 0009; older indicators have a baseline, not reconstructed history.</p>'+
      (entries.length?entries.slice(0,25).map(a=>'<details><summary>'+esc(a.action.replaceAll("_"," "))+' · '+esc(when(a.occurred_at))+' · '+(a.actor_id==null?"System":"User #"+esc(a.actor_id))+'</summary><pre>'+esc(JSON.stringify({before:a.before,after:a.after},null,2))+'</pre></details>').join(""):empty("No history recorded."))+
      '<div class="bar pager"><button data-audit-back '+(position?'':'disabled')+'>← Previous</button><span>Page '+(position/25+1)+'</span><button data-audit-next '+(entries.length>25?'':'disabled')+'>Next →</button></div>';
    dest.querySelector("[data-audit-back]").onclick=()=>loadIndicatorAudit(i,id,Math.max(0,position-25));
    dest.querySelector("[data-audit-next]").onclick=()=>loadIndicatorAudit(i,id,position+25);
  } catch(err){if(id===inspection&&dest.isConnected)dest.textContent=err.message;}
}
function matchSection(matches) {
  return '<h3>Threat intelligence match</h3>'+ (matches?.length ? table(
    ["Matched indicator","Evidence field / role","Source","Confidence"],
    matches.map(m=>[esc(m.value),esc(m.field)+'<div class="muted">'+esc(m.role)+'</div>'+(m.file?'<div class="muted">'+esc(m.file.name)+' · '+esc(m.file.size_bytes)+' bytes</div>':""),esc(m.source),tag(m.confidence)]))
    : '<p class="warn">Match snapshot unavailable.</p>')+
    (matches||[]).flatMap(m=>(m.reputation||[]).map(c=>row(esc(m.value)+" · "+esc(providerLabel(c.provider)),reputationSummary(c)+"<br><small>Cached at "+esc(when(c.checked_at))+" · available at detection</small>"))).join("")+
    '<p class="note">Recorded indicator match and any cached reputation at detection time. It is not proof of compromise or attribution.</p>';
}
function fileList(items) {
  return card("Recorded file hashes",
    '<p class="note">Explicitly selected files reported by authenticated collectors. SHA-256 identifies observed bytes, not execution, compromise or file safety. File paths and contents are not collected; only basenames, sizes and hashes.</p>'+
    (items.length?table(["Observed","Endpoint","File / size","SHA-256","Trigger alert"],items.slice(0,25).map(x=>[
      when(x.event_time),esc(x.computer)+'<div class="muted">Asset #'+esc(x.asset_id)+'</div>',
      esc(x.file_name)+'<div class="muted">'+esc(x.size_bytes)+' bytes</div>',
      '<code style="overflow-wrap:anywhere;white-space:normal">'+esc(x.sha256)+'</code>',
      x.alert_ids.length?x.alert_ids.map(a=>'<button class="link" data-file-alert="'+esc(a)+'">#'+esc(a)+' →</button>').join(" "):'<span class="muted">No direct trigger</span>'
    ])):empty("No file hash observations recorded."))+teamPager(items),
    link("Threat intelligence","Manage watchlist"));
}
function teamPager(items) {
  return offset || items.length > 25
    ? `<div class="bar pager"><button data-step="-25" ${offset ? "" : "disabled"}>← Previous</button><span>Page ${offset / 25 + 1}</span><button data-step="25" ${items.length > 25 ? "" : "disabled"}>Next →</button></div>`
    : "";
}
function accountList(items) {
  const list = items.slice(0, 25);
  const roleLabel = r => ({admin:"Administrator", analyst:"SOC Analyst", viewer:"Viewer"}[r] || r);
  return '<div class="metrics team-metrics">' + teamRoles.map((r,i) =>
    metric("Users", roleLabel(r), list.filter(x => x.role === r && x.is_active).length, "Active on this page", i)
  ).join("") + '</div>' +
    card("Operator accounts",
      (list.length ? table(["Operator","Email","Role","Access",""], list.map(x => [
        '<strong>' + esc(x.full_name) + '</strong>' + (x.id === user.id ? '<span class="muted"> · You</span>' : ""),
        esc(x.email), tag(x.role), tag(x.is_active ? "active" : "inactive"),
        x.id === user.id ? '<span class="muted">Protected</span>' : `<button class="link" data-manage-user="${x.id}">Manage access →</button>`
      ])) : empty("No accounts.")) + teamPager(items),
      '<button class="primary" data-create-user>Create user</button>') +
    '<p class="note">Access changes end the affected operator’s sessions. Your own access is protected. Disabled accounts remain in audit history.</p>';
}
function accountAudit(items) {
  const state = x => x ? tag(x.role) + " " + tag(x.is_active ? "active" : "inactive") : "—";
  return card("Account changes",
    (items.length ? table(["Time","Action","Actor","Affected account","Before","After"], items.slice(0,25).map(x => [
      when(x.occurred_at), tag(x.action), "User #" + esc(x.actor_id),
      '<strong>' + esc(x.after?.full_name || "User") + '</strong><span class="rule-name">#' + esc(x.target_id) + ' · ' + esc(x.after?.email) + '</span>',
      state(x.before), state(x.after)
    ])) : empty("No account administration changes recorded yet.")) + teamPager(items)) +
    '<p class="note">Records successful account creation and access changes. Credentials are never included. This is separate from alert investigation history.</p>';
}
function editUser(account) {
  if (!isAdmin() || account?.id === user.id) return;
  const creating = !account;
  const roleOptions = teamRoles.map(r => `<option value="${r}" ${r === (account?.role || "analyst") ? "selected" : ""}>${r}</option>`).join("");
  modal(creating ? "Create operator account" : "Manage account access",
    `<form id="account-editor" class="account-editor">
      ${creating ? '<label>Full name<input name="full_name" required maxlength="120" autocomplete="off"></label><label>Email<input name="email" type="email" maxlength="254" required autocomplete="off"></label><label>Initial password<input name="password" type="password" minlength="15" maxlength="128" required autocomplete="new-password"><small class="muted">15–128 characters. Share securely with the account owner.</small></label>' :
        '<div class="inspect"><b>' + esc(account.full_name) + '</b></div><p class="muted">' + esc(account.email) + '</p>'}
      <label>Role<select name="role">${roleOptions}</select></label>
      ${creating ? "" : '<label>Access<select name="active"><option value="true" ' + (account.is_active ? "selected" : "") + '>Active</option><option value="false" ' + (!account.is_active ? "selected" : "") + '>Disabled</option></select></label><p class="note">Changing role or status revokes existing sessions. Historical assignments are preserved.</p>'}
      <p role="alert" class="warn"></p><button class="primary" type="submit">${creating ? "Create account" : "Save access"}</button>
    </form>`);
  const form = $("#account-editor"), id = inspection;
  form.onsubmit = async e => {
    e.preventDefault();
    if (!isAdmin() || id !== inspection || form.dataset.saving) return;
    const d = new FormData(form), role = d.get("role"), active = d.get("active") === "true";
    if (!creating && role === account.role && active === account.is_active) {
      form.querySelector("[role=alert]").textContent = "No access changes selected.";
      return;
    }
    if (role === "admin" && (creating || account.role !== "admin") && !confirm("Grant full administrator access?")) return;
    if (!creating && !confirm("Change this account’s access and end existing sessions?")) return;
    const payload = creating ? {full_name:d.get("full_name"), email:d.get("email"), password:d.get("password"), role} :
      {version:account.version, role, is_active:active};
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    form.dataset.saving = "1";
    try {
      await api(creating ? "users" : "users/" + account.id + "/access", payload);
      form.reset();
      if (!token || id !== inspection) return;
      dialog.close();
      if (creating) offset = 0;
      load();
    } catch (err) {
      if (id === inspection && dialog.open) form.querySelector("[role=alert]").textContent = err.message;
    } finally {
      if (creating) form.elements.password.value = "";
      btn.disabled = false;
      delete form.dataset.saving;
    }
  };
}

const canWriteCase = () => Boolean(user && ["admin","analyst"].includes(user.role));
const caseCode = id => "INC-" + String(id).padStart(5,"0");
function caseList(items) {
  const shown=items.slice(0,25);
  return '<div class="metrics">' + ["open","investigating","resolved","closed"].map((s,i)=>
    metric("Incidents",s[0].toUpperCase()+s.slice(1),shown.filter(x=>x.status===s).length,"On this page",i)
  ).join("") + '</div>' + card("Incident register",
    (shown.length ? table(["Case / title","Severity","Status","Owner","Alerts","Updated",""],shown.map(c=>[
      '<strong>'+esc(caseCode(c.id))+'</strong><span class="rule-name">'+esc(c.title)+'</span>',
      tag(c.severity),tag(c.status),esc(c.owner_name),num(c.alert_count),when(c.updated_at),
      `<button class="link" data-case="${c.id}">Open case →</button>`
    ])) : empty("No matching incidents.")) + teamPager(items),
    canWriteCase() ? '<button class="primary" data-new-case>New incident</button>' : "") +
    '<p class="note">Incidents group existing alerts and preserve their source evidence. Alert lifecycle and incident lifecycle are separate.</p>';
}
function parseAlertIds(raw) {
  const ids = raw.split(/[,\s]+/).filter(Boolean).map(x=>/^\d+$/.test(x) ? +x : NaN);
  if (!ids.length || ids.length>50 || ids.some(x=>!Number.isSafeInteger(x) || x<1) || new Set(ids).size!==ids.length)
    throw Error("Enter 1–50 distinct positive alert IDs.");
  return ids;
}
function newCase(alert=null) {
  if (!canWriteCase()) return;
  modal("Create incident", `<form id="inc-create" class="account-editor">
    <label>Incident title<input name="title" maxlength="160" required value="${alert?esc(ruleTitle(alert.rule_id)):""}"></label>
    <label>Observations<textarea name="description" maxlength="2000" required placeholder="Describe why these alerts belong to the same incident."></textarea></label>
    <label>Priority / severity<select name="severity">${levels.map(x=>`<option ${x===(alert?.severity||"medium")?"selected":""}>${x}</option>`).join("")}</select></label>
    <div id="recent-alerts" class="note">Loading recent alerts…</div>
    <label>Linked alert IDs<input name="alert_ids" required maxlength="1000" placeholder="Example: 12, 15" value="${alert?alert.id:""}"><small>Choose recent alerts or enter known numeric alert IDs separated by commas.</small></label>
    <p role="alert" class="warn"></p><button type="submit" class="primary">Create incident</button></form>`);
  const form=$("#inc-create"), id=inspection;
  api("alerts?limit=10").then(alerts=>{
    if(id!==inspection||!dialog.open)return;
    const region=$("#recent-alerts");
    region.innerHTML=alerts.length?'<small>Recent recorded alerts</small><div class="case-choices">'+alerts.map(a=>`<button type="button" data-pick-id="${a.id}">#${a.id} · ${esc(a.rule_id)} · ${esc(a.target)}</button>`).join("")+'</div>':"No recent alerts. Enter an existing alert ID.";
    region.querySelectorAll("[data-pick-id]").forEach(btn=>btn.onclick=()=>{
      const field=form.elements.alert_ids;
      const values=field.value.split(/[,\s]+/).filter(Boolean);
      if(!values.includes(btn.dataset.pickId)) values.push(btn.dataset.pickId);
      field.value=values.join(", ");
    });
  }).catch(()=>{if(id===inspection&&dialog.open) $("#recent-alerts").textContent="Recent alerts unavailable. Enter known IDs.";});
  form.onsubmit=async e=>{
    e.preventDefault();
    const btn=form.querySelector("button[type=submit]");
    if(btn.disabled||!canWriteCase())return;
    btn.disabled=true;
    try {
      const d=new FormData(form);
      const result=await api("incidents",{title:d.get("title"),description:d.get("description"),severity:d.get("severity"),alert_ids:parseAlertIds(d.get("alert_ids"))});
      if(id!==inspection||!token)return;
      dialog.close();go("Incidents");inspectCase(result.id);
    }catch(err){if(id===inspection&&dialog.open)form.querySelector("[role=alert]").textContent=err.message;}
    finally{btn.disabled=false;}
  };
}
const caseStatus = {open:["investigating"],investigating:["resolved"],resolved:["closed","investigating"],closed:["investigating"]};
async function inspectCase(caseId) {
  modal(caseCode(caseId),"Loading incident…");
  dialog.classList.add("alert-dialog");
  const id=inspection, body=$("#detail"), path="incidents/"+caseId;
  try {
    const [c,history,people]=await Promise.all([api(path),api(path+"/history?limit=50"),isAdmin()?api("alerts/assignees"):[]]);
    if(id!==inspection||!dialog.open||!token)return;
    await enrich(c.alerts.map(alertIP));
    if(id!==inspection||!dialog.open||!token)return;
    body.innerHTML='<section class="alert-summary"><div><small>'+esc(caseCode(c.id))+'</small><h2>'+esc(c.title)+'</h2></div><div>'+tag(c.severity)+' '+tag(c.status)+'</div></section>'+
      row("Owner",esc(c.owner_name))+row("Opened",when(c.created_at))+row("Last updated",when(c.updated_at))+
      '<h3>Observations</h3><p class="case-description">'+esc(c.description)+'</p>'+
      '<h3>Linked alerts ('+c.alert_count+')</h3>'+
      table(["Alert / rule","Severity","Source","Status",""],c.alerts.map(a=>[
        '#'+a.id+' · '+esc(a.rule_id),tag(a.severity),sourceText(a),tag(a.status),
        `<button class="link" data-case-alert="${a.id}">Review →</button>`
      ]))+
      '<h3>Investigation history · latest '+history.length+'</h3>'+
      '<ol class="action-timeline">'+history.map(h=>'<li><div class="action-meta"><strong>'+esc(h.action.replaceAll("_"," "))+'</strong><span>'+esc(when(h.occurred_at))+'</span></div><span class="muted">'+esc(h.actor_name)+'</span>'+
        (h.before?.status!==h.after.status&&h.before?'<div>'+esc(h.before.status)+' → '+esc(h.after.status)+'</div>':"")+
        (h.before?.owner_id!==h.after.owner_id&&h.before?'<div>Owner #'+esc(h.before.owner_id)+' → #'+esc(h.after.owner_id)+'</div>':"")+
        (h.before?.severity!==h.after.severity&&h.before?'<div>'+esc(h.before.severity)+' → '+esc(h.after.severity)+'</div>':"")+
        (h.action==="link"?'<div>Linked alert IDs: '+esc(h.after.alert_ids.join(", "))+'</div>':"")+
        (h.note?'<p>'+esc(h.note)+'</p>':"")+'</li>').join("")+'</ol>';
    if(!canWriteCase()||(!isAdmin()&&c.owner_id!==user.id))return;
    const actions=["note","status",...(c.status==="closed"?[]:["severity","link",...(isAdmin()?["assign"]:[])])];
    body.insertAdjacentHTML("beforeend",`<form id="case-act" class="account-editor"><label>Action<select name="action">${options(actions)}</select></label><label data-field="status">New status<select name="status">${options(caseStatus[c.status])}</select></label><label data-field="severity">Severity<select name="severity">${options(levels)}</select></label><label data-field="assign">New owner<select name="owner_id">${people.map(p=>`<option value="${p.id}">${esc(p.full_name)}</option>`).join("")}</select></label><label data-field="link">Additional alert IDs<input name="alert_ids" maxlength="1000" placeholder="Example: 12, 15"></label><label>Investigation note / rationale<textarea name="note" required maxlength="2000"></textarea></label><p role="alert" class="warn"></p><button class="primary" type="submit">Record action</button></form>`);
    const form=$("#case-act");
    const fields=()=>form.querySelectorAll("[data-field]").forEach(label=>label.hidden=label.dataset.field!==form.elements.action.value);
    form.elements.action.onchange=fields;fields();
    form.onsubmit=async e=>{
      e.preventDefault();
      const btn=form.querySelector("button[type=submit]");if(btn.disabled)return;
      btn.disabled=true;
      try{
        const d=new FormData(form), action=d.get("action"), data={action,version:c.version,note:d.get("note")};
        if(action==="status")data.status=d.get("status");
        if(action==="severity")data.severity=d.get("severity");
        if(action==="assign")data.owner_id=Number(d.get("owner_id"));
        if(action==="link")data.alert_ids=parseAlertIds(d.get("alert_ids"));
        await api(path+"/actions",data);
        if(id!==inspection||!token)return;
        if(page==="Incidents")load();
        inspectCase(c.id);
      }catch(err){if(id===inspection&&dialog.open)form.querySelector("[role=alert]").textContent=err.message;}
      finally{btn.disabled=false;}
    };
  }catch(err){if(id===inspection&&dialog.open)body.textContent=err.message;}
}
async function load() {
  const id = ++seq,
    h = period.value,
    q = "?hours=" + h;
  busy = true;
  $("#error").hidden = true;
  $("#sync").textContent = "Updating";
  $("#refresh").disabled = true;
  try {
    let html, events;
    if (
      ["Overview", "Network", "Events", "Assets", "Collectors"].includes(page)
    ) {
      await inventory(id);
      if (id !== seq) return;
    }
    if (page === "Network") {
      const params = new URLSearchParams({limit:26,offset});
      if (filters.firstChild) for (const [k,v] of new FormData(filters.firstChild)) if (v) params.set(k,v);
      const [latest,observations] = await Promise.all([api("events?limit=100"),api("network/observations?"+params)]);
      if (id !== seq) return;
      await enrich([...latest.map(source),...observations.flatMap(x=>[x.source_ip,x.destination_ip,x.local_ip,x.remote_ip])]);
      if (id !== seq) return;
      html = networkList(latest,observations);
    } else if (page === "Overview") {
      const [o, e] = await Promise.all([
        api("analytics/overview"),
        api("analytics/events" + q + "&interval=" + (h > 24 ? "day" : "hour")),
      ]);
      if (id !== seq) return;
      html = overview(o, e);
      events = e;
    } else if (page === "Retention") {
      const days = filters.firstChild.elements.days.value;
      const params = new URLSearchParams({days});
      const data = await api("retention/preview?" + params);
      if (id !== seq) return;
      html = retentionView(data);
    } else if (page === "Threat hunting") {
      if (!hunting) throw Error("Set search filters and select Search events.");
      const request = hunting;
      const cursor = request.cursors[request.index];
      const data = await api("events/hunt", {...request.query, ...(cursor ? {cursor} : {})});
      if (id !== seq || request !== hunting) return;
      rows = data.items;
      request.cursors[request.index] = data.page_cursor;
      request.next = data.next_cursor;
      html = huntList(data, request.query, request.index+1, titleFor);
    } else if (page === "Escalations") {
      const params = new URLSearchParams({limit:25,offset});
      if (filters.firstChild) for (const [k,v] of new FormData(filters.firstChild)) if (v) params.set(k,v);
      const data = await api("escalations?" + params);
      if (id !== seq) return;
      rows = data.items;
      html = escalationList(data, offset, 25);
    } else if (page === "Notifications") {
      const unreadOnly = filters.firstChild?.elements.unread_only.value === "true";
      const params = new URLSearchParams({limit: notificationPageSize, offset, unread_only: unreadOnly});
      const data = await api("notifications?" + params);
      if (id !== seq) return;
      rows = data.items;
      notifications.epoch++;
      notifications.count = data.unread_count;
      setNotificationBadge(data.unread_count);
      html = notificationList(data, offset, notificationPageSize, unreadOnly);
    } else if (page === "File observations") {
      const params=new URLSearchParams({limit:26,offset});
      if(filters.firstChild)for(const [k,v] of new FormData(filters.firstChild))if(v)params.set(k,v);
      const items=await api("threat-intelligence/file-observations?"+params);
      if(id!==seq)return;
      rows=items;html=fileList(items);
    } else if (page === "Threat intelligence") {
      const items=await api("threat-intelligence?"+new URLSearchParams({limit:26,offset}));
      if(id!==seq)return;
      rows=items; html=intelligenceList(items);
    } else if (page === "Incidents") {
      const params = new URLSearchParams({limit:26,offset});
      if (filters.firstChild) for (const [k,v] of new FormData(filters.firstChild)) if (v) params.set(k,v);
      const items = await api("incidents?"+params);
      if (id !== seq) return;
      rows=items; html=caseList(items);
    } else if (page === "Users" || page === "Admin audit") {
      if (!isAdmin()) throw Error("Administrator access required.");
      const items = await api((page === "Users" ? "users" : "users/activity") + "?limit=26&offset=" + offset);
      if (id !== seq) return;
      rows = items;
      html = page === "Users" ? accountList(items) : accountAudit(items);
    } else if (page === "ATT&CK coverage") {
      html = attackCoverage(await api("analytics/attack" + q));
    } else if (page === "Analytics") {
      html = insights(
        ...(await Promise.all([
          api("analytics/alerts" + q),
          api("analytics/response" + q),
        ])),
      );
    } else if (page === "Analysts") {
      const { actors } = await api("analytics/analysts" + q);
      html = card(
        "Actions by operator",
        actors.length
          ? table(
              ["Actor ID", "Total", "Actions"],
              actors.map((x) => [
                x.actor_id,
                x.total,
                esc(
                  Object.entries(x.actions)
                    .map(([k, v]) => k + " × " + v)
                    .join(" · "),
                ),
              ]),
            )
          : empty("No analyst actions in this period."),
      );
    } else {
      const params = new URLSearchParams({ limit: 26, offset });
      if (filters.firstChild)
        for (const [k, v] of new FormData(filters.firstChild))
          if (v) params.set(k, v);
      const items = await api(page.toLowerCase() + "?" + params);
      if (id !== seq) return;
      const list = page === "Assets" ? items.map(decorate) : items;
      await enrich(list.map((x) => (page === "Assets" ? x.ip : source(x))));
      if (id !== seq) return;
      rows = list;
      html = listing(list);
    }
    if (id !== seq) return;
    content.innerHTML = html;
    mount();
    if (page === "Threat intelligence") bindIntelLookup();
    if (events) bindChart(events);
    if (devices.length === 100 || sensors.length === 100)
      if ($(".geoBox"))
        $(".geoBox").insertAdjacentHTML(
          "afterend",
          '<p class="note">Map and topology show up to 100 assets and 100 collectors.</p>',
        );
    $("#sync").className = "";
    $("#sync").textContent = "Updated " + new Date().toTimeString().slice(0, 8);
  } catch (err) {
    if (id !== seq) return;
    $("#error").hidden = false;
    $("#error").textContent = err.message;
    $("#sync").className = "warn";
    $("#sync").textContent = "Update failed";
    content.replaceChildren();
  } finally {
    if (id === seq) {
      busy = false;
      $("#refresh").disabled = false;
    }
  }
}
let inspection = 0;
async function inspect(item, success = false, fromFeed = false) {
  const id = ++inspection,
    body = $("#detail");
  $("#subject").textContent = (fromFeed || page === "Alerts" ? "Alert " : page + " / ") + "#" + item.id;
  body.innerHTML = "Loading…";
  dialog.classList.toggle("alert-dialog", fromFeed || page === "Alerts");
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
  if (!fromFeed && page !== "Alerts") {
    inspectRecord(item, page);
    return;
  }
  const path = "alerts/" + item.id;
  try {
    const writer = user.role === "admin" || user.role === "analyst";
    const [alert, ev, hist, people] = await Promise.all([
      api(path),
      api(path + "/evidence"),
      api(path + "/history?limit=100"),
      writer ? api("alerts/assignees") : [],
    ]);
    if (id !== inspection || !token || !dialog.open) return;
    await enrich([alertIP(alert), ...ev.events.map(source)]);
    if (id !== inspection || !token || !dialog.open) return;
    const o = alert.origin;
    const operatorName = actorId => actorId == null ? "Unassigned" :
      people.find(p => p.id === actorId)?.full_name ??
      (user?.id === actorId ? user.full_name : "User #" + actorId);
    body.innerHTML =
      (success ? '<p class="action-success" role="status">Change saved.</p>' : "") +
      '<section class="alert-summary"><div><small>' + esc(alert.rule_id) + '</small><h2>' + esc(ruleTitle(alert.rule_id)) + '</h2></div><div class="alert-summary-tags">' + tag(alert.severity) + " " + tag(alert.status) + '</div></section>' +
      row("Classification", alert.classification ? tag(alert.classification) : "Pending review") +
      row("Target", esc(alert.target)) +
      row(
        "Monitored computer",
        esc(o?.endpoint || "Asset #" + alert.asset_id),
      ) +
      row("Source IP / country or scope", sourceText(alert)) +
      row(
        "Source field",
        {
          rule: "Detection rule",
          trigger: "Trigger event",
          conflict: "Conflicting sources",
          missing: "No usable source IP",
        }[o?.basis] || "Alert record",
      ) +
      row("Reported workstation", esc(o?.workstation)) +
      row(
        "Trigger event",
        o?.event_id
          ? esc(o.event_id) + " · evidence #" + esc(o.event_row_id)
          : "—",
      ) +
      row("Trigger time", when(alert.triggered_at)) +
      row("Detected", when(alert.detected_at)) +
      row("Owner", esc(operatorName(alert.assignee_id))) +
      attackSection(alert.attack) +
      (alert.rule_id === "CNX-008" ? matchSection(alert.intel_matches) : "") +
      (ev.events.length
        ? table(
            ["Evidence ID", "Event", "Source IP", "Event time"],
            ev.events.map((x) => [
              esc(x.id),
              esc(x.event_id) + " · " + esc(labels[x.event_id] || "Event"),
              ipLink(source(x)),
              when(x.event_time),
            ]),
          )
        : '<p class="note">No evidence rows returned.</p>') +
      (ev.missing_ids?.length ? '<p class="warn">Missing evidence references: ' + esc(ev.missing_ids.join(", ")) + "</p>" : "") +
      "<details><summary>Evidence (" +
      ev.events.length +
      ")</summary>" +
      pretty(ev) +
      "</details><details><summary>Alert fields</summary>" +
      pretty(alert) +
      '</details><details class="alert-history"><summary>Investigation history (' +
      (hist.length < alert.version ? "first " : "") + hist.length +
      " actions)</summary>" +
      (hist.length ? '<ol class="action-timeline">' + hist.map(x =>
        '<li><div class="action-meta"><strong>' + esc(x.action.replaceAll("_"," ")) + '</strong><span>' + esc(when(x.occurred_at)) + '</span></div><span class="muted">' + esc(operatorName(x.actor_id)) + '</span>' +
        (x.before?.status && x.after?.status && x.before.status !== x.after.status
          ? '<div class="action-transition">' + esc(x.before.status) + ' → ' + esc(x.after.status) + '</div>' : '') +
        (x.note ? '<p>' + esc(x.note) + '</p>' : '') + '</li>'
      ).join("") + '</ol>' : '<p class="note">No analyst actions recorded.</p>') +
      "</details>";
    body.querySelector(".alert-summary").insertAdjacentHTML("afterend", '<div class="tools alert-export"><button type="button" class="primary" id="export-alert-pdf">Download PDF report</button><span id="export-report-status" role="status" class="muted"></span></div>');
    if (writer) {
      const btn=document.createElement("button");btn.type="button";btn.textContent="Create incident";
      btn.onclick=()=>newCase(alert);
      body.querySelector(".alert-export").append(btn);
    }
    const download = body.querySelector("#export-alert-pdf");
    const reportStatus = body.querySelector("#export-report-status");
    download.onclick = async () => {
      download.disabled = true;
      reportStatus.textContent = "Preparing evidence snapshot…";
      try {
        const session = token, operator = user;
        const [fresh, evidence] = await Promise.all([api(path), api(path+"/evidence")]);
        const history = [];
        for(let start=0; start<=10000; start+=100) {
          const batch = await api(path+"/history?limit=100&offset="+start);
          history.push(...batch);
          if(batch.length<100) break;
          if(start===10000) throw Error("History exceeds export limit.");
        }
        const last = await api(path);
        if(fresh.version!==last.version || history.length!==fresh.version || history.some((h,i)=>h.version!==i+1)) throw Error("Alert changed during export. Retry.");
        const ip = alertIP(fresh);
        await enrich([ip]);
        if(id!==inspection || !session || session!==token || !dialog.open) return;
        const info = ipInfo.get(ip);
        const location = info ? {scope:info.scope,country:nation(info.cc)} : null;
        const bytes = createAlertPdf({alert:fresh,evidence,history,people,operator,location});
        const blob = new Blob([bytes], {type:"application/pdf"});
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href=url;
        a.download="CYBERNEX_Alert_"+fresh.id+"_v"+fresh.version+".pdf";
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
        reportStatus.textContent="Report prepared. Review before sharing.";
      } catch(err) {
        if(id===inspection && dialog.open) reportStatus.textContent=err.message;
      } finally {download.disabled=false;}
    };
    if (
      !writer ||
      (user.role !== "admin" &&
        alert.assignee_id &&
        alert.assignee_id !== user.id)
    )
      return;
    const actions = ["resolved", "closed"].includes(alert.status)
      ? ["reopen"]
      : [
          "note",
          "assign",
          "severity",
          ...(alert.assignee_id ? ["unassign"] : []),
          ...({
            open: ["acknowledge"],
            acknowledged: ["investigate"],
            investigating: alert.assignee_id
              ? ["resolve", "false_positive"]
              : [],
          }[alert.status] || []),
        ];
    body.insertAdjacentHTML(
      "beforeend",
      `<form id="act"><div class="tools"><select aria-label="Action" id="action">${options(actions)}</select><select aria-label="Assignee" id="owner" hidden>${people
        .filter((p) => user.role === "admin" || p.id === user.id)
        .map(
          (p) =>
            '<option value="' + p.id + '">' + esc(p.full_name) + "</option>",
        )
        .join(
          "",
        )}</select><select aria-label="Severity" id="level" hidden>${options(levels)}</select></div><textarea placeholder="Investigation note" aria-label="Investigation note" maxlength="2000"></textarea><button class="primary">Save action</button><p role="alert"></p></form>`,
    );
    const act = $("#act"),
      action = $("#action"),
      note = $("#act textarea");
    action.onchange = () => {
      $("#owner").hidden = action.value !== "assign";
      $("#level").hidden = action.value !== "severity";
      note.required = [
        "reopen",
        "note",
        "resolve",
        "severity",
        "false_positive",
      ].includes(action.value);
    };
    action.onchange();
    act.onsubmit = async (e) => {
      e.preventDefault();
      const data = { action: action.value, version: alert.version };
      if (note.value.trim()) data.note = note.value.trim();
      if (data.action === "severity") data.severity = $("#level").value;
      if (data.action === "assign")
        data.assignee_id = Number($("#owner").value);
      act.querySelector("button").disabled = true;
      try {
        await api(path + "/actions", data);
        if (token && (fromFeed || page === "Alerts")) {
          poll();
          if (page === "Alerts" || page === "Overview" || page === "Escalations") load();
          if (dialog.open && id === inspection) inspect(item, true, fromFeed);
        }
      } catch (err) {
        act.querySelector("p").textContent = err.message;
        act.querySelector("button").disabled = false;
      }
    };
  } catch (err) {
    if (id === inspection) body.textContent = err.message;
  }
}
