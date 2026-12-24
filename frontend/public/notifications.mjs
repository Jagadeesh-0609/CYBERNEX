import { ruleTitle } from "./report.mjs";

const escape = value => String(value ?? "—").replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const formatTime = value => value ? new Date(value).toLocaleString() : "—";
const allowedLevels = new Set(["low", "medium", "high", "critical"]);
const allowedStatus = new Set(["open", "acknowledged", "investigating", "resolved", "closed"]);

export function badgeState(count, unavailable = false) {
  if (unavailable || !Number.isSafeInteger(count) || count < 0)
    return { text: "—", label: "Alert notifications: count unavailable", active: false };
  return { text: count > 99 ? "99+" : String(count),
    label: "Alert notifications: " + count + " unread", active: count > 0 };
}

export function notificationList(data, offset = 0, pageSize = 25, unreadOnly = false) {
  const items = data.items;
  const summary = escape(data.unread_count) + " unread · recent " + escape(data.window_days) + " days";
  const valid = items.filter(item => Number.isSafeInteger(item.alert_id) && item.alert_id > 0);
  const rows = valid.map(item => {
    const id = String(item.alert_id);
    const level = allowedLevels.has(item.severity) ? item.severity : "unknown";
    const status = allowedStatus.has(item.status) ? item.status : "unknown";
    return '<li class="notification-item' + (item.read_at ? "" : " unread") + '">' +
      '<div class="notification-main"><div class="notification-meta"><span class="notification-state">' +
      (item.read_at ? "Read" : "Unread") + '</span><span>' + escape(formatTime(item.detected_at)) +
      '</span></div><strong>' + escape(ruleTitle(item.rule_id)) + '</strong><div class="notification-meta">' +
      '<span>' + escape(item.rule_id) + ' · Alert #' + id + ' · Asset #' + escape(item.asset_id) +
      '</span><span class="tag ' + level + '">' + escape(level) + '</span><span class="tag ' + status +
      '">' + escape(status.replaceAll("_", " ")) + '</span></div></div><div class="notification-actions">' +
      (item.read_at ? '' : '<button data-notification-read="' + id + '">Mark read</button>') +
      '<button class="link" data-notification-review="' + id + '">Review alert →</button></div></li>';
  }).join("");
  const pager = '<div class="notification-pagination">' +
    (offset > 0 ? '<button data-step="' + (-Math.min(offset, pageSize)) + '">Previous</button>' : '') +
    (data.has_more ? '<button data-step="' + pageSize + '">Next</button>' : '') + '</div>';
  return '<article><div class="bar"><h2>Alert inbox</h2><span class="muted">' + summary +
    '</span></div><p class="note">Read status is personal and does not acknowledge or resolve an alert.</p>' +
    (rows ? '<ul class="notification-list">' + rows + '</ul>' :
      '<p class="notification-empty">' + (unreadOnly ? "No unread notifications on this page." : "No notifications on this page.") + '</p>') +
    pager + '</article>';
}
