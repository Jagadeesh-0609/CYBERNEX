import { ruleTitle } from "./report.mjs";

const escape = value => String(value ?? "—").replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const clock = value => value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString() : "—";
const labels = new Map([
  ["overdue", "Overdue"], ["due_soon", "Due soon"], ["on_track", "On track"],
  ["unavailable", "Unavailable"], ["acknowledged", "Acknowledged"],
]);
const levels = new Set(["critical", "high", "medium", "low"]);
const statuses = new Set(["open", "acknowledged", "investigating"]);
const badge = state => '<span class="sla-chip ' + (labels.has(state) ? state : "unavailable") + '">' +
  (labels.get(state) || "Unavailable") + '</span>';
const tag = (value, allowed) => '<span class="tag ' + (allowed.has(value) ? value : "unknown") + '">' +
  escape(allowed.has(value) ? value : "unknown") + '</span>';
const duration = value => Number.isSafeInteger(value) && value > 0 ?
  (value % 60 === 0 ? (value / 60) + " h" : value + " min") : "—";

export function escalationList(data, offset = 0, pageSize = 25) {
  const breakdown = data.summary.by_state;
  const stats = [
    ["Active alerts", data.summary.total], ["Overdue", breakdown.overdue],
    ["Due soon", breakdown.due_soon], ["On track", breakdown.on_track],
    ["Unavailable", breakdown.unavailable],
  ].map(([label, count]) => '<div><span>' + label + '</span><strong>' + escape(count) + '</strong></div>').join("");
  const policy = data.policy.map(p => '<tr><td>' + tag(p.severity, levels) + '</td><td>' +
    duration(p.acknowledgement_minutes) + '</td><td>' + duration(p.resolution_minutes) + '</td></tr>').join("");
  const rows = data.items.filter(x => Number.isSafeInteger(x.alert_id) && x.alert_id > 0).map(x => {
    const id = x.alert_id;
    const owner = Number.isSafeInteger(x.assignee_id) && x.assignee_id > 0 ? "User #" + x.assignee_id : "Unassigned";
    return '<li class="sla-item"><div class="sla-item-heading"><div><strong>' + escape(ruleTitle(x.rule_id)) +
      '</strong><div class="notification-meta">' + escape(x.rule_id) + ' · Alert #' + id + ' · Asset #' +
      escape(x.asset_id) + ' ' + tag(x.severity, levels) + ' ' + tag(x.status, statuses) +
      ' <span>' + owner + '</span></div></div>' + badge(x.state) + '</div>' +
      '<div class="sla-times"><div><span>Cycle started</span><strong>' + escape(clock(x.cycle_start)) + '</strong></div>' +
      '<div><span>Acknowledgement target</span><strong>' + escape(clock(x.acknowledgement_due)) + '</strong>' + badge(x.acknowledgement_state) + '</div>' +
      '<div><span>Resolution target</span><strong>' + escape(clock(x.resolution_due)) + '</strong>' + badge(x.resolution_state) + '</div>' +
      '</div><button class="link" data-escalation-review="' + id + '">Review alert →</button></li>';
  }).join("");
  return '<article><div class="bar"><h2>Current-cycle SLA overview</h2><span class="muted">As of ' +
    escape(clock(data.as_of_utc)) + '</span></div><div class="sla-stats">' + stats + '</div>' +
    '<p class="note">All active alerts · ' + escape(data.summary.acknowledgement_overdue) +
    ' acknowledgement overdue · ' + escape(data.summary.resolution_overdue) +
    ' resolution overdue. An alert may count in both.</p>' +
    '<details class="sla-policy"><summary>Local SLA targets and escalation rules</summary>' +
    '<div class="scroll"><table><thead><tr><th>Severity</th><th>Acknowledge</th><th>Resolve</th></tr></thead><tbody>' + policy +
    '</tbody></table></div><p class="note">Targets start at detection or latest reopen. Due soon: ' +
    escape(data.warning_minutes.acknowledgement) + ' minutes before acknowledgement or ' +
    escape(data.warning_minutes.resolution) + ' minutes before resolution. Current severity sets targets. ' +
    'Acknowledged means no pending acknowledgement, not proof of meeting its target.</p>' +
    '<p class="note">Local operational targets only. Escalation is queue priority, not automatic alert changes or external delivery.</p></details></article>' +
    '<article><div class="bar"><h2>Escalation work queue</h2><span class="muted">Filtered results · use Refresh to update</span></div>' +
    (rows ? '<ul class="sla-list">' + rows + '</ul>' : '<p class="notification-empty">No active alerts match these filters.</p>') +
    '<div class="notification-pagination">' +
    (offset > 0 ? '<button data-step="' + (-Math.min(offset, pageSize)) + '">Previous</button>' : '') +
    (data.has_more && offset+pageSize <= 100000 ? '<button data-step="' + pageSize + '">Next</button>' : '') +
    '</div></article>';
}
