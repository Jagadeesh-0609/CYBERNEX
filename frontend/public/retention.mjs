const esc = value => String(value ?? "—").replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const n = value => Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString("en-US") : "—";
const time = value => value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString() : "—";

export function retentionForm() {
  return '<form class="tools"><label class="retention-age">Retention age (days)<input name="days" type="number" value="90" min="1" max="3650" step="1" required></label>' +
    '<button class="primary">Preview</button><button type="button" id="reset">Reset</button></form>';
}
export function retentionView(data) {
  const countsValid = Number.isSafeInteger(data.raw_events) && data.raw_events >= 0 &&
    Number.isSafeInteger(data.aggregated_events) && data.aggregated_events >= 0;
  const match = countsValid && data.raw_events === data.aggregated_events;
  const stats = [["Stored raw events",data.raw_events],["Aggregated events",data.aggregated_events],
    ["Eligible for archive copy",data.eligible_events],["Old event, recent receipt",data.deferred_recent_receipt]]
    .map(([label,value])=>'<div><span>'+label+'</span><strong>'+esc(n(value))+'</strong></div>').join("");
  return '<article><div class="bar"><h2>Event retention preview</h2><span class="muted">As of '+esc(time(data.as_of_utc))+'</span></div>' +
    '<div class="sla-stats">'+stats+'</div><p class="note">Raw / aggregate integrity: <strong>'+
    (countsValid ? (match ? 'Counts match' : 'Counts differ — investigate before maintenance') : 'Unavailable')+'</strong></p>' +
    '<div class="row"><span class="muted">Preview age</span><b>'+esc(n(data.days))+' days</b></div>'+
    '<div class="row"><span class="muted">Cutoff (local time, exclusive)</span><span>'+esc(time(data.cutoff_utc))+'</span></div>'+
    '<div class="row"><span class="muted">Oldest event (local time)</span><span>'+esc(time(data.oldest_event_utc))+'</span></div>'+
    '<div class="row"><span class="muted">Newest event (local time)</span><span>'+esc(time(data.newest_event_utc))+'</span></div>'+
    '<p class="note">Only events whose recorded time and receipt time are both older than the cutoff qualify. Recently ingested backdated events are deferred.</p></article>'+
    '<article><div class="bar"><h2>Local archival</h2><span class="tag">Copy only</span></div>'+
    '<p>Export archives explicitly using the local retention CLI and verify their integrity before relying on them. The archive includes original event identifiers, recorded metadata and event data.</p>'+
    '<p class="note">Preview does not save a policy. No automatic schedule, browser export, deletion or storage reclamation is enabled. Existing alerts, detector replay and analytics continue to use online evidence.</p>'+
    '<p class="note">Archives contain sensitive evidence and are not encrypted by this utility. Keep them in an access-controlled location outside the repository.</p></article>';
}
