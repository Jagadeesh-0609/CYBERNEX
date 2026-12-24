import { test } from "node:test";
import assert from "node:assert/strict";
import { retentionForm, retentionView } from "./public/retention.mjs";

const data={mode:"copy_only",days:90,as_of_utc:"2026-12-24T07:00:00Z",cutoff_utc:"2026-09-25T07:00:00Z",
  raw_events:14215,aggregated_events:14215,eligible_events:0,deferred_recent_receipt:0,
  oldest_event_utc:"2026-12-22T07:00:00Z",newest_event_utc:"2026-12-24T07:00:00Z",deletion_enabled:false};
test("retention age is bounded and preview-only",()=>{
  const html=retentionForm();
  assert.match(html,/value="90" min="1" max="3650"/);
  assert.match(html,/Preview/);
  assert.doesNotMatch(html,/Delete|Purge|Save policy/);
});
test("counts, cutoff and archive limitations are shown",()=>{
  const html=retentionView(data);
  assert.match(html,/14,215/);
  assert.match(html,/Counts match/);
  assert.match(html,/Eligible for archive copy/);
  assert.match(html,/Copy only/);
  assert.match(html,/No automatic schedule, browser export, deletion or storage reclamation/);
});
test("mismatched and unavailable counts aren't asserted as healthy",()=>{
  assert.match(retentionView({...data,aggregated_events:14214}),/Counts differ/);
  assert.match(retentionView({...data,raw_events:null}),/Unavailable/);
  assert.doesNotMatch(retentionView({...data,raw_events:null,aggregated_events:null}),/Counts match/);
});
test("empty database, invalid timestamps and hostile values are safely displayed",()=>{
  const html=retentionView({...data,raw_events:0,aggregated_events:0,oldest_event_utc:null,newest_event_utc:"<img>",days:"<script>"});
  assert.match(html,/Counts match/);
  assert.doesNotMatch(html,/<img>|<script>|Invalid Date/);
});
