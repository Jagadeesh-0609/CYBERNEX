import { test } from "node:test";
import assert from "node:assert/strict";
import { escalationList } from "./public/escalations.mjs";

const row = {alert_id:2,rule_id:"CNX-004",asset_id:1,severity:"medium",status:"open",assignee_id:null,
  cycle_start:"2026-12-23T06:30:00Z",acknowledgement_due:"2026-12-23T08:30:00Z",
  resolution_due:"2026-12-24T06:30:00Z",acknowledgement_state:"overdue",resolution_state:"overdue",state:"overdue"};
const fixture = {as_of_utc:"2026-12-24T07:00:00Z", summary:{total:1,by_state:{overdue:1,due_soon:0,on_track:0,unavailable:0},
  acknowledgement_overdue:1,resolution_overdue:1},policy:[{severity:"medium",acknowledgement_minutes:120,resolution_minutes:1440}],
  warning_minutes:{acknowledgement:5,resolution:60},items:[row],has_more:false};

test("current-cycle targets and escalation work queue use existing alert review",()=>{
  const html=escalationList(fixture);
  assert.match(html,/User account deleted/);
  assert.match(html,/data-escalation-review="2"/);
  assert.match(html,/sla-chip overdue/);
  assert.match(html,/1 acknowledgement overdue/);
  assert.match(html,/1 resolution overdue/);
  assert.match(html,/2 h/);
  assert.match(html,/24 h/);
  assert.match(html,/Unassigned/);
  assert.doesNotMatch(html,/data-notification-read|Mark read/);
});
test("acknowledged isn't a historical compliance claim",()=>{
  const html=escalationList({...fixture,items:[{...row,status:"investigating",assignee_id:7,acknowledgement_state:"acknowledged",state:"due_soon",resolution_state:"due_soon"}]});
  assert.match(html,/sla-chip acknowledged">Acknowledged/);
  assert.match(html,/User #7/);
  assert.match(html,/not proof of meeting its target/);
});
test("escaping, invalid clocks, and untrusted classes",()=>{
  const html=escalationList({...fixture,items:[{...row,rule_id:"<img src=x>",asset_id:"<script>",severity:'" onclick="evil',status:'<bad>',state:"<svg>",cycle_start:"invalid"}]});
  assert.doesNotMatch(html,/<img|<script|onclick=|<svg>/);
  assert.match(html,/sla-chip unavailable/);
  assert.match(html,/&#60;script&#62;/);
  assert.doesNotMatch(html,/Invalid Date/);
});
test("empty filters, pagination, and invalid alert ids",()=>{
  assert.match(escalationList({...fixture,items:[]}),/No active alerts match/);
  const html=escalationList({...fixture,has_more:true,items:[{...row,alert_id:"bad"}]},25);
  assert.match(html,/data-step="-25"/);
  assert.match(html,/data-step="25"/);
  assert.doesNotMatch(html,/data-escalation-review/);
  assert.doesNotMatch(escalationList({...fixture,has_more:true},100000),/data-step="25"/);
});
