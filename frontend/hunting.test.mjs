import { test } from "node:test";
import assert from "node:assert/strict";
import { huntPreset, huntForm, buildHuntQuery, huntList, huntDetails } from "./public/hunting.mjs";

const now=new Date("2026-12-24T07:00:00Z");
const f={window:"24",scope:"account",match:"exact",keyword:" Alice ",event_id:"4625",level:"0"};
const query=buildHuntQuery(f,now);
const event={id:3,event_id:4625,event_time:now.toISOString(),received_at:now.toISOString(),computer:"<img>",asset_id:1,
  collector_id:2,channel:"Security",provider:"Provider",level:0,record_id:5,event_data:{TargetUserName:"<script>"}};
test("relative window, numeric zero and scoped literal values",()=>{
  assert.deepEqual(query,{start_utc:"2026-12-23T07:00:00.000Z",end_utc:"2026-12-24T07:00:00.000Z",limit:25,
    event_id:4625,level:0,keyword:"Alice",scope:"account",match:"exact"});
  assert.equal(buildHuntQuery({window:"720"},now).start_utc,"2026-11-24T07:00:00.000Z");
});
test("custom window converts local dates to UTC and validates span",()=>{
  const start="2026-12-23T10:00",end="2026-12-24T10:00";
  const custom=buildHuntQuery({window:"custom",start,end});
  assert.equal(custom.start_utc,new Date(start).toISOString());
  assert.equal(custom.end_utc,new Date(end).toISOString());
  for (const bad of [{window:"custom",start},{window:"custom",start:end,end:start},{window:"custom",start:"2026-10-01T10:00",end},{window:"99"}])
    assert.throws(()=>buildHuntQuery(bad,now));
});
test("known presets constrain channel provider and ID rather than label alone",()=>{
  assert.deepEqual(huntPreset("failed"),{channel:"Security",provider:"Microsoft-Windows-Security-Auditing",event_id:4625});
  assert.equal(huntPreset("file").event_id,65002);
  assert.deepEqual(huntPreset("__proto__"),{channel:"",provider:"",event_id:""});
  assert.match(huntForm(),/Search events/);
  assert.match(huntForm(),/Local|local time/);
});
test("invalid filters are rejected and wildcard characters remain literal input",()=>{
  for (const fields of [{event_id:"1e4"},{asset_id:"9007199254740992"},{level:"256"},{keyword:"x".repeat(256)},{scope:"bad"}])
    assert.throws(()=>buildHuntQuery({...f,...fields},now));
  assert.equal(buildHuntQuery({...f,keyword:"%_!"},now).keyword,"%_!");
});
test("results are escaped, bounded per page and support cursor navigation",()=>{
  const data={start_utc:query.start_utc,end_utc:query.end_utc,items:[event],next_cursor:"opaque"};
  const html=huntList(data,{...query,keyword:"<script>"},2,()=>"<title>");
  assert.doesNotMatch(html,/<img>|<script>|<title>/);
  assert.match(html,/&#60;img&#62;/);
  assert.match(html,/data-hunt-item="0"/);
  assert.match(html,/data-hunt-next >/);
  assert.match(html,/1 result\(s\) on this page/);
  assert.match(huntList({...data,items:[],next_cursor:null},query,1,()=>""),/No stored events match/);
  assert.match(huntList({...data,items:[],next_cursor:null},query,1,()=>""),/data-hunt-next disabled/);
});
test("evidence detail shows original values and escapes hostile data",()=>{
  const html=huntDetails(event,"<svg>");
  assert.match(html,/Recorded event data/);
  assert.match(html,/TargetUserName/);
  assert.match(html,/&#60;script&#62;/);
  assert.doesNotMatch(html,/<svg>|<script>|<img>/);
});
