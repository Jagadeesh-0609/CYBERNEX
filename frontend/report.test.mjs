import { test } from "node:test";
import assert from "node:assert/strict";
import { createAlertPdf, ruleTitle } from "./public/report.mjs";

const at="2026-12-23T06:32:09Z";
const event={id:12056,record_id:5123626,event_id:4720,collector_id:7,computer:"LAB-ENDPOINT",channel:"Security",provider:"Microsoft-Windows-Security-Auditing",event_time:"2026-12-23T05:57:54Z",received_at:"2026-12-23T06:31:58Z",event_data:{Password:"NEVER_INCLUDE_SECRET"}};
export const sample={
  demo:true,
  alert:{id:1,version:3,rule_id:"CNX-003",severity:"medium",status:"resolved",classification:"true_positive",assignee_id:1,asset_id:1,target:"demo_test_account",first_at:event.event_time,triggered_at:event.event_time,detected_at:at,origin:{endpoint:event.computer,ip:null,basis:"missing",event_id:4720,event_row_id:event.id}},
  evidence:{events:[event],missing_ids:[]},
  history:[
    {version:1,action:"acknowledge",actor_id:1,occurred_at:at,note:"DEMONSTRATION ONLY: alert reviewed as part of a controlled test.",before:{status:"open",assignee_id:null},after:{status:"acknowledged",assignee_id:1}},
    {version:2,action:"investigate",actor_id:1,occurred_at:at,note:"Verified the test account against the lab change request.",before:{status:"acknowledged",assignee_id:1},after:{status:"investigating",assignee_id:1}},
    {version:3,action:"resolve",actor_id:1,occurred_at:at,note:"The rule correctly detected authorized test activity. No malicious incident established.",before:{status:"investigating",assignee_id:1},after:{status:"resolved",assignee_id:1}}
  ],
  people:[{id:1,full_name:"Demonstration analyst"}],operator:{id:1,full_name:"Demonstration analyst"},generatedAt:"2026-12-23T07:00:00Z"
};
const pdf=x=>Buffer.from(createAlertPdf(x)).toString("ascii");
test("valid PDF, evidence, recommendations, notes and no raw payload secrets",()=>{
  const v=pdf(sample);
  assert.ok(v.startsWith("%PDF-1.4"));
  assert.match(v,/Potential unauthorized account creation/);
  assert.match(v,/5123626/);
  assert.match(v,/DEMONSTRATION ONLY/);
  assert.match(v,/Recommendations only/);
  assert.doesNotMatch(v,/NEVER_INCLUDE_SECRET/);
  const xref=Number(v.match(/startxref\n(\d+)/)[1]);assert.equal(v.slice(xref,xref+4),"xref");
});
test("all supported detection rules",()=>{
  for(let n=1;n<=8;n++)assert.match(pdf({...sample,alert:{...sample.alert,rule_id:"CNX-00"+n}}),/Potential /);
});
test("public estimates versus private and conflicting source evidence",()=>{
  const a={...sample.alert,origin:{...sample.alert.origin,ip:"192.168.52.128",basis:"rule"}};
  const v=pdf({...sample,alert:a,location:{scope:"Private",country:"Never use"}});
  assert.match(v,/192\.168\.52\.128/);assert.match(v,/Private network; no public geolocation/);assert.doesNotMatch(v,/Never use/);
  assert.match(pdf({...sample,alert:{...a,origin:{...a.origin,ip:"8.8.8.8"}},location:{scope:"Public",country:"United States"}}),/United States/);
  const c=pdf({...sample,alert:{...a,source_ip:"8.8.8.8",origin:{basis:"conflict",ip:null}}});assert.match(c,/Conflicting IPs/);assert.doesNotMatch(c,/8\.8\.8\.8/);
});
test("empty evidence, missing references and pending classification",()=>{
  const v=pdf({...sample,alert:{...sample.alert,classification:null},evidence:{events:[],missing_ids:[123456]},history:[]});
  assert.match(v,/Pending analyst decision/);assert.match(v,/123456/);assert.match(v,/No analyst actions/);
});
test("long and hostile notes are safely escaped and paginated",()=>{
  const v=pdf({...sample,history:Array.from({length:100},(_,i)=>({...sample.history[0],version:i+1,note:"(note) \\ control "+ "X".repeat(1500)+" తెలుగు"}))});
  assert.match(v,/\\\(note\\\)/);assert.match(v,/\[U\+0C/);
  assert.ok(Number(v.match(/\/Count (\d+)/)[1])>10);
});

test("all rule titles are readable and unknown rules fall back",()=>{
  for(let n=1;n<=8;n++)assert.notEqual(ruleTitle("CNX-00"+n),"Detection alert");
  assert.equal(ruleTitle("unknown"),"Detection alert");
});

test("IDS report preserves source and recorded destination without raw payload",()=>{
  const v=pdf({...sample,alert:{...sample.alert,rule_id:"CNX-007",source_ip:"192.0.2.10",origin:{ip:"192.0.2.10",basis:"rule"}},
    evidence:{events:[{...event,event_id:65001,channel:"CYBERNEX/Network",provider:"Suricata-EVE",event_data:{dest_ip:"198.51.100.5",dest_port:"443",proto:"TCP",signature_id:"100001",payload:"UNSAFE_RAW_PAYLOAD"}}],missing_ids:[]}});
  assert.match(v,/Suricata IDS signature alert/);assert.match(v,/198\.51\.100\.5/);assert.match(v,/Signature ID: 100001/);
  assert.doesNotMatch(v,/UNSAFE_RAW_PAYLOAD/);
});

test("IOC report records exact matched field and provenance without inventing source IP",()=>{
  const match={kind:"ip",value:"192.0.2.45",field:"RemoteAddress",role:"Remote endpoint (direction unknown)",source:"Authorized isolated fixture",confidence:"medium",active_since:"2026-12-23T06:00:00Z"};
  const v=pdf({...sample,alert:{...sample.alert,rule_id:"CNX-008",origin:{ip:null,basis:"missing"},intel_matches:[match]},
    evidence:{events:[{...event,event_id:65000,channel:"CYBERNEX/Network",provider:"CYBERNEX-TCP",event_data:{RemoteAddress:"192.0.2.45",secret:"NEVER_INCLUDE_SECRET"}}],missing_ids:[]}});
  assert.match(v,/Threat intelligence indicator match/);
  assert.match(v,/192\.0\.2\.45/);assert.match(v,/RemoteAddress/);
  assert.match(v,/Authorized isolated fixture/);assert.match(v,/TCP OBSERVATION/);
  assert.match(v,/Source IP|SOURCE IP/);assert.match(v,/Not recorded/);
  assert.doesNotMatch(v,/NEVER_INCLUDE_SECRET/);
});

test("cached external reputation appears in PDF as historical context, not a verdict",()=>{
  const matches=[{kind:"ip",value:"8.8.8.8",field:"IpAddress",role:"Recorded source",
    source:"Reviewed fixture",confidence:"low",active_since:"2026-12-23T06:00:00Z",reputation:[
      {provider:"virustotal",status:"ok",checked_at:"2026-12-23T06:10:00Z",summary:{malicious:2,suspicious:1,harmless:20,undetected:5}},
      {provider:"abuseipdb",status:"ok",checked_at:"2026-12-23T06:10:00Z",summary:{abuse_confidence:37,total_reports:4,max_age_days:30}}
    ]}];
  const v=pdf({...sample,alert:{...sample.alert,rule_id:"CNX-008",intel_matches:matches}});
  assert.match(v,/VirusTotal/);assert.match(v,/AbuseIPDB/);
  assert.match(v,/Malicious: 2/);assert.match(v,/Abuse confidence: 37\/100/);
  assert.match(v,/not a current external check or confirmed attack verdict/);
});

test("SHA-256 PDF match preserves observed file metadata and no claim of execution",()=>{
  const digest="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  const match={kind:"sha256",value:digest,field:"Sha256",role:"Explicit local file observation",
    source:"Controlled empty file test",confidence:"low",active_since:at,
    file:{name:"cnx-test.txt",size_bytes:0,method:"explicit-local-file"},
    reputation:[{provider:"virustotal",status:"ok",checked_at:at,summary:{malicious:0,suspicious:0,harmless:2,undetected:10}}]};
  const v=pdf({...sample,alert:{...sample.alert,rule_id:"CNX-008",intel_matches:[match]},evidence:{events:[{
    ...event,channel:"CYBERNEX/File",provider:"CYBERNEX-FileHash",event_id:65002,event_data:{Sha256:digest,FileName:"cnx-test.txt",SizeBytes:"0",Content:"PRIVATE_RAW_FILE"}}],missing_ids:[]}});
  assert.ok(v.includes(digest));
  assert.match(v,/FILE OBSERVATION/);assert.match(v,/cnx-test\.txt/);assert.match(v,/Observed size: 0 bytes/);
  assert.match(v,/does not establish file execution or maliciousness/);assert.match(v,/VirusTotal/);
  assert.doesNotMatch(v,/PRIVATE_RAW_FILE/);
});

test("ATT&CK candidate report preserves mapping version and independent analyst classification",()=>{
  const attack={attack_version:"20.1",mapping_version:"CNX-ATTACK-1",status:"candidate",
    trigger_status:"consistent",rationale:"Account creation may be authorized.",techniques:[
      {id:"T1136",name:"Create Account",tactic:"Persistence",association:"candidate",rationale:"Scope requires review."}]};
  const v=pdf({...sample,alert:{...sample.alert,attack}});
  assert.match(v,/MITRE ATT&CK context/);assert.match(v,/Enterprise v20\.1/);
  assert.match(v,/CNX-ATTACK-1/);assert.match(v,/T1136 - CREATE ACCOUNT/);
  assert.match(v,/Persistence \/ Candidate/);assert.match(v,/attack\.mitre\.org\/techniques\/T1136/);
  assert.match(v,/classification is independent/);
});
test("unmapped IOC and missing mapping do not fabricate techniques",()=>{
  const attack={attack_version:"20.1",mapping_version:"CNX-ATTACK-1",status:"unmapped",
    trigger_status:"not_applicable",rationale:"Hash match does not establish a technique.",techniques:[]};
  const v=pdf({...sample,alert:{...sample.alert,rule_id:"CNX-008",attack}});
  assert.match(v,/Unmapped/);assert.match(v,/Hash match does not establish a technique/);
  assert.doesNotMatch(v,/T1136|T1110/);
  assert.match(pdf(sample),/Mapping unavailable in this response/);
});
