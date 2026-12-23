/* Local, dependency-free PDF export. No requests, storage, or raw payloads. */
const RULES = {
  "CNX-001": {
    name: "Repeated failed authentication", type: "Potential password guessing / brute force",
    observation: "A rule-defined cluster of failed logons was detected. The pattern does not establish malicious intent.",
    advice: ["Review related authentication activity and confirm whether the attempts were authorized.", "If unauthorized, review the affected account, authentication controls and access restrictions."]
  },
  "CNX-002": {
    name: "Successful logon after repeated failures", type: "Potential credential compromise",
    observation: "A successful network or remote logon followed correlated failures. The sequence alone does not establish compromise.",
    advice: ["Validate the successful session with the account owner and inspect subsequent activity.", "If compromise is confirmed, follow the approved incident response procedure, including session revocation and credential remediation."]
  },
  "CNX-003": {
    name: "User account created", type: "Potential unauthorized account creation / persistence",
    observation: "A Windows account creation event triggered the rule. Account authorization must be verified before treating this as an attack.",
    advice: ["Verify the account creation against an approved request and identify the responsible operator.", "Review account privileges and disable or remove an unauthorized account only through the approved change process."]
  },
  "CNX-004": {
    name: "User account deleted", type: "Potential unauthorized account deletion / account disruption",
    observation: "A Windows account deletion event triggered the rule. The event may reflect authorized account administration.",
    advice: ["Confirm that the deletion was authorized and identify the affected account.", "If unauthorized, investigate related administrative activity and assess recovery or access restoration with the asset owner."]
  },
  "CNX-005": {
    name: "User account locked out", type: "Potential authentication abuse / account disruption",
    observation: "A Windows account lockout event triggered the rule. A lockout can also result from configuration or user error.",
    advice: ["Check relevant authentication failures and identify legitimate causes before unlocking the account.", "If abuse is confirmed, review access controls and follow the approved account recovery process."]
  },
  "CNX-007": {
    name: "Suricata IDS signature alert", type: "Potential network intrusion / signature match",
    observation: "An imported Suricata signature matched recorded network telemetry. This is a sensor observation, not proof of compromise or a live packet capture by CYBERNEX.",
    advice: ["Review the signature, packet or flow evidence at the authorized IDS sensor and validate the observed endpoints.", "Correlate related endpoint alerts and escalate confirmed malicious activity through the approved incident response process."]
  },
  "CNX-008": {
    name: "Threat intelligence indicator match", type: "Potential threat activity / local IOC match",
    observation: "A recorded event matched an active, operator-supplied indicator. This is not independent proof of malicious activity, compromise or attribution.",
    advice: ["Verify the indicator provenance, confidence and age before escalation.", "Review the original event and matched field. Correlate with independent evidence; apply mitigations only after authorization."]
  },
  "CNX-006": {
    name: "Windows Security audit log cleared", type: "Potential defense impairment / log tampering",
    observation: "An audit log clearance event triggered the rule. The event does not establish who authorized the operation.",
    advice: ["Preserve central copies of event evidence and confirm whether the clearance was approved.", "Review audit log access and escalate unexplained clearance for investigation."]
  }
};
export const ruleTitle = id => RULES[id]?.name || "Detection alert";
const TYPES = {4624:"Successful logon",4625:"Failed logon",4720:"User account created",4726:"User account deleted",4740:"Account locked out",1102:"Security audit log cleared",65001:"Suricata IDS alert",65000:"Observed TCP connection",65002:"Observed SHA-256 file hash",3008:"DNS query completed",5152:"Firewall blocked packet",5156:"Firewall allowed connection",5157:"Firewall blocked connection"};
const present = v => v == null || v === "" ? "Not recorded" : String(v);
const utc = v => {
  if (!v) return "Not recorded";
  const d = new Date(v);
  return Number.isFinite(d.valueOf()) ? d.toISOString().replace("T"," ").replace(/\.\d{3}Z$/, " UTC") : "Invalid timestamp";
};
const words = v => present(v).replaceAll("_", " ");
const ascii = value => Array.from(present(value).replace(/[\r\n\t]+/g," ").replace(/[\u2010-\u2015]/g,"-").replace(/[\u2018\u2019]/g,"'").replace(/[\u201c\u201d]/g,'"')).map(c => {
  const n = c.codePointAt(0);
  return n >= 32 && n <= 126 ? c : n < 32 ? " " : "[U+" + n.toString(16).toUpperCase().padStart(4,"0") + "]";
}).join("");
const literal = v => ascii(v).replace(/[\\()]/g,"\\$&");
const width = (s, size, bold=false) => [...s].reduce((n,c)=>n+("ilI.,:;!|'".includes(c)?0.28:" mwMW@%&".includes(c)?(c===" "?0.3:0.89):"fjrt()[]".includes(c)?0.39:0.64),0) * size * (bold?1.06:1);
function wrap(value, max, size, bold=false) {
  const lines=[]; let line="";
  for (const word of ascii(value).split(/ +/)) {
    if (!word) continue;
    if (line && width(line+" "+word,size,bold)>max) { lines.push(line); line=""; }
    if (width(word,size,bold)<=max) {line+=(line?" ":"")+word;continue;}
    if (line) {lines.push(line);line="";}
    for(const c of word) {
      if (line && width(line+c,size,bold)>max) {lines.push(line);line="";}
      line+=c;
    }
  }
  if(line || !lines.length)lines.push(line);
  return lines;
}
const W=595,H=842,M=42, RIGHT=W-M, BODY=RIGHT-M;
const C={navy:"0.055 0.12 0.23", muted:"0.30 0.36 0.46", blue:"0.10 0.32 0.73", ink:"0.10 0.15 0.22", rule:"0.87 0.90 0.94", pale:"0.95 0.96 0.98",white:"1 1 1"};
function documentBuilder() {
  const pages=[]; let cmds,y;
  const rect=(x,t,w,h,c)=>cmds.push(`${c} rg ${x} ${H-t-h} ${w} ${h} re f`);
  const text=(v,x,t,size=10,bold=false,c=C.ink)=>cmds.push(`BT /${bold?"F2":"F1"} ${size} Tf ${c} rg 1 0 0 1 ${x} ${H-t-size} Tm (${literal(v)}) Tj ET`);
  const newPage=()=>{
    cmds=[];pages.push(cmds);
    rect(0,0,W,7,C.blue);
    text("CYBERNEX",M,22,17,true,C.navy);
    text("SECURITY OPERATIONS  /  CONFIDENTIAL",M,44,8.5,false,C.muted);
    rect(M,63,BODY,1,C.rule);
    y=79;
  };
  newPage();
  const ensure=h=>{if(y+h>782)newPage();};
  const line=(v,size=10,bold=false,c=C.ink,indent=0)=>{
    for(const l of wrap(v,BODY-indent,size,bold)){
      ensure(size+6);text(l,M+indent,y,size,bold,c);y+=size+5;
    }
  };
  const space=(n=8)=>{y+=n;};
  const section=(v,min=48)=>{ensure(min);space(10);rect(M,y,BODY,1,C.rule);space(10);line(v,14,true,C.navy);space(3);};
  const field=(k,v)=>{ensure(35);line(k.toUpperCase(),8,true,C.muted);line(v,11);space(5);};
  const columns=(pairs)=>{
    let index=0;
    while(index<pairs.length){
      const a=pairs[index++],b=pairs[index++],cw=(BODY-26)/2;
      const entries=[a,b].filter(Boolean).map(([k,v])=>[k,wrap(v,cw-16,10.5)]);
      const h=31+Math.max(...entries.map(x=>x[1].length))*15;
      if(h>400){entries.forEach(([k,v])=>field(k,v.join(" ")));continue;}
      ensure(h);
      entries.forEach(([k,v],i)=>{
        const x=M+i*(cw+26);
        rect(x,y,cw,h-7,C.pale);
        text(k.toUpperCase(),x+8,y+7,8,true,C.muted);
        v.forEach((l,j)=>text(l,x+8,y+21+j*15,10.5,false,C.ink));
      }); y+=h;
    }
  };
  return {line,space,section,field,columns,newPage,finish(id){
    pages.forEach((p,i)=>{
      cmds=p;
      rect(M,797,BODY,1,C.rule);
      text("CYBERNEX | Alert #"+id+" | Evidence snapshot",M,806,8,false,C.muted);
      text("Page "+(i+1)+" of "+pages.length,RIGHT-78,806,8,false,C.muted);
    });
    const obj=["", "<< /Type /Catalog /Pages 2 0 R >>", "", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>","<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"];
    obj[2]="<< /Type /Pages /Count "+pages.length+" /Kids ["+pages.map((_,i)=>(5+i*2)+" 0 R").join(" ")+"] >>";
    pages.forEach((cmd,i)=>{
      const stream=cmd.join("\n")+"\n", id=5+i*2;
      obj[id]=`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${id+1} 0 R >>`;
      obj[id+1]=`<< /Length ${stream.length} >>\nstream\n${stream}endstream`;
    });
    let pdf="%PDF-1.4\n", offsets=[0];
    for(let i=1;i<obj.length;i++){offsets.push(pdf.length);pdf+=i+" 0 obj\n"+obj[i]+"\nendobj\n";}
    const start=pdf.length;
    pdf+="xref\n0 "+obj.length+"\n0000000000 65535 f \n"+offsets.slice(1).map(x=>String(x).padStart(10,"0")+" 00000 n \n").join("")+"trailer\n<< /Size "+obj.length+" /Root 1 0 R >>\nstartxref\n"+start+"\n%%EOF\n";
    return new TextEncoder().encode(pdf);
  }};
}
export function createAlertPdf({alert:a,evidence,history,people=[],operator,location,generatedAt=new Date(),demo=false}) {
  if(!a || !Number.isSafeInteger(a.id) || a.id<=0 || !Array.isArray(evidence?.events) || !Array.isArray(history))throw Error("Alert report data incomplete.");
  const rule=RULES[a.rule_id]||{name:"Uncatalogued detection",type:"Not classified",observation:"Review the recorded evidence and rule documentation.",advice:["Validate and escalate the event according to organizational procedures."]};
  const d=documentBuilder(),o=a.origin||{};
  const name=id=>id==null?"Unassigned":people.find(p=>p.id===id)?.full_name||(operator?.id===id?operator.full_name:null)||"User #"+id;
  const ip=a.origin?o.ip:a.source_ip;
  const basis={rule:"Detection rule",trigger:"Trigger event",conflict:"Conflicting sources",missing:"No usable source IP"}[o.basis]||"Alert record";
  const geo=!ip ? (o.basis==="conflict"?"Conflicting IPs; verify evidence":"Not available") :
    location?.scope==="Public" ? (location.country?location.country+" (IP country estimate; DB-IP)":"Public; country unavailable") :
    location?.scope ? location.scope+" network; no public geolocation" : "Location unavailable";
  d.line("Security alert report",25,true,C.navy);
  if(demo)d.line("DEMONSTRATION DATA - NOT A REAL INCIDENT",10,true,C.blue);
  d.line("CNX-ALERT-"+a.id+"  /  "+present(a.rule_id)+"  /  Version "+present(a.version),11,true,C.blue);
  d.space(11);
  d.columns([["Severity",words(a.severity).toUpperCase()],["Status",words(a.status).toUpperCase()],["Classification",a.classification?words(a.classification):"Pending analyst decision"],["Owner",name(a.assignee_id)]]);
  d.section("Executive summary");
  d.field("Alert type",rule.name);
  d.field("Potential attack type (not a confirmed attack)",rule.type);
  d.line(rule.observation);
  d.space();
  d.columns([["Monitored computer",o.endpoint||"Asset #"+a.asset_id],["Target",present(a.target)],["Source IP",ip||"Not recorded"],["IP location / scope",geo]]);
  d.field("Source provenance",basis);
  if(o.event_id)d.field("Trigger event / CYBERNEX evidence ID",present(o.event_id)+" / "+present(o.event_row_id));
  if(o.workstation)d.field("Reported workstation",o.workstation);
  d.section("MITRE ATT&CK context");
  const mapping=a.attack;
  if(!mapping) d.line("Mapping unavailable in this response.");
  else {
    const association=v=>({candidate:"Candidate",context_only:"Context only",unmapped:"Unmapped"}[v]||"Unavailable");
    d.field("Catalogue","Enterprise v"+present(mapping.attack_version)+" / "+present(mapping.mapping_version));
    d.field("Rule association",association(mapping.status));
    d.field("Trigger check",({consistent:"Expected trigger recorded; full correlation not validated",
      missing_or_mismatched:"Expected trigger missing or mismatched",not_applicable:"Not applicable"}[mapping.trigger_status]||"Unavailable"));
    d.line(mapping.rationale);
    for(const t of mapping.techniques||[]) {
      d.field(t.id+" - "+t.name,t.tactic+" / "+association(t.association));
      d.line(t.rationale);
      if(/^T[0-9]{4}(\.[0-9]{3})?$/.test(t.id))d.line("https://attack.mitre.org/techniques/"+t.id.replace(".","/")+"/",9);
    }
    d.line("Current rule mapping at export time; not proof of an attack or adversary intent. Analyst classification is independent.");
  }
  if(a.rule_id==="CNX-008") {
    d.section("Threat intelligence match");
    if(!a.intel_matches?.length)d.line("Match snapshot unavailable.");
    for(const m of a.intel_matches||[]) {
      d.field("Indicator ("+present(m.kind)+")",m.value);
      d.line("Recorded field: "+present(m.field)+" | "+present(m.role));
      d.line("Source: "+present(m.source)+" | Confidence: "+present(m.confidence));
      d.line("Indicator active since: "+utc(m.active_since));
      if(m.kind==="sha256" && m.file) {
        d.field("Observed file basename",present(m.file.name));
        d.line("Observed size: "+present(m.file.size_bytes)+" bytes | Collection: "+present(m.file.method));
        d.line("Hash observation does not establish file execution or maliciousness.");
      }
      for(const c of m.reputation||[]) {
        if(c.status!=="ok"||!c.summary)continue;
        const r=c.summary;
        d.line("Cached external reputation ("+(c.provider==="virustotal"?"VirusTotal":"AbuseIPDB")+") at detection:");
        d.line("Provider check: "+utc(c.checked_at));
        if(c.provider==="virustotal") {
          d.line("Malicious: "+present(r.malicious)+" | Suspicious: "+present(r.suspicious)+" | Harmless: "+present(r.harmless)+" | Undetected: "+present(r.undetected));
          if(r.analysis_at)d.line("Provider analysis time: "+utc(r.analysis_at));
        } else if(c.provider==="abuseipdb"){
          d.line("Abuse confidence: "+present(r.abuse_confidence)+"/100 | Reports: "+present(r.total_reports)+" | Window: "+present(r.max_age_days)+" days");
        }
      }
      d.space(5);
    }
    d.line("The snapshot reflects the watchlist and any available cached provider report at detection time, not a current external check or confirmed attack verdict.");
  }
  d.section("Timing and accountability");
  d.columns([["First observed",utc(a.first_at)],["Trigger time",utc(a.triggered_at)],["Alert detected",utc(a.detected_at)],["Report generated",utc(generatedAt)]]);
  d.field("Exported by",operator?.full_name||"Authenticated analyst");
  d.section("Observations and recommended mitigations",125);
  d.line("System observation: "+evidence.events.length+" evidence event(s) retrieved; "+(evidence.missing_ids||[]).length+" missing reference(s).");
  d.space(5);
  d.line("Recommendations only - no mitigation is asserted as executed.",10,true,C.blue);
  rule.advice.forEach((x,i)=>{d.line((i+1)+". "+x);d.space(4);});
  d.section("Event evidence");
  if(!evidence.events.length)d.line("No evidence rows returned.");
  for(const e of evidence.events){
    const ids=e.channel==="CYBERNEX/Network" && e.provider==="Suricata-EVE" && e.event_id===65001;
    const tcp=e.channel==="CYBERNEX/Network" && e.provider==="CYBERNEX-TCP" && e.event_id===65000;
    const file=e.channel==="CYBERNEX/File" && e.provider==="CYBERNEX-FileHash" && e.event_id===65002;
    d.field("Evidence #"+e.id+" | "+(ids?"IDS event ":tcp?"TCP observation ":file?"File observation ":"Windows event ")+present(e.event_id),TYPES[e.event_id]||"Event type not catalogued");
    d.line((ids?"Imported record ID: ":(tcp||file)?"Collector record ID: ":"Windows record ID: ")+present(e.record_id)+" | Collector: "+present(e.collector_id));
    if(ids) {
      const data=e.event_data||{};
      d.line("Recorded destination: "+present(data.dest_ip)+" | Destination port: "+present(data.dest_port)+" | Protocol: "+present(data.proto));
      d.line("Signature ID: "+present(data.signature_id)+" | Sensor: "+present(e.computer));
    }
    d.line("Computer: "+present(e.computer)+" | Channel: "+present(e.channel));
    d.line("Provider: "+present(e.provider));
    d.line("Event time: "+utc(e.event_time)+" | Received: "+utc(e.received_at));d.space(6);
  }
  if(evidence.missing_ids?.length)d.field("Missing evidence IDs",evidence.missing_ids.join(", "));
  d.section("Analyst observations and activity history");
  if(!history.length)d.line("No analyst actions recorded at export time.");
  for(const h of history){
    d.field("Version "+present(h.version)+" | "+words(h.action),utc(h.occurred_at)+" | "+name(h.actor_id));
    const before=h.before?.status, after=h.after?.status;
    if(before&&after&&before!==after)d.line("Status: "+words(before)+" -> "+words(after));
    if(h.before?.assignee_id!==h.after?.assignee_id)d.line("Owner: "+name(h.before?.assignee_id)+" -> "+name(h.after?.assignee_id));
    if(h.note)d.line("Analyst note: "+h.note);
    d.space(6);
  }
  d.section("Handling and limitations");
  d.line("Internal evidence snapshot. Review before forwarding. Raw event payloads, credentials and session data are excluded. Analyst notes are included and should not contain secrets.");
  d.line("IP location is approximate; a private or unknown IP does not establish a geographic origin. A detection is not proof of an attack. All times are UTC.");
  return d.finish(a.id);
}
