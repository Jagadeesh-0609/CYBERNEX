const esc = value => String(value ?? "—").replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
const maxWindow = 30 * 24 * 60 * 60 * 1000;
const scopes = new Map([
  ["any", "All supported fields"], ["metadata", "Computer / channel / provider"],
  ["account", "Account / domain"], ["ip", "Recorded IP fields"], ["dns", "DNS query name"],
  ["file", "File name / SHA-256"], ["process", "Process name / ID"], ["signature", "IDS signature"],
]);
const windows = new Map([["1",1],["24",24],["168",168],["720",720]]);
const security = "Microsoft-Windows-Security-Auditing";
const preset = (channel,provider,event_id) => ({channel,provider,event_id});
const presets = new Map([
  ["failed", ["Failed logons",preset("Security",security,4625)]],
  ["successful", ["Successful logons",preset("Security",security,4624)]],
  ["created", ["User account created",preset("Security",security,4720)]],
  ["deleted", ["User account deleted",preset("Security",security,4726)]],
  ["cleared", ["Audit log cleared",preset("Security",security,1102)]],
  ["tcp", ["TCP observations",preset("CYBERNEX/Network","CYBERNEX-TCP",65000)]],
  ["ids", ["Suricata IDS observations",preset("CYBERNEX/Network","Suricata-EVE",65001)]],
  ["dns", ["DNS queries",preset("Microsoft-Windows-DNS-Client/Operational","Microsoft-Windows-DNS-Client",3008)]],
  ["file", ["File SHA-256 observations",preset("CYBERNEX/File","CYBERNEX-FileHash",65002)]],
]);

export function huntPreset(name) {
  return {...(presets.get(name)?.[1] || {channel:"",provider:"",event_id:""})};
}
export function huntForm() {
  return '<form class="hunt-form"><div class="hunt-fields">' +
    '<label>Time range<select name="window"><option value="1">Last hour</option><option value="24" selected>Last 24 hours</option><option value="168">Last 7 days</option><option value="720">Last 30 days</option><option value="custom">Custom (local time)</option></select></label>' +
    '<label>Hunt preset<select name="preset"><option value="">Custom filters</option>' +
    [...presets].map(([key,[label]])=>'<option value="'+key+'">'+label+'</option>').join("")+'</select></label>' +
    '<label>Event ID<input name="event_id" type="number" min="0" max="65535" placeholder="e.g. 4625"></label>' +
    '<label>Asset ID<input name="asset_id" type="number" min="1" max="9007199254740991"></label>' +
    '<label>Collector ID<input name="collector_id" type="number" min="1" max="9007199254740991"></label>' +
    '<label>Channel<input name="channel" maxlength="100" placeholder="Security"></label>' +
    '<label>Provider<input name="provider" maxlength="255" placeholder="Exact provider name"></label>' +
    '<label>Computer<input name="computer" maxlength="255" placeholder="Exact computer name"></label>' +
    '<label>Event level<input name="level" type="number" min="0" max="255"></label></div>' +
    '<div class="hunt-fields hunt-custom" hidden><label>From (local time)<input type="datetime-local" name="start" disabled></label><label>To (local time, exclusive)<input type="datetime-local" name="end" disabled></label></div>' +
    '<div class="hunt-query"><label>Search value<input name="keyword" maxlength="255" placeholder="Account, IP, file, DNS name…" autocomplete="off"></label>' +
    '<label>Search fields<select name="scope">'+[...scopes].map(([key,label])=>'<option value="'+key+'">'+label+'</option>').join("")+'</select></label>' +
    '<label>Match<select name="match"><option value="contains">Contains (literal)</option><option value="exact">Exact value</option></select></label></div>' +
    '<div class="bar"><span class="note">Filters combine with AND. Search runs against stored event values, not a query language.</span><div class="tools"><button class="primary" type="submit">Search events</button><button type="button" id="reset">Reset</button></div></div></form>';
}

export function buildHuntQuery(fields, now = new Date()) {
  let start, end;
  if (fields.window === "custom") {
    if (!fields.start || !fields.end) throw Error("Choose both custom start and end times.");
    start = new Date(fields.start);
    end = new Date(fields.end);
  } else {
    const hours = windows.get(fields.window);
    if (!hours) throw Error("Choose a valid time range.");
    end = new Date(now);
    start = new Date(end.getTime() - hours * 3600000);
  }
  if (!Number.isFinite(+start) || !Number.isFinite(+end) || end <= start || end-start > maxWindow)
    throw Error("Choose a positive time range of at most 30 days.");
  const query = {start_utc:start.toISOString(),end_utc:end.toISOString(),limit:25};
  for (const [field,min,max] of [["event_id",0,65535],["asset_id",1,Number.MAX_SAFE_INTEGER],
      ["collector_id",1,Number.MAX_SAFE_INTEGER],["level",0,255]]) {
    const value=String(fields[field] ?? "").trim();
    if (!value) continue;
    if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value)) || Number(value)<min || Number(value)>max)
      throw Error("Check " + field.replaceAll("_"," ") + ".");
    query[field]=Number(value);
  }
  for (const [field,max] of [["channel",100],["provider",255],["computer",255],["keyword",255]]) {
    const value=String(fields[field] ?? "").trim();
    if (value.length>max) throw Error("Check " + field + " length.");
    if (value) query[field]=value;
  }
  if (query.keyword) {
    if (!scopes.has(fields.scope) || !["exact","contains"].includes(fields.match)) throw Error("Choose a valid search scope and match mode.");
    query.scope=fields.scope;
    query.match=fields.match;
  }
  return query;
}
const time=value=>value && Number.isFinite(Date.parse(value))?new Date(value).toLocaleString():"—";

export function huntList(data, query, pageNumber, titleFor) {
  const entries = data.items.map((e,i)=>'<tr><td>'+esc(time(e.event_time))+'</td><td><strong>'+esc(e.event_id)+
    '</strong><span class="rule-name">'+esc(titleFor(e))+'</span></td><td>'+esc(e.computer)+
    '</td><td>'+esc(e.asset_id)+' / '+esc(e.collector_id)+'</td><td>'+esc(e.channel)+
    '<span class="rule-name">'+esc(e.provider)+'</span></td><td>'+esc(e.level)+
    '</td><td><button class="link" data-hunt-item="'+i+'">Review event</button></td></tr>').join("");
  const active=Object.entries(query).filter(([k])=>!["start_utc","end_utc","limit","scope","match"].includes(k))
    .map(([k,v])=> k==="keyword" ? "Search "+(scopes.get(query.scope)||"fields")+" · "+query.match+": "+v : k.replaceAll("_"," ")+": "+v);
  return '<article><div class="bar"><h2>Matching security events</h2><span class="muted">Page '+esc(pageNumber)+'</span></div>'+
    '<p class="note">Applied time range (local): '+esc(time(data.start_utc))+' – '+esc(time(data.end_utc))+
    ' (end exclusive)</p><p class="note">'+esc(active.length?active.join(" · "):"No additional filters")+
    '</p><p class="note">'+esc(data.items.length)+' result(s) on this page'+(data.next_cursor?' · more available':' · end of results')+
    '</p>'+(entries?'<div class="scroll"><table><thead><tr><th>Event time</th><th>Event</th><th>Computer</th><th>Asset / collector</th><th>Channel / provider</th><th>Level</th><th></th></tr></thead><tbody>'+entries+'</tbody></table></div>':
    '<div class="empty"><p>No stored events match this search. Try another time range or fewer filters.</p></div>')+
    '<div class="bar pager"><button data-hunt-prev '+(pageNumber>1?'':'disabled')+'>← Previous</button><span>Page '+esc(pageNumber)+'</span><button data-hunt-next '+(data.next_cursor?'':'disabled')+'>Next →</button></div></article>';
}
export function huntDetails(item,title) {
  const fields=[["Event ID",item.event_id],["Computer",item.computer],["Event time (local)",time(item.event_time)],
    ["Received time (local)",time(item.received_at)],["Channel",item.channel],["Provider",item.provider],["Asset ID",item.asset_id],
    ["Collector ID",item.collector_id],["Record ID",item.record_id],["Event level",item.level]];
  return '<div class="inspect"><b>'+esc(title)+'</b></div>'+fields.map(([name,value])=>'<div class="row"><span class="muted">'+name+
    '</span><span>'+esc(value)+'</span></div>').join("")+'<details open><summary>Recorded event data</summary><pre>'+
    esc(JSON.stringify(item.event_data,null,2))+'</pre></details>';
}
