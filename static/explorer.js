"use strict";

const panel = $("#investigation");
const actorsPage = location.pathname === "/actors";
const apiBase = "/api/intelligence" + location.pathname + "/";
let investigation;

function group(title, open=false) {
  const node = document.createElement("details");
  node.open = open;
  node.append(element("summary",title));
  return node;
}

function fields(values) {
  const dl = element("dl","","session-fields");
  for (const [key,value] of Object.entries(values)) {
    const text = typeof value === "number" ? Number(value.toFixed(4)) : value;
    dl.append(element("dt",key),element("dd",text ?? "Unavailable"));
  }
  return dl;
}

function dataBlock(label,data) {
  const box = group(label);
  box.append(element("pre",JSON.stringify(data,null,2)));
  return box;
}

function bar(label,value,maximum) {
  const line = element("div","","measure");
  const meter = document.createElement("meter");
  meter.min = 0;
  meter.max = maximum;
  meter.value = value;
  meter.setAttribute("aria-label",label);
  line.append(element("span",label),meter,element("span",value.toFixed(3)));
  return line;
}

function technicalView(data) {
  panel.append(fields({
    ID:data.id, Type:data.kind.replaceAll("_"," "), Version:data.version,
    "First seen":new Date(data.first_seen*1000).toISOString(),
    "Last seen":new Date(data.last_seen*1000).toISOString(),
    "Source IPs":data.source_ips.join(", ")
  }));
  const features = dataBlock("Technical characteristics",data.characteristics);
  features.open = true;
  const related = group("Similar signatures · Jaccard",true);
  for (const match of data.similar) {
    const button = element("button",match.id.slice(0,12)+" · "+match.jaccard);
    button.onclick = () => inspect(match.id);
    related.append(button);
  }
  if (!data.similar.length) related.append(element("p","No matching characteristics found."));
  const members = group("Associated sessions",true);
  for (const row of data.sessions) {
    members.append(element("p",row.client+" · "+row.observations+" observations"),
      intelligenceLink("fingerprints",row.session_id,"Behavior "+row.session_id.slice(0,10)));
    if (row.actor_id) members.append(intelligenceLink("actors",row.actor_id,"Actor "+row.actor_id.slice(0,10)));
  }
  panel.append(features,related,members);
}

function profileView(data) {
  panel.append(intelligenceLink("fingerprints/technical",data.id,"Technical signatures →"));
  const f = data.features;
  panel.append(element("h2",data.id),element("p",f.version + " · " + f.status +
    " · " + f.sample_size + " of " + data.total + " requests · minimum " + f.minimum),
    intelligenceLink("sessions",data.id,"Session →"));
  if (data.actor_id) panel.append(intelligenceLink("actors",data.actor_id,"Actor →"));
  panel.append(verdictPanel(data.detection));
  const stats = group("Behavioral features",true);
  stats.append(fields({
    "Duration (s)":f.duration,"Requests/s":f.requests_per_second,
    "Endpoints":f.unique_endpoints,"Diversity":f.endpoint_diversity,
    "Repeated ratio":f.repeated_ratio,"Discovery":f.documentation,
    "Authentication":f.authentication,"Marker reuse":f.honeytokens
  }),dataBlock("Methods and statuses",{methods:f.methods,statuses:f.statuses}),
  dataBlock("Endpoint transitions",f.endpoint_transitions));
  const timing = group("Timing distribution · seconds");
  timing.append(fields({"Mean":f.mean_interval,"Median":f.median_interval,"Variance (s²)":f.interval_variance}));
  for (const [label,min,max] of [["Under 0.1",0,0.1],["0.1 to 1",0.1,1],["1 to 10",1,10],["10 or more",10,Infinity]]) {
    if (f.intervals.length) timing.append(bar(label,f.intervals.filter(v=>v>=min && v<max).length/f.intervals.length,1));
  }
  const sequence = group("Action sequence");
  sequence.append(element("p",f.actions.join(" → ")));
  const transitions = group("Transition probabilities",true);
  if (!Object.keys(f.matrix).length) transitions.append(element("p",f.markov_enabled ?
    "Insufficient data for a transition matrix." : "Markov analysis disabled."));
  for (const [source,row] of Object.entries(f.matrix)) {
    const box = group("From " + source);
    for (const [target,p] of Object.entries(row).sort((a,b)=>b[1]-a[1])) box.append(bar(target,p,1));
    transitions.append(box);
  }
  const peers = group("Related sessions · " + data.related.length,true);
  for (const link of data.related) {
    const comparison = group(link.session_id.slice(0,10) + " · " + (link.behavior?.score ?? "Direct evidence"));
    comparison.append(intelligenceLink("fingerprints",link.session_id,"Compare profile →"),
      element("p",link.reasons.join(" · ")));
    if (link.behavior) {
      for (const [name,value] of Object.entries(link.behavior)) comparison.append(bar(name,value,1));
      comparison.append(element("p","Suggestion threshold " + link.threshold));
    }
    for (const [key,value] of Object.entries(link.features || {})) {
      comparison.append(element("p",key.replaceAll("_"," ") + " · " +
        [f[key],value].map(v=>v==null ? "—" : Number(v.toFixed(3))).join(" vs ")));
    }
    peers.append(comparison);
  }
  panel.append(stats,timing,sequence,transitions,peers);
}

async function edit(id,change,button) {
  if (change.action !== "review" && !confirm("Confirm " + change.action + " of the selected records?")) return;
  button.disabled = true;
  const signal = investigation.signal;
  try {
    const response = await fetch(apiBase + id,{method:"POST",signal,
      headers:{"Content-Type":"application/json","X-CSRF-Token":$("#csrf").value},
      body:JSON.stringify(change)});
    const result = await response.json();
    if (!response.ok) throw Error(result.error || "Review failed");
    if (!signal.aborted) {
      refresh();
      await inspect(result.id);
    }
  } catch (err) {
    if (!signal.aborted) $("#review-error").textContent = err.message;
  } finally {button.disabled = false;}
}

function actionButton(label,id,payload) {
  const button = element("button",label);
  button.type = "button";
  button.onclick = () => edit(id,payload,button);
  return button;
}

function actorView(data) {
  const form = element("form","","token-form");
  for (const [name,title,tag] of [["name","Display name","input"],["status","Review","select"],["notes","Analyst notes","textarea"]]) {
    const label = element("label",title);
    const field = document.createElement(tag);
    field.name = name;
    if (name === "status") {
      for (const value of ["pending","reviewed","false_positive"]) field.add(new Option(value.replace("_"," "),value));
    }
    field.value = name === "status" ? data.review : data[name];
    label.append(field);
    form.append(label);
  }
  const save = element("button","Save review");
  form.append(save);
  form.onsubmit = e => {
    e.preventDefault();
    edit(data.id,{action:"review",...Object.fromEntries(new FormData(form))},save);
  };
  const error = element("p","");
  error.id = "review-error";
  error.role = "alert";
  panel.append(element("h2",data.name),element("p",data.id),fields({
    "First seen":new Date(data.first_seen*1000).toISOString(),
    "Last seen":new Date(data.last_seen*1000).toISOString(),
    "Requests":data.total,"Peak risk":data.risk,"Best link":data.correlation_score,
    "Source IPs":data.source_ips.join(", ")
  }),form,error);
  const links = group("Correlation evidence",true);
  links.append(element("p","Direct links only. Scores are heuristic points. Merging moves all sessions here and archives the source actor."));
  const manual = element("input");
  manual.placeholder = "Source actor ID";
  manual.setAttribute("aria-label","Source actor ID");
  const merge = element("button","Merge by ID");
  merge.onclick = () => edit(data.id,{action:"merge",source:manual.value.trim()},merge);
  links.append(manual,merge);
  for (const link of data.relationships) {
    const internal = link.other === data.id;
    const entry = group((internal ? "Internal" : "Suggestion " + link.other.slice(0,10))+" · "+link.score+"/100");
    entry.append(element("p",link.reasons.join(" · ")),
      intelligenceLink("fingerprints",link.left),intelligenceLink("fingerprints",link.right));
    if (link.behavior) entry.append(dataBlock("Similarity",link.behavior));
    if (!internal) entry.append(intelligenceLink("actors",link.other,"Inspect →"),
      actionButton("Merge into this actor",data.id,{action:"merge",source:link.other}));
    links.append(entry);
  }
  const members = group("Sessions · " + data.sessions,true);
  for (const member of data.members) {
    const row = group(member.client + " · " + member.total + " requests · risk " + member.risk);
    row.append(intelligenceLink("sessions",member.id,"Session →"),intelligenceLink("fingerprints",member.id,"Profile →"));
    if (member.detection) row.append(verdictPanel(member.detection));
    if (data.sessions>1) row.append(actionButton("Split session",data.id,{action:"split",session_id:member.id}));
    members.append(row);
  }
  const timeline = group("Recent activity · UTC");
  for (const item of data.timeline) {
    timeline.append(element("p",new Date(item.at*1000).toISOString()+" · "+item.method+" "+item.path+
      " · "+item.status+" "+(item.signal || "")));
  }
  const tokens = group("Honeytokens · " + data.honeytokens.length);
  for (const id of data.honeytokens) tokens.append(intelligenceLink("honeytokens",id));
  panel.append(links,members,tokens,timeline,dataBlock("Observed actions",data.behaviors),
    dataBlock("HTTP signatures",{http:data.http,names:data.header_names}),
    dataBlock("Audit history",data.audit.map(item=>({...item,created:new Date(item.created*1000).toISOString()}))));
}

async function inspect(id) {
  investigation?.abort();
  investigation = new AbortController();
  const signal = investigation.signal;
  panel.textContent = "Loading…";
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
  try {
    const response = await fetch(apiBase + encodeURIComponent(id),{signal});
    if (!response.ok) throw Error("Record unavailable");
    const data = await response.json();
    if (signal.aborted) return;
    panel.replaceChildren();
    if (actorsPage) actorView(data);
    else if (data.characteristics) technicalView(data);
    else profileView(data);
  } catch {
    if (!signal.aborted) panel.textContent = "Could not load this investigation.";
  }
}
dialog.onclose = () => investigation?.abort();
$("#events").addEventListener("click", e => {
  const id = e.target.closest("tr[data-item]")?.dataset.item;
  if (id) inspect(id);
});
