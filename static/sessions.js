"use strict";

const panel = $("#session-detail");
const timeline = $("#timeline");
let investigation;

async function read(path, signal) {
  const response = await fetch("/api/intelligence/" + path, {signal});
  if (!response.ok) throw Error(response.status);
  return response.json();
}

function section(label, content, expanded = false) {
  const box = document.createElement("details");
  box.open = expanded;
  box.append(element("summary", label), element("pre", content));
  return box;
}

function showSession(data) {
  const info = element("dl", "", "session-fields");
  const fields = {
    "Session": data.id, "State": data.state, "Instance": data.instance,
    "First seen": data.first_seen, "Last seen": data.last_seen,
    "Duration": data.duration + "s", "Client IP": data.client,
    "Peer IPs": data.source_ips.join(", "), "Requests": data.total,
    "Flagged": data.flagged, "Endpoints": data.unique_endpoints,
    "Categories": data.categories.join(", ") || "None",
    "Honeytokens": data.honeytokens.join(", ") || "None recorded"
  };
  for (const [label,value] of Object.entries(fields)) {
    const field = element("dd",value ?? "—");
    if (label === "Honeytokens" && data.honeytokens.length) {
      field.replaceChildren();
      for (const id of data.honeytokens) {
        const link = element("a",id.slice(0,10),"session-link");
        link.href = "/honeytokens?q=" + encodeURIComponent(id);
        field.append(link);
      }
    }
    info.append(element("dt",label),field);
  }
  const evidence = data.risk_evidence;
  panel.replaceChildren(info,
    section("Risk score · " + data.risk + "/100",
      evidence.flagged_points + " points from flagged requests\n" +
      evidence.category_points + " points from distinct indicators\n" +
      "10 points each, capped at 100. Not a probability.", true),
    section("User-Agents", data.user_agents.join("\n") || "Unavailable"),
    section("Header fingerprints", JSON.stringify({
      names:data.header_names, http:data.http_fingerprints
    },null,2)),
    section("HTTP distributions", JSON.stringify({
      methods:data.method_distribution, statuses:data.status_distribution
    },null,2)));
  panel.prepend(intelligenceLink("fingerprints/technical",data.id,"Technical signatures →"));
  if (data.detection) {
    panel.prepend(verdictPanel(data.detection),
      intelligenceLink("fingerprints",data.id,"Behavioral profile →"));
  }
  if (data.actor_id) panel.prepend(intelligenceLink("actors",data.actor_id,"Actor hypothesis →"));
}

async function showTimeline(id, page, signal) {
  timeline.textContent = "Loading timeline…";
  try {
    const data = await read("sessions/" + id + "/events?page=" + page, signal);
    if (signal.aborted) return;
    timeline.replaceChildren(element("h2","Request timeline · UTC"));
    for (const event of data.events) {
      const item = document.createElement("details");
      const title = element("summary",event.method + " " + event.path + " · " + event.status);
      title.prepend(element("time",event.at.replace("T"," ").replace("Z","")));
      const evidence = event.evidence;
      const explanation = element("p", evidence.decision + " · " + evidence.reasons.join(" · "));
      const inspect = element("button","Inspect headers and evidence");
      inspect.onclick = async () => {
        inspect.disabled = true;
        try {
          const row = await read("events/" + event.event_id, signal);
          inspect.replaceWith(element("pre", JSON.stringify({
            event:event.event_id, source:row.telemetry?.client_ip || event.ip, indicators:row.telemetry?.indicators,
            headers:row.telemetry?.headers ?? "Unavailable", correlation:evidence
          },null,2)));
        } catch {
          inspect.disabled = false;
          inspect.textContent = "Unable to load · retry";
        }
      };
      item.append(title,explanation,inspect);
      timeline.append(item);
    }
    const bar = element("div","","row");
    for (const [label,target] of [["Previous",page-1],["Next",page+1]]) {
      const button = element("button",label);
      button.disabled = target < 1 || target > data.pages;
      button.onclick = () => showTimeline(id,target,signal);
      bar.append(button);
    }
    bar.append(element("small",page + " / " + data.pages));
    timeline.append(bar);
  } catch {
    if (!signal.aborted) timeline.textContent = "Could not load timeline.";
  }
}

$("#events").addEventListener("click", async e => {
  const id = e.target.closest("tr[data-session]")?.dataset.session;
  if (!id) return;
  investigation?.abort();
  investigation = new AbortController();
  const signal = investigation.signal;
  panel.textContent = "Loading session…";
  timeline.replaceChildren();
  dialog.showModal();
  dialog.scrollTop = 0;
  try {
    const data = await read("sessions/" + id,signal);
    if (signal.aborted) return;
    showSession(data);
    await showTimeline(id,1,signal);
  } catch {
    if (!signal.aborted) panel.textContent = "Could not load session.";
  }
});
dialog.onclose = () => investigation?.abort();
dialog.onclick = e => {
  if (e.clientX < dialog.getBoundingClientRect().left) dialog.close();
};
