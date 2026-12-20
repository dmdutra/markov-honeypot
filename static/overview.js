"use strict";

const tooltip = $("#tooltip");
const plot = $(".plot");
function hideTip() {
  tooltip.hidden = true;
  $(".selected")?.classList.remove("selected");
}
function showTip(bucket) {
  hideTip();
  if (!bucket) return;
  bucket.classList.add("selected");
  tooltip.textContent = bucket.dataset.tip;
  tooltip.hidden = false;
  const rect = bucket.getBoundingClientRect();
  tooltip.style.left = Math.max(4, Math.min(innerWidth - tooltip.offsetWidth - 4, rect.left - tooltip.offsetWidth/2)) + "px";
  tooltip.style.top = Math.max(4, rect.top - tooltip.offsetHeight - 4) + "px";
}
plot.onpointermove = e => showTip(e.target.closest(".bucket"));
plot.onpointerleave = plot.onblur = hideTip;
plot.onfocus = () => showTip(plot.lastElementChild);
plot.onkeydown = e => {
  const selected = $(".selected") || plot.lastElementChild;
  if (e.key === "ArrowLeft") showTip(selected.previousElementSibling || selected);
  if (e.key === "ArrowRight") showTip(selected.nextElementSibling || selected);
  if (e.key === "Escape") hideTip();
};
window.addEventListener("scroll",hideTip);

function showTelemetry(data) {
  const state = $("#telemetry-state");
  if (!data) {
    state.textContent = "No telemetry available for this event.";
    return;
  }
  state.textContent = data.truncated ? "Partial telemetry due to collection limits." : "";
  $("#rule").textContent = data.indicators?.join(" · ") || $("#rule").textContent;
  const labels = {
    instance:"Instance", client_ip:"Client IP", protocol:"Protocol", host:"Host",
    normalized_path:"Normalized path", user_agent:"User-Agent",
    request_bytes:"Request bytes", response_bytes:"Response bytes",
    duration_ms:"Duration (ms)", header_count:"Header count"
  };
  for (const [key,label] of Object.entries(labels)) {
    if (data[key] != null) $("#fields").append(element("dt",label), element("dd",data[key]));
  }
  for (const [key,label] of Object.entries({
    headers:"HTTP headers", query:"Query parameters", body:"Selected JSON fields",
    fingerprints:"Header fingerprints", custom_headers:"Custom header names"
  })) {
    if (!data[key] || !Object.keys(data[key]).length) continue;
    const detail = document.createElement("details");
    detail.append(element("summary",label), element("pre",JSON.stringify(data[key],null,2)));
    $("#telemetry").append(detail);
  }
}

let investigation;
async function investigate(event) {
  $("#event-id").textContent = "Event #" + event.id;
  $("#fields").replaceChildren();
  const fields = {created:"Time (UTC)", source_ip:"Source IP", method:"Method", path:"Request path", status:"HTTP status"};
  for (const [key,label] of Object.entries(fields)) {
    $("#fields").append(element("dt",label), element("dd",event[key]));
  }
  $("#rule").textContent = event.signal || "No detection rule matched.";
  const pre = $("#event-json");
  pre.replaceChildren();
  $("#telemetry").replaceChildren();
  $("#telemetry-state").textContent = "Loading telemetry…";
  $("#copy span").textContent = "Copy JSON";
  $("#copy").disabled = true;
  dialog.showModal();
  dialog.scrollTop = 0;
  const controller = new AbortController();
  investigation = controller;
  try {
    const response = await fetch("/api/intelligence/events/" + event.id, {signal:controller.signal});
    if (!response.ok) throw Error(response.status);
    const detail = await response.json();
    if (controller.signal.aborted) return;
    if (detail.ip !== event.source_ip) {
      $("#fields").append(element("dt","Peer IP"), element("dd",detail.ip));
    }
    if (detail.ipinfo) {
      const info = detail.ipinfo;
      const location = [info.city, info.region, info.country].filter(Boolean).join(", ");
      for (const [label, value] of [
        ["IPinfo location", location], ["Coordinates", info.loc], ["Time zone", info.timezone],
        ["Postal code", info.postal], ["ASN", info.asn], ["Organization", info.org],
        ["Hostname", info.hostname], ["IPinfo lookup", new Date(info.fetched * 1000).toISOString()]
      ]) {
        if (value) $("#fields").append(element("dt", label), element("dd", value));
      }
    }
    showTelemetry(detail.telemetry);
    for (const token of detail.honeytokens || []) {
      const link = element("a","Honeytoken " + token.action + " · " + token.id.slice(0,10),"session-link");
      link.href = "/honeytokens?q=" + encodeURIComponent(token.id);
      $("#telemetry").prepend(link);
    }
    if (detail.session_id) {
      const link = element("a","View attack session →","session-link");
      link.href = "/sessions?q=" + encodeURIComponent(detail.session_id);
      $("#telemetry").prepend(link);
    }
    event = detail;
  } catch {
    if (controller.signal.aborted) return;
    $("#telemetry-state").textContent = "Telemetry unavailable. Showing the event summary.";
  }
  for (const line of JSON.stringify(event, null, 2).split("\n")) {
    const split = line.indexOf('": ');
    if (split < 0) pre.append(line, "\n");
    else {
      const value = line.slice(split + 3);
      pre.append(element("span",line.slice(0, split + 3),"key"),
        element("span",value,value.startsWith('"') ? "string" : "numeric"),"\n");
    }
  }
  $("#copy").disabled = false;
}
dialog.onclose = () => investigation?.abort();
$("#events").onclick = e => {
  const row = e.target.closest("tr[data-event]");
  if (row) investigate(JSON.parse(row.dataset.event));
};
dialog.onclick = e => {
  if (e.clientX < dialog.getBoundingClientRect().left) dialog.close();
};
$("#copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("#event-json").textContent);
    $("#copy span").textContent = "Copied";
  } catch {
    window.getSelection().selectAllChildren($("#event-json"));
    $("#copy span").textContent = "Selected · copy manually";
  }
};

function inspectLocation(event) {
  if (!event.target.matches(".geo-dot")) return;
  $("#geo-readout").textContent = event.target.getAttribute("aria-label");
}
for (const type of ["mouseover", "focusin", "click"]) {
  $("#overview").addEventListener(type, inspectLocation);
}
