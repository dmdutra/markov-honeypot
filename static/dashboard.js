"use strict";
const $ = selector => document.querySelector(selector);
const body = document.body;
const dialog = $("dialog");
const filters = $("#filters");
const mobile = matchMedia("(max-width:960px)");
let automatic = true;
let pending = false;
let timer;
let searchTimer;

function navigate() {
  const active = location.hash || "#overview";
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === active) {
      link.setAttribute("aria-current", "location");
      $("#location").textContent = link.textContent;
    } else link.removeAttribute("aria-current");
  }
}
function toggleSidebar(open) {
  body.classList.toggle("compact", open);
  $("#toggle").setAttribute("aria-expanded", String(mobile.matches ? open : !open));
}
$("#toggle").onclick = () => toggleSidebar(!body.classList.contains("compact"));
mobile.onchange = () => toggleSidebar(false);
document.addEventListener("click", e => {
  if (mobile.matches && !e.target.closest("#toggle,nav button")) toggleSidebar(false);
});
window.addEventListener("hashchange", navigate);
navigate();
toggleSidebar(false);

function monitorState() {
  const stale = body.classList.contains("stale");
  $("#live").textContent = stale ? "Stale" : automatic ? "Live" : "Paused";
  $("#health span").textContent = stale ? "Update failed" : automatic ? "Database connected" : "Monitoring paused";
  body.classList.toggle("paused", !automatic);
  $("#auto").setAttribute("aria-pressed", String(automatic));
  $("#auto").textContent = automatic ? "Auto · 10s" : "Auto off";
}
function schedule() {
  clearTimeout(timer);
  if (automatic) timer = setTimeout(() => refresh(), 10000);
}
$("#auto").onclick = () => {
  automatic = !automatic;
  monitorState();
  schedule();
};
async function refresh(page = $("#pager").dataset.page, changed = false) {
  clearTimeout(timer);
  if (pending) pending.abort();
  const controller = new AbortController();
  pending = controller;
  const timeout = setTimeout(() => controller.abort(), 15000);
  const url = new URL("/", location.origin);
  for (const [name,value] of new FormData(filters)) {
    if (value) url.searchParams.set(name, value);
  }
  url.searchParams.set("range", $("#range").value);
  url.searchParams.set("page", page);
  url.hash = location.hash;
  body.setAttribute("aria-busy", "true");
  try {
    const response = await fetch(url, {signal:controller.signal});
    if (!response.ok) throw Error(response.status);
    const doc = new DOMParser().parseFromString(await response.text(), "text/html");
    if (pending !== controller) return;
    const nextPage = doc.querySelector("#pager").dataset.page;
    url.searchParams.set("page", nextPage);
    url.hash = location.hash;
    history.replaceState(null, "", url);
    const focused = document.activeElement;
    const focusIndex = [...document.querySelectorAll(".open, #pager button")].indexOf(focused);
    for (const selector of ["#updated","#cards","#count","tbody","#pager",".summary","#traffic small",".scale",".axis"]) {
      const current = $(selector);
      const next = doc.querySelector(selector);
      if (!current.isEqualNode(next)) current.replaceWith(next);
    }
    for (const select of filters.querySelectorAll("select")) {
      const next = doc.querySelector("select[name=" + select.name + "]");
      if (select.value === next.value && !select.isEqualNode(next)) select.replaceChildren(...next.children);
    }
    const plot = $(".plot");
    const nextPlot = doc.querySelector(".plot");
    if (!plot.isEqualNode(nextPlot)) {
      hideTip();
      plot.replaceChildren(...nextPlot.children);
    }
    if (changed) $(".scroll").scrollTo(0,0);
    if (focusIndex >= 0 && !focused.isConnected)
      document.querySelectorAll(".open, #pager button")[focusIndex]?.focus({preventScroll:true});
    body.classList.remove("stale");
  } catch (error) {
    if (pending === controller) body.classList.add("stale");
  } finally {
    clearTimeout(timeout);
    if (pending === controller) {
      pending = null;
      body.removeAttribute("aria-busy");
      monitorState();
      schedule();
    }
  }
}
$("#refresh").onclick = () => refresh();
$("#range").onchange = () => refresh(1,true);
filters.onsubmit = e => {
  e.preventDefault();
  clearTimeout(searchTimer);
  refresh(1,true);
};
filters.oninput = e => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => refresh(1,true), e.target.name === "q" ? 300 : 0);
};
filters.onreset = e => {
  e.preventDefault();
  for (const field of filters.querySelectorAll("input, select")) {
    if (field.type === "checkbox") field.checked = false;
    else field.value = "";
  }
  refresh(1,true);
};
schedule();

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

function element(tag, text, className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = className;
  return node;
}
function investigate(event) {
  $("#event-id").textContent = "Event #" + event.id;
  $("#fields").replaceChildren();
  const fields = {created:"Time (UTC)", ip:"Source IP", method:"Method", path:"Request path", status:"HTTP status"};
  for (const [key,label] of Object.entries(fields)) {
    $("#fields").append(element("dt",label), element("dd",event[key]));
  }
  $("#rule").textContent = event.signal || "No detection rule matched.";
  const pre = $("pre");
  pre.replaceChildren("{\n");
  const entries = Object.entries(event);
  entries.forEach(([key,value],index) => {
    pre.append("  ", element("span",JSON.stringify(key),"key"), ": ",
      element("span", JSON.stringify(value), typeof value === "string" ? "string" : "numeric"),
      index === entries.length-1 ? "\n}" : ",\n");
  });
  $("#copy span").textContent = "Copy JSON";
  dialog.showModal();
  dialog.scrollTop = 0;
}
$("#events").onclick = e => {
  const row = e.target.closest("tr[data-event]");
  const button = e.target.closest("button[data-page]");
  if (row) investigate(JSON.parse(row.dataset.event));
  if (button) refresh(button.dataset.page,true);
};
dialog.onclick = e => {
  if (e.clientX < dialog.getBoundingClientRect().left) dialog.close();
};
$("#copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("pre").textContent);
    $("#copy span").textContent = "Copied";
  } catch {
    window.getSelection().selectAllChildren($("pre"));
    $("#copy span").textContent = "Selected · copy manually";
  }
};
