"use strict";
const $ = selector => document.querySelector(selector);
const body = document.body;
const dialog = $("dialog");
const integrationsPage = location.pathname === "/integrations";
const explorerPage = ["/actors","/fingerprints","/fingerprints/technical"].includes(location.pathname);
const tokensPage = location.pathname === "/honeytokens";
const sessionsPage = location.pathname === "/sessions";
const filters = $("#filters");
const mobile = matchMedia("(max-width:960px)");
let automatic = true;
let pending = false;
let timer;
let searchTimer;

function navigate() {
  const active = location.hash || "#overview";
  for (const link of document.querySelectorAll("nav a")) {
    if ((sessionsPage || tokensPage || explorerPage || integrationsPage) ? link.pathname === location.pathname.replace("/technical","") : link.hash === active) {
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
  const url = new URL(location.pathname, location.origin);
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
    const targets = ["#updated","#cards","#count","tbody","#pager"];
    if (sessionsPage) targets.push("#jobs");
    else if (tokensPage || explorerPage) targets.push("#csrf");
    else if (!integrationsPage) targets.push("#geography","#automation",".summary","#traffic small",".scale",".axis");
    for (const selector of targets) {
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
    if (plot && !plot.isEqualNode(nextPlot)) {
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

$("#events").addEventListener("click", e => {
  const button = e.target.closest("button[data-page]");
  if (button) refresh(button.dataset.page,true);
});

function element(tag, text, className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = className;
  return node;
}

function intelligenceLink(page,id,label) {
  const link = element("a",label || id.slice(0,10),"session-link");
  link.href = "/" + page + "?q=" + encodeURIComponent(id);
  return link;
}

function verdictPanel(data) {
  const box = document.createElement("details");
  box.open = true;
  box.append(element("summary",data.classification + " · " + data.score + "/100"),
    element("p",data.version + " · " + data.sample_size + " requests · Heuristic only. No verified AI attribution."));
  for (const [label,items] of [["Supporting indicators",data.supporting],["Counterevidence",data.contradictory]]) {
    box.append(element("h2",label));
    const list = document.createElement("ul");
    for (const item of items.length ? items : ["None recorded"]) list.append(element("li",item));
    box.append(list);
  }
  return box;
}
