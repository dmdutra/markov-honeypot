"use strict";
const registry = "/api/intelligence/honeytokens";
const content = $("#token-content");
const historyPanel = $("#token-history");
const message = $("#token-message");
let current;

function start(title) {
  current?.abort();
  current = new AbortController();
  $("#detail-title").textContent = title;
  content.replaceChildren();
  historyPanel.replaceChildren();
  message.textContent = "";
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
  return current.signal;
}

dialog.onclose = () => {
  current?.abort();
  content.replaceChildren();
};

async function requestToken(path, signal, payload) {
  const options = {signal};
  if (payload) {
    options.method = "POST";
    options.headers = {"Content-Type":"application/json","X-CSRF-Token":$("#csrf").value};
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(registry + path, options);
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw Error(result.error || "Request failed. Refresh the registry and retry.");
  return result;
}

function action(form, signal, callback) {
  form.onsubmit = async e => {
    e.preventDefault();
    const submit = form.querySelector("button");
    submit.disabled = true;
    message.textContent = "";
    try {
      await callback(Object.fromEntries(new FormData(form)));
      refresh(1,true);
    } catch (err) {
      if (!signal.aborted) message.textContent = err.message;
    } finally {
      submit.disabled = false;
    }
  };
}

function exposure(id,signal) {
  const form = $("#expose-form").content.firstElementChild.cloneNode(true);
  content.append(form);
  action(form,signal,async data => {
    await requestToken("/" + id + "/expose",signal,data);
    if (!signal.aborted) openToken(id);
  });
}

$("#generate").onclick = () => {
  const signal = start("Generate honeytoken");
  const form = $("#create-form").content.firstElementChild.cloneNode(true);
  content.append(form);
  action(form,signal,async data => {
    data.ttl = Number(data.ttl);
    const result = await requestToken("",signal,data);
    if (signal.aborted) return;
    const copy = element("button","Copy marker");
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(result.value);
        copy.textContent = "Copied";
      } catch {
        window.getSelection().selectAllChildren(content.querySelector("pre"));
        copy.textContent = "Selected · copy manually";
      }
    };
    content.replaceChildren(element("h2","Save this marker now"),
      element("p","Shown once. Record exposure before placing it in a controlled decoy. A created marker alone cannot trigger an alert."),
      element("pre",result.value),copy);
    exposure(result.id,signal);
  });
};

function sessionLink(id) {
  if (!id) return element("small","No session assigned");
  const link = element("a","Session " + id.slice(0,10) + " →","session-link");
  link.href = "/sessions?range=7d&q=" + encodeURIComponent(id);
  return link;
}

function utc(seconds) {
  return seconds ? new Date(seconds*1000).toISOString().slice(0,19).replace("T"," ") : "—";
}

async function timeline(id, page, signal) {
  historyPanel.textContent = "Loading activations…";
  try {
    const result = await requestToken("/" + id + "/events?page=" + page,signal);
    if (signal.aborted) return;
    historyPanel.replaceChildren(element("h2","Activation history · UTC"));
    if (!result.total) historyPanel.append(element("p","No activations recorded."));
    for (const event of result.events) {
      const entry = document.createElement("details");
      entry.open = true;
      entry.append(element("summary",utc(event.activated) + " · " + event.client_ip),
        element("pre",["Event #" + event.event_id,event.method + " " + event.path,
          "HTTP " + event.status,"Matched in " + event.channels.join(", ")].join("\n")),
        sessionLink(event.session_id));
      historyPanel.append(entry);
    }
    if (result.pages > 1) {
      for (const [label,target] of [["Previous",page-1],["Next",page+1]]) {
        const button = element("button",label);
        button.disabled = target < 1 || target > result.pages;
        button.onclick = () => timeline(id,target,signal);
        historyPanel.append(button);
      }
    }
  } catch {
    if (!signal.aborted) historyPanel.textContent = "Unable to load activations.";
  }
}

async function openToken(id) {
  const signal = start("Honeytoken details");
  content.textContent = "Loading…";
  try {
    const token = await requestToken("/" + id, signal);
    if (signal.aborted) return;
    const fields = element("dl","","session-fields");
    for (const [label,value] of Object.entries({
      ID:id, State:token.state, Type:token.kind, Created:utc(token.created), Exposed:utc(token.exposed),
      Location:token.location, Expires:utc(token.expires), Revoked:utc(token.revoked),
      Activations:token.activations, First:utc(token.first_activation), Last:utc(token.last_activation)
    })) fields.append(element("dt",label),element("dd",value ?? "—"));
    content.replaceChildren(element("h2",token.label),element("p","All timestamps in UTC"),fields);
    for (const id of token.actors || []) content.append(intelligenceLink("actors",id,"Actor " + id.slice(0,10)));
    if (token.origin_session) content.append(element("p","Exposure session"),sessionLink(token.origin_session));
    if (token.state === "created") exposure(id,signal);
    if (!["expired","revoked"].includes(token.state)) {
      const revoke = element("button","Revoke token","revoke");
      revoke.onclick = async () => {
        if (!confirm("Revoke this token? Future uses will no longer trigger alerts.")) return;
        try {
          await requestToken("/" + id + "/revoke",signal,{});
          if (!signal.aborted) openToken(id);
          refresh();
        } catch (err) {
          if (!signal.aborted) message.textContent = err.message;
        }
      };
      content.append(revoke);
    }
    timeline(id,1,signal);
  } catch (err) {
    if (!signal.aborted) content.textContent = err.message;
  }
}

$("#events").addEventListener("click", e => {
  const id = e.target.closest("tr[data-token]")?.dataset.token;
  if (id) openToken(id);
});
