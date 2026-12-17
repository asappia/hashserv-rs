"use strict";
const el = id => document.getElementById(id);
let csrf, hideTimer;
function clearSecret() {
  clearTimeout(hideTimer);
  el("secret").textContent = "";
  el("once").hidden = true;
}
async function load() {
  const r = await fetch("/api/devices", {cache: "no-store"});
  if (r.status === 401) {
    clearSecret();
    document.body.classList.add("signed-out");
    el("account").hidden = el("logout").hidden = true;
    el("welcome").hidden = false;
    return;
  }
  if (!r.ok) throw Error("Service unavailable. Please try again.");
  const data = await r.json();
  csrf = data.csrf;
  document.body.classList.remove("signed-out");
  el("account").hidden = el("logout").hidden = false;
  el("welcome").hidden = true;
  const unit = (n, text) => n + " " + text + (n === 1 ? "" : "s");
  let lifetime;
  if (data.ttl % 86400 === 0) lifetime = unit(data.ttl / 86400, "day");
  else if (data.ttl % 3600 === 0) lifetime = unit(data.ttl / 3600, "hour");
  else if (data.ttl % 60 === 0) lifetime = unit(data.ttl / 60, "minute");
  else lifetime = unit(data.ttl, "second");
  el("lifetime").textContent = "New and rotated tokens expire in " + lifetime + ".";
  el("devices").replaceChildren();
  el("all").hidden = !data.devices.length;
  if (!data.devices.length) el("devices").textContent = "No active credentials.";
  for (const d of data.devices) {
    const row = document.createElement("div");
    row.className = "device";
    const info = document.createElement("div");
    const expiry = document.createElement("small");
    info.textContent = d.label;
    expiry.textContent = "Expires " + new Date(d.expires * 1000).toLocaleString();
    info.append(expiry);
    const actions = document.createElement("div");
    actions.className = "actions";
    for (const [action, name] of [["rotate", "Rotate token"], ["revoke", "Revoke"]]) {
      const button = document.createElement("button");
      button.textContent = name;
      button.className = action === "rotate" ? "primary" : "danger";
      button.onclick = () => {
        const question = action === "rotate" ? "Rotate the token for " : "Revoke the token for ";
        if (confirm(question + d.label + "? The current password will stop working immediately.")) {
          change({action, username: d.username});
        }
      };
      actions.append(button);
    }
    row.append(info, actions);
    el("devices").append(row);
  }
}
let busy = false;
async function change(body, url = "/api/devices") {
  if (busy) return;
  busy = true;
  clearSecret();
  el("error").textContent = "";
  try {
    const r = await fetch(url, {method: "POST", headers: {"X-CSRF-Token": csrf, "Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (!r.ok) throw Error("Request refused. Check your access and sign in again.");
    if (url === "/logout" || body.action === "revoke-all") return location.replace("/");
    const data = await r.json();
    if (data.token) {
      el("once").hidden = false;
      hideTimer = setTimeout(clearSecret, 180000);
      el("copy").textContent = "Copy .netrc line";
      el("secret").textContent = "machine " + data.endpoint + " login " + data.username + " password " + data.token;
      el("config").textContent = 'BB_HASHSERVE = "' + data.endpoint + '"';
      el("label").value = "";
      el("once").scrollIntoView({block: "nearest"});
    }
    await load();
  } catch (e) { el("error").textContent = e.message; }
  finally { busy = false; }
}
el("create").onsubmit = e => {
  e.preventDefault();
  change({action:"create", label:el("label").value});
};
el("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(el("secret").textContent);
    el("copy").textContent = "Copied";
  } catch {
    el("error").textContent = "Clipboard unavailable. Select and copy the line above.";
  }
};
el("hide").onclick = clearSecret;
el("logout").onclick = () => change({}, "/logout");
el("all").onclick = () => {
  if (confirm("Revoke every password and end all portal sessions?")) change({action:"revoke-all"});
};
window.addEventListener("pagehide", clearSecret);
load().catch(e => { el("error").textContent = e.message; });
