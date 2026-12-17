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
    el("account").hidden = el("logout").hidden = true;
    el("welcome").hidden = false;
    return;
  }
  if (!r.ok) throw Error("Device list unavailable.");
  const data = await r.json();
  csrf = data.csrf;
  el("account").hidden = el("logout").hidden = false;
  el("welcome").hidden = true;
  const hours = data.ttl / 3600;
  const lifetime = hours === 1 ? "1 hour" : Number.isInteger(hours) ? hours + " hours" : Math.ceil(data.ttl / 60) + " minutes";
  el("lifetime").textContent = "New passwords expire in " + lifetime + ".";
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
    for (const name of ["Rotate", "Revoke"]) {
      const button = document.createElement("button");
      button.textContent = name;
      if (name === "Revoke") button.className = "danger";
      button.onclick = () => {
        if (confirm(name + " the password for " + d.label + "? The current password will stop working.")) {
          change({action: name.toLowerCase(), username: d.username});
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
