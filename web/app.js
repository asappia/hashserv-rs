"use strict";
const el = id => document.getElementById(id);
let csrf, hideTimer;
function clearSecret() {
  clearTimeout(hideTimer);
  el("secret").textContent = "";
  el("once").hidden = true;
}
let nextPage;
function showAdmin(open) {
  clearSecret();
  el("admin").hidden = !open;
  el("dashboard").hidden = open;
  el("manage").setAttribute("aria-pressed", String(open));
  el("home").setAttribute("aria-pressed", String(!open));
  el("error").textContent = "";
}
async function loadStats() {
  try {
    const response = await fetch("/api/stats", {cache:"no-store"});
    document.querySelector(".inventory").hidden = response.status === 403;
    if (response.status === 403) return;
    if (!response.ok) throw Error();
    const data = await response.json();
    for (const key of ["mappings", "unihashes", "outputs", "methods"]) {
      el(key).textContent = data[key].toLocaleString();
    }
    el("asof").textContent = "As of " + new Date(data.asOf * 1000).toLocaleTimeString();
  } catch {
    el("asof").textContent = "Statistics unavailable";
  }
}
async function loadUsers(after = 0) {
  el("more").hidden = true;
  if (!after) el("users").replaceChildren();
  const r = await fetch("/api/admin/users?after=" + after, {cache:"no-store"});
  if (!r.ok) throw Error("Cannot load accounts. Sign in again.");
  const data = await r.json();
  for (const user of data.users) {
    const row = document.createElement("div");
    row.className = "device";
    const info = document.createElement("div");
    const subject = document.createElement("strong");
    subject.textContent = user.subject;
    const publisher = user.role === "publisher";
    const role = document.createElement("small");
    role.textContent = (publisher ? "Publisher" : "Reader") + (user.admin ? " · Portal admin" : "");
    info.append(subject, role);
    const button = document.createElement("button");
    button.textContent = publisher ? "Remove write access" : "Grant write access";
    button.className = publisher ? "danger" : "primary";
    button.onclick = async () => {
      const message = publisher ? "Revoke all write tokens for " : "Allow write tokens for ";
      if (!confirm(message + user.subject + "?")) return;
      button.disabled = true;
      try {
        const response = await fetch("/api/admin/users", {
          method:"POST", headers:{"X-CSRF-Token":csrf,"Content-Type":"application/json"},
          body:JSON.stringify({id:user.id,role:publisher ? "reader" : "publisher"})
        });
        if (!response.ok) throw Error("Role update refused. Check your access and sign in again.");
        await loadUsers();
      } catch (e) {
        button.disabled = false;
        el("error").textContent = e.message;
      }
    };
    row.append(info,button);
    el("users").append(row);
  }
  nextPage = data.next;
  el("more").hidden = !nextPage;
}
el("manage").onclick = () => {
  showAdmin(true);
  loadUsers().catch(e => { el("error").textContent = e.message; });
};
el("more").onclick = () => loadUsers(nextPage).catch(e => { el("error").textContent = e.message; });
el("home").onclick = () => {
  showAdmin(false);
  load().catch(e => { el("error").textContent = e.message; });
};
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
  const publisher = data.role === "publisher";
  el("role").textContent = publisher ? "Publisher" : "Reader";
  el("nav").hidden = !data.admin;
  el("scope-field").hidden = !publisher;
  el("scope").value = "read";
  el("write-note").hidden = true;
  loadStats();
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
    expiry.textContent = (d.scope === "write" ? "Read and write" : "Read only") +
      " · Expires " + new Date(d.expires * 1000).toLocaleString();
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
el("scope").onchange = () => { el("write-note").hidden = el("scope").value !== "write"; };
el("create").onsubmit = e => {
  e.preventDefault();
  change({action:"create", label:el("label").value, scope:el("scope").value});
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
