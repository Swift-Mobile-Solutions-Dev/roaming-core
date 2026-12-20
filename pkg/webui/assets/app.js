"use strict";
// roaming-core admin UI. No external dependencies; all DOM text is set via
// textContent / value so API data can never be interpreted as markup.
(function () {
  const $ = (id) => document.getElementById(id);
  let draft = null;
  let me = { role: "", writable: false };

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    Object.assign(n, props || {});
    for (const k of kids) n.append(k);
    return n;
  }
  function say(text, kind) { const m = $("msg"); m.textContent = text || ""; m.className = kind || ""; }
  function cookie(name) {
    const m = document.cookie.split("; ").find((c) => c.startsWith(name + "="));
    return m ? m.slice(name.length + 1) : "";
  }
  async function api(method, path, body) {
    const h = { Accept: "application/json" };
    const tok = sessionStorage.getItem("rc_token");
    if (tok) h.Authorization = "Bearer " + tok;
    if (method !== "GET") { h["Content-Type"] = "application/json"; h["X-CSRF-Token"] = cookie("rc_csrf"); }
    const r = await fetch("api/v1/" + path, { method, headers: h, credentials: "same-origin", body: body === undefined ? undefined : JSON.stringify(body) });
    let data = null;
    try { data = await r.json(); } catch (_) { /* empty body */ }
    if (!r.ok) throw new Error((data && data.error) || r.status + " " + r.statusText);
    return data;
  }
  async function guarded(fn) {
    try { say(""); await fn(); } catch (e) { say(e.message, "error"); }
  }
  const canWrite = () => me.writable && (me.role === "operator" || me.role === "admin");

  // ---- tabs
  const loaders = { peers: loadPeers, config: loadConfig, diff: loadDiff, sim: () => {}, audit: loadAudit };
  function show(tab) {
    for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === tab);
    for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== "tab-" + tab;
    guarded(loaders[tab]);
  }
  $("tabs").addEventListener("click", (e) => { if (e.target.dataset.tab) show(e.target.dataset.tab); });
  $("token").value = sessionStorage.getItem("rc_token") || "";
  $("token").addEventListener("change", (e) => { sessionStorage.setItem("rc_token", e.target.value.trim()); init(); });

  // ---- peers
  async function loadPeers() {
    const d = await api("GET", "peers");
    const tb = $("peer-table").tBodies[0];
    tb.replaceChildren(...d.peers.map((p) => el("tr", {},
      el("td", { textContent: p.name }),
      el("td", { textContent: p.address || "-" }),
      el("td", {}, el("span", { className: "badge " + p.status, textContent: p.status })),
      el("td", { textContent: p.rtt_ms ? p.rtt_ms.toFixed(1) : "-" }),
      el("td", { textContent: String(p.restarts) }),
      el("td", { textContent: p.last_seen ? new Date(p.last_seen).toLocaleString() : "-" }))));
  }

  // ---- config editor
  async function loadConfig() {
    let d;
    try { d = await api("GET", "staged"); } catch (_) { d = null; }
    if (!d) d = await api("GET", "config");
    draft = JSON.parse(JSON.stringify(d.config));
    draft.peers = draft.peers || [];
    draft.routes = draft.routes || {};
    for (const k of ["imsi", "gt", "apn"]) draft.routes[k] = draft.routes[k] || [];
    draft.allowlist = draft.allowlist || {};
    for (const k of ["cidrs", "point_codes", "realms", "imsi_prefixes"]) draft.allowlist[k] = draft.allowlist[k] || [];
    draft.modes = draft.modes || {};
    renderConfig();
  }
  function cell(obj, key, num) {
    const i = el("input", { value: obj[key] === undefined ? "" : obj[key], disabled: !canWrite() });
    i.addEventListener("input", () => {
      if (num) { const n = parseInt(i.value, 10); obj[key] = isNaN(n) ? 0 : n; } else obj[key] = i.value;
    });
    return el("td", {}, i);
  }
  function delBtn(list, idx) {
    const b = el("button", { textContent: "Delete", disabled: !canWrite() });
    b.addEventListener("click", () => { list.splice(idx, 1); renderConfig(); });
    return el("td", {}, b);
  }
  function addBtn(label, list, blank) {
    const b = el("button", { textContent: label, disabled: !canWrite() });
    b.addEventListener("click", () => { list.push(blank()); renderConfig(); });
    return b;
  }
  function renderConfig() {
    $("ro-note").hidden = me.writable;
    const pt = $("t-peers");
    pt.tBodies[0].replaceChildren(...draft.peers.map((p, i) => el("tr", {}, cell(p, "name"), cell(p, "address"), cell(p, "realm"), delBtn(draft.peers, i))));
    pt.tFoot && pt.tFoot.remove();
    pt.createTFoot().append(el("tr", {}, el("td", { colSpan: 4 }, addBtn("Add peer", draft.peers, () => ({ name: "", address: "" })))));
    for (const k of ["imsi", "gt", "apn"]) {
      const t = $("t-" + k), list = draft.routes[k];
      t.replaceChildren(
        el("thead", {}, el("tr", {}, ...["Match", "Peer", "Priority", "Name", ""].map((h) => el("th", { textContent: h })))),
        el("tbody", {}, ...list.map((r, i) => el("tr", {}, cell(r, "match"), cell(r, "peer"), cell(r, "priority", true), cell(r, "name"), delBtn(list, i)))),
        el("tfoot", {}, el("tr", {}, el("td", { colSpan: 5 }, addBtn("Add route", list, () => ({ match: "", peer: "", priority: 0, name: "" }))))));
    }
    const a = $("allow");
    a.replaceChildren(...[["cidrs", "CIDRs"], ["point_codes", "Point codes"], ["realms", "Realms"], ["imsi_prefixes", "IMSI prefixes"]].map(([k, label]) => {
      const ta = el("textarea", { rows: 3, cols: 40, value: draft.allowlist[k].join("\n"), disabled: !canWrite() });
      ta.addEventListener("input", () => {
        const v = ta.value.split("\n").map((s) => s.trim()).filter(Boolean);
        draft.allowlist[k] = k === "point_codes" ? v.map(Number) : v;
      });
      return el("label", {}, label + " (one per line)", el("br"), ta, el("br"));
    }));
    const m = $("modes");
    const names = Object.keys(draft.modes).sort();
    const box = el("div", { className: "chips" }, ...names.map((n) => {
      const c = el("input", { type: "checkbox", checked: !!draft.modes[n], disabled: !canWrite() });
      c.addEventListener("change", () => { draft.modes[n] = c.checked; });
      const rm = el("button", { textContent: "x", title: "Remove", disabled: !canWrite() });
      rm.addEventListener("click", () => { delete draft.modes[n]; renderConfig(); });
      return el("label", {}, c, n, rm);
    }));
    const nn = el("input", { placeholder: "new mode name", disabled: !canWrite() });
    const add = el("button", { textContent: "Add mode", disabled: !canWrite() });
    add.addEventListener("click", () => { if (nn.value.trim()) { draft.modes[nn.value.trim()] = false; renderConfig(); } });
    m.replaceChildren(box, nn, add);
    $("stage").disabled = $("reset").disabled = !canWrite();
  }
  $("stage").addEventListener("click", () => guarded(async () => {
    const d = await api("PUT", "staged", draft);
    say("Staged: " + (d.diff.changed ? d.diff.sections.join(", ") : "no differences from active"), "info");
  }));
  $("reset").addEventListener("click", () => guarded(async () => { await api("DELETE", "staged"); await loadConfig(); }));

  // ---- diff & apply
  async function loadDiff() {
    const pre = $("diff");
    let d;
    try { d = await api("GET", "staged/diff"); } catch (_) { pre.textContent = "No staged changes."; return; }
    pre.replaceChildren();
    if (d.stale) pre.append(el("div", { className: "del", textContent: "Active config changed since staging; re-stage before applying." }));
    if (!d.diff.changed) pre.append(el("div", { textContent: "Staged config is identical to active." }));
    for (const l of d.diff.lines) {
      const cls = l[0] === "+" ? "add" : l[0] === "-" ? "del" : l === "..." ? "sep" : "";
      pre.append(el("div", { className: cls, textContent: l }));
    }
  }
  $("refresh-diff").addEventListener("click", () => guarded(loadDiff));
  $("apply").addEventListener("click", () => guarded(async () => {
    const d = await api("POST", "staged/apply");
    say("Applied as version " + d.version, "info");
    await loadDiff(); await refreshHeader();
  }));
  $("discard").addEventListener("click", () => guarded(async () => { await api("DELETE", "staged"); await loadDiff(); }));

  // ---- simulator
  function renderResult(title, r) {
    const box = el("div", { className: "result" }, el("h3", { textContent: title + ": " + r.input }));
    if (r.allowed !== undefined) box.append(el("div", { textContent: "Allowlist: " + (r.allowed ? "permitted" : "NOT permitted") }));
    if (!r.matched) { box.append(el("div", { className: "down", textContent: r.reason })); return box; }
    box.append(el("div", { className: "win", textContent: "Winner: " + r.winner.match + " -> " + r.winner.peer + (r.winner.name ? " (" + r.winner.name + ")" : "") }));
    if (r.peer) box.append(el("div", { textContent: "Peer " + r.peer.name + " at " + r.peer.address + ", state " + r.peer.state }));
    box.append(el("div", { className: "muted", textContent: r.reason }));
    const ul = el("ul", {}, ...r.candidates.map((c) => el("li", { textContent: (c.selected ? "* " : "") + c.match + " -> " + c.peer + " (priority " + c.priority + ")" })));
    box.append(ul);
    return box;
  }
  $("sim-form").addEventListener("submit", (e) => {
    e.preventDefault();
    guarded(async () => {
      const f = new FormData(e.target);
      const body = { imsi: f.get("imsi").trim(), apn: f.get("apn").trim(), gt: f.get("gt").trim(), target: f.get("target") };
      const d = await api("POST", "simulate", body);
      const out = $("sim-out");
      out.replaceChildren(el("div", { className: "muted", textContent: "Evaluated against " + d.target + " config" + (d.version ? " v" + d.version : "") }));
      if (d.imsi) out.append(renderResult("IMSI", d.imsi));
      if (d.apn) out.append(renderResult("APN", d.apn));
      if (d.gt) out.append(renderResult("GT", d.gt));
    });
  });

  // ---- audit
  async function loadAudit() {
    const d = await api("GET", "audit?limit=200");
    $("audit-table").tBodies[0].replaceChildren(...d.entries.map((a) => el("tr", {},
      el("td", { textContent: new Date(a.time).toLocaleString() }),
      el("td", { textContent: a.actor }), el("td", { textContent: a.role }), el("td", { textContent: a.action }),
      el("td", {}, el("span", { className: "badge " + a.outcome, textContent: a.outcome })),
      el("td", { textContent: a.summary }))));
  }

  // ---- bootstrap
  async function refreshHeader() {
    const s = await api("GET", "status");
    $("cfgver").textContent = s.version ? "config v" + s.version + (s.writable ? "" : " (read-only)") : "no config";
  }
  async function init() {
    await guarded(async () => {
      me = await api("GET", "whoami");
      $("who").textContent = me.subject + " (" + me.role + ")";
      const audit = document.querySelector('[data-tab="audit"]');
      audit.hidden = me.role !== "admin";
      await refreshHeader();
      show("peers");
    });
  }
  init();
})();
