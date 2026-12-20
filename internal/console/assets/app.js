"use strict";
// All dynamic content is inserted with textContent; never innerHTML.
(() => {
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const cookie = (n) => (document.cookie.split("; ").find((c) => c.startsWith(n + "=")) || "").split("=")[1] || "";

  async function api(method, path, body) {
    const h = {};
    const tok = sessionStorage.getItem("rc_token");
    if (tok) h["Authorization"] = "Bearer " + tok;
    if (method !== "GET") { h["Content-Type"] = "application/json"; h["X-CSRF-Token"] = cookie("rc_csrf"); }
    const r = await fetch(path, { method, headers: h, body: body ? JSON.stringify(body) : undefined, credentials: "same-origin" });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    return data;
  }
  const say = (t, bad) => { const m = $("msg"); m.textContent = t || ""; m.className = bad ? "bad" : ""; };

  function renderFleet(data) {
    $("cfgver").textContent = data.config_version ? "config v" + data.config_version : "";
    const root = $("fleet");
    root.replaceChildren();
    for (const d of data.daemons) {
      const card = el("div", "card state-" + d.state);
      card.append(el("h3", "", d.name), el("span", "badge " + d.state, d.state));
      if (d.endpoint) card.append(el("div", "muted", d.endpoint + " · " + Math.round(d.latency_ms) + " ms"));
      if (d.errors) card.append(el("div", "bad", Object.entries(d.errors).map(([k, v]) => k + ": " + v).join("; ")));
      if (d.metrics) {
        const m = d.metrics;
        card.append(el("div", "", `peers up ${m.peers_up}/${m.peers_total} · lookups ${m.lookup_hits} hit / ${m.lookup_misses} miss`));
        card.append(el("div", "muted", `security drops ${m.security_drops} · rate-limit drops ${m.ratelimit_drops} · reload errors ${m.config_reload_errors}`));
      }
      if (d.peers && d.peers.length) {
        const t = el("table");
        for (const p of d.peers) {
          const tr = el("tr");
          tr.append(el("td", "", p.name), el("td", "badge " + p.status, p.status), el("td", "", (p.rtt_ms || 0).toFixed(1) + " ms"));
          t.append(tr);
        }
        card.append(t);
      }
      root.append(card);
    }
  }

  async function refresh() {
    try {
      const who = await api("GET", "editor/api/v1/whoami").catch(() => null);
      $("who").textContent = who ? who.subject + " (" + who.role + ")" : "";
      renderFleet(await api("GET", "api/v1/fleet"));
      say("");
    } catch (e) { say(e.message, true); }
  }

  function renderSim(res) {
    const out = $("sim-out");
    out.replaceChildren();
    for (const proto of ["gtp", "diameter", "ss7"]) {
      for (const h of res[proto] || []) {
        const box = el("div", "card " + (h.matched || h.allowed ? "ok" : "miss"));
        box.append(el("h3", "", proto.toUpperCase() + " · " + h.key + " = " + h.input));
        let line = h.matched ? "→ " + (h.peer || "recognised") + (h.address ? " (" + h.address + ")" : "") : "no match";
        if (h.allowed !== undefined) line += " · allowlist: " + (h.allowed ? "allowed" : "denied");
        box.append(el("div", "", line), el("div", "muted", h.reason));
        out.append(box);
      }
    }
  }

  $("sim-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target);
    const v = (n) => (f.get(n) || "").trim();
    const body = {};
    if (v("gtp_imsi") || v("gtp_apn")) body.gtp = { imsi: v("gtp_imsi"), apn: v("gtp_apn") };
    if (v("dia_imsi") || v("dia_realm")) body.diameter = { imsi: v("dia_imsi"), destination_realm: v("dia_realm") };
    if (v("ss7_gt") || v("ss7_pc") || v("ss7_op")) {
      body.ss7 = { gt: v("ss7_gt"), map_operation: v("ss7_op") };
      if (v("ss7_pc")) body.ss7.point_code = Number(v("ss7_pc"));
    }
    try { renderSim(await api("POST", "api/v1/simulate/cross", body)); say(""); } catch (e) { say(e.message, true); }
  });

  $("token").value = sessionStorage.getItem("rc_token") || "";
  $("token").addEventListener("change", (e) => { sessionStorage.setItem("rc_token", e.target.value.trim()); refresh(); });
  refresh();
  setInterval(refresh, 10000);
})();
