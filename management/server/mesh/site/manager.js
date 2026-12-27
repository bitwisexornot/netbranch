// manager.js|management/server/mesh/site/manager.js|rev 5.0.1
"use strict";
(() => {
  const el = id => document.getElementById(id);
  const network = document.body.dataset.network;
  const id = () => crypto.randomUUID();
  const action = () => el("action").value;
  const val = name => el(name).value.trim();
  const signedPeer = name => name.startsWith("gateway.") || name === "machine.register";
  const compose = el("compose");
  const send = el("send");
  const plan = [
    ["label", "Label"], ["location_label", "Location"], ["slug", "Site slug"],
    ["entry_origin", "Public HTTPS origin"], ["private_zone", "Private zone"],
    ["resolver_a", "Resolver A"], ["resolver_b", "Resolver B"]
  ];
  const services = [
    ["instance_id", "Service instance ID"], ["service_type", "Service type"],
    ["destination", "Destination IPv4"], ["dns_name", "Private DNS name"],
    ["port", "Port", "number"], ["protocol", "Protocol", ["tcp", "udp"]],
    ["direction", "Direction", ["ingress", "egress"]], ["certificate_id", "Certificate UUID (leave empty for OpenSSH)", "optional"]
  ];
  const schemas = {
    "site.list": [["after", "Start after slug (optional)", "optional"]],
    "site.plan": plan,
    "site.rename": plan.slice(0, 2),
    "site.reserve": [["service", "Service CIDR"], ["return", "Client return CIDR"],
      ["lan", "LAN CIDRs, comma separated", "optional"], ["reserved", "Other reservations, comma separated", "optional"]],
    "site.enroll": [["authority_id", "Joining authority ID"], ["trust_sha256", "Verified trust SHA-256"]],
    "site.transition": [["status", "Next state", ["enrollment_pending", "installed", "verified", "active", "degraded",
      "suspended", "draining", "pending_isolation", "retired"]]],
    "service.publish": services,
    "service.withdraw": services
  };
  let prepared = null;
  let sites = [];
  let original = "";
  let pending = false;
  function clearProof() {
    prepared = null;
    send.reset();
    el("intent").textContent = "";
    el("review").hidden = true;
  }
  function report(title, body, operation = "") {
    original = operation;
    el("report").hidden = false;
    el("outcome").textContent = title;
    el("receipt").textContent = typeof body === "string" ? body : JSON.stringify(body, null, 2);
    el("lookup").hidden = !operation;
    el("report").scrollIntoView();
  }
  function addField([name, title, kind]) {
    const label = document.createElement("label");
    label.textContent = title;
    const field = document.createElement(Array.isArray(kind) ? "select" : "input");
    field.id = "field-" + name;
    if (Array.isArray(kind)) {
      for (const value of kind) field.add(new Option(value, value));
    } else {
      field.type = kind === "optional" || !kind ? "text" : kind;
      if (kind === "file") field.accept = ".json";
      if (kind === "number") { field.min = "1"; field.max = "65535"; }
    }
    field.required = kind !== "optional";
    label.append(field);
    el("fields").append(label);
  }
  function configure(name, site) {
    if (pending) return;
    clearProof();
    el("action").value = name;
    const initial = name === "site.plan" || name === "site.list" || name === "operation.status";
    el("operation").value = id();
    el("target").textContent = name === "site.list" ? "Network ID" : name === "operation.status" ? "Original operation ID" : "Site ID";
    el("resource").readOnly = name === "site.list" || name === "site.plan";
    if (el("resource").readOnly) el("resource").value = name === "site.plan" ? id() : network;
    else if (site) el("resource").value = site.site_id;
    else if (initial || val("resource") === network) el("resource").value = "";
    el("revision").readOnly = initial;
    el("revision").value = initial ? "0" : site ? site.revision : Number(val("revision")) || "";
    el("fields").replaceChildren();
    if (signedPeer(name)) addField(["signed", "Signed agent intent (JSON)", "file"]);
    for (const spec of schemas[name] || []) addField(spec);
    if (name === "service.publish") el("field-instance_id").value = id();
    if (name === "site.rename" && site) {
      el("field-label").value = site.label;
      el("field-location_label").value = site.location_label;
    }
  }
  function draw() {
    const filter = val("filter").toLowerCase();
    el("sites").replaceChildren();
    for (const site of sites) {
      if (![site.label, site.slug, site.location_label].some(value => value.toLowerCase().includes(filter))) continue;
      const row = document.createElement("section");
      const name = document.createElement("strong");
      name.textContent = site.label + " · " + site.location_label;
      const select = document.createElement("button");
      select.textContent = "Select";
      select.className = "secondary";
      select.onclick = () => {
        configure("site.rename", site);
        compose.scrollIntoView();
        el("action").focus();
      };
      const line = document.createElement("div");
      line.className = "row";
      line.append(name, document.createTextNode(site.status + " · rev " + site.revision), select);
      const summary = document.createElement("p");
      summary.textContent = [site.slug, site.entry_origin, site.healthy_gateways + " healthy gateways",
        site.published_services + " service rules", site.clients + " clients", site.devices + " devices"].join(" · ");
      const details = document.createElement("details");
      const title = document.createElement("summary");
      title.textContent = "Inspect site";
      const data = document.createElement("pre");
      data.textContent = JSON.stringify(site, null, 2);
      details.append(title, data);
      row.append(line, summary, details);
      for (const gateway of site.gateways || []) {
        const state = document.createElement("p");
        state.className = "credential";
        state.textContent = "Gateway " + gateway.arm + " · credential generation " +
          (gateway.credential_generation ?? "pending") + " · verified generation " +
          (gateway.verified_generation ?? "pending");
        row.append(state);
      }
      if (site.status === "active") {
        const ssh = document.createElement("button");
        ssh.type = "button";
        ssh.textContent = "Prepare OpenSSH ingress";
        ssh.onclick = () => {
          if (pending) return;
          configure("service.publish", site);
          el("field-service_type").value = "openssh";
          el("field-port").value = "22";
          el("field-destination").focus();
        };
        row.append(ssh);
      }
      const rules = site.service_rules || [];
      for (const rule of rules) {
        const item = document.createElement("div");
        item.className = "row";
        const withdraw = document.createElement("button");
        withdraw.type = "button";
        withdraw.className = "secondary";
        withdraw.textContent = "Prepare withdrawal";
        withdraw.onclick = () => {
          if (pending) return;
          configure("service.withdraw", site);
          for (const [key] of services) el("field-" + key).value = rule[key];
          compose.scrollIntoView();
        };
        item.append(document.createTextNode(rule.direction + " · " + rule.service_type + " · " +
          rule.dns_name + " · " + rule.destination + ":" + rule.port + "/" + rule.protocol), withdraw);
        row.append(item);
      }
      if (site.published_services > rules.length) {
        const more = document.createElement("p");
        more.textContent = "Showing the first " + rules.length + " rules. Use the original service details to withdraw another rule.";
        row.append(more);
      }
      el("sites").append(row);
    }
    el("empty").textContent = el("sites").childElementCount ? "" : "No sites match this view.";
    el("next").hidden = sites.length < 100;
  }
  async function file(name) {
    const selected = el(name).files[0];
    if (!selected || selected.size < 2 || selected.size > 8192) throw Error("invalid file");
    return JSON.parse(await selected.text());
  }
  function payload(name) {
    const data = {};
    for (const [key,, kind] of schemas[name] || []) {
      const value = val("field-" + key);
      data[key] = kind === "number" ? Number(value) : value;
      if (key === "lan" || key === "reserved") data[key] = value ? value.split(",").map(v => v.trim()) : [];
    }
    if (name === "site.list") data.limit = 100;
    return data;
  }
  async function post(path, body, headers = {}) {
    const response = await fetch(path, {
      method: "POST", headers: { "Content-Type": "application/json", ...headers },
      mode: "same-origin", credentials: "omit", redirect: "error", cache: "no-store",
      referrerPolicy: "strict-origin", body: JSON.stringify(body), signal: AbortSignal.timeout(16000)
    });
    if (!response.ok) throw Error(String(response.status));
    return response.json();
  }
  async function review() {
    if (pending) return;
    clearProof();
    if (!val("issuer")) { el("issuer").focus(); return; }
    if (!compose.reportValidity()) return;
    pending = true;
    try {
      const name = action();
      const intent = {
        contract: "netbranch-5.0", schema_version: 5, action: name, network_id: network,
        operation_id: val("operation"), authority_id: val("issuer"), resource: val("resource"),
        revision: Number(val("revision")), payload: payload(name)
      };
      if (signedPeer(name)) {
        const peer = await file("field-signed");
        // The agent signs the operation, site, action and revision. The
        // selected WAVE administrator independently approves that payload.
        if (peer.contract !== intent.contract || peer.schema_version !== intent.schema_version ||
            peer.network_id !== network || peer.resource !== intent.resource || peer.action !== name ||
            peer.revision !== intent.revision || typeof peer.operation_id !== "string" ||
            !peer.payload || typeof peer.payload.signature !== "string") throw Error("peer");
        intent.operation_id = peer.operation_id;
        intent.payload = peer.payload;
        el("operation").value = intent.operation_id;
      }
      prepared = await post("/v5/admin/preview", intent);
      if (prepared.origin !== location.origin) throw Error("origin");
      el("intent").textContent = JSON.stringify(prepared, null, 2);
      el("join").hidden = !prepared.join_nonce;
      el("joining").required = !!prepared.join_nonce;
      el("review").hidden = false;
      el("report").hidden = true;
      el("review").scrollIntoView();
    } catch {
      clearProof();
      report("Review failed", "Check the issuer, target, revision and action fields. No operation was submitted.");
    } finally { pending = false; }
  }
  compose.onsubmit = event => { event.preventDefault(); review(); };
  compose.oninput = clearProof;
  el("issuer").oninput = () => {
    clearProof(); sites = []; draw(); el("report").hidden = true;
  };
  el("action").onchange = () => configure(action());
  el("refresh").onclick = () => { configure("site.list"); review(); };
  el("next").onclick = () => { configure("site.list"); el("field-after").value = sites.at(-1).slug; review(); };
  el("add").onclick = () => { configure("site.plan"); compose.scrollIntoView(); };
  el("filter").oninput = draw;
  el("lookup").onclick = () => { configure("operation.status"); el("resource").value = original; review(); };
  el("cancel").onclick = clearProof;
  el("clear").onclick = () => location.replace("/v5/sites");
  el("save").onclick = () => {
    if (!prepared) return;
    const link = document.createElement("a");
    link.download = prepared.intent.operation_id + ".json";
    link.href = URL.createObjectURL(new Blob([JSON.stringify(prepared)], {type: "application/json"}));
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  send.onsubmit = async event => {
    event.preventDefault();
    if (pending || !prepared) return;
    pending = true;
    el("commit").disabled = true;
    const current = prepared;
    let sent = false;
    try {
      const auth = await file("approval");
      if (auth.proof.nonce !== current.nonce) throw Error("nonce");
      const body = {intent: current.intent, proof: auth.proof};
      const headers = {Authorization: "Bearer " + auth.token};
      if (current.join_nonce) {
        const join = await file("joining");
        if (join.proof.nonce !== current.join_nonce) throw Error("nonce");
        body.join_proof = join.proof;
        headers["X-WAVE-Join-Proof"] = join.token;
      }
      if (current !== prepared) return;
      sent = true;
      clearProof();
      const result = await post("/v5/admin/operations", body, headers);
      if (current.intent.action === "site.list") {
        sites = result.sites; draw(); el("sites").scrollIntoView();
      } else {
        if (result.revision) {
          el("revision").value = result.revision;
          sites = sites.filter(site => site.site_id !== result.site_id);
          draw();
        }
        report("Operation receipt", result, current.intent.operation_id);
      }
    } catch (error) {
      if (!sent) {
        report("Approval file mismatch", "Select an approval for this exact request and nonce.");
      } else {
        const message = { "400": "Invalid request.", "403": "WAVE authorization denied.", "409": "Revision or allocation conflict." };
        report(message[error.message] || "Outcome unknown", "Look up the original operation before taking further action.", current.intent.operation_id);
      }
    } finally {
      if (sent) el("operation").value = id();
      send.reset();
      el("commit").disabled = false;
      pending = false;
    }
  };
  window.addEventListener("pagehide", () => { clearProof(); sites = []; el("sites").replaceChildren(); el("receipt").textContent = ""; });
  configure("site.list");
})();
