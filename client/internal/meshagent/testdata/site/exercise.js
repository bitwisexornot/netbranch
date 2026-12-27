// exercise.js|client/internal/meshagent/testdata/site/exercise.js|rev 5.0.0
async function execute(job, marker) {
  const el = id => document.getElementById(id);
  const check = (condition, message) => { if (!condition) throw Error(message); };
  const wait = async condition => {
    for (let i = 0; i < 800; i++) {
      if (condition()) return;
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    throw Error("UI timeout");
  };
  const upload = (id, value) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([JSON.stringify(value)], "approval.json", {type:"application/json"}));
    el(id).files = transfer.files;
    el(id).dispatchEvent(new Event("input", {bubbles:true}));
  };
  try {
    check(location.origin === job.origin && window.isSecureContext, "origin");
    el("issuer").value = job.issuer;
    const action = job.action;
    if (action === "operation.status") {
      check(!el("lookup").hidden, "missing recovery control");
      el("lookup").click();
    } else if (action === "site.list") {
      el("refresh").click();
    } else {
      if (job.button) {
        const button = [...document.querySelectorAll("#sites button")].find(b => b.textContent === job.button && b.closest("section").textContent.includes("Q16"));
        check(button, "missing site control");
        button.click();
      } else {
        el("action").value = action;
        el("action").dispatchEvent(new Event("change"));
        if (job.site) el("resource").value = job.site;
        if (job.revision) el("revision").value = job.revision;
      }
      for (const [key, value] of Object.entries(job.fields || {})) el("field-" + key).value = value;
      if (job.signed) upload("field-signed", job.signed);
      check(el("compose").checkValidity(), "invalid request");
      el("compose").requestSubmit();
    }
    await wait(() => !el("review").hidden || (!el("report").hidden && el("outcome").textContent === "Review failed"));
    check(!el("review").hidden, "preview denied");
    const preview = JSON.parse(el("intent").textContent);
    check(preview.intent.action === action && preview.origin === job.origin, "wrong preview");
    if (action === "service.publish" || action === "service.withdraw") {
      const s = preview.intent.payload;
      check(s.destination === "172.29.1.9" && s.service_type === "openssh" && s.protocol === "tcp" &&
        s.port === 22 && s.direction === "ingress" && !s.certificate_id, "service mismatch");
    }
    if (job.mismatch) {
      upload("approval", job.auth);
      el("confirm").checked = true;
      el("commit").click();
      await wait(() => !el("commit").disabled && el("outcome").textContent === "Approval file mismatch");
      check(!el("review").hidden, "lost review after mismatch");
    }
    job.auth.proof.nonce = preview.nonce;
    upload("approval", job.auth);
    if (preview.join_nonce) {
      job.join.proof.nonce = preview.join_nonce;
      upload("joining", job.join);
    }
    el("confirm").checked = true;
    check(el("send").checkValidity(), "invalid proof form");
    el("commit").click();
    await wait(() => !el("commit").disabled);
    check(el("review").hidden && !el("approval").files.length, "proof retained");
    let status = el("outcome").textContent;
    if (action === "site.list") {
      const row = [...document.querySelectorAll("#sites section")].find(s => s.textContent.includes("Q16"));
      check(row && row.textContent.includes(job.visible), "missing visible state");
      status = "Listed";
    }
    check(status === job.expect, "unexpected outcome " + status);
    const value = status === "Operation receipt" ? JSON.parse(el("receipt").textContent) : {};
    document.title = marker + JSON.stringify({site:preview.intent.resource, revision:value.revision,
      operation:preview.intent.operation_id, recovered:value.operation_id, hash:preview.request_sha256, priorHash:value.request_sha256, state:value.status});
  } catch (error) {
    document.title = marker + JSON.stringify({error:String(error).slice(0, 100)});
  }
}
