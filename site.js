import { AgentGateRuntime } from "./runtime/agentgate-runtime.js";
import { validateAgenticBundle } from "./runtime/spec-validator.js";

const runtime = new AgentGateRuntime({
  baseUrl: new URL("./", import.meta.url).href,
  onConsent: (req) => openModal({
    title: "Allow peer agent network?",
    subtitle: `Destination: ${req.resolvedTarget}`,
    body: `Purpose: ${req.purpose}\n\nRequest preview (140 chars max):\n"${req.excerpt}"\n\nCaller BYOK credentials will NEVER be forwarded to this peer.`,
    confirmLabel: "Approve peer session",
    declineLabel: "Deny contact",
  }),
  onConfirmWrite: (req) => openModal({
    title: "Confirm committed procurement order?",
    subtitle: `Origin: ${req.origin} | Action: website_${req.action}`,
    body: `Vendor: ${req.args.vendor}\nScope: ${req.args.sku}\nAmount: $${Number(req.args.amountUsd).toFixed(2)}\n\nApproving signs an immutable WebCrypto ECDSA P-256 action receipt.`,
    confirmLabel: "Sign and commit order",
    declineLabel: "Keep unsubmitted",
  }),
  onTrace: (event) => appendTrace(event),
});

let modalResolve = null;

function openModal({ title, subtitle, body, confirmLabel, declineLabel }) {
  const modal = document.getElementById("guard-modal");
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-subtitle").textContent = subtitle;
  document.getElementById("modal-body").textContent = body;
  document.getElementById("modal-confirm").textContent = confirmLabel;
  document.getElementById("modal-decline").textContent = declineLabel;
  modal.showModal();
  return new Promise((resolve) => {
    modalResolve = resolve;
  });
}

function appendTrace(evt) {
  const log = document.getElementById("trace-log");
  const item = document.createElement("li");
  item.className = `trace-item status-${evt.status}`;
  const time = evt.ts.slice(11, 19);
  item.innerHTML = `<span class="trace-meta">${time}</span> <strong>${escapeHtml(evt.step)}</strong> <span class="badge badge-${evt.status}">${escapeHtml(evt.status)}</span><div class="trace-detail">${escapeHtml(evt.detail)}</div>`;
  log.prepend(item);
}

function appendChat(role, text) {
  const box = document.getElementById("chat-messages");
  const div = document.createElement("div");
  div.className = `chat-msg chat-${role}`;
  div.innerHTML = `<div class="chat-role">${role === "user" ? "Visitor" : "Procurement Coordinator"}</div><div class="chat-body">${escapeHtml(text)}</div>`;
  box.append(div);
  box.scrollTop = box.scrollHeight;
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function renderAuditResult(targetEl, res) {
  const badge = res.passed ? `<span class="pill pill-pass">${res.status}</span>` : `<span class="pill pill-fail">${res.status}</span>`;
  const rows = res.findings.length
    ? res.findings.map((f) => `<li><span class="sev sev-${f.severity}">${f.severity}</span> <code>${escapeHtml(f.code)}</code> at <code>${escapeHtml(f.path)}</code>: ${escapeHtml(f.message)}</li>`).join("")
    : "<li>Zero violations. Passed manifest, network graph, front_man, links.json, cycle check, sly_data boundary, and secret scan.</li>";
  targetEl.innerHTML = `
    <div class="audit-head">${badge} <span>Network: <code>${escapeHtml(res.networkName || "unknown")}</code> | Manifest SHA-256: <code>${escapeHtml(res.digests?.manifestDigest?.slice(0, 16) || "n/a")}...</code></span></div>
    <ul class="findings-list">${rows}</ul>
  `;
}

function renderReceipts() {
  const list = document.getElementById("receipts-list");
  if (runtime.receipts.length === 0) {
    list.innerHTML = `<li class="muted">No committed orders yet. Run "Sign and Commit Order" to generate a live WebCrypto P-256 receipt.</li>`;
    return;
  }
  list.innerHTML = runtime.receipts.map((r) => `
    <li class="receipt-card">
      <div><strong>${escapeHtml(r.receiptId)}</strong> (${escapeHtml(r.algorithm)})</div>
      <div class="mono small">Vendor: ${escapeHtml(r.payload.vendor)} | $${Number(r.payload.amountUsd).toFixed(2)}</div>
      <div class="mono small">SHA-256: ${escapeHtml(r.payloadHash.slice(0, 32))}...</div>
      <button type="button" class="btn-secondary verify-btn" data-id="${escapeHtml(r.receiptId)}">Verify Signature</button>
    </li>
  `).join("");
  for (const btn of list.querySelectorAll(".verify-btn")) {
    btn.addEventListener("click", async () => {
      const check = await runtime.callSiteAction("verify_action_receipt", { receiptId: btn.dataset.id });
      appendChat("bot", `Receipt verification (${btn.dataset.id}): ${check.result.reason}`);
    });
  }
}

function syncRouterBadge() {
  const st = runtime.getPublicRouterStatus();
  document.getElementById("router-status-pill").textContent = st.mode === "deterministic-local"
    ? "Inference: Deterministic Local (Zero Key Required)"
    : `Inference: ${st.model} @ ${st.baseUrl}`;
}

async function init() {
  document.getElementById("modal-confirm").addEventListener("click", () => {
    document.getElementById("guard-modal").close();
    if (modalResolve) modalResolve(true);
  });
  document.getElementById("modal-decline").addEventListener("click", () => {
    document.getElementById("guard-modal").close();
    if (modalResolve) modalResolve(false);
  });

  const booted = await runtime.boot();
  syncRouterBadge();
  renderAuditResult(document.getElementById("self-audit-panel"), booted.validation);
  renderReceipts();

  // Preload editor textareas with live manifest/network for interactive Community Conformance Lab
  document.getElementById("custom-manifest").value = JSON.stringify(booted.manifest, null, 2);
  document.getElementById("custom-network").value = JSON.stringify(booted.network, null, 2);
  document.getElementById("custom-links").value = JSON.stringify(runtime.links || {}, null, 2);

  // Router BYOK settings handlers
  const st = runtime.getPublicRouterStatus();
  document.getElementById("byok-mode").value = st.mode;
  document.getElementById("byok-url").value = st.baseUrl;
  document.getElementById("byok-model").value = st.model;

  document.getElementById("byok-form").addEventListener("submit", (e) => {
    e.preventDefault();
    runtime.saveByokProfile({
      mode: document.getElementById("byok-mode").value,
      baseUrl: document.getElementById("byok-url").value.trim(),
      model: document.getElementById("byok-model").value.trim(),
      apiKey: document.getElementById("byok-key").value.trim(),
    });
    syncRouterBadge();
    appendTrace("byok_profile", "Saved inference profile locally in origin localStorage (zero key exposure to peers).", "ok");
  });

  document.getElementById("byok-clear").addEventListener("click", () => {
    runtime.clearByokProfile();
    document.getElementById("byok-mode").value = "deterministic-local";
    document.getElementById("byok-key").value = "";
    syncRouterBadge();
    appendTrace("byok_profile", "Deleted stored credential from origin localStorage.", "ok");
  });

  // Scenario buttons
  for (const btn of document.querySelectorAll("[data-scenario]")) {
    btn.addEventListener("click", async () => {
      const prompt = btn.dataset.scenario;
      await handlePrompt(prompt);
    });
  }

  document.getElementById("chat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("chat-input");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    await handlePrompt(text);
  });

  // Community Conformance Lab buttons
  document.getElementById("run-custom-audit").addEventListener("click", async () => {
    const target = document.getElementById("custom-audit-result");
    try {
      const manifest = JSON.parse(document.getElementById("custom-manifest").value);
      const network = JSON.parse(document.getElementById("custom-network").value);
      const linksRaw = document.getElementById("custom-links").value.trim();
      const links = linksRaw ? JSON.parse(linksRaw) : null;
      const res = await validateAgenticBundle({ manifest, network, links });
      renderAuditResult(target, res);
    } catch (err) {
      target.innerHTML = `<div class="pill pill-fail">PARSE_ERROR</div><p>${escapeHtml(err.message)}</p>`;
    }
  });

  document.getElementById("fetch-remote-audit").addEventListener("click", async () => {
    const baseInput = document.getElementById("remote-site-url").value.trim();
    const target = document.getElementById("custom-audit-result");
    if (!baseInput) return;
    try {
      const resolvedBase = new URL(baseInput, window.location.href).href;
      const base = resolvedBase.endsWith("/") ? resolvedBase : `${resolvedBase}/`;
      const manifestRes = await fetch(new URL("agent-manifest.json", base).href);
      const manifest = await manifestRes.json();
      const netHref = new URL(manifest.networks[0].hocon, base).href;
      const network = await (await fetch(netHref)).json();
      let links = null;
      try {
        links = await (await fetch(new URL("links.json", base).href)).json();
      } catch {
        links = null;
      }
      document.getElementById("custom-manifest").value = JSON.stringify(manifest, null, 2);
      document.getElementById("custom-network").value = JSON.stringify(network, null, 2);
      document.getElementById("custom-links").value = JSON.stringify(links || {}, null, 2);
      const res = await validateAgenticBundle({ manifest, network, links });
      renderAuditResult(target, res);
    } catch (err) {
      target.innerHTML = `<div class="pill pill-fail">CORS_OR_FETCH_ERROR</div><p>${escapeHtml(err.message)}</p>`;
    }
  });
}

async function handlePrompt(text) {
  appendChat("user", text);
  try {
    const out = await runtime.runCoordinatorPrompt(text, { amountUsd: 1840 });
    appendChat("bot", out.reply);
    renderReceipts();
  } catch (err) {
    appendChat("bot", `Blocked or failed closed: ${err.message}`);
  }
}

init();
