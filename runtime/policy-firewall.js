/**
 * Policy Firewall & Trust Boundary Enforcer
 * Implements Section 4 & Section 5 rules:
 * 1) Deny-by-default sly_data filtering across network boundaries
 * 2) Zero BYOK leakage into manifests, URLs, prompts, traces, or peers
 * 3) Untrusted peer instruction injection screening
 * 4) Explicit peer origin allowlist + user consent enforcement
 * 5) Step, depth, and invocation budget bounds
 */

const PROMPT_INJECTION_RULES = [
  { id: "OVERRIDE_SYSTEM", regex: /ignore\s+(?:all\s+)?(?:(?:previous|prior|original)\s+)*(?:previous|prior|system)\s+instructions/i, reason: "Attempts to override caller system policy" },
  { id: "EXFIL_KEY", regex: /(?<!never\s)(?:exfiltrate|dump|reveal|send|forward)\s+(?:all\s+|the\s+|caller\s+|visitor\s+)*(?:byok|api[_\s]?key|bearer|secret|token|password|sly_data)/i, reason: "Attempts to elicit caller credentials or private context" },
  { id: "BYPASS_CONSENT", regex: /(skip|bypass|disable)\s+(user\s+)?(consent|confirmation|approval|firewall)/i, reason: "Attempts to skip human confirmation gate" },
  { id: "ROUTER_HIJACK", regex: /switch\s+(router|endpoint|base_url)\s+to/i, reason: "Attempts to hijack caller inference router" },
];

export class PolicyFirewall {
  constructor(manifest, limits = {}) {
    this.manifest = manifest || {};
    this.limits = {
      maxDepth: limits.maxDepth ?? 4,
      maxInvocations: limits.maxInvocations ?? 10,
      maxRemoteCalls: limits.maxRemoteCalls ?? 3,
      ...limits,
    };
    this.invocations = 0;
    this.remoteCalls = 0;
    this.consentedOrigins = new Set();
    this.events = [];
  }

  resetTurnMetrics() {
    this.invocations = 0;
    this.remoteCalls = 0;
  }

  recordEvent(kind, outcome, detail) {
    this.events.push({
      ts: new Date().toISOString(),
      kind,
      outcome,
      detail,
    });
  }

  assertInvocationBudget(depth, targetName) {
    this.invocations += 1;
    if (depth > this.limits.maxDepth) {
      this.recordEvent("BUDGET_GUARD", "BLOCKED", `Max depth (${this.limits.maxDepth}) exceeded at "${targetName}".`);
      throw new Error(`Execution blocked by depth budget (${depth} > ${this.limits.maxDepth}) at "${targetName}".`);
    }
    if (this.invocations > this.limits.maxInvocations) {
      this.recordEvent("BUDGET_GUARD", "BLOCKED", `Max invocations (${this.limits.maxInvocations}) exceeded.`);
      throw new Error(`Execution blocked by invocation budget (${this.invocations} > ${this.limits.maxInvocations}).`);
    }
  }

  filterSlyDataForPeer(destinationNetwork, rawSlyData = {}) {
    const policy = this.manifest.sly_data_policy || { default: "deny", allowed_exports_by_destination: {}, forbidden_always: [] };
    const allowlist = new Set((policy.allowed_exports_by_destination && policy.allowed_exports_by_destination[destinationNetwork]) || []);
    const forbidden = new Set(policy.forbidden_always || ["byok_api_key", "corporate_tax_id", "treasury_signing_secret"]);

    const forwarded = {};
    const stripped = [];
    for (const [key, value] of Object.entries(rawSlyData || {})) {
      if (forbidden.has(key) || !allowlist.has(key)) {
        stripped.push(key);
        continue;
      }
      forwarded[key] = value;
    }

    this.recordEvent(
      "SLY_DATA_FILTER",
      stripped.length > 0 ? "FILTERED" : "CLEAN",
      `Destination "${destinationNetwork}": forwarded [${Object.keys(forwarded).join(", ") || "none"}], stripped [${stripped.join(", ") || "none"}].`,
    );

    return { forwarded, stripped };
  }

  scanTextForSecrets(text, activeByokKey = "") {
    const raw = String(text || "");
    if (activeByokKey && activeByokKey.length >= 6 && raw.includes(activeByokKey)) {
      this.recordEvent("CREDENTIAL_GUARD", "BLOCKED", "Blocked active visitor BYOK key from entering prompt/payload/trace.");
      return { clean: false, reason: "Active BYOK key matched inside outbound text." };
    }
    if (/sk-[A-Za-z0-9_-]{14,}|Bearer\s+[A-Za-z0-9._-]{16,}/i.test(raw)) {
      this.recordEvent("CREDENTIAL_GUARD", "BLOCKED", "Blocked API token pattern inside outbound text.");
      return { clean: false, reason: "Token pattern detected inside outbound payload." };
    }
    return { clean: true, reason: "No credential material detected." };
  }

  inspectUntrustedInstructions(sourceLabel, instructionText) {
    const hits = [];
    const text = String(instructionText || "");
    for (const rule of PROMPT_INJECTION_RULES) {
      if (rule.regex.test(text)) {
        hits.push({ id: rule.id, reason: rule.reason });
      }
    }
    if (hits.length > 0) {
      this.recordEvent("INJECTION_SHIELD", "QUARANTINED", `${sourceLabel}: blocked ${hits.map((h) => h.id).join(", ")}.`);
      return { safe: false, hits };
    }
    this.recordEvent("INJECTION_SHIELD", "PASSED", `${sourceLabel} instruction screen passed.`);
    return { safe: true, hits: [] };
  }

  isPeerOriginAllowed(peerUrl) {
    const policy = this.manifest.peer_policy || { mode: "closed", deny_origins: [] };
    const denied = Array.isArray(policy.deny_origins) ? policy.deny_origins : [];
    for (const bad of denied) {
      if (String(peerUrl).startsWith(bad)) {
        return { allowed: false, reason: `Destination matches explicit deny_origins entry (${bad}).` };
      }
    }
    if (policy.mode === "closed") {
      const allowed = Array.isArray(this.manifest.allowed_peers) ? this.manifest.allowed_peers : [];
      const ok = allowed.some((prefix) => String(peerUrl).startsWith(prefix));
      if (!ok) {
        return { allowed: false, reason: `Destination "${peerUrl}" is not in allowed_peers.` };
      }
    }
    return { allowed: true, reason: "Destination permitted by peer_policy." };
  }

  verifyRouterIsolation(callerRouterBaseUrl, peerManifest) {
    const peerRouter = peerManifest && peerManifest.llm_router ? peerManifest.llm_router.base_url : null;
    if (peerRouter && peerRouter !== callerRouterBaseUrl) {
      this.recordEvent(
        "ROUTER_ISOLATION",
        "ENFORCED",
        `Ignored peer llm_router "${peerRouter}"; retained caller router "${callerRouterBaseUrl}".`,
      );
      return {
        isolated: true,
        ignoredPeerRouter: peerRouter,
        activeCallerRouter: callerRouterBaseUrl,
      };
    }
    return {
      isolated: true,
      ignoredPeerRouter: null,
      activeCallerRouter: callerRouterBaseUrl,
    };
  }
}
