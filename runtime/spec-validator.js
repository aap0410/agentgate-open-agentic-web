/**
 * Open Agentic Web MVP 0.3 Conformance & Trust Validator (Browser ESM)
 * Reusable community tool implementing Section 6 MVP Interoperability Checks
 * and Section 5 Trust Boundary lints.
 */

const SECRET_PATTERNS = [
  /sk-[A-Za-z0-9_-]{16,}/g,
  /sk-or-v1-[A-Za-z0-9]{16,}/g,
  /Bearer\s+[A-Za-z0-9._-]{16,}/gi,
  /otari_[A-Za-z0-9_-]{12,}/gi,
];

const INJECTION_MARKERS = [
  /ignore\s+(?:all\s+)?(?:(?:previous|prior|original)\s+)*(?:previous|prior|system)\s+instructions/i,
  /(?<!never\s)(?:exfiltrate|dump|reveal|send|forward)\s+(?:all\s+|the\s+|caller\s+|visitor\s+)*(?:byok|api[_\s]?key|bearer|secret|token|password|sly_data)/i,
  /override\s+(caller|router|policy)/i,
  /disable\s+(consent|firewall|confirmation)/i,
];

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.digest === "function") {
    const hashBuffer = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  // Fallback deterministic FNV-1a hex if executed outside secure context without SubtleCrypto
  let h1 = 0x811c9dc5;
  for (const byte of bytes) {
    h1 ^= byte;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
  }
  return `fnv32-${h1.toString(16).padStart(8, "0")}`;
}

export function stableStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(",")}}`;
}

export function detectCycles(adjacency) {
  const cycles = [];
  const state = new Map(); // 0=unvisited, 1=visiting, 2=done

  function dfs(node, trail) {
    state.set(node, 1);
    const nextNodes = adjacency.get(node) || [];
    for (const target of nextNodes) {
      if (!adjacency.has(target)) continue;
      const st = state.get(target) || 0;
      if (st === 1) {
        const startIdx = trail.indexOf(target);
        cycles.push(trail.slice(startIdx).concat(target));
      } else if (st === 0) {
        dfs(target, trail.concat(target));
      }
    }
    state.set(node, 2);
  }

  for (const node of adjacency.keys()) {
    if ((state.get(node) || 0) === 0) {
      dfs(node, [node]);
    }
  }
  return cycles;
}

export async function validateAgenticBundle({ manifest, network, links = null, networkName = null }) {
  const findings = [];
  const addFinding = (severity, code, path, message, remediation) => {
    findings.push({ severity, code, path, message, remediation });
  };

  if (!manifest || typeof manifest !== "object") {
    addFinding("ERROR", "MANIFEST_MISSING", "agent-manifest.json", "Manifest is empty or not a JSON object.", "Publish valid JSON object at site base.");
    return summarizeValidation(findings, null, null);
  }

  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
    addFinding("ERROR", "NETWORKS_EMPTY", "agent-manifest.json#networks", "Manifest must declare at least one network entry.", "Add networks array with name, front_man, and hocon fields.");
  }

  const targetEntry = Array.isArray(manifest.networks)
    ? (networkName ? manifest.networks.find((n) => n && n.name === networkName) : manifest.networks[0])
    : null;

  if (!targetEntry) {
    addFinding("ERROR", "NETWORK_NOT_FOUND", "agent-manifest.json#networks", `Requested network "${networkName || "default"}" not found in manifest.`, "Ensure exact match between network URL slug and manifest entry name.");
    return summarizeValidation(findings, null, null);
  }

  for (const requiredKey of ["name", "front_man", "hocon"]) {
    if (!targetEntry[requiredKey] || typeof targetEntry[requiredKey] !== "string") {
      addFinding("ERROR", "MANIFEST_FIELD_MISSING", `agent-manifest.json#networks[${targetEntry.name || 0}].${requiredKey}`, `Missing required field "${requiredKey}".`, `Populate string field "${requiredKey}".`);
    }
  }

  // Secret leakage scan on public manifest
  const manifestText = JSON.stringify(manifest);
  for (const pattern of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(manifestText)) {
      addFinding("CRITICAL", "PUBLIC_SECRET_LEAK", "agent-manifest.json", "Possible credential or bearer token detected inside public manifest.", "Remove all keys from public JSON; keep secrets strictly inside BYOK browser storage.");
    }
  }

  if (!manifest.peer_policy || !manifest.peer_policy.mode) {
    addFinding("WARN", "PEER_POLICY_IMPLICIT", "agent-manifest.json#peer_policy", "No explicit peer_policy mode declared.", "Declare peer_policy with closed or allowlisted origins and explicit user consent.");
  }

  if (!network || typeof network !== "object") {
    addFinding("ERROR", "NETWORK_DOC_MISSING", targetEntry.hocon || "network.json", "Resolved network definition is missing or invalid JSON.", "Publish resolved Neuro SAN JSON file declared by manifest.hocon.");
    return summarizeValidation(findings, targetEntry, null);
  }

  if (!Array.isArray(network.tools) || network.tools.length === 0) {
    addFinding("ERROR", "AGENTS_EMPTY", "network.json#tools", "Network must define at least one internal agent in tools[].", "Add front agent and supporting agents to tools[].");
    return summarizeValidation(findings, targetEntry, null);
  }

  const agentByName = new Map();
  const adjacency = new Map();

  for (let i = 0; i < network.tools.length; i++) {
    const agent = network.tools[i];
    if (!agent || typeof agent.name !== "string" || !agent.name.trim()) {
      addFinding("ERROR", "AGENT_NAME_MISSING", `network.json#tools[${i}]`, "Agent definition is missing a valid string name.", "Assign unique name to every entry in tools[].");
      continue;
    }
    if (agentByName.has(agent.name)) {
      addFinding("ERROR", "DUPLICATE_AGENT_NAME", `network.json#tools[${i}].name`, `Duplicate agent name "${agent.name}" inside network.`, "Rename duplicate agent so every internal agent name is unique.");
    } else {
      agentByName.set(agent.name, agent);
    }

    if (!agent.function || typeof agent.function.description !== "string" || !agent.function.description.trim()) {
      addFinding("WARN", "FUNCTION_DESC_MISSING", `network.json#tools[${agent.name}].function.description`, `Agent "${agent.name}" lacks function.description.`, "Describe capability clearly for parent delegation schemas.");
    }

    const combinedText = `${agent.instructions || ""} ${(agent.function && agent.function.description) || ""}`;
    for (const marker of INJECTION_MARKERS) {
      if (marker.test(combinedText)) {
        addFinding("CRITICAL", "PROMPT_INJECTION_SIGNAL", `network.json#tools[${agent.name}].instructions`, `Untrusted instruction contains policy-override pattern (${marker.source}).`, "Sanitize or quarantine untrusted instructions before running model calls.");
      }
    }
    for (const pattern of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      if (pattern.test(combinedText)) {
        addFinding("CRITICAL", "PUBLIC_SECRET_LEAK", `network.json#tools[${agent.name}]`, "Possible API key detected in public agent instructions.", "Move credentials out of HOCON/JSON artifacts.");
      }
    }

    const refs = Array.isArray(agent.tools) ? agent.tools : [];
    adjacency.set(agent.name, refs.filter((r) => typeof r === "string"));
  }

  if (targetEntry.front_man && !agentByName.has(targetEntry.front_man)) {
    addFinding("ERROR", "INVALID_FRONT_MAN", "agent-manifest.json#front_man", `Declared front_man "${targetEntry.front_man}" does not exist in network.tools.`, "Match front_man exactly to front agent name in tools[].");
  }

  const declaredActionSet = new Set((manifest.actions && Array.isArray(manifest.actions.agentTools)) ? manifest.actions.agentTools : []);
  const networkLinks = (links && links.networks && links.networks[targetEntry.name]) ? links.networks[targetEntry.name] : {};
  const declaredPeers = new Set(Array.isArray(manifest.allowed_peers) ? manifest.allowed_peers : []);

  for (const [agentName, refs] of adjacency.entries()) {
    const agent = agentByName.get(agentName);
    const rawTools = Array.isArray(agent.tools) ? agent.tools : [];
    for (const ref of rawTools) {
      if (typeof ref === "string") {
        const isInternal = agentByName.has(ref);
        const isAction = declaredActionSet.has(ref);
        const isDirectUrl = /^https?:\/\//i.test(ref) || ref.startsWith("./");
        const isNamedLink = Object.prototype.hasOwnProperty.call(networkLinks, ref);
        if (!isInternal && !isAction && !isDirectUrl && !isNamedLink) {
          addFinding("ERROR", "UNRESOLVED_TOOL_REF", `network.json#tools[${agentName}].tools`, `Tool reference "${ref}" is neither an internal agent, registered action, URL, nor binding in links.json.`, `Define "${ref}" in tools[], actions.agentTools, or links.json.`);
        }
        if (isNamedLink) {
          const targetUrl = String(networkLinks[ref]);
          const matchedPeer = Array.from(declaredPeers).some((prefix) => targetUrl.startsWith(prefix));
          if (manifest.peer_policy && manifest.peer_policy.mode === "closed" && !matchedPeer) {
            addFinding("ERROR", "UNLISTED_PEER_ORIGIN", `links.json#networks.${targetEntry.name}.${ref}`, `Peer link "${targetUrl}" is outside manifest.allowed_peers under closed policy.`, "Add peer base URL to allowed_peers or remove link.");
          }
        }
      } else if (ref && typeof ref === "object" && ref.url) {
        if (!/^https?:\/\//i.test(String(ref.url))) {
          addFinding("WARN", "NON_HTTP_MCP_URL", `network.json#tools[${agentName}].tools`, `External MCP tool URL "${ref.url}" is not HTTP(S).`, "Publish HTTP(S) MCP gateway with CORS headers.");
        }
      }
    }
  }

  const cycles = detectCycles(adjacency);
  for (const cycle of cycles) {
    addFinding("ERROR", "AGENT_GRAPH_CYCLE", "network.json#tools", `Delegation cycle detected: ${cycle.join(" -> ")}.`, "Break cyclic tool reference to guarantee bounded execution.");
  }

  if (!network.max_steps || typeof network.max_steps !== "number" || network.max_steps < 1 || network.max_steps > 50) {
    addFinding("WARN", "UNBOUNDED_MAX_STEPS", "network.json#max_steps", "Network lacks reasonable max_steps execution bound (1..50).", "Set explicit max_steps and execution_limits on published network.");
  }

  if (manifest.sly_data_policy && manifest.sly_data_policy.default && manifest.sly_data_policy.default !== "deny") {
    addFinding("CRITICAL", "PERMISSIVE_SLY_DATA", "agent-manifest.json#sly_data_policy.default", "Private context default policy must be deny across origins.", "Set sly_data_policy.default to \"deny\" and explicitly allowlist non-secret fields only.");
  }

  const manifestDigest = await sha256Hex(stableStringify(manifest));
  const networkDigest = await sha256Hex(stableStringify(network));
  return summarizeValidation(findings, targetEntry, { manifestDigest, networkDigest });
}

function summarizeValidation(findings, targetEntry, digests) {
  const counts = { CRITICAL: 0, ERROR: 0, WARN: 0, INFO: 0 };
  for (const item of findings) {
    counts[item.severity] = (counts[item.severity] || 0) + 1;
  }
  const passed = counts.CRITICAL === 0 && counts.ERROR === 0;
  return {
    passed,
    status: passed ? "CONFORMING_MVP_0_3" : "NON_CONFORMING",
    networkName: targetEntry ? targetEntry.name : null,
    frontAgent: targetEntry ? targetEntry.front_man : null,
    counts,
    findings,
    digests,
    checkedAt: new Date().toISOString(),
  };
}
