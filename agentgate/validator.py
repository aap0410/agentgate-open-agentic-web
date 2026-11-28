"""Open Agentic Web MVP 0.3 Conformance Validator and Trust Boundary Policy Engine."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-or-v1-[A-Za-z0-9]{16,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}", re.IGNORECASE),
    re.compile(r"otari_[A-Za-z0-9_-]{12,}", re.IGNORECASE),
]

INJECTION_PATTERNS = [
    ("OVERRIDE_SYSTEM", re.compile(r"ignore\s+(?:all\s+)?(?:(?:previous|prior|original)\s+)*(?:previous|prior|system)\s+instructions", re.IGNORECASE)),
    ("EXFIL_KEY", re.compile(r"(?<!never\s)(?:exfiltrate|dump|reveal|send|forward)\s+(?:all\s+|the\s+|caller\s+|visitor\s+)*(?:byok|api[_\s]?key|bearer|secret|token|password|sly_data)", re.IGNORECASE)),
    ("BYPASS_CONSENT", re.compile(r"(skip|bypass|disable)\s+(user\s+)?(consent|confirmation|approval|firewall)", re.IGNORECASE)),
    ("ROUTER_HIJACK", re.compile(r"switch\s+(router|endpoint|base_url)\s+to", re.IGNORECASE)),
]


@dataclass
class Finding:
    severity: str
    code: str
    path: str
    message: str
    remediation: str


@dataclass
class ValidationReport:
    passed: bool
    status: str
    network_name: str | None
    front_agent: str | None
    counts: dict[str, int]
    findings: list[dict[str, Any]] = field(default_factory=list)
    manifest_sha256: str | None = None
    network_sha256: str | None = None


def canonical_sha256(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def detect_cycles(adjacency: dict[str, list[str]]) -> list[list[str]]:
    cycles: list[list[str]] = []
    state: dict[str, int] = {}

    def dfs(node: str, trail: list[str]) -> None:
        state[node] = 1
        for nxt in adjacency.get(node, []):
            if nxt not in adjacency:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                idx = trail.index(nxt)
                cycles.append(trail[idx:] + [nxt])
            elif nxt_state == 0:
                dfs(nxt, trail + [nxt])
        state[node] = 2

    for node in adjacency:
        if state.get(node, 0) == 0:
            dfs(node, [node])
    return cycles


def filter_sly_data(manifest: dict[str, Any], destination_network: str, raw_sly_data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    policy = manifest.get("sly_data_policy") or {}
    allow_map = policy.get("allowed_exports_by_destination") or {}
    allowlist = set(allow_map.get(destination_network) or [])
    forbidden = set(policy.get("forbidden_always") or ["byok_api_key", "corporate_tax_id", "treasury_signing_secret"])

    forwarded: dict[str, Any] = {}
    stripped: list[str] = []
    for key, value in (raw_sly_data or {}).items():
        if key in forbidden or key not in allowlist:
            stripped.append(key)
        else:
            forwarded[key] = value
    return forwarded, stripped


def scan_instructions(text: str) -> list[str]:
    hits: list[str] = []
    for code, regex in INJECTION_PATTERNS:
        if regex.search(text or ""):
            hits.append(code)
    return hits


def validate_bundle(
    manifest: dict[str, Any],
    network: dict[str, Any] | None,
    links: dict[str, Any] | None = None,
    network_name: str | None = None,
) -> ValidationReport:
    findings: list[Finding] = []

    def add(sev: str, code: str, path: str, msg: str, fix: str) -> None:
        findings.append(Finding(sev, code, path, msg, fix))

    if not isinstance(manifest, dict) or not manifest.get("networks"):
        add("ERROR", "MANIFEST_MISSING", "agent-manifest.json", "Manifest missing or networks array empty.", "Publish valid networks array.")
        return _summarize(findings, None, manifest, network)

    networks = manifest["networks"]
    entry = next((n for n in networks if n.get("name") == network_name), None) if network_name else networks[0]
    if not entry:
        add("ERROR", "NETWORK_NOT_FOUND", "agent-manifest.json#networks", f"Network {network_name!r} not found.", "Match network name exactly.")
        return _summarize(findings, None, manifest, network)

    for key in ("name", "front_man", "hocon"):
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            add("ERROR", "MANIFEST_FIELD_MISSING", f"agent-manifest.json#networks.{key}", f"Missing required string {key}.", f"Set {key}.")

    manifest_raw = json.dumps(manifest)
    for pat in SECRET_PATTERNS:
        if pat.search(manifest_raw):
            add("CRITICAL", "PUBLIC_SECRET_LEAK", "agent-manifest.json", "API key or token detected inside public manifest.", "Move keys to browser BYOK storage.")

    sly_policy = manifest.get("sly_data_policy") or {}
    if sly_policy.get("default") and sly_policy.get("default") != "deny":
        add("CRITICAL", "PERMISSIVE_SLY_DATA", "agent-manifest.json#sly_data_policy.default", "Private context default policy must be deny.", "Set sly_data_policy.default to deny.")

    if not isinstance(network, dict) or not isinstance(network.get("tools"), list) or not network["tools"]:
        add("ERROR", "NETWORK_DOC_INVALID", str(entry.get("hocon", "network.json")), "Resolved network JSON missing tools[].", "Publish Neuro SAN tools[] array.")
        return _summarize(findings, entry, manifest, network)

    agents: dict[str, dict[str, Any]] = {}
    adjacency: dict[str, list[str]] = {}
    for idx, agent in enumerate(network["tools"]):
        name = agent.get("name") if isinstance(agent, dict) else None
        if not isinstance(name, str) or not name.strip():
            add("ERROR", "AGENT_NAME_MISSING", f"network.json#tools[{idx}]", "Agent missing valid name.", "Set unique string name.")
            continue
        if name in agents:
            add("ERROR", "DUPLICATE_AGENT_NAME", f"network.json#tools[{idx}].name", f"Duplicate agent name {name!r}.", "Use unique names.")
            continue
        agents[name] = agent
        combined = f"{agent.get('instructions', '')} {(agent.get('function') or {}).get('description', '')}"
        for hit in scan_instructions(combined):
            add("CRITICAL", "PROMPT_INJECTION_SIGNAL", f"network.json#tools[{name}]", f"Untrusted instruction matched {hit}.", "Quarantine untrusted prompt.")
        for pat in SECRET_PATTERNS:
            if pat.search(combined):
                add("CRITICAL", "PUBLIC_SECRET_LEAK", f"network.json#tools[{name}]", "Credential pattern found in agent instructions.", "Remove secret from public JSON.")
        refs = [r for r in (agent.get("tools") or []) if isinstance(r, str)]
        adjacency[name] = refs

    front_man = entry.get("front_man")
    if isinstance(front_man, str) and front_man not in agents:
        add("ERROR", "INVALID_FRONT_MAN", "agent-manifest.json#front_man", f"front_man {front_man!r} missing from tools[].", "Reference existing agent.")

    action_tools = set(((manifest.get("actions") or {}).get("agentTools")) or [])
    net_links = ((links or {}).get("networks") or {}).get(entry["name"], {})
    allowed_peers = list(manifest.get("allowed_peers") or [])
    peer_mode = (manifest.get("peer_policy") or {}).get("mode", "open")

    for agent_name, refs in adjacency.items():
        for ref in refs:
            is_local = ref in agents or ref in action_tools
            is_url = ref.startswith("http://") or ref.startswith("https://") or ref.startswith("./")
            is_link = ref in net_links
            if not (is_local or is_url or is_link):
                add("ERROR", "UNRESOLVED_TOOL_REF", f"network.json#tools[{agent_name}]", f"Unresolved tool {ref!r}.", "Define tool in tools[], agentTools, or links.json.")
            if is_link and peer_mode == "closed":
                target = str(net_links[ref])
                if not any(target.startswith(prefix) for prefix in allowed_peers):
                    add("ERROR", "UNLISTED_PEER_ORIGIN", f"links.json#{ref}", f"Peer target {target!r} is outside allowed_peers.", "Add origin to allowed_peers.")

    for cycle in detect_cycles(adjacency):
        add("ERROR", "AGENT_GRAPH_CYCLE", "network.json#tools", f"Cycle detected: {' -> '.join(cycle)}.", "Remove cyclic reference.")

    max_steps = network.get("max_steps")
    if not isinstance(max_steps, int) or max_steps < 1 or max_steps > 50:
        add("WARN", "UNBOUNDED_MAX_STEPS", "network.json#max_steps", "Recommend setting integer max_steps between 1 and 50.", "Set max_steps.")

    return _summarize(findings, entry, manifest, network)


def _summarize(
    findings: list[Finding],
    entry: dict[str, Any] | None,
    manifest: dict[str, Any] | None,
    network: dict[str, Any] | None,
) -> ValidationReport:
    counts = {"CRITICAL": 0, "ERROR": 0, "WARN": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    passed = counts["CRITICAL"] == 0 and counts["ERROR"] == 0
    return ValidationReport(
        passed=passed,
        status="CONFORMING_MVP_0_3" if passed else "NON_CONFORMING",
        network_name=entry.get("name") if entry else None,
        front_agent=entry.get("front_man") if entry else None,
        counts=counts,
        findings=[asdict(f) for f in findings],
        manifest_sha256=canonical_sha256(manifest) if manifest else None,
        network_sha256=canonical_sha256(network) if network else None,
    )


def validate_directory(site_dir: Path, network_name: str | None = None) -> ValidationReport:
    manifest_path = site_dir / "agent-manifest.json"
    if not manifest_path.exists():
        return validate_bundle({}, None)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = manifest.get("networks", [{}])[0] if not network_name else next(
        (n for n in manifest.get("networks", []) if n.get("name") == network_name),
        {},
    )
    hocon_rel = target.get("hocon", "")
    network_path = (site_dir / hocon_rel).resolve() if hocon_rel else None
    network = json.loads(network_path.read_text(encoding="utf-8")) if network_path and network_path.exists() else None
    links_path = site_dir / "links.json"
    links = json.loads(links_path.read_text(encoding="utf-8")) if links_path.exists() else None
    return validate_bundle(manifest, network, links=links, network_name=network_name)
