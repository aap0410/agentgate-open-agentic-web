# AgentGate Trust Desk & Open Agentic Web Conformance Studio

* **Live Agentic Site**: https://aap0410.github.io/agentgate-open-agentic-web/
* **Public Manifest**: https://aap0410.github.io/agentgate-open-agentic-web/agent-manifest.json
* **Source Repository**: https://github.com/aap0410/agentgate-open-agentic-web

**AgentGate** is a static, browser-native Open Agentic Website conforming to the **Open Agentic Web MVP 0.3 specification** (`cognizant-ai-labs/agentic-web`), combined with a reusable community validator and policy firewall that every open agentic site publisher can run locally or deploy on static HTTPS hosting.

## Problem Solved

Publishing open, portable multi-agent JSON networks in a visitor's browser introduces five concrete failure modes documented in MVP Profile 0.3 (Sections 4, 5, 6, and 7):

1. Untrusted peer instructions containing prompt overrides or router hijacks.
2. Accidental `sly_data` (private context) or visitor BYOK credential leakage across peer origins.
3. Invalid manifests, dangling `front_man` names, unresolved `links.json` bindings, or agent delegation cycles.
4. Model-initiated irreversible writes executing without explicit human parameter confirmation or verifiable receipts.
5. Lack of zero-API-key sandbox tools for builders to test Section 6 interoperability before going live.

## Key Capabilities

1. **Conforming Open Agentic Website (`agent-manifest.json`, `agentgate_desk.network.json`, `links.json`)**:
   Follows the Neuro SAN portable data schema, exposes registered `website_*` actions with JSON Schema validation, publishes `.well-known/nsdeploy.json` and `.well-known/agent-card.json` discovery metadata, and composes a peer network (`./peer_vendor/vendor_quote`) inside the caller browser after explicit user consent.
2. **Trust Boundary & Policy Firewall (`runtime/policy-firewall.js`)**:
   Enforces deny-by-default `sly_data` allowlisting per destination network, scans untrusted peer instructions before reasoning, enforces `max_steps`, depth, and remote-call budgets, and guarantees peer `llm_router` metadata never overrides the caller router or touches BYOK keys.
3. **Cryptographic WebCrypto Action Receipts (`runtime/crypto-receipts.js`)**:
   Every human-confirmed `website_commit_escrow_order` execution signs canonical JSON parameters (order ID, vendor, scope, USD amount, origin, timestamp) with browser **WebCrypto ECDSA P-256 + SHA-256** and supports one-click live signature verification.
4. **Community MVP 0.3 Conformance Auditor (`runtime/spec-validator.js` & `agentgate/validator.py`)**:
   Paste any bundle or point at any CORS-enabled agentic site URL to run structural, link, cycle, `sly_data`, secret-leak, and instruction-safety audits, complete with canonical SHA-256 pinning digests.
5. **Pluggable Inference**:
   Boots immediately in **Deterministic Local Mode** (zero API keys needed for judging and live testing) while supporting visitor **BYOK** via any OpenAI-compatible router (Mozilla Otari, OpenRouter, OpenAI, or local Ollama at `http://127.0.0.1:11434/v1`) stored strictly in origin `localStorage`.

## Quick Start (Local Demo & Tests)

Run a local CORS-enabled static server using Python 3.10+:

```powershell
python -m agentgate.server --port 8765
```

Then open `http://127.0.0.1:8765/` in your browser.

Run automated conformance, policy firewall, and CORS HTTP verification tests:

```powershell
pytest tests/test_runtime.py -v
```

## Static Deployment (GitHub Pages / Cloudflare Pages / Netlify)

Every file needed for runtime execution is static (`index.html`, `styles.css`, `site.js`, `site-actions.js`, `agent-manifest.json`, `agentgate_desk.network.json`, `links.json`, `runtime/`, `peer_vendor/`, `.well-known/`). Publishing the folder to GitHub Pages, Netlify, or Cloudflare Pages immediately exposes a public HTTPS agentic website with CORS support.
