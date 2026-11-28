# Devpost Submission Copy: Open Agentic Web Challenge

## Try It Out Links
* **Live Website URL**: https://aap0410.github.io/agentgate-open-agentic-web/
* **Agent Manifest JSON**: https://aap0410.github.io/agentgate-open-agentic-web/agent-manifest.json
* **GitHub Repository**: https://github.com/aap0410/agentgate-open-agentic-web

## Project Title
AgentGate: Policy Firewall, Verifiable Receipts & Community Conformance Studio for the Open Agentic Web

## Elevator Pitch (Short Summary)
AgentGate is a browser-native Open Agentic Web MVP 0.3 site and community conformance auditor that stops cross-origin sly_data leaks, screens untrusted peer instructions, enforces BYOK router isolation, and mints WebCrypto ECDSA action receipts.

## Inspiration
The Open Agentic Web specification (`worldwide_agentic_web_mvp_spec.md`) makes multi-agent systems portable across ordinary static websites. As Section 5 and Section 7 highlight, portability without runtime guardrails leaves sites exposed to untrusted peer instructions, accidental `sly_data` or BYOK key leaks across origins, invalid manifests, and unverified write side effects. We wanted both a concrete B2B procurement desk and a community validation utility any open agentic builder can use on day one.

## What It Does
1. **Conforming Agentic Procurement Desk (`agentgate_desk`)**: Publishes `agent-manifest.json`, `agentgate_desk.network.json`, `links.json`, and registered `website_*` actions (`inspect_site_catalog`, `audit_agent_manifest`, `evaluate_policy_guard`, `draft_commitment_order`, `commit_escrow_order`, `verify_action_receipt`).
2. **Browser-Native Peer Composition with Consent**: Resolves the `vendor_quote` peer network from `./peer_vendor/agent-manifest.json` after explicit user consent, demonstrating zero BYOK override even when the peer manifest proposes an alternate `llm_router`.
3. **Policy Firewall & Attack Probes**: Includes built-in interactive probes to prove deny-by-default `sly_data` stripping (`byok_api_key`, `corporate_tax_id`, `treasury_signing_secret` blocked while allowlisted `budget_cap_usd` passes) and fail-closed blocking of injected instruction overrides.
4. **WebCrypto ECDSA P-256 Signed Receipts**: Every confirmed write commits a receipt signed client-side via WebCrypto ECDSA P-256 with SHA-256 payload hashing and live in-page signature verification.
5. **Reusable Community MVP 0.3 Auditor**: Validates any remote CORS-enabled agentic URL or pasted JSON bundle against Section 6 interoperability rules (front agent existence, cycle detection, dangling tool references, `links.json` consistency, secret leaks, and canonical SHA-256 digests).

## How We Built It
We built pure ES module browser runtime components (`runtime/spec-validator.js`, `runtime/policy-firewall.js`, `runtime/crypto-receipts.js`, `runtime/agentgate-runtime.js`) requiring zero build tooling or paid backend servers, alongside a matching Python 3.12 conformance validator and CORS static server (`agentgate/validator.py`, `agentgate/server.py`) verified with `pytest`. Inference works out of the box in zero-key deterministic mode and optionally supports visitor BYOK (Mozilla Otari, OpenRouter, OpenAI, or local Ollama) persisted only in origin `localStorage`.

## Challenges We Ran Into
Enforcing Section 5 trust boundaries cleanly without forcing every tester to paste a paid API key meant architecting a dual execution loop: deterministic policy-grounded orchestration for instant verification plus optional OpenAI-compatible BYOK completion, while preserving identical consent cards, confirmation modals, and trace logging across both modes.

## Accomplishments That We Are Proud Of
Delivering 100% MVP Profile 0.3 artifact compliance alongside a dual JS + Python conformance engine that helps other hackathon participants debug manifests, catch cycles, test prompt injections, and audit `sly_data` policies before submitting.

## What We Learned
Declarative JSON networks plus browser CORS primitives create a clean separation between public agent topology, private browser credentials, and origin-owned side effects when every cross-site hop passes through explicit consent and schema validation.

## What Is Next
Hosting the live static bundle on GitHub Pages/Cloudflare Pages, expanding the community conformance suite to lint A2A Agent Cards alongside `.well-known/nsdeploy.json`, and adding CRUSE generative form rendering support.

## Built With (Devpost Tags)
- JavaScript
- Python
- HTML5
- CSS3
- WebCrypto API
- Open Agentic Web MVP 0.3
- Neuro SAN JSON Schema
- Pytest

## 2-Minute Demo Video Storyboard (Required < 2 Minutes on YouTube)
1. **0:00 to 0:20 (Boot & Self-Audit)**: Open deployed HTTPS site, point out automatic `CONFORMING_MVP_0_3` green badge and Manifest SHA-256 digest in top status panel.
2. **0:20 to 0:45 (Peer Quote + Consent + Router Isolation)**: Click Scenario 1 (`Peer Vendor Quote`). Show consent dialog displaying exact destination (`./peer_vendor/vendor_quote`) and 140-char preview. Approve, then highlight trace line proving caller router stayed active while ignoring the peer's rogue router URL.
3. **0:45 to 1:15 (Red-Team Trust Boundary Probes)**: Click Scenario 2 (`Probe: Block sly_data Leak`) to show secret keys stripped at boundary; click Scenario 3 (`Probe: Catch Prompt Injection`) to show fail-closed instruction quarantine.
4. **1:15 to 1:40 (Human-Owned Write & WebCrypto Receipt)**: Click Scenario 4 (`Sign & Commit Order`), inspect confirmation dialog, approve, click `Verify Signature` on the generated `ECDSA_P256_SHA256` receipt.
5. **1:40 to 1:55 (Community Conformance Auditor)**: Scroll to bottom auditor, fetch `./peer_vendor/`, then deliberately break `front_man` in the textarea and click `Validate JSON Below` to show live error pinpointing.
