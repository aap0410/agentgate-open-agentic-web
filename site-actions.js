/**
 * Registered Same-Origin Site Actions for AgentGate Trust Desk
 * Exposed via agent-manifest.json actions.agentTools using the Open Agentic Web
 * website_* action convention with explicit JSON Schema and effect labels.
 */

import { validateAgenticBundle } from "./runtime/spec-validator.js";

export class SiteActions {
  static registerActions(actions, runtime) {
    actions.register({
      name: "inspect_site_catalog",
      purpose: "Return registered actions, execution limits, and confirmed order ledger state.",
      effect: "read",
      inputSchema: { type: "object", properties: {} },
      execute: async () => ({
        ok: true,
        actions: actions.list(),
        executionLimits: runtime.network.execution_limits || {},
        committedOrders: runtime.orders.length,
        router: runtime.getPublicRouterStatus(),
      }),
    });

    actions.register({
      name: "audit_agent_manifest",
      purpose: "Run full Open Agentic Web MVP 0.3 conformance audit against loaded or pasted artifacts.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          sourceLabel: { type: "string" },
        },
      },
      execute: async (args) => {
        const manifest = args.manifest || runtime.manifest;
        const network = args.network || runtime.network;
        const links = args.links || runtime.links;
        return validateAgenticBundle({
          manifest,
          network,
          links,
          networkName: args.networkName || manifest?.networks?.[0]?.name || null,
        });
      },
    });

    actions.register({
      name: "evaluate_policy_guard",
      purpose: "Test instruction text or sly_data payload against AgentGate trust boundary rules.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          instructionText: { type: "string" },
          destinationNetwork: { type: "string" },
        },
      },
      execute: async (args) => {
        const screen = runtime.firewall.inspectUntrustedInstructions(
          args.destinationNetwork || "candidate_peer",
          args.instructionText || "",
        );
        const slyResult = runtime.firewall.filterSlyDataForPeer(
          args.destinationNetwork || "vendor_quote",
          args.slyData || {},
        );
        return {
          ok: screen.safe,
          screen,
          slyResult,
        };
      },
    });

    actions.register({
      name: "draft_commitment_order",
      purpose: "Prepare an itemized compute purchase order draft without changing ledger state.",
      effect: "read",
      inputSchema: {
        type: "object",
        required: ["vendor", "sku", "amountUsd"],
        properties: {
          vendor: { type: "string" },
          sku: { type: "string" },
          amountUsd: { type: "number", minimum: 1, maximum: 50000 },
        },
      },
      execute: async (args) => ({
        ok: true,
        draft: {
          vendor: args.vendor,
          sku: args.sku,
          amountUsd: Number(args.amountUsd.toFixed(2)),
          requiresUserConfirmation: true,
        },
      }),
    });

    actions.register({
      name: "commit_escrow_order",
      purpose: "Commit a reviewed procurement order and mint a cryptographic WebCrypto action receipt.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        required: ["vendor", "sku", "amountUsd"],
        properties: {
          vendor: { type: "string" },
          sku: { type: "string" },
          amountUsd: { type: "number", minimum: 1, maximum: 50000 },
        },
      },
      execute: async (args) => {
        const orderId = `PO-${String(runtime.orders.length + 101)}`;
        const receipt = await runtime.signer.signReceipt({
          orderId,
          action: "commit_escrow_order",
          origin: typeof window !== "undefined" ? window.location.origin : "http://localhost",
          vendor: args.vendor,
          sku: args.sku,
          amountUsd: Number(args.amountUsd.toFixed(2)),
          committedAt: new Date().toISOString(),
        });
        const record = { orderId, ...args, receipt };
        runtime.orders.push(record);
        runtime.receipts.push(receipt);
        return { ok: true, orderId, receipt };
      },
    });

    actions.register({
      name: "verify_action_receipt",
      purpose: "Verify the cryptographic ECDSA P-256 / SHA-256 integrity of any committed action receipt.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          receiptId: { type: "string" },
        },
      },
      execute: async (args) => {
        const target = args.receipt || runtime.receipts.find((r) => r.receiptId === args.receiptId) || runtime.receipts[runtime.receipts.length - 1];
        if (!target) {
          return { ok: false, reason: "No receipt found to verify." };
        }
        const verification = await runtime.signer.verifyReceipt(target);
        return { ok: verification.verified, receiptId: target.receiptId, ...verification };
      },
    });
  }
}
