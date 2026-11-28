/**
 * Verifiable Cryptographic Action Receipts (Browser WebCrypto ECDSA P-256 / SHA-256)
 * Binds user-confirmed irreversible actions to exact reviewed parameters, origin,
 * requestId, and timestamp (Spec Section 5: "User-owned writes").
 */

import { stableStringify, sha256Hex } from "./spec-validator.js";

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64u) {
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64u.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export class ReceiptSigner {
  constructor() {
    this.keyPair = null;
    this.publicJwk = null;
    this.algorithm = "ECDSA_P256_SHA256";
  }

  async ensureKeyPair() {
    if (this.keyPair && this.publicJwk) return;
    if (typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.generateKey === "function") {
      try {
        this.keyPair = await crypto.subtle.generateKey(
          { name: "ECDSA", namedCurve: "P-256" },
          true,
          ["sign", "verify"],
        );
        this.publicJwk = await crypto.subtle.exportKey("jwk", this.keyPair.publicKey);
        this.algorithm = "ECDSA_P256_SHA256";
        return;
      } catch {
        // Fall through to hash attestation mode if WebCrypto ECDSA is unavailable
      }
    }
    this.algorithm = "SHA256_INTEGRITY_FALLBACK";
    this.publicJwk = { kty: "OCT_DIGEST_ONLY", crv: "NONE" };
  }

  async signReceipt(payload) {
    await this.ensureKeyPair();
    const canonical = stableStringify(payload);
    const payloadHash = await sha256Hex(canonical);

    if (this.algorithm === "ECDSA_P256_SHA256" && this.keyPair) {
      const encoded = new TextEncoder().encode(canonical);
      const sigBuffer = await crypto.subtle.sign(
        { name: "ECDSA", hash: { name: "SHA-256" } },
        this.keyPair.privateKey,
        encoded,
      );
      return {
        receiptId: `rcpt_${payloadHash.slice(0, 12)}`,
        algorithm: this.algorithm,
        payloadHash,
        signature: bytesToBase64Url(new Uint8Array(sigBuffer)),
        publicJwk: this.publicJwk,
        payload,
      };
    }

    return {
      receiptId: `rcpt_${payloadHash.slice(0, 12)}`,
      algorithm: this.algorithm,
      payloadHash,
      signature: payloadHash,
      publicJwk: this.publicJwk,
      payload,
    };
  }

  async verifyReceipt(receipt) {
    if (!receipt || !receipt.payload || !receipt.signature) {
      return { verified: false, reason: "Missing receipt payload or signature." };
    }
    const canonical = stableStringify(receipt.payload);
    const recomputedHash = await sha256Hex(canonical);
    if (recomputedHash !== receipt.payloadHash) {
      return { verified: false, reason: "Payload hash mismatch; receipt payload was modified after signing." };
    }

    if (receipt.algorithm === "ECDSA_P256_SHA256" && receipt.publicJwk && typeof crypto !== "undefined" && crypto.subtle) {
      try {
        const pubKey = await crypto.subtle.importKey(
          "jwk",
          receipt.publicJwk,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
        const ok = await crypto.subtle.verify(
          { name: "ECDSA", hash: { name: "SHA-256" } },
          pubKey,
          base64UrlToBytes(receipt.signature),
          new TextEncoder().encode(canonical),
        );
        return {
          verified: ok,
          algorithm: receipt.algorithm,
          payloadHash: recomputedHash,
          reason: ok ? "ECDSA P-256 signature and SHA-256 payload digest verified." : "Cryptographic signature verification failed.",
        };
      } catch (err) {
        return { verified: false, reason: `WebCrypto verification error: ${err.message}` };
      }
    }

    return {
      verified: receipt.signature === recomputedHash,
      algorithm: receipt.algorithm,
      payloadHash: recomputedHash,
      reason: "SHA-256 canonical payload integrity verified.",
    };
  }
}
