/**
 * Streamable HTTP & stdio MCP Server for CanaryHook x402.
 */

import { PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditGitHubRepoTrust,
  runSettlementCanary,
  validateRepoParams,
  validateWebhookParams,
  verifyWebhookSignature,
} from "./canaryEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "run_settlement_canary_preview",
    description:
      "Preview the deterministic $0.001 x402 Base USDC settlement canary response payload and auditReceipt format.",
    annotations: {
      title: "x402 Settlement Canary Preview",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        label: { type: "string", maxLength: 64, description: "Optional canary probe label" },
        nonce: { type: "string", maxLength: 64, description: "Optional deterministic nonce" },
      },
    },
  },
  {
    name: "verify_webhook_signature",
    description:
      "Verify Stripe, GitHub, Slack, Svix, or generic HMAC-SHA256 webhook signatures in constant time and detect Express/Next.js raw-body JSON mutation.",
    annotations: {
      title: "Multi-Provider Webhook HMAC Verifier",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["secret", "rawBody", "header"],
      properties: {
        provider: { type: "string", enum: ["stripe", "github", "slack", "svix", "generic"] },
        secret: { type: "string", maxLength: 500 },
        rawBody: { type: "string", maxLength: 200000 },
        header: { type: "string", maxLength: 1000 },
        timestamp: { type: "integer" },
        msgId: { type: "string", maxLength: 200 },
        toleranceSec: { type: "integer", minimum: 1, maximum: 86400 },
      },
    },
  },
  {
    name: "audit_github_repo_trust",
    description:
      "Scan any public GitHub repository (owner/name) for npm postinstall RCE hooks, curl|bash installers, star-age anomalies, and missing OSI license -> 0-100 GO/CAUTION/HOLD verdict.",
    annotations: {
      title: "GitHub Supply-Chain Trust Scanner",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["repo"],
      properties: {
        repo: { type: "string", maxLength: 200, description: "GitHub slug (owner/name), URL, or 'sample'" },
      },
    },
  },
  {
    name: "settle_x402_canary_paid",
    description:
      "Paid x402 endpoint ($0.001 Base USDC, zero required params): verifies live Base USDC EIP-3009 settlement and returns a signed pong + SHA-256 auditReceipt.",
    annotations: {
      title: "Paid x402 Settlement Canary ($0.001)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        label: { type: "string", maxLength: 64 },
        nonce: { type: "string", maxLength: 64 },
      },
    },
  },
  {
    name: "verify_webhook_signature_paid",
    description:
      "Paid x402 endpoint ($0.002 Base USDC): verify Stripe/GitHub/Slack/Svix webhook HMAC signatures with SHA-256 auditReceipt.",
    annotations: {
      title: "Paid Webhook Signature Verifier (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["secret", "rawBody", "header"],
      properties: {
        provider: { type: "string", enum: ["stripe", "github", "slack", "svix", "generic"] },
        secret: { type: "string", maxLength: 500 },
        rawBody: { type: "string", maxLength: 200000 },
        header: { type: "string", maxLength: 1000 },
        timestamp: { type: "integer" },
        msgId: { type: "string", maxLength: 200 },
        toleranceSec: { type: "integer", minimum: 1, maximum: 86400 },
      },
    },
  },
  {
    name: "audit_github_repo_trust_paid",
    description:
      "Paid x402 endpoint ($0.004 Base USDC): score GitHub repository supply-chain & honeypot safety (0-100 GO/CAUTION/HOLD) with SHA-256 auditReceipt.",
    annotations: {
      title: "Paid GitHub Repo Trust Scanner (x402)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["repo"],
      properties: {
        repo: { type: "string", maxLength: 200 },
      },
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  return { jsonrpc: "2.0", id, error: data ? { code, message, data } : { code, message } };
}

function textResult(obj, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(obj, null, 2) }],
    isError,
  };
}

export async function handleMcpRequest(rpc, { baseUrl = "https://canary.psyverse.fun", headers = {} } = {}) {
  if (!rpc || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
    return jsonRpcError(rpc?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request");
  }

  const { id, method, params } = rpc;
  const isNotification = id === undefined || id === null;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    const meta = params?._meta || null;

    if (toolName === "run_settlement_canary_preview") {
      return jsonRpcResult(id, textResult(runSettlementCanary(args)));
    }

    if (toolName === "verify_webhook_signature") {
      const err = validateWebhookParams(args);
      if (err) return jsonRpcResult(id, textResult({ error: err }, true));
      return jsonRpcResult(id, textResult(verifyWebhookSignature(args)));
    }

    if (toolName === "audit_github_repo_trust") {
      const err = validateRepoParams(args);
      if (err) return jsonRpcResult(id, textResult({ error: err }, true));
      try {
        const res = await auditGitHubRepoTrust(args);
        return jsonRpcResult(id, textResult(res));
      } catch (e) {
        return jsonRpcResult(id, textResult({ error: e.message }, true));
      }
    }

    const paidSpecs = {
      settle_x402_canary_paid: {
        amountAtomic: PRICING.canaryAtomic,
        resourceUrl: `${baseUrl}/api/canary`,
        description: "Minimal $0.001 Base USDC x402 settlement canary",
        validate: () => null,
        run: () => runSettlementCanary(args),
      },
      verify_webhook_signature_paid: {
        amountAtomic: PRICING.webhookAtomic,
        resourceUrl: `${baseUrl}/api/webhook/verify`,
        description: "Multi-provider webhook HMAC signature verifier ($0.002 Base USDC)",
        validate: () => validateWebhookParams(args),
        run: () => verifyWebhookSignature(args),
      },
      audit_github_repo_trust_paid: {
        amountAtomic: PRICING.repoTrustAtomic,
        resourceUrl: `${baseUrl}/api/repo-trust`,
        description: "GitHub repository supply-chain & honeypot trust audit ($0.004 Base USDC)",
        validate: () => validateRepoParams(args),
        run: () => auditGitHubRepoTrust(args),
      },
    };

    const spec = paidSpecs[toolName];
    if (!spec) {
      return isNotification ? null : jsonRpcError(id, -32601, `Unknown tool: ${toolName}`);
    }

    const paymentPayload = extractPaymentHeader(headers, meta);
    if (!paymentPayload) {
      const body = buildPaymentRequiredBody({
        amountAtomic: spec.amountAtomic,
        resourceUrl: spec.resourceUrl,
        description: spec.description,
      });
      return jsonRpcResult(id, textResult(body, true));
    }

    const err = spec.validate();
    if (err) return jsonRpcResult(id, textResult({ error: err }, true));

    const settled = await verifyAndSettleX402({
      paymentPayload,
      amountAtomic: spec.amountAtomic,
      resourceUrl: spec.resourceUrl,
      description: spec.description,
    });
    if (!settled.ok) {
      return jsonRpcResult(id, textResult({ error: settled.reason, stage: settled.stage }, true));
    }

    const out = await spec.run();
    return jsonRpcResult(id, textResult({ ...out, x402_settlement: settled.settlement }));
  }

  return isNotification ? null : jsonRpcError(id, -32601, `Method not found: ${method}`);
}
