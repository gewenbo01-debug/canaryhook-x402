/**
 * Discovery descriptors for CanaryHook x402: /.well-known/x402.json, /openapi.json, /llms.txt
 */

import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import { getSampleRepoTrust, getSampleWebhookVerification, runSettlementCanary } from "./canaryEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "GET",
      url: `${baseUrl}/api/canary`,
      pricing: "$0.001 USDC (Base)",
      description: "Zero-param $0.001 Base USDC x402 settlement canary returning signed pong & auditReceipt",
      accepts: buildAccept(
        PRICING.canaryAtomic,
        "Zero-parameter $0.001 Base USDC x402 settlement canary pong",
        `${baseUrl}/api/canary`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/webhook/verify`,
      pricing: "$0.002 USDC (Base)",
      description: "Timing-safe Stripe/GitHub/Slack/Svix webhook HMAC verifier & raw-body mutation debugger",
      accepts: buildAccept(
        PRICING.webhookAtomic,
        "Multi-provider webhook HMAC signature verification & diagnostics ($0.002 Base USDC)",
        `${baseUrl}/api/webhook/verify`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/repo-trust`,
      pricing: "$0.004 USDC (Base)",
      description: "GitHub repository supply-chain honeypot & postinstall risk scanner (0-100 GO/CAUTION/HOLD)",
      accepts: buildAccept(
        PRICING.repoTrustAtomic,
        "GitHub repository supply-chain & honeypot trust audit ($0.004 Base USDC)",
        `${baseUrl}/api/repo-trust`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/sample/canary`,
      pricing: "FREE",
      description: "Deterministic x402 settlement canary response schema preview",
    },
    {
      method: "GET",
      url: `${baseUrl}/api/sample/webhook`,
      pricing: "FREE",
      description: "Deterministic Stripe/GitHub/Slack/Svix webhook verification preview",
    },
    {
      method: "GET",
      url: `${baseUrl}/api/sample/repo`,
      pricing: "FREE",
      description: "Deterministic GitHub supply-chain & honeypot trust score sample",
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — $0.001 Settlement Canary, Webhook Signature Verifier & GitHub Repo Trust Scan`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/canary`,
    resources: [
      `${baseUrl}/api/canary`,
      `${baseUrl}/api/webhook/verify`,
      `${baseUrl}/api/repo-trust`,
    ],
    accepts: endpoints[0].accepts,
    provider: {
      name: SERVICE_NAME,
      description:
        "Zero-param $0.001 Base USDC x402 settlement canary, Stripe/GitHub/Slack/Svix timing-safe webhook verifier, and GitHub supply-chain honeypot scanner via Base USDC (x402) or MCP.",
      ens: "gewenbo.eth",
      wallet: PAY_TO_ADDRESS,
      url: baseUrl,
      github: GITHUB_REPO_URL,
      paymentPortal: PAYMENT_PORTAL,
      bundleHub: HUB_URL,
    },
    mcp: {
      transport: "streamable-http",
      url: `${baseUrl}/mcp`,
      tools: [
        "verify_webhook_signature",
        "audit_github_repo_trust",
        "run_settlement_canary_preview",
        "settle_x402_canary_paid",
        "verify_webhook_signature_paid",
        "audit_github_repo_trust_paid",
      ],
    },
    endpoints,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  return {
    openapi: "3.1.0",
    info: {
      title: `${SERVICE_NAME} API`,
      version: SERVICE_VERSION,
      description:
        "Minimal $0.001 x402 settlement canary, timing-safe multi-provider webhook HMAC verifier, and GitHub supply-chain trust scanner via Base USDC x402 or MCP.",
      "x-guidance":
        "Use FREE /api/sample/canary, /api/sample/webhook, /api/sample/repo for previews. Use PAID /api/canary ($0.001), /api/webhook/verify ($0.002), or /api/repo-trust ($0.004) via Base USDC x402.",
      contact: { name: "Gewenbo", url: PAYMENT_PORTAL },
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "healthCheck",
          summary: "Service health & payment config",
          security: [],
          responses: { "200": { description: "Healthy service status" } },
        },
      },
      "/api/sample/canary": {
        get: {
          operationId: "sampleCanary",
          summary: "Free deterministic x402 settlement canary preview",
          security: [],
          responses: {
            "200": { description: "Canary pong sample", content: { "application/json": { example: runSettlementCanary({ label: "sample" }) } } },
          },
        },
      },
      "/api/sample/webhook": {
        get: {
          operationId: "sampleWebhookVerify",
          summary: "Free deterministic Stripe/GitHub/Slack/Svix webhook verification preview",
          security: [],
          responses: {
            "200": { description: "Webhook verification sample", content: { "application/json": { example: getSampleWebhookVerification() } } },
          },
        },
      },
      "/api/sample/repo": {
        get: {
          operationId: "sampleRepoTrust",
          summary: "Free deterministic GitHub repository supply-chain trust sample",
          security: [],
          responses: {
            "200": { description: "Repo trust sample", content: { "application/json": { example: getSampleRepoTrust() } } },
          },
        },
      },
      "/api/canary": {
        get: {
          operationId: "x402SettlementCanary",
          summary: "Minimal $0.001 Base USDC x402 settlement canary (zero required params)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.001", currency: "USD" },
          },
          parameters: [
            { name: "label", in: "query", required: false, schema: { type: "string", default: "agent-canary" } },
            { name: "nonce", in: "query", required: false, schema: { type: "string" } },
          ],
          responses: {
            "200": { description: "Settled canary pong & SHA-256 auditReceipt" },
            "402": { description: "Payment Required ($0.001 Base USDC x402)" },
          },
        },
      },
      "/api/webhook/verify": {
        post: {
          operationId: "verifyWebhookSignatureX402",
          summary: "Verify Stripe/GitHub/Slack/Svix webhook HMAC signature & debug raw-body mutations ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["secret", "rawBody", "header"],
                  properties: {
                    provider: { type: "string", enum: ["stripe", "github", "slack", "svix", "generic"], default: "stripe" },
                    secret: { type: "string" },
                    rawBody: { type: "string" },
                    header: { type: "string" },
                    timestamp: { type: "integer" },
                    msgId: { type: "string" },
                    toleranceSec: { type: "integer", default: 300 },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Timing-safe verification verdict & diagnostics" },
            "402": { description: "Payment Required ($0.002 Base USDC x402)" },
          },
        },
      },
      "/api/repo-trust": {
        get: {
          operationId: "auditRepoTrustX402",
          summary: "Score any GitHub repo (0-100 GO/CAUTION/HOLD) for npm postinstall RCE & star-farm honeypots ($0.004 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.004", currency: "USD" },
          },
          parameters: [
            { name: "repo", in: "query", required: true, schema: { type: "string", default: "vercel/next.js" } },
          ],
          responses: {
            "200": { description: "Repository trust score, findings & SHA-256 auditReceipt" },
            "402": { description: "Payment Required ($0.004 Base USDC x402)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return `# ${SERVICE_NAME}
> Zero-dependency $0.001 x402 settlement canary, timing-safe webhook HMAC debugger, and GitHub supply-chain honeypot scanner.

- Canonical URL: ${baseUrl}
- MCP Server (Streamable HTTP): ${baseUrl}/mcp
- x402 Catalog: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1: ${baseUrl}/openapi.json
- Payment Wallet: ${PAY_TO_ADDRESS} (gewenbo.eth) on Base Mainnet (eip155:8453 USDC)

## Free Endpoints
- GET ${baseUrl}/api/sample/canary
- GET ${baseUrl}/api/sample/webhook
- GET ${baseUrl}/api/sample/repo
- GET|POST ${baseUrl}/api/preview

## Paid x402 Endpoints (Base USDC)
- GET ${baseUrl}/api/canary ($0.001 USDC, zero required params — settlement canary)
- POST ${baseUrl}/api/webhook/verify ($0.002 USDC — Stripe/GitHub/Slack/Svix signature verification)
- GET ${baseUrl}/api/repo-trust?repo=owner/name ($0.004 USDC — GitHub supply-chain honeypot audit)

## Developer Kit ($19 ZIP / $59 Sovereign All-42-Kit Bundle)
- Standalone 8-file production kit: ${baseUrl}/#kit
- All-in-one bundle hub: ${HUB_URL}
- Human Payment Portal: ${PAYMENT_PORTAL}
`;
}
