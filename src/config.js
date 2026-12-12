/**
 * Core configuration for CanaryHook x402.
 */

export const SERVICE_ID = "canaryhook-x402";
export const SERVICE_NAME = "CanaryHook x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://canary.psyverse.fun";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/canaryhook-x402";
export const GLAMA_CONNECTOR_URL =
  "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/canaryhook-x402";
export const GLAMA_BADGE_URL =
  "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/canaryhook-x402/badges/score.svg";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";

export const LICENSE_SIGNING_SECRET =
  process.env.CANARYHOOK_LICENSE_SECRET || "canaryhook-x402-trust-webhook-kit-secret-2026";

export const PRICING = {
  canaryAtomic: "1000", // $0.001 USDC on Base
  webhookAtomic: "2000", // $0.002 USDC on Base
  repoTrustAtomic: "4000", // $0.004 USDC on Base
  kitUsd: 19,
  kitAtomic: 19_000_000,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    name: "Base Mainnet",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    rpcUrls: [
      "https://mainnet.base.org",
      "https://base-rpc.publicnode.com",
      "https://1rpc.io/base",
    ],
    tokens: {
      USDC: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
    },
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    name: "Arbitrum One",
    chainId: 42161,
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    rpcUrls: [
      "https://arb1.arbitrum.io/rpc",
      "https://arbitrum-one-rpc.publicnode.com",
      "https://1rpc.io/arb",
    ],
    tokens: {
      USDC: { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      USDT: { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
    },
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    name: "Polygon PoS",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    rpcUrls: [
      "https://polygon-bor-rpc.publicnode.com",
      "https://1rpc.io/matic",
      "https://polygon-rpc.com",
    ],
    tokens: {
      USDC: { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      USDT: { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
    },
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    name: "Ethereum Mainnet",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    rpcUrls: [
      "https://ethereum-rpc.publicnode.com",
      "https://1rpc.io/eth",
      "https://cloudflare-eth.com",
    ],
    tokens: {
      USDC: { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      USDT: { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
    },
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    name: "Optimism",
    chainId: 10,
    rpcUrl: "https://mainnet.optimism.io",
    rpcUrls: [
      "https://mainnet.optimism.io",
      "https://optimism-rpc.publicnode.com",
      "https://1rpc.io/op",
    ],
    tokens: {
      USDC: { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      USDT: { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
    },
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const CANARYHOOK_GUIDES = [
  {
    slug: "x402-settlement-canary-guide",
    title: "Why Every AI Agent Needs a $0.001 x402 Settlement Canary Before Production",
    description:
      "Test EIP-3009 signatures, PayAI facilitator settlement, and Base USDC allowance with a zero-param $0.001 GET canary before executing $50+ paid calls.",
    keyword: "x402 settlement canary",
    faqQ: "What does an x402 settlement canary endpoint verify?",
    faqA: "A zero-parameter $0.001 GET canary verifies Base USDC EIP-3009 signature generation, facilitator /verify and /settle roundtrips, and PAYMENT-RESPONSE headers end-to-end.",
  },
  {
    slug: "github-repo-honeypot-checklist",
    title: "How to Audit a GitHub Repository for Supply-Chain Honeypots Before npm install",
    description:
      "Inspect package.json postinstall hooks, curl|bash installers, star-to-age anomalies, and GitHub Actions secret exfiltration in seconds.",
    keyword: "github repo trust scan",
    faqQ: "What are the top red flags in malicious open-source GitHub repositories?",
    faqA: "Malicious repos commonly hide obfuscated shell commands in npm postinstall scripts, pipe curl to bash in Makefile/setup steps, lack an OSI license, or exhibit brand-new accounts with inflated star counts.",
  },
  {
    slug: "stripe-webhook-signature-debugging",
    title: "Fix Stripe-Signature Verification Failures Without Disabling Raw Body Checks",
    description:
      "Debug timestamp skew, body whitespace mutation, and HMAC-SHA256 v1 signature mismatches across Stripe, Svix, and Clerk webhooks.",
    keyword: "stripe webhook signature verify",
    faqQ: "Why does Stripe webhook HMAC verification fail in Express or Next.js?",
    faqA: "JSON middleware re-serializes the request body, changing key spacing or Unicode escaping so the computed HMAC-SHA256 over `${t}.${rawBody}` no longer matches `v1`.",
  },
  {
    slug: "github-webhook-hmac-sha256-verify",
    title: "Timing-Safe GitHub, Slack & Shopify Webhook Verification in Pure Node.js",
    description:
      "Verify X-Hub-Signature-256, X-Slack-Signature, and Svix headers using crypto.timingSafeEqual with zero third-party SDK bloat.",
    keyword: "webhook hmac sha256 verification",
    faqQ: "Why must webhook signature verification use timingSafeEqual?",
    faqA: "Standard string equality returns early on the first mismatched byte, leaking signature bytes via timing side channels. crypto.timingSafeEqual compares fixed-length digests in constant time.",
  },
  {
    slug: "ai-agent-supply-chain-safety",
    title: "Pre-Flight Supply-Chain & Webhook Guardrails for Autonomous Coding Agents",
    description:
      "Block untrusted GitHub repos and forged webhook callbacks before Claude Code, Cursor, or OpenClaw executes arbitrary setup commands.",
    keyword: "ai agent supply chain security",
    faqQ: "How can autonomous agents automatically score third-party repos before cloning?",
    faqA: "Call CanaryHook GET /api/repo-trust?repo=owner/name ($0.004 Base USDC) or run `npx canaryhook-x402 --repo owner/name` to receive a 0-100 score and GO/CAUTION/HOLD gate.",
  },
];
