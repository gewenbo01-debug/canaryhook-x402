#!/usr/bin/env node
/**
 * CanaryHook x402 CLI & local stdio MCP Server.
 * Usage:
 *   npx -y github:gewenbo01-debug/canaryhook-x402 --sample
 *   npx -y github:gewenbo01-debug/canaryhook-x402 --canary
 *   npx -y github:gewenbo01-debug/canaryhook-x402 --repo vercel/next.js
 *   npx -y github:gewenbo01-debug/canaryhook-x402 --stdio
 */

import readline from "node:readline";
import {
  auditGitHubRepoTrust,
  getSampleRepoTrust,
  getSampleWebhookVerification,
  runSettlementCanary,
  verifyWebhookSignature,
} from "../src/canaryEngine.js";
import { handleMcpRequest } from "../src/mcp.js";

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--stdio") out.stdio = true;
    else if (a === "--sample") out.sample = true;
    else if (a === "--canary") out.canary = true;
    else if (a === "--repo" && argv[i + 1]) out.repo = argv[++i];
    else if (a === "--label" && argv[i + 1]) out.label = argv[++i];
    else if (a === "--provider" && argv[i + 1]) out.provider = argv[++i];
    else if (a === "--secret" && argv[i + 1]) out.secret = argv[++i];
    else if (a === "--body" && argv[i + 1]) out.rawBody = argv[++i];
    else if (a === "--header" && argv[i + 1]) out.header = argv[++i];
    else if (a === "--help" || a === "-h") out.help = true;
  }
  return out;
}

async function runStdio() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const req = JSON.parse(trimmed);
      const isNotification = req.id === undefined || req.id === null;
      const res = await handleMcpRequest(req);
      if (!isNotification && res !== null) {
        process.stdout.write(`${JSON.stringify(res)}\n`);
      }
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.stdio) {
    await runStdio();
    return;
  }
  if (args.help) {
    console.log(
      "CanaryHook x402 CLI — --canary, --repo <owner/name>, --provider <stripe|github|slack|svix> --secret <s> --body <b> --header <h>, --sample, --stdio"
    );
    return;
  }
  if (args.canary) {
    console.log(JSON.stringify(runSettlementCanary({ label: args.label || "cli" }), null, 2));
    return;
  }
  if (args.repo) {
    console.log(JSON.stringify(await auditGitHubRepoTrust({ repo: args.repo }), null, 2));
    return;
  }
  if (args.secret && args.rawBody && args.header) {
    console.log(
      JSON.stringify(
        verifyWebhookSignature({
          provider: args.provider || "stripe",
          secret: args.secret,
          rawBody: args.rawBody,
          header: args.header,
        }),
        null,
        2
      )
    );
    return;
  }
  console.log(
    JSON.stringify(
      {
        canary: runSettlementCanary({ label: "sample", nonce: "demo001" }),
        webhook: getSampleWebhookVerification(),
        repoTrust: getSampleRepoTrust(),
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(JSON.stringify({ error: err.message }));
  process.exit(1);
});
