/**
 * Shared HTTP router for Vercel Serverless (api/index.js) and local Node server (server.js).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANARYHOOK_GUIDES,
  CANONICAL_URL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  auditGitHubRepoTrust,
  getSampleRepoTrust,
  getSampleWebhookVerification,
  normalizeRepoSlug,
  runSettlementCanary,
  validateRepoParams,
  validateWebhookParams,
  verifyWebhookSignature,
} from "./canaryEngine.js";
import { buildLlmsTxt, buildOpenApiSpec, buildX402Catalog } from "./discovery.js";
import { MCP_TOOLS, handleMcpRequest } from "./mcp.js";
import { renderBadgeSvg, renderGuidePage, renderHomePage, renderReportPage } from "./pages.js";
import {
  buildSampleZipBuffer,
  buildZipBuffer,
  getKitManifest,
  verifyKitToken,
  verifyOnChainStablecoinOrder,
} from "./txVerifier.js";
import {
  buildCompactPaymentHeader,
  buildPaymentRequiredBody,
  encodeBase64Json,
  extractPaymentHeader,
  verifyAndSettleX402,
} from "./x402.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, Authorization",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    ...extra,
  };
}

function sendRaw(req, res, statusCode, body, headers = {}) {
  res.writeHead(statusCode, corsHeaders(headers));
  if (req.method === "HEAD") {
    res.end();
    return;
  }
  res.end(body);
}

function sendJson(req, res, statusCode, data, extraHeaders = {}) {
  sendRaw(req, res, statusCode, JSON.stringify(data, null, 2), {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
}

function sendHtml(req, res, statusCode, html) {
  sendRaw(req, res, statusCode, html, {
    "Content-Type": "text/html; charset=utf-8",
  });
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

function getBaseUrl(req) {
  const host = req.headers["x-forwarded-host"] || req.headers.host || "";
  if (host.includes("canary.psyverse.fun")) return CANONICAL_URL;
  if (!host) return CANONICAL_URL;
  const proto =
    req.headers["x-forwarded-proto"] ||
    (host.startsWith("127.0.0.1") || host.startsWith("localhost") ? "http" : "https");
  return `${proto}://${host}`;
}

async function handlePaidX402Route({
  req,
  res,
  baseUrl,
  amountAtomic,
  description,
  bazaarMeta,
  validateInput,
  runner,
}) {
  const resourceUrl = `${baseUrl}${new URL(req.url, baseUrl).pathname}`;
  const paymentPayload = extractPaymentHeader(req.headers);

  if (!paymentPayload) {
    const body = buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta });
    const encoded = encodeBase64Json(body);
    return sendJson(req, res, 402, body, {
      "PAYMENT-REQUIRED": encoded.length <= 8192 ? encoded : buildCompactPaymentHeader({ amountAtomic, resourceUrl, description }),
    });
  }

  const inputError = validateInput ? validateInput() : null;
  if (inputError) {
    return sendJson(req, res, 400, { error: inputError });
  }

  let settled;
  try {
    settled = await verifyAndSettleX402({
      paymentPayload,
      amountAtomic,
      resourceUrl,
      description,
    });
  } catch (err) {
    return sendJson(req, res, 400, { error: err?.message || "Invalid request parameters" });
  }

  if (!settled.ok) {
    const body = {
      ...buildPaymentRequiredBody({ amountAtomic, resourceUrl, description, bazaarMeta }),
      verificationFailedReason: settled.reason,
    };
    const encoded = encodeBase64Json(body);
    return sendJson(req, res, 402, body, {
      "PAYMENT-REQUIRED": encoded.length <= 8192 ? encoded : buildCompactPaymentHeader({ amountAtomic, resourceUrl, description }),
    });
  }

  try {
    const result = await runner();
    const receiptHeader = encodeBase64Json({
      success: true,
      payer: settled.payer,
      settlement: settled.settlement,
    });
    return sendJson(
      req,
      res,
      200,
      { ...result, x402_settlement: settled.settlement },
      { "PAYMENT-RESPONSE": receiptHeader, "X-PAYMENT-RESPONSE": receiptHeader }
    );
  } catch (err) {
    return sendJson(req, res, 400, { error: err?.message || "Execution error" });
  }
}

export async function routeRequest(req, res) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, corsHeaders());
    res.end();
    return;
  }

  const baseUrl = getBaseUrl(req);
  const parsedUrl = new URL(req.url, baseUrl);
  const pathname = parsedUrl.pathname;

  try {
    if (pathname === "/" && (req.method === "GET" || req.method === "HEAD")) {
      return sendHtml(req, res, 200, renderHomePage(baseUrl));
    }

    if (pathname.startsWith("/guides/") && (req.method === "GET" || req.method === "HEAD")) {
      const slug = pathname.replace("/guides/", "").replace(/\/$/, "");
      const guide = CANARYHOOK_GUIDES.find((g) => g.slug === slug);
      if (!guide) return sendJson(req, res, 404, { error: "Guide not found" });
      return sendHtml(req, res, 200, renderGuidePage(guide, baseUrl));
    }

    if (pathname === "/report" && (req.method === "GET" || req.method === "HEAD")) {
      const rawRepo = parsedUrl.searchParams.get("repo") || "";
      const slug = normalizeRepoSlug(rawRepo);
      let report;
      if (!slug) {
        report = getSampleRepoTrust();
      } else {
        try {
          report = await auditGitHubRepoTrust({ repo: slug });
        } catch {
          report = getSampleRepoTrust(slug);
        }
      }
      return sendHtml(req, res, 200, renderReportPage(report, baseUrl));
    }

    if (pathname === "/badge.svg" && (req.method === "GET" || req.method === "HEAD")) {
      const rawRepo = parsedUrl.searchParams.get("repo") || "";
      const slug = normalizeRepoSlug(rawRepo);
      let report = getSampleRepoTrust();
      if (slug) {
        try {
          report = await auditGitHubRepoTrust({ repo: slug });
        } catch {
          report = getSampleRepoTrust(slug);
        }
      }
      return sendRaw(
        req,
        res,
        200,
        renderBadgeSvg({ label: "CanaryHook Trust", score: report.trustScore, verdict: report.verdict }),
        {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        }
      );
    }

    if (pathname === "/icon.svg" && (req.method === "GET" || req.method === "HEAD")) {
      const buf = fs.readFileSync(path.join(PUBLIC_DIR, "icon.svg"));
      return sendRaw(req, res, 200, buf, { "Content-Type": "image/svg+xml; charset=utf-8" });
    }

    if (pathname === "/og.png" && (req.method === "GET" || req.method === "HEAD")) {
      const ogPath = path.join(PUBLIC_DIR, "og.png");
      if (fs.existsSync(ogPath)) {
        return sendRaw(req, res, 200, fs.readFileSync(ogPath), { "Content-Type": "image/png" });
      }
      return sendJson(req, res, 404, { error: "og.png not generated yet" });
    }

    if (pathname === "/robots.txt" && (req.method === "GET" || req.method === "HEAD")) {
      return sendRaw(req, res, 200, `User-agent: *\nAllow: /\nSitemap: ${baseUrl}/sitemap.xml\n`, {
        "Content-Type": "text/plain; charset=utf-8",
      });
    }

    if (pathname === "/sitemap.xml" && (req.method === "GET" || req.method === "HEAD")) {
      const urls = [
        `${baseUrl}/`,
        `${baseUrl}/report`,
        ...CANARYHOOK_GUIDES.map((g) => `${baseUrl}/guides/${g.slug}`),
      ];
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
        .map((u) => `  <url><loc>${u}</loc></url>`)
        .join("\n")}\n</urlset>\n`;
      return sendRaw(req, res, 200, xml, { "Content-Type": "application/xml; charset=utf-8" });
    }

    if (pathname === "/llms.txt" && (req.method === "GET" || req.method === "HEAD")) {
      return sendRaw(req, res, 200, buildLlmsTxt(baseUrl), { "Content-Type": "text/plain; charset=utf-8" });
    }

    if (pathname === "/openapi.json" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, buildOpenApiSpec(baseUrl));
    }

    if (
      (pathname === "/.well-known/x402" ||
        pathname === "/.well-known/x402.json" ||
        pathname === "/api/x402/catalog") &&
      (req.method === "GET" || req.method === "HEAD")
    ) {
      return sendJson(req, res, 200, buildX402Catalog(baseUrl));
    }

    if (pathname === "/.well-known/mcp.json" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, {
        $schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        name: "io.github.gewenbo01-debug/canaryhook-x402",
        title: SERVICE_NAME,
        version: SERVICE_VERSION,
        description: "$0.001 x402 settlement canary, webhook HMAC verifier & GitHub repo trust scan via MCP.",
        url: baseUrl,
        remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
      });
    }

    if (pathname === "/api/health" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, {
        status: "ok",
        service: SERVICE_ID,
        version: SERVICE_VERSION,
        payTo: PAY_TO_ADDRESS,
        ens: "gewenbo.eth",
        network: "eip155:8453",
        timestamp: new Date().toISOString(),
      });
    }

    if (pathname === "/api/sample/canary" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, runSettlementCanary({ label: "sample", nonce: "demo001" }));
    }

    if (pathname === "/api/sample/webhook" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, getSampleWebhookVerification());
    }

    if (pathname === "/api/sample/repo" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, getSampleRepoTrust());
    }

    if (pathname === "/api/kit-manifest" && (req.method === "GET" || req.method === "HEAD")) {
      return sendJson(req, res, 200, getKitManifest());
    }

    if (pathname === "/api/sample-kit" && (req.method === "GET" || req.method === "HEAD")) {
      const zip = buildSampleZipBuffer();
      return sendRaw(req, res, 200, zip, {
        "Content-Type": "application/zip",
        "Content-Disposition": 'attachment; filename="canaryhook-sample-kit.zip"',
        "Content-Length": String(zip.length),
      });
    }

    if (pathname === "/api/preview" && (req.method === "GET" || req.method === "POST")) {
      const body = req.method === "POST" ? await readJsonBody(req).catch(() => ({})) : {};
      const mode = parsedUrl.searchParams.get("mode") || body.mode || "repo";
      if (mode === "canary") {
        const label = parsedUrl.searchParams.get("label") || body.label || "preview";
        return sendJson(req, res, 200, runSettlementCanary({ label }));
      }
      if (mode === "webhook") {
        if (!body.secret || !body.rawBody || !body.header) {
          return sendJson(req, res, 200, getSampleWebhookVerification());
        }
        return sendJson(req, res, 200, verifyWebhookSignature(body));
      }
      const repo = parsedUrl.searchParams.get("repo") || body.repo || "sample";
      const err = validateRepoParams({ repo });
      if (err) return sendJson(req, res, 400, { error: err });
      try {
        return sendJson(req, res, 200, await auditGitHubRepoTrust({ repo }));
      } catch (e) {
        return sendJson(req, res, 400, { error: e.message });
      }
    }

    if (pathname === "/api/verify-tx" && req.method === "POST") {
      const body = await readJsonBody(req);
      const result = await verifyOnChainStablecoinOrder({
        chain: body.chain || "base",
        txHash: body.txHash || "",
      });
      return sendJson(req, res, result.status, result);
    }

    if (pathname === "/api/download-kit" && (req.method === "GET" || req.method === "HEAD")) {
      const token = parsedUrl.searchParams.get("token") || "";
      const check = verifyKitToken(token);
      if (!check.valid) return sendJson(req, res, 401, { error: check.reason });
      const zip = buildZipBuffer();
      return sendRaw(req, res, 200, zip, {
        "Content-Type": "application/zip",
        "Content-Disposition": 'attachment; filename="canaryhook-trust-webhook-kit-v1.0.zip"',
        "Content-Length": String(zip.length),
      });
    }

    if (pathname === "/api/canary" && (req.method === "GET" || req.method === "POST" || req.method === "HEAD")) {
      const body = req.method === "POST" ? await readJsonBody(req).catch(() => ({})) : {};
      const label = parsedUrl.searchParams.get("label") || body.label || "agent-canary";
      const nonce = parsedUrl.searchParams.get("nonce") || body.nonce || "";
      return handlePaidX402Route({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.canaryAtomic,
        description: "Minimal $0.001 Base USDC x402 settlement canary (zero required params)",
        bazaarMeta: {
          method: "GET",
          queryParams: { label: "agent-canary" },
          outputExample: runSettlementCanary({ label: "agent-canary", nonce: "a1b2c3" }),
        },
        validateInput: () => null,
        runner: () => runSettlementCanary({ label, nonce }),
      });
    }

    if (pathname === "/api/webhook/verify" && (req.method === "GET" || req.method === "POST" || req.method === "HEAD")) {
      const body = req.method === "POST" ? await readJsonBody(req).catch(() => ({})) : {};
      const provider = body.provider || parsedUrl.searchParams.get("provider") || "stripe";
      const secret = body.secret || "";
      const rawBody = body.rawBody || "";
      const header = body.header || "";
      const timestamp = body.timestamp ?? parsedUrl.searchParams.get("timestamp");
      const msgId = body.msgId || "";
      const toleranceSec = Number(body.toleranceSec || 300);
      return handlePaidX402Route({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.webhookAtomic,
        description: "Stripe/GitHub/Slack/Svix timing-safe webhook signature verifier & raw-body debugger ($0.002 Base USDC)",
        bazaarMeta: {
          method: "POST",
          bodyParams: {
            provider: "stripe",
            secret: "whsec_...",
            rawBody: "{\"id\":\"evt_1\"}",
            header: "t=1760000000,v1=...",
          },
          outputExample: getSampleWebhookVerification(),
        },
        validateInput: () => validateWebhookParams({ provider, secret, rawBody, header }),
        runner: () =>
          verifyWebhookSignature({ provider, secret, rawBody, header, timestamp, msgId, toleranceSec }),
      });
    }

    if (pathname === "/api/repo-trust" && (req.method === "GET" || req.method === "POST" || req.method === "HEAD")) {
      const body = req.method === "POST" ? await readJsonBody(req).catch(() => ({})) : {};
      const repo = parsedUrl.searchParams.get("repo") || body.repo || "";
      const sample = parsedUrl.searchParams.get("sample") === "1" || body.sample === true;
      return handlePaidX402Route({
        req,
        res,
        baseUrl,
        amountAtomic: PRICING.repoTrustAtomic,
        description: "GitHub repository supply-chain & honeypot trust score (0-100 GO/CAUTION/HOLD, $0.004 Base USDC)",
        bazaarMeta: {
          method: "GET",
          queryParams: { repo: "vercel/next.js" },
          outputExample: getSampleRepoTrust("vercel/next.js"),
        },
        validateInput: () =>
          !sample && !repo ? "Missing `repo` query param (e.g. ?repo=vercel/next.js)." : validateRepoParams({ repo: sample ? "sample" : repo }),
        runner: () => auditGitHubRepoTrust({ repo, sample }),
      });
    }

    if (pathname === "/mcp") {
      if (req.method === "GET" || req.method === "HEAD") {
        return sendJson(req, res, 200, {
          name: SERVICE_ID,
          version: SERVICE_VERSION,
          transport: "streamable-http",
          tools: MCP_TOOLS,
        });
      }
      if (req.method === "POST") {
        const rpc = await readJsonBody(req);
        if (Array.isArray(rpc)) {
          const replies = [];
          for (const item of rpc) {
            const r = await handleMcpRequest(item, { baseUrl, headers: req.headers });
            if (r !== null) replies.push(r);
          }
          return sendJson(req, res, 200, replies);
        }
        const reply = await handleMcpRequest(rpc, { baseUrl, headers: req.headers });
        if (reply === null) {
          res.writeHead(202, corsHeaders());
          res.end();
          return;
        }
        return sendJson(req, res, 200, reply);
      }
    }

    return sendJson(req, res, 404, { error: "Not found", path: pathname });
  } catch (err) {
    return sendJson(req, res, 500, { error: err?.message || "Internal server error" });
  }
}
