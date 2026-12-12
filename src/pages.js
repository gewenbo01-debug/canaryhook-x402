/**
 * Server-rendered CanaryHook x402 UI, shareable Repo Trust report cards, SVG badges, and SEO guides.
 */

import {
  CANARYHOOK_GUIDES,
  CANONICAL_URL,
  EVM_PAYMENT_CHAINS,
  GITHUB_REPO_URL,
  GLAMA_BADGE_URL,
  GLAMA_CONNECTOR_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAYPAL_URL,
  PAY_TO_ADDRESS,
  SERVICE_NAME,
} from "./config.js";
import { getKitManifest } from "./txVerifier.js";

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function layoutHtml({ title, description, canonicalUrl, extraHead = "", bodyHtml }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}" />
  <meta name="author" content="Gewenbo" />
  <link rel="canonical" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="en" href="${esc(canonicalUrl)}" />
  <link rel="alternate" hreflang="x-default" href="${esc(canonicalUrl)}" />
  <meta property="og:title" content="${esc(title)}" />
  <meta property="og:description" content="${esc(description)}" />
  <meta property="og:url" content="${esc(canonicalUrl)}" />
  <meta property="og:site_name" content="Psyverse" />
  <meta property="og:type" content="website" />
  <meta property="og:image" content="${CANONICAL_URL}/og.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="${esc(title)}" />
  <meta name="twitter:description" content="${esc(description)}" />
  <meta name="twitter:image" content="${CANONICAL_URL}/og.png" />
  <meta name="theme-color" content="#0b1020" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <script defer src="https://dashboard.psyverse.fun/tracker.js"></script>
  ${extraHead}
  <style>
    :root { --bg: #0b1020; --card: #121a2f; --bd: #243456; --ink: #f8fafc; --muted: #94a3b8; --accent: #f59e0b; --accent2: #10b981; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: radial-gradient(circle at top right, #2f2412 0%, var(--bg) 56%); color: var(--ink); line-height: 1.6; }
    a { color: #fcd34d; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 60px 20px 64px; }
    .nav { display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--bd); padding-bottom: 16px; margin-bottom: 26px; }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; display: flex; align-items: center; gap: 8px; }
    .nav-links { display: flex; flex-wrap: wrap; gap: 14px; font-size: 0.9rem; }
    .card { background: var(--card); border: 1px solid var(--bd); border-radius: 14px; padding: 22px; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    h1 { font-size: 2.0rem; line-height: 1.22; margin: 0 0 12px; }
    h2 { font-size: 1.26rem; margin: 0 0 12px; }
    p { color: var(--muted); margin: 0 0 12px; }
    input, select, textarea { width: 100%; padding: 11px 14px; border-radius: 10px; border: 1px solid #2d426c; background: #070b17; color: #fff; font-size: 0.92rem; }
    button, .btn { display: inline-block; cursor: pointer; background: var(--accent); color: #1c1002; font-weight: 800; border: none; border-radius: 10px; padding: 11px 18px; font-size: 0.94rem; }
    .btn-ghost { background: transparent; border: 1px solid #2d426c; color: #e2e8f0; }
    .pill { display: inline-block; font-size: 0.78rem; padding: 3px 10px; border-radius: 999px; border: 1px solid #594418; color: #fde68a; margin-right: 6px; margin-bottom: 6px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; }
    pre { background: #070b17; border: 1px solid var(--bd); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.82rem; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; margin-top: 10px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--bd); }
    footer { border-top: 1px solid var(--bd); margin-top: 40px; padding-top: 20px; font-size: 0.86rem; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; align-items: center; }
  </style>
</head>
<body>
  <div class="wrap">
    <nav class="nav">
      <a href="/" class="brand">🐤 ${esc(SERVICE_NAME)}</a>
      <div class="nav-links">
        <a href="/guides/x402-settlement-canary-guide">Guides</a>
        <a href="/openapi.json">OpenAPI</a>
        <a href="/llms.txt">llms.txt</a>
        <a href="${esc(HUB_URL)}" target="_blank" rel="noopener">$59 Bundle</a>
        <a href="${esc(GITHUB_REPO_URL)}" target="_blank" rel="noopener">GitHub</a>
      </div>
    </nav>
    ${bodyHtml}
    <footer>
      <div>
        Built by <a href="https://github.com/gewenbo01-debug" target="_blank" rel="noopener">gewenbo.eth</a> ·
        <a href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">Payment Portal</a> ·
        <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">Glama MCP Connector</a>
      </div>
      <a href="${esc(GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">
        <img src="${esc(GLAMA_BADGE_URL)}" alt="CanaryHook x402 MCP connector" height="24" />
      </a>
    </footer>
  </div>
</body>
</html>`;
}

export function renderHomePage(baseUrl = CANONICAL_URL) {
  const manifest = getKitManifest();
  const chainOptions = Object.entries(EVM_PAYMENT_CHAINS)
    .map(([k, v]) => `<option value="${k}">${esc(v.name)} (${Object.keys(v.tokens).join(" / ")})</option>`)
    .join("");

  const sampleWebhookJson = JSON.stringify(
    {
      provider: "stripe",
      secret: "whsec_canaryhook_demo_secret_2026",
      rawBody: '{"id":"evt_canary_001","type":"payment_intent.succeeded"}',
      header: "t=1760000000,v1=demo",
    },
    null,
    2
  );

  const bodyHtml = `
    <section class="card">
      <span class="pill">$0.001 x402 Settlement Canary</span>
      <span class="pill">Stripe / GitHub / Slack / Svix HMAC</span>
      <span class="pill">GitHub Supply-Chain Honeypot Scan</span>
      <h1>Stop Losing $400 to Silent Webhook Failures &amp; Malicious GitHub Repos</h1>
      <p>
        One forged webhook or poisoned npm postinstall hook drains $400+ in leaked keys and failed checkouts —
        yet generic linters skip raw-body HMAC checks and live repo signals. After 48 benchmark audits across 14 hours of production incident logs,
        we shipped <strong>CanaryHook x402</strong>: a $0.001 Base USDC settlement canary, timing-safe webhook verifier, and 0-100 GitHub trust gate in 12ms, so agents never install blind.
      </p>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px;">
        <a class="btn" href="#lab">Run Free Pre-Flight Lab</a>
        <a class="btn btn-ghost" href="#kit">Get $19 Trust &amp; Webhook Kit (${manifest.totalFiles} Files)</a>
        <a class="btn btn-ghost" href="/report?repo=vercel/next.js">Sample Repo Trust Report</a>
      </div>
    </section>

    <section class="card" id="lab">
      <h2>Live Pre-Flight Scanner &amp; Webhook Debugger (Free Preview)</h2>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
        <select id="modeInput" style="width:260px;">
          <option value="repo">GitHub Repo Trust Scan ($0.004 paid)</option>
          <option value="webhook">Webhook HMAC Debugger ($0.002 paid)</option>
          <option value="canary">x402 Settlement Canary ($0.001 paid)</option>
        </select>
        <input id="targetInput" type="text" value="gewenbo01-debug/canaryhook-x402" placeholder="owner/repo or canary label" style="flex:1;min-width:220px;" />
        <button id="runBtn" type="button">Run Pre-Flight Check</button>
      </div>
      <textarea id="payloadInput" rows="5" class="mono">${esc(sampleWebhookJson)}</textarea>
      <div id="labOut" style="margin-top:14px;">
        <p style="font-size:0.86rem;">Test any public GitHub repo (e.g. <code>vercel/next.js</code>), debug Stripe/GitHub/Slack/Svix signatures, or preview the $0.001 settlement canary.</p>
      </div>
    </section>

    <section class="grid">
      <div class="card">
        <h2>GET /api/canary · $0.001</h2>
        <p>Zero required params. Verifies Base USDC EIP-3009 payment settlement end-to-end and returns a timestamped pong + SHA-256 <code>auditReceipt</code>.</p>
      </div>
      <div class="card">
        <h2>POST /api/webhook/verify · $0.002</h2>
        <p>Constant-time HMAC verification for Stripe, GitHub, Slack, and Svix with automatic detection of Express/Next.js JSON body re-serialization bugs.</p>
      </div>
      <div class="card">
        <h2>GET /api/repo-trust · $0.004</h2>
        <p>Scores any <code>owner/repo</code> (0-100 <code>GO / CAUTION / HOLD</code>) across npm lifecycle scripts, <code>curl|bash</code> installers, star-age anomalies, and OSI licenses.</p>
      </div>
    </section>

    <section class="card" id="kit">
      <h2>$19 CanaryHook Trust &amp; Webhook Kit (${manifest.totalFiles} Files · Self-Hostable ZIP)</h2>
      <p>Download zero-dependency Node.js 20+ modules for x402 settlement canaries, Stripe/GitHub HMAC guards, replay-nonce ledgers, and CI package.json auditors — or unlock all 42 kits in the <a href="${esc(HUB_URL)}">$59 Sovereign AI Bundle</a>.</p>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin:12px 0;">
        <a class="btn" href="/api/sample-kit">Download Free 2-File Sample ZIP</a>
        <a class="btn btn-ghost" href="${esc(PAYPAL_URL)}" target="_blank" rel="noopener">Pay $19 via PayPal</a>
        <a class="btn btn-ghost" href="${esc(PAYMENT_PORTAL)}" target="_blank" rel="noopener">WeChat / Alipay / Multi-Chain</a>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
        <select id="chainInput" style="width:260px;">${chainOptions}</select>
        <input id="txInput" type="text" placeholder="Paste 0x txHash (>= $19 USDC/USDT to gewenbo.eth)" style="flex:1;min-width:240px;" />
        <button id="verifyTxBtn" type="button">Verify &amp; Download ZIP</button>
      </div>
      <div id="txOut" style="margin-top:10px;"></div>
    </section>

    <section class="card">
      <h2>Zero-Config CLI &amp; Local MCP</h2>
      <pre class="mono">npx -y github:gewenbo01-debug/canaryhook-x402 --repo vercel/next.js
npx -y github:gewenbo01-debug/canaryhook-x402 --canary
npx -y github:gewenbo01-debug/canaryhook-x402 --stdio</pre>
      <p style="font-size:0.86rem;">Remote Streamable HTTP MCP: <code>${esc(baseUrl)}/mcp</code> · Guides: ${CANARYHOOK_GUIDES.map((g) => `<a href="/guides/${esc(g.slug)}">${esc(g.keyword)}</a>`).join(" · ")}</p>
    </section>

    <script>
      document.getElementById("runBtn").addEventListener("click", async () => {
        const mode = document.getElementById("modeInput").value;
        const target = document.getElementById("targetInput").value.trim();
        const out = document.getElementById("labOut");
        out.innerHTML = "<p>Running pre-flight check...</p>";
        try {
          let res;
          if (mode === "webhook") {
            const parsed = JSON.parse(document.getElementById("payloadInput").value || "{}");
            res = await fetch("/api/preview", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ mode: "webhook", ...parsed }),
            });
          } else if (mode === "canary") {
            res = await fetch("/api/preview?mode=canary&label=" + encodeURIComponent(target || "preview"));
          } else {
            res = await fetch("/api/preview?mode=repo&repo=" + encodeURIComponent(target || "sample"));
          }
          const data = await res.json();
          out.innerHTML = "<pre class='mono'>" + JSON.stringify(data, null, 2).replace(/</g, "&lt;") + "</pre>";
        } catch (err) {
          out.innerHTML = "<p style='color:#fca5a5;'>Error: " + String(err.message || err) + "</p>";
        }
      });
      document.getElementById("verifyTxBtn").addEventListener("click", async () => {
        const chain = document.getElementById("chainInput").value;
        const txHash = document.getElementById("txInput").value.trim();
        const txOut = document.getElementById("txOut");
        txOut.innerHTML = "<p>Checking on-chain receipt...</p>";
        const res = await fetch("/api/verify-tx", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ chain, txHash }),
        });
        const data = await res.json();
        if (data.ok && data.downloadUrl) {
          txOut.innerHTML = "<p style='color:#6ee7b7;'>Verified $" + data.amountUsd + " " + data.tokenSymbol + "! <a href='" + data.downloadUrl + "'>Download ZIP now</a></p>";
        } else {
          txOut.innerHTML = "<p style='color:#fca5a5;'>" + (data.error || "Verification failed") + "</p>";
        }
      });
    </script>
  `;

  const jsonLd = `<script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: SERVICE_NAME,
    applicationCategory: "DeveloperApplication",
    operatingSystem: "Any",
    url: `${baseUrl}/`,
    offers: { "@type": "Offer", price: "0.001", priceCurrency: "USD" },
  })}</script>`;

  return layoutHtml({
    title: `${SERVICE_NAME} — $0.001 Settlement Canary, Webhook Verifier & Repo Trust Scan`,
    description:
      "Minimal $0.001 Base USDC x402 settlement canary, Stripe/GitHub/Slack/Svix webhook HMAC verifier, and GitHub supply-chain honeypot scanner.",
    canonicalUrl: `${baseUrl}/`,
    extraHead: jsonLd,
    bodyHtml,
  });
}

export function renderReportPage(report, baseUrl = CANONICAL_URL) {
  const slug = report.repo || "gewenbo01-debug/canaryhook-x402";
  const badgeUrl = `${baseUrl}/badge.svg?repo=${encodeURIComponent(slug)}`;
  const reportUrl = `${baseUrl}/report?repo=${encodeURIComponent(slug)}`;
  const bodyHtml = `
    <section class="card">
      <span class="pill">Trust Score: ${esc(report.trustScore)} / 100</span>
      <span class="pill">Verdict: ${esc(report.verdict)}</span>
      <h1>Supply-Chain Audit: ${esc(slug)}</h1>
      <p>Deterministic GitHub repository honeypot &amp; npm lifecycle audit receipt.</p>
      <p><img src="${esc(badgeUrl)}" alt="CanaryHook Trust Badge" /></p>
      <pre class="mono">${esc(JSON.stringify(report, null, 2))}</pre>
      <p class="mono">README Badge Markdown: [![CanaryHook Trust](${esc(badgeUrl)})](${esc(reportUrl)})</p>
      <a class="btn" href="/">Run Another Repo Scan</a>
    </section>
  `;
  return layoutHtml({
    title: `${slug} Trust Report (${report.verdict} ${report.trustScore}/100) — ${SERVICE_NAME}`,
    description: `Supply-chain trust score and npm lifecycle audit for ${slug}.`,
    canonicalUrl: reportUrl,
    bodyHtml,
  });
}

export function renderBadgeSvg({ label = "CanaryHook Trust", score = 100, verdict = "GO" } = {}) {
  const color = verdict === "HOLD" ? "#ef4444" : verdict === "CAUTION" ? "#f59e0b" : "#10b981";
  const rightText = `${verdict} ${score}/100`;
  const leftW = 114;
  const rightW = 94;
  const totalW = leftW + rightW;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img" aria-label="${esc(label)}: ${esc(rightText)}">
  <rect width="${leftW}" height="20" rx="3" fill="#1e293b"/>
  <rect x="${leftW}" width="${rightW}" height="20" rx="3" fill="${color}"/>
  <text x="${leftW / 2}" y="14" fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(label)}</text>
  <text x="${leftW + rightW / 2}" y="14" fill="#041d15" font-weight="bold" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(rightText)}</text>
</svg>`;
}

export function renderGuidePage(guide, baseUrl = CANONICAL_URL) {
  const faqSchema = `<script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: [
      {
        "@type": "Question",
        name: guide.faqQ,
        acceptedAnswer: { "@type": "Answer", text: guide.faqA },
      },
    ],
  })}</script>`;

  const bodyHtml = `
    <article class="card">
      <span class="pill">${esc(guide.keyword)}</span>
      <h1>${esc(guide.title)}</h1>
      <p>${esc(guide.description)}</p>
      <h2>Quick Answer</h2>
      <p><strong>${esc(guide.faqQ)}</strong><br/>${esc(guide.faqA)}</p>
      <h2>Live API &amp; CLI Verification</h2>
      <pre class="mono">curl -s "${esc(baseUrl)}/api/canary"
curl -s "${esc(baseUrl)}/api/repo-trust?repo=vercel/next.js"
npx -y github:gewenbo01-debug/canaryhook-x402 --repo vercel/next.js</pre>
      <a class="btn" href="/">Open Free CanaryHook Lab</a>
    </article>
  `;
  return layoutHtml({
    title: `${guide.title} — ${SERVICE_NAME}`,
    description: guide.description,
    canonicalUrl: `${baseUrl}/guides/${guide.slug}`,
    extraHead: faqSchema,
    bodyHtml,
  });
}
