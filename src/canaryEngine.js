/**
 * CanaryHook x402 Core Engine:
 * 1) $0.001 Zero-Param x402 Settlement Canary
 * 2) Multi-Provider Webhook Signature & Canonical Body Debugger (Stripe, GitHub, Slack, Svix, Generic HMAC)
 * 3) GitHub Repo Supply-Chain & Honeypot Trust Scanner (0-100 Score + GO/CAUTION/HOLD)
 */

import crypto from "node:crypto";
import { safeFetch } from "./ssrf.js";

const REPO_CACHE = new Map();
const CACHE_TTL_MS = 120_000;

export function makeAuditReceipt(kind, subject, payloadObj) {
  const hash = crypto
    .createHash("sha256")
    .update(`${kind}:${subject}:${JSON.stringify(payloadObj)}`)
    .digest("hex");
  return `sha256:${hash}`;
}

export function runSettlementCanary({ label = "default", nonce = "" } = {}) {
  const safeLabel = String(label || "default").slice(0, 64);
  const resolvedNonce = String(nonce || crypto.randomBytes(6).toString("hex")).slice(0, 64);
  const now = new Date();
  const out = {
    status: "settled",
    pong: true,
    protocol: "x402/2",
    network: "eip155:8453",
    asset: "USDC",
    priceUsd: "0.001",
    label: safeLabel,
    nonce: resolvedNonce,
    serverTimeUtc: now.toISOString(),
    epochMs: now.getTime(),
  };
  return {
    ...out,
    auditReceipt: makeAuditReceipt("canary", `${safeLabel}:${resolvedNonce}`, out),
  };
}

function timingSafeHexEqual(aHex, bHex) {
  const a = String(aHex || "").trim().toLowerCase();
  const b = String(bHex || "").trim().toLowerCase();
  if (!a || !b || a.length !== b.length || !/^[0-9a-f]+$/.test(a) || !/^[0-9a-f]+$/.test(b)) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

function timingSafeTextEqual(aStr, bStr) {
  const aBuf = Buffer.from(String(aStr || ""), "utf8");
  const bBuf = Buffer.from(String(bStr || ""), "utf8");
  if (!aBuf.length || aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function parseStripeHeader(header) {
  const parts = String(header || "")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  let timestamp = null;
  const v1Sigs = [];
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === "t") timestamp = Number(v);
    if (k === "v1") v1Sigs.push(v);
  }
  return { timestamp, v1Sigs };
}

function maskSig(sig) {
  const s = String(sig || "");
  if (s.length <= 14) return s;
  return `${s.slice(0, 8)}...${s.slice(-6)}`;
}

export function validateWebhookParams({ provider = "stripe", secret = "", rawBody = "", header = "" } = {}) {
  const allowed = ["stripe", "github", "slack", "svix", "generic"];
  const p = String(provider || "stripe").toLowerCase();
  if (!allowed.includes(p)) {
    return `Unsupported provider '${provider}'. Allowed: ${allowed.join(", ")}.`;
  }
  if (!secret || typeof secret !== "string") {
    return "Missing `secret` parameter.";
  }
  if (typeof rawBody !== "string" || rawBody.length === 0) {
    return "Missing `rawBody` string parameter.";
  }
  if (!header || typeof header !== "string") {
    return "Missing `header` signature string parameter.";
  }
  return null;
}

export function verifyWebhookSignature({
  provider = "stripe",
  secret = "",
  rawBody = "",
  header = "",
  timestamp = null,
  msgId = "",
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const p = String(provider || "stripe").toLowerCase();
  const bodyStr = typeof rawBody === "string" ? rawBody : JSON.stringify(rawBody);
  const hints = [];
  let valid = false;
  let signatureMatched = false;
  let timestampOk = true;
  let timestampDriftSec = null;
  let expectedSig = "";
  let receivedSig = String(header || "").trim();
  let canonicalSigningString = "";

  if (p === "stripe") {
    const parsed = parseStripeHeader(header);
    const ts = Number.isFinite(parsed.timestamp) ? parsed.timestamp : Number(timestamp);
    if (!Number.isFinite(ts)) {
      hints.push("Missing `t=<unix_ts>` inside Stripe-Signature header.");
    } else {
      timestampDriftSec = Math.abs(nowSec - ts);
      if (timestampDriftSec > toleranceSec) {
        timestampOk = false;
        hints.push(`Timestamp skew ${timestampDriftSec}s exceeds ${toleranceSec}s tolerance (replay window).`);
      }
      canonicalSigningString = `${ts}.${bodyStr}`;
      expectedSig = crypto.createHmac("sha256", secret).update(canonicalSigningString, "utf8").digest("hex");
      receivedSig = parsed.v1Sigs[0] || "";
      signatureMatched = parsed.v1Sigs.some((sig) => timingSafeHexEqual(expectedSig, sig));

      if (!signatureMatched && parsed.v1Sigs.length > 0) {
        try {
          const compact = JSON.stringify(JSON.parse(bodyStr));
          const compactSig = crypto
            .createHmac("sha256", secret)
            .update(`${ts}.${compact}`, "utf8")
            .digest("hex");
          const pretty = JSON.stringify(JSON.parse(bodyStr), null, 2);
          const prettySig = crypto
            .createHmac("sha256", secret)
            .update(`${ts}.${pretty}`, "utf8")
            .digest("hex");
          if (parsed.v1Sigs.some((s) => timingSafeHexEqual(compactSig, s) || timingSafeHexEqual(prettySig, s))) {
            hints.push("RAW_BODY_MUTATION: Signature matches re-serialized JSON. Disable express.json() mutation and hash exact raw bytes.");
          }
        } catch {
          // non-JSON raw body
        }
      }
    }
    valid = signatureMatched && timestampOk;
  } else if (p === "github") {
    canonicalSigningString = bodyStr;
    const expectedHex = crypto.createHmac("sha256", secret).update(bodyStr, "utf8").digest("hex");
    expectedSig = `sha256=${expectedHex}`;
    const cleaned = receivedSig.startsWith("sha256=") ? receivedSig.slice(7) : receivedSig;
    signatureMatched = timingSafeHexEqual(expectedHex, cleaned);
    if (signatureMatched && !receivedSig.startsWith("sha256=")) {
      hints.push("Digest matches, but X-Hub-Signature-256 must carry the `sha256=` prefix.");
    }
    valid = signatureMatched;
  } else if (p === "slack") {
    const ts = Number(timestamp);
    if (!Number.isFinite(ts)) {
      hints.push("Missing `timestamp` (X-Slack-Request-Timestamp) for Slack v0 verification.");
    } else {
      timestampDriftSec = Math.abs(nowSec - ts);
      if (timestampDriftSec > toleranceSec) {
        timestampOk = false;
        hints.push(`Slack timestamp drift ${timestampDriftSec}s exceeds ${toleranceSec}s.`);
      }
      canonicalSigningString = `v0:${ts}:${bodyStr}`;
      const expectedHex = crypto.createHmac("sha256", secret).update(canonicalSigningString, "utf8").digest("hex");
      expectedSig = `v0=${expectedHex}`;
      const cleaned = receivedSig.startsWith("v0=") ? receivedSig.slice(3) : receivedSig;
      signatureMatched = timingSafeHexEqual(expectedHex, cleaned);
      valid = signatureMatched && timestampOk;
    }
  } else if (p === "svix") {
    const ts = Number(timestamp);
    if (!msgId || !Number.isFinite(ts)) {
      hints.push("Svix requires `msgId` (svix-id) and numeric `timestamp` (svix-timestamp).");
    } else {
      timestampDriftSec = Math.abs(nowSec - ts);
      if (timestampDriftSec > toleranceSec) {
        timestampOk = false;
        hints.push(`Svix timestamp drift ${timestampDriftSec}s exceeds ${toleranceSec}s.`);
      }
      const keyBytes = secret.startsWith("whsec_")
        ? Buffer.from(secret.slice(6), "base64")
        : Buffer.from(secret, "utf8");
      canonicalSigningString = `${msgId}.${ts}.${bodyStr}`;
      const expectedB64 = crypto.createHmac("sha256", keyBytes).update(canonicalSigningString, "utf8").digest("base64");
      expectedSig = `v1,${expectedB64}`;
      const candidates = receivedSig.split(/\s+/).filter(Boolean);
      signatureMatched = candidates.some((c) => {
        const val = c.startsWith("v1,") ? c.slice(3) : c;
        return timingSafeTextEqual(expectedB64, val);
      });
      valid = signatureMatched && timestampOk;
    }
  } else {
    canonicalSigningString = bodyStr;
    const expectedHex = crypto.createHmac("sha256", secret).update(bodyStr, "utf8").digest("hex");
    expectedSig = expectedHex;
    const cleaned = receivedSig.replace(/^sha256=/i, "");
    signatureMatched = timingSafeHexEqual(expectedHex, cleaned);
    valid = signatureMatched;
  }

  if (!signatureMatched && hints.length === 0) {
    hints.push("HMAC digest mismatch: check signing secret, UTF-8 encoding, and unparsed raw request body.");
  }

  const out = {
    provider: p,
    valid,
    signatureMatched,
    timestampOk,
    timestampDriftSec,
    bodyBytes: Buffer.byteLength(bodyStr, "utf8"),
    expectedSignaturePreview: maskSig(expectedSig),
    receivedSignaturePreview: maskSig(receivedSig),
    signingFormat:
      p === "stripe"
        ? "${timestamp}.${rawBody}"
        : p === "slack"
          ? "v0:${timestamp}:${rawBody}"
          : p === "svix"
            ? "${svixId}.${timestamp}.${rawBody}"
            : "${rawBody}",
    diagnosis: valid ? "VERIFIED: constant-time HMAC signature and replay window passed." : hints.join(" "),
    hints,
  };
  return {
    ...out,
    auditReceipt: makeAuditReceipt("webhook", `${p}:${out.bodyBytes}`, out),
  };
}

export function getSampleWebhookVerification() {
  const secret = "whsec_canaryhook_demo_secret_2026";
  const nowSec = Math.floor(Date.now() / 1000);
  const rawBody = JSON.stringify({ id: "evt_canary_001", type: "payment_intent.succeeded", amount_usd: 19 });
  const sig = crypto.createHmac("sha256", secret).update(`${nowSec}.${rawBody}`, "utf8").digest("hex");
  return verifyWebhookSignature({
    provider: "stripe",
    secret,
    rawBody,
    header: `t=${nowSec},v1=${sig}`,
    nowSec,
  });
}

export function normalizeRepoSlug(rawRepo) {
  if (!rawRepo || typeof rawRepo !== "string") return null;
  let s = rawRepo.trim();
  if (/^https?:\/\/github\.com\//i.test(s)) {
    s = s.replace(/^https?:\/\/github\.com\//i, "");
  }
  s = s.replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
  const parts = s.split("/");
  if (parts.length < 2) return null;
  const owner = parts[0].trim();
  const name = parts[1].trim();
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(owner) || !/^[A-Za-z0-9_.-]{1,100}$/.test(name)) {
    return null;
  }
  return `${owner}/${name}`;
}

export function validateRepoParams({ repo = "" } = {}) {
  if (!repo || String(repo).trim().toLowerCase() === "sample") return null;
  if (!normalizeRepoSlug(repo)) {
    return "Invalid `repo` parameter. Expected `owner/repo` or `https://github.com/owner/repo`.";
  }
  return null;
}

const SUSPICIOUS_PATTERNS = [
  { id: "PIPE_CURL_SH", penalty: 32, regex: /curl\s+[^|\n]+\|\s*(ba)?sh/i, label: "Pipes curl directly into shell" },
  { id: "PIPE_WGET_SH", penalty: 32, regex: /wget\s+[^|\n]+\|\s*(ba)?sh/i, label: "Pipes wget directly into shell" },
  { id: "POWERSHELL_IEX", penalty: 30, regex: /(irm|invoke-webrequest)[^\n]+\|\s*iex/i, label: "PowerShell remote execute (irm|iex)" },
  { id: "BASE64_EXEC", penalty: 25, regex: /base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh|Buffer\.from\([^)]+base64/i, label: "Base64 obfuscated execution" },
  { id: "CREDENTIAL_PATH", penalty: 28, regex: /~\/\.ssh|~\/\.aws|solana\/id\.json|metamask|keychain/i, label: "References local wallet or SSH/AWS credential paths" },
  { id: "WEBHOOK_EXFIL", penalty: 24, regex: /discord\.com\/api\/webhooks|api\.telegram\.org\/bot/i, label: "Hardcoded Discord/Telegram exfiltration webhook" },
];

export function scoreRepoTrustSnapshot({
  repoSlug,
  meta,
  packageJsonText = "",
  readmeText = "",
  source = "live_github_api",
}) {
  let score = 100;
  const findings = [];
  const signals = [];

  const createdAt = meta.created_at ? new Date(meta.created_at) : null;
  const pushedAt = meta.pushed_at ? new Date(meta.pushed_at) : null;
  const now = Date.now();
  const ageDays = createdAt && !Number.isNaN(createdAt.getTime()) ? Math.max(0, Math.round((now - createdAt.getTime()) / 86400000)) : 365;
  const staleDays = pushedAt && !Number.isNaN(pushedAt.getTime()) ? Math.max(0, Math.round((now - pushedAt.getTime()) / 86400000)) : 0;
  const stars = Number(meta.stargazers_count || 0);
  const forks = Number(meta.forks_count || 0);

  if (meta.archived) {
    score -= 20;
    findings.push({ severity: "MEDIUM", code: "ARCHIVED_REPO", detail: "Repository is archived and unmaintained." });
  }
  if (meta.fork && stars < 50) {
    score -= 10;
    findings.push({ severity: "LOW", code: "LOW_STAR_FORK", detail: "Unverified low-star fork; verify upstream provenance." });
  }
  if (!meta.license || !meta.license.spdx_id || meta.license.spdx_id === "NOASSERTION") {
    score -= 10;
    findings.push({ severity: "LOW", code: "NO_OSI_LICENSE", detail: "Missing standard OSI license metadata." });
  } else {
    signals.push(`OSI license: ${meta.license.spdx_id}`);
  }

  if (ageDays < 14 && stars >= 100) {
    score -= 25;
    findings.push({
      severity: "HIGH",
      code: "STAR_AGE_ANOMALY",
      detail: `Created ${ageDays} days ago with ${stars} stars — common honeypot/star-farm signal.`,
    });
  }
  if (stars >= 200 && forks === 0) {
    score -= 18;
    findings.push({
      severity: "MEDIUM",
      code: "ZERO_FORK_HIGH_STAR",
      detail: `${stars} stars with 0 forks suggests synthetic star inflation.`,
    });
  }
  if (staleDays > 730) {
    score -= 10;
    findings.push({ severity: "LOW", code: "STALE_MAINTENANCE", detail: `Last pushed ${staleDays} days ago.` });
  }

  let hasLifecycleHook = false;
  if (packageJsonText) {
    try {
      const pkg = JSON.parse(packageJsonText);
      const scripts = pkg.scripts || {};
      for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
        if (typeof scripts[hook] === "string" && scripts[hook].trim()) {
          hasLifecycleHook = true;
          const cmd = scripts[hook];
          const dangerous = /curl|wget|bash|sh\s+-c|powershell|node\s+-e|eval|base64/i.test(cmd);
          if (dangerous) {
            score -= 35;
            findings.push({
              severity: "CRITICAL",
              code: `LIFECYCLE_${hook.toUpperCase()}_RCE`,
              detail: `package.json scripts.${hook} executes shell/network command: ${cmd.slice(0, 90)}`,
            });
          } else {
            score -= 8;
            findings.push({
              severity: "LOW",
              code: `LIFECYCLE_${hook.toUpperCase()}`,
              detail: `Defines npm ${hook} hook (${cmd.slice(0, 60)}).`,
            });
          }
        }
      }
      if (!hasLifecycleHook) signals.push("Zero npm install/postinstall lifecycle hooks");
    } catch {
      findings.push({ severity: "LOW", code: "MALFORMED_PACKAGE_JSON", detail: "package.json failed JSON parse." });
    }
  }

  const combinedText = `${packageJsonText}\n${readmeText}`;
  for (const pat of SUSPICIOUS_PATTERNS) {
    if (pat.regex.test(combinedText)) {
      score -= pat.penalty;
      findings.push({ severity: "HIGH", code: pat.id, detail: pat.label });
    }
  }

  score = Math.max(0, Math.min(100, score));
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const verdict = hasCritical || score < 50 ? "HOLD" : score < 75 ? "CAUTION" : "GO";

  const out = {
    repo: repoSlug,
    source,
    trustScore: score,
    verdict,
    metrics: {
      stars,
      forks,
      openIssues: Number(meta.open_issues_count || 0),
      ageDays,
      daysSincePush: staleDays,
      language: meta.language || "Unknown",
      license: meta.license?.spdx_id || "NONE",
      archived: Boolean(meta.archived),
      fork: Boolean(meta.fork),
    },
    signals,
    findings,
  };
  return {
    ...out,
    auditReceipt: makeAuditReceipt("repo-trust", repoSlug, out),
  };
}

export function getSampleRepoTrust(repo = "gewenbo01-debug/canaryhook-x402") {
  return scoreRepoTrustSnapshot({
    repoSlug: repo,
    source: "deterministic_sample",
    meta: {
      full_name: repo,
      stargazers_count: 42,
      forks_count: 6,
      open_issues_count: 1,
      created_at: "2026-01-15T00:00:00Z",
      pushed_at: new Date().toISOString(),
      language: "JavaScript",
      license: { spdx_id: "MIT" },
      archived: false,
      fork: false,
    },
    packageJsonText: JSON.stringify({
      name: "canaryhook-x402",
      version: "1.0.0",
      scripts: { start: "node server.js", test: "node test/verify.mjs" },
    }),
    readmeText: "# CanaryHook x402\nZero-dependency x402 settlement canary and webhook signature verifier.",
  });
}

export async function auditGitHubRepoTrust({ repo = "sample", sample = false } = {}) {
  if (sample || !repo || String(repo).trim().toLowerCase() === "sample") {
    return getSampleRepoTrust("gewenbo01-debug/canaryhook-x402");
  }
  const slug = normalizeRepoSlug(repo);
  if (!slug) {
    throw new Error("Invalid `repo` parameter. Expected `owner/repo`.");
  }
  const cached = REPO_CACHE.get(slug);
  if (cached && Date.now() - cached.ts < CACHE_TTL_MS) {
    return { ...cached.data, cached: true };
  }

  const ghHeaders = {
    Accept: "application/vnd.github+json",
    "User-Agent": "CanaryHook-x402/1.0 (+https://canary.psyverse.fun)",
  };
  const apiRes = await safeFetch(`https://api.github.com/repos/${slug}`, {
    timeoutMs: 4500,
    maxBytes: 250_000,
    headers: ghHeaders,
  });
  if (apiRes.status === 404) {
    throw new Error(`GitHub repository '${slug}' not found (404).`);
  }
  if (apiRes.status === 403 || apiRes.status === 429) {
    throw new Error(`GitHub API rate limit (${apiRes.status}); retry with sample=1 or wait.`);
  }
  if (apiRes.status >= 400) {
    throw new Error(`GitHub API returned HTTP ${apiRes.status}.`);
  }

  const meta = JSON.parse(apiRes.bodyText);
  const branch = encodeURIComponent(meta.default_branch || "main");

  const [pkgRes, readmeRes] = await Promise.all([
    safeFetch(`https://raw.githubusercontent.com/${slug}/${branch}/package.json`, {
      timeoutMs: 3200,
      maxBytes: 120_000,
    }).catch(() => null),
    safeFetch(`https://raw.githubusercontent.com/${slug}/${branch}/README.md`, {
      timeoutMs: 3200,
      maxBytes: 120_000,
    }).catch(() => null),
  ]);

  const result = scoreRepoTrustSnapshot({
    repoSlug: meta.full_name || slug,
    meta,
    packageJsonText: pkgRes && pkgRes.status === 200 ? pkgRes.bodyText : "",
    readmeText: readmeRes && readmeRes.status === 200 ? readmeRes.bodyText : "",
    source: "live_github_api",
  });

  REPO_CACHE.set(slug, { ts: Date.now(), data: result });
  return result;
}
