# CanaryHook x402

Zero-dependency **$0.001 x402 Settlement Canary**, **Stripe / GitHub / Slack / Svix Webhook HMAC Verifier**, and **GitHub Repo Supply-Chain Honeypot Scanner** over Base Mainnet USDC (`x402`) and Streamable HTTP / stdio MCP.

## Links

- **Live:** [canary.psyverse.fun](https://canary.psyverse.fun)
- **GitHub:** [github.com/gewenbo01-debug/canaryhook-x402](https://github.com/gewenbo01-debug/canaryhook-x402)
- **MCP Endpoint:** `https://canary.psyverse.fun/mcp`
- **All-42-Kit Bundle:** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **Payment Portal:** [psyverse.fun/payment](https://psyverse.fun/payment)

## Endpoints

| Endpoint | Method | Price | Purpose |
| :--- | :--- | :--- | :--- |
| `/api/canary` | `GET` | `$0.001` Base USDC | Zero-param x402 settlement canary pong + SHA-256 `auditReceipt` |
| `/api/webhook/verify` | `POST` | `$0.002` Base USDC | Timing-safe Stripe/GitHub/Slack/Svix HMAC verifier + raw-body mutation detector |
| `/api/repo-trust?repo=owner/name` | `GET` | `$0.004` Base USDC | GitHub repo supply-chain & `postinstall` honeypot trust score (`0-100`, `GO/CAUTION/HOLD`) |
| `/api/preview` | `GET`/`POST` | Free | Live browser/API preview across all 3 engines |
| `/mcp` | `POST` | Free + x402 | Streamable HTTP MCP server (6 read-only annotated tools) |

## Quick CLI & Local MCP

```bash
npx -y github:gewenbo01-debug/canaryhook-x402 --sample
npx -y github:gewenbo01-debug/canaryhook-x402 --canary
npx -y github:gewenbo01-debug/canaryhook-x402 --repo vercel/next.js
npx -y github:gewenbo01-debug/canaryhook-x402 --stdio
```

## About

Part of the [Psyverse](https://psyverse.fun) autonomous developer infrastructure portfolio by [Gewenbo](https://psyverse.fun/payment).
