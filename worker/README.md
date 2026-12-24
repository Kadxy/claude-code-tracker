# Cloudflare Worker Watcher (`claude-code-tracker-watcher`)

Lightweight Cloudflare Worker Cron Trigger (`*/2 * * * *`, every 2 minutes) that watches
`downloads.claude.ai/claude-code-releases/latest` and `/stable`, compares them against
a Cloudflare KV namespace, and fires GitHub Actions `workflow_dispatch` on `track.yml`
only when a release changes or rolls back.

## Free-Tier Budget

- **Cron ticks**: 720 / day (free tier: 100,000 / day)
- **KV reads**: 720 / day (free tier: 100,000 / day)
- **KV writes**: ~1–3 / day only on channel changes (free tier: 1,000 / day)

## Least-Privilege GitHub Token

Create a **Fine-Grained Personal Access Token** scoped strictly to:

- **Repository access**: Only select repositories → `Kadxy/claude-code-tracker`
- **Repository permissions**: `Actions: Read and write` (**no** `Contents` write access required)

## Deploy

```bash
cd worker

# 1. Create KV namespace and put the returned id into wrangler.jsonc
npx wrangler kv namespace create STATE

# 2. Set the least-privilege GitHub token as a Worker secret
npx wrangler secret put GH_DISPATCH_TOKEN

# 3. Deploy
npx wrangler deploy
```

## Run Tests

```bash
node --test worker/test/index.test.mjs
```
