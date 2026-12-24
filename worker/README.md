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

## Deploy (Cloudflare CLI `cf`)

```bash
cd worker
npm install

# 1. Create KV namespace (once)
cf kv namespaces create --title claude-code-tracker-state

# 2. Deploy Worker with your KV namespace ID
CF_KV_NAMESPACE_ID=<your-kv-namespace-id> cf deploy

# 3. Bind the least-privilege GitHub PAT as a Worker secret
cf workers secrets update GH_DISPATCH_TOKEN \
  --worker claude-code-tracker-watcher \
  --type secret_text \
  --text "<your-fine-grained-pat>"
```

## Run Tests

```bash
node --test worker/test/index.test.mjs
```
