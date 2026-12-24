# Cloudflare Worker Watcher (`claude-code-tracker-watcher`)

Stateless, zero-KV Cloudflare Worker Cron Trigger (`*/1 * * * *`, every 1 minute) that
compares `downloads.claude.ai/claude-code-releases/{latest,stable}` against this repo's
`data/channels.json` via the GitHub API and dispatches per-version tasks
(`workflow_dispatch` with `inputs.version`) to `track.yml`.

- **Zero external storage**: `data/channels.json` holds completed channel state; active GitHub Actions runs (`display_title: "track <version>"`) act as the live task queue.
- **Parallel rapid releases**: if `x.y.z+2` is released while `track x.y.z+1` is still running, the Worker dispatches `track x.y.z+2` immediately without waiting.
- **Per-task dedup & backoff**: skips duplicate dispatches while `track <version>` is already queued/in-progress, and backs off 15 minutes after a failed run of that same version.
- **Free-tier friendly**: 1,440 ticks/day (1.44% of Cloudflare's 100,000/day free quota).

## Least-Privilege GitHub Token

Create a **Fine-Grained Personal Access Token** scoped strictly to:

- **Repository access**: Only select repositories → `Kadxy/claude-code-tracker`
- **Repository permissions**: `Actions: Read and write` (**no** `Contents` write access required)

## Deploy (`cf` CLI)

```bash
cd worker
npm install
cf deploy

cf workers secrets update GH_DISPATCH_TOKEN \
  --worker claude-code-tracker-watcher \
  --type secret_text \
  --text "<your-fine-grained-pat>"
```

## Run Tests

```bash
node --test worker/test/index.test.mjs
```
