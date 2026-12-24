export interface Env {
  STATE: KVNamespace;
  GH_DISPATCH_TOKEN: string;
  GH_REPO: string;
  GH_WORKFLOW: string;
  GH_REF: string;
  RELEASE_BASE_URL: string;
}

export interface StoredChannels {
  latest: string;
  stable: string;
  prevLatest?: string;
  prevStable?: string;
  seededAt?: string;
  lastDispatchedAt?: string;
}

export interface CheckResult {
  checkedAt: string;
  officialLatest: string;
  officialStable: string;
  previousLatest: string | null;
  previousStable: string | null;
  changed: boolean;
  dispatched: boolean;
  seededFromRepo?: boolean;
}

const SEMVER_RE = /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/;
const STATE_KEY = "channels";

async function fetchChannelText(url: string): Promise<string> {
  const resp = await fetch(url, {
    headers: {
      "User-Agent": "claude-code-tracker-watcher/1.0",
      "Cache-Control": "no-cache",
    },
    // Cloudflare Workers fetch option to bypass edge cache
    cf: { cacheTtl: 0, cacheEverything: false },
  } as RequestInit);
  if (!resp.ok) {
    throw new Error(`GET ${url} failed: HTTP ${resp.status}`);
  }
  const text = (await resp.text()).trim();
  if (!SEMVER_RE.test(text)) {
    throw new Error(`GET ${url} returned invalid version string: ${JSON.stringify(text.slice(0, 64))}`);
  }
  return text;
}

async function fetchRepoChannels(repo: string, ref: string): Promise<{ latest: string; stable: string } | null> {
  const url = `https://raw.githubusercontent.com/${repo}/${ref}/data/channels.json`;
  try {
    const resp = await fetch(url, {
      headers: { "User-Agent": "claude-code-tracker-watcher/1.0", "Cache-Control": "no-cache" },
      cf: { cacheTtl: 0, cacheEverything: false },
    } as RequestInit);
    if (!resp.ok) return null;
    const doc = (await resp.json()) as { latest?: string; stable?: string };
    const latest = String(doc.latest || "").trim();
    const stable = String(doc.stable || "").trim();
    if (!SEMVER_RE.test(latest)) return null;
    return { latest, stable: SEMVER_RE.test(stable) ? stable : "" };
  } catch {
    return null;
  }
}

async function triggerWorkflowDispatch(env: Env): Promise<void> {
  if (!env.GH_DISPATCH_TOKEN) {
    throw new Error("GH_DISPATCH_TOKEN secret is not configured");
  }
  const repo = env.GH_REPO || "Kadxy/claude-code-tracker";
  const workflow = env.GH_WORKFLOW || "track.yml";
  const ref = env.GH_REF || "main";
  const url = `https://api.github.com/repos/${repo}/actions/workflows/${encodeURIComponent(workflow)}/dispatches`;

  const resp = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.GH_DISPATCH_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "claude-code-tracker-watcher/1.0",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ ref }),
  });

  if (!resp.ok) {
    const errText = await resp.text().catch(() => "");
    throw new Error(`GitHub workflow_dispatch failed: HTTP ${resp.status} ${errText.slice(0, 200)}`);
  }
}

export async function checkAndDispatch(env: Env): Promise<CheckResult> {
  const checkedAt = new Date().toISOString();
  const baseUrl = (env.RELEASE_BASE_URL || "https://downloads.claude.ai/claude-code-releases").replace(/\/+$/, "");
  const repo = env.GH_REPO || "Kadxy/claude-code-tracker";
  const ref = env.GH_REF || "main";

  const [officialLatest, officialStable] = await Promise.all([
    fetchChannelText(`${baseUrl}/latest`),
    fetchChannelText(`${baseUrl}/stable`),
  ]);

  let saved = (await env.STATE.get(STATE_KEY, "json")) as StoredChannels | null;
  let seededFromRepo = false;

  // Cold-start seed from repo data/channels.json so first run avoids a redundant dispatch
  if (!saved) {
    const seed = await fetchRepoChannels(repo, ref);
    if (seed) {
      saved = {
        latest: seed.latest,
        stable: seed.stable,
        seededAt: checkedAt,
      };
      seededFromRepo = true;
      if (seed.latest === officialLatest && seed.stable === officialStable) {
        await env.STATE.put(STATE_KEY, JSON.stringify(saved));
        return {
          checkedAt,
          officialLatest,
          officialStable,
          previousLatest: seed.latest,
          previousStable: seed.stable,
          changed: false,
          dispatched: false,
          seededFromRepo: true,
        };
      }
    }
  }

  const prevLatest = saved?.latest ?? null;
  const prevStable = saved?.stable ?? null;
  const changed = prevLatest !== officialLatest || prevStable !== officialStable;

  if (!changed) {
    return {
      checkedAt,
      officialLatest,
      officialStable,
      previousLatest: prevLatest,
      previousStable: prevStable,
      changed: false,
      dispatched: false,
    };
  }

  // Only update KV AFTER GitHub accepts the dispatch (204), ensuring automatic retry on transient failure.
  await triggerWorkflowDispatch(env);

  const nextState: StoredChannels = {
    latest: officialLatest,
    stable: officialStable,
    prevLatest: prevLatest ?? undefined,
    prevStable: prevStable ?? undefined,
    lastDispatchedAt: checkedAt,
  };
  await env.STATE.put(STATE_KEY, JSON.stringify(nextState));

  return {
    checkedAt,
    officialLatest,
    officialStable,
    previousLatest: prevLatest,
    previousStable: prevStable,
    changed: true,
    dispatched: true,
    seededFromRepo,
  };
}

export default {
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      checkAndDispatch(env).then(
        (res) => {
          console.log(JSON.stringify({ event: "cron_check", ...res }));
        },
        (err) => {
          console.error(JSON.stringify({ event: "cron_error", error: String(err) }));
          throw err;
        },
      ),
    );
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health" || url.pathname === "/status")) {
      const saved = (await env.STATE.get(STATE_KEY, "json")) as StoredChannels | null;
      return Response.json({
        ok: true,
        repo: env.GH_REPO || "Kadxy/claude-code-tracker",
        workflow: env.GH_WORKFLOW || "track.yml",
        state: saved,
      });
    }
    return new Response("Not Found", { status: 404 });
  },
};
