export interface Env {
  GH_DISPATCH_TOKEN: string;
  GH_REPO?: string;
  GH_WORKFLOW?: string;
  GH_REF?: string;
  RELEASE_BASE_URL?: string;
}

export interface CheckResult {
  officialLatest: string;
  officialStable: string;
  repoLatest: string | null;
  repoStable: string | null;
  target: string | null;
  action: "unchanged" | "in_flight" | "failure_backoff" | "dispatched";
}

type WorkflowRun = { display_title?: string; status?: string; conclusion?: string | null; updated_at?: string };

const SEMVER_RE = /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/;
const FAILURE_BACKOFF_MS = 15 * 60 * 1000;

async function fetchVersion(url: string): Promise<string> {
  const res = await fetch(url, {
    headers: { "User-Agent": "claude-code-tracker-watcher/1.0", "Cache-Control": "no-cache" },
    cf: { cacheTtl: 0, cacheEverything: false },
  } as RequestInit);
  if (!res.ok) throw new Error(`GET ${url} -> HTTP ${res.status}`);
  const ver = (await res.text()).trim();
  if (!SEMVER_RE.test(ver)) throw new Error(`invalid version from ${url}: ${ver.slice(0, 32)}`);
  return ver;
}

function ghFetch(env: Env, path: string, init: RequestInit = {}): Promise<Response> {
  if (!env.GH_DISPATCH_TOKEN) throw new Error("GH_DISPATCH_TOKEN is not configured");
  const repo = env.GH_REPO || "Kadxy/claude-code-tracker";
  return fetch(`https://api.github.com/repos/${repo}${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${env.GH_DISPATCH_TOKEN}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "claude-code-tracker-watcher/1.0",
      ...init.headers,
    },
  });
}

export async function checkAndDispatch(env: Env, nowMs = Date.now()): Promise<CheckResult> {
  const base = (env.RELEASE_BASE_URL || "https://downloads.claude.ai/claude-code-releases").replace(/\/+$/, "");
  const workflow = encodeURIComponent(env.GH_WORKFLOW || "track.yml");
  const ref = env.GH_REF || "main";

  const [officialLatest, officialStable, channelsRes] = await Promise.all([
    fetchVersion(`${base}/latest`),
    fetchVersion(`${base}/stable`),
    ghFetch(env, `/contents/data/channels.json?ref=${encodeURIComponent(ref)}`, {
      headers: { Accept: "application/vnd.github.raw+json" },
    }),
  ]);

  if (!channelsRes.ok && channelsRes.status !== 404) {
    throw new Error(`GET data/channels.json -> HTTP ${channelsRes.status}`);
  }
  const doc = channelsRes.ok ? ((await channelsRes.json()) as { latest?: string; stable?: string }) : {};
  const [repoLatest, repoStable] = [doc.latest?.trim() || null, doc.stable?.trim() || null];

  const target = officialLatest !== repoLatest ? officialLatest : officialStable !== repoStable ? officialStable : null;
  const baseResult = { officialLatest, officialStable, repoLatest, repoStable, target };
  if (!target) return { ...baseResult, action: "unchanged" };

  const runsRes = await ghFetch(env, `/actions/workflows/${workflow}/runs?per_page=10`);
  if (!runsRes.ok) throw new Error(`GET workflow runs -> HTTP ${runsRes.status}`);
  const runs = ((await runsRes.json()) as { workflow_runs?: WorkflowRun[] }).workflow_runs ?? [];
  const taskRuns = runs.filter((r) => r.display_title === `track ${target}`);
  if (taskRuns.some((r) => r.status !== "completed")) return { ...baseResult, action: "in_flight" };

  const last = taskRuns[0];
  if (last?.conclusion && last.conclusion !== "success" && last.updated_at && nowMs - Date.parse(last.updated_at) < FAILURE_BACKOFF_MS) {
    return { ...baseResult, action: "failure_backoff" };
  }

  const dispatchRes = await ghFetch(env, `/actions/workflows/${workflow}/dispatches`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ref, inputs: { version: target } }),
  });
  if (!dispatchRes.ok) throw new Error(`POST workflow_dispatch -> HTTP ${dispatchRes.status}`);
  return { ...baseResult, action: "dispatched" };
}

export default {
  scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext): void {
    ctx.waitUntil(checkAndDispatch(env).then((res) => console.log(JSON.stringify(res))));
  },
  fetch(): Response {
    return new Response("Not Found", { status: 404 });
  },
};
