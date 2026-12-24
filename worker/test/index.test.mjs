import assert from "node:assert/strict";
import { test } from "node:test";
import worker, { checkAndDispatch } from "../src/index.ts";

function createMemoryKV(initial = {}) {
  const store = new Map(Object.entries(initial));
  return {
    writes: 0,
    async get(key, type) {
      const v = store.get(key);
      if (v === undefined) return null;
      return type === "json" ? JSON.parse(v) : v;
    },
    async put(key, value) {
      this.writes += 1;
      store.set(key, value);
    },
    raw(key) {
      return store.get(key);
    },
  };
}

function makeEnv(kv, token = "ghp_test_token") {
  return {
    STATE: kv,
    GH_DISPATCH_TOKEN: token,
    GH_REPO: "Kadxy/claude-code-tracker",
    GH_WORKFLOW: "track.yml",
    GH_REF: "main",
    RELEASE_BASE_URL: "https://downloads.claude.ai/claude-code-releases",
  };
}

test("no-op when latest and stable are unchanged (0 KV writes, 0 GH calls)", async () => {
  const kv = createMemoryKV({
    channels: JSON.stringify({ latest: "2.1.358", stable: "2.1.352" }),
  });
  let ghCalls = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.358\n");
    if (s.endsWith("/stable")) return new Response("2.1.352\n");
    ghCalls += 1;
    return new Response(null, { status: 204 });
  };
  try {
    const res = await checkAndDispatch(makeEnv(kv));
    assert.equal(res.changed, false);
    assert.equal(res.dispatched, false);
    assert.equal(ghCalls, 0);
    assert.equal(kv.writes, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("cold-start seeds from repo channels.json without duplicate dispatch", async () => {
  const kv = createMemoryKV();
  let ghDispatches = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.358");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    if (s.endsWith("/data/channels.json")) {
      return Response.json({ latest: "2.1.358", stable: "2.1.352" });
    }
    ghDispatches += 1;
    return new Response(null, { status: 204 });
  };
  try {
    const res = await checkAndDispatch(makeEnv(kv));
    assert.equal(res.seededFromRepo, true);
    assert.equal(res.changed, false);
    assert.equal(res.dispatched, false);
    assert.equal(ghDispatches, 0);
    assert.equal(kv.writes, 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("dispatches workflow_dispatch on new version or rollback and updates KV", async () => {
  const kv = createMemoryKV({
    channels: JSON.stringify({ latest: "2.1.358", stable: "2.1.352" }),
  });
  let dispatchedUrl = "";
  let dispatchedBody = "";
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.359");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    dispatchedUrl = s;
    dispatchedBody = String(init?.body || "");
    return new Response(null, { status: 204 });
  };
  try {
    const res = await checkAndDispatch(makeEnv(kv));
    assert.equal(res.changed, true);
    assert.equal(res.dispatched, true);
    assert.equal(
      dispatchedUrl,
      "https://api.github.com/repos/Kadxy/claude-code-tracker/actions/workflows/track.yml/dispatches",
    );
    assert.deepEqual(JSON.parse(dispatchedBody), { ref: "main" });
    const stored = JSON.parse(kv.raw("channels"));
    assert.equal(stored.latest, "2.1.359");
    assert.equal(stored.prevLatest, "2.1.358");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("does not advance KV when GitHub dispatch fails (ensures retry on next tick)", async () => {
  const kv = createMemoryKV({
    channels: JSON.stringify({ latest: "2.1.358", stable: "2.1.352" }),
  });
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.359");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    return new Response("upstream error", { status: 502 });
  };
  try {
    await assert.rejects(() => checkAndDispatch(makeEnv(kv)), /HTTP 502/);
    assert.equal(kv.writes, 0);
    assert.equal(JSON.parse(kv.raw("channels")).latest, "2.1.358");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("GET /status returns read-only state and unknown paths return 404", async () => {
  const kv = createMemoryKV({
    channels: JSON.stringify({ latest: "2.1.358", stable: "2.1.352" }),
  });
  const env = makeEnv(kv);
  const r1 = await worker.fetch(new Request("https://watcher.example/status"), env);
  assert.equal(r1.status, 200);
  const body = await r1.json();
  assert.equal(body.ok, true);
  assert.equal(body.state.latest, "2.1.358");
  assert.equal("GH_DISPATCH_TOKEN" in body, false);

  const r2 = await worker.fetch(new Request("https://watcher.example/trigger", { method: "POST" }), env);
  assert.equal(r2.status, 404);
});
