import assert from "node:assert/strict";
import { test } from "node:test";
import worker, { checkAndDispatch } from "../src/index.ts";

const ENV = {
  GH_DISPATCH_TOKEN: "ghp_test",
  GH_REPO: "Kadxy/claude-code-tracker",
  GH_WORKFLOW: "track.yml",
  GH_REF: "main",
  RELEASE_BASE_URL: "https://downloads.claude.ai/claude-code-releases",
};

function withMockFetch(handler, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = handler;
  return Promise.resolve().then(fn).finally(() => {
    globalThis.fetch = orig;
  });
}

test("unchanged channels exit without checking runs or dispatching", async () => {
  let runsChecked = 0;
  let dispatched = 0;
  await withMockFetch(async (url) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.358\n");
    if (s.endsWith("/stable")) return new Response("2.1.352\n");
    if (s.includes("/contents/data/channels.json")) return Response.json({ latest: "2.1.358", stable: "2.1.352" });
    if (s.includes("/runs")) runsChecked += 1;
    if (s.includes("/dispatches")) dispatched += 1;
    return new Response(null, { status: 204 });
  }, async () => {
    const res = await checkAndDispatch(ENV);
    assert.equal(res.action, "unchanged");
    assert.equal(res.target, null);
    assert.equal(runsChecked, 0);
    assert.equal(dispatched, 0);
  });
});

test("dispatches explicit version task when latest changes or rolls back", async () => {
  let dispatchUrl = "";
  let dispatchBody = "";
  await withMockFetch(async (url, init) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.357");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    if (s.includes("/contents/data/channels.json")) return Response.json({ latest: "2.1.358", stable: "2.1.352" });
    if (s.includes("/runs")) {
      return Response.json({
        workflow_runs: [{ display_title: "track 2.1.357", status: "completed", conclusion: "success", updated_at: "2026-12-24T08:00:00Z" }],
      });
    }
    if (s.includes("/dispatches")) {
      dispatchUrl = s;
      dispatchBody = String(init?.body || "");
      return new Response(null, { status: 204 });
    }
    throw new Error("unexpected url: " + s);
  }, async () => {
    const res = await checkAndDispatch(ENV);
    assert.equal(res.action, "dispatched");
    assert.equal(res.target, "2.1.357");
    assert.equal(dispatchUrl, "https://api.github.com/repos/Kadxy/claude-code-tracker/actions/workflows/track.yml/dispatches");
    assert.deepEqual(JSON.parse(dispatchBody), { ref: "main", inputs: { version: "2.1.357" } });
  });
});

test("dispatches x.y.z+2 immediately in parallel while track x.y.z+1 is still running", async () => {
  let dispatchBody = "";
  await withMockFetch(async (url, init) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.360");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    if (s.includes("/contents/data/channels.json")) return Response.json({ latest: "2.1.358", stable: "2.1.352" });
    if (s.includes("/runs")) {
      return Response.json({
        workflow_runs: [{ display_title: "track 2.1.359", status: "in_progress", conclusion: null }],
      });
    }
    if (s.includes("/dispatches")) {
      dispatchBody = String(init?.body || "");
      return new Response(null, { status: 204 });
    }
    throw new Error("unexpected url: " + s);
  }, async () => {
    const res = await checkAndDispatch(ENV);
    assert.equal(res.action, "dispatched");
    assert.equal(res.target, "2.1.360");
    assert.deepEqual(JSON.parse(dispatchBody), { ref: "main", inputs: { version: "2.1.360" } });
  });
});

test("skips dispatch while the same version task is already queued or in_progress", async () => {
  let dispatched = 0;
  await withMockFetch(async (url) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.360");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    if (s.includes("/contents/data/channels.json")) return Response.json({ latest: "2.1.358", stable: "2.1.352" });
    if (s.includes("/runs")) {
      return Response.json({
        workflow_runs: [
          { display_title: "track 2.1.360", status: "in_progress", conclusion: null },
          { display_title: "track 2.1.359", status: "in_progress", conclusion: null },
        ],
      });
    }
    dispatched += 1;
    return new Response(null, { status: 204 });
  }, async () => {
    const res = await checkAndDispatch(ENV);
    assert.equal(res.action, "in_flight");
    assert.equal(res.target, "2.1.360");
    assert.equal(dispatched, 0);
  });
});

test("backs off 15 minutes only for the same failed task, not a newer version", async () => {
  const now = Date.parse("2026-12-24T08:10:00Z");
  await withMockFetch(async (url) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.359");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    if (s.includes("/contents/data/channels.json")) return Response.json({ latest: "2.1.358", stable: "2.1.352" });
    if (s.includes("/runs")) {
      return Response.json({
        workflow_runs: [{ display_title: "track 2.1.359", status: "completed", conclusion: "failure", updated_at: "2026-12-24T08:02:00Z" }],
      });
    }
    throw new Error("should not dispatch during backoff");
  }, async () => {
    const res = await checkAndDispatch(ENV, now);
    assert.equal(res.action, "failure_backoff");
    assert.equal(res.target, "2.1.359");
  });
});

test("dispatches stable target when only stable changes", async () => {
  let dispatchBody = "";
  await withMockFetch(async (url, init) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.358");
    if (s.endsWith("/stable")) return new Response("2.1.358");
    if (s.includes("/contents/data/channels.json")) return Response.json({ latest: "2.1.358", stable: "2.1.352" });
    if (s.includes("/runs")) {
      return Response.json({
        workflow_runs: [{ display_title: "track 2.1.358", status: "completed", conclusion: "success", updated_at: "2026-12-24T01:00:00Z" }],
      });
    }
    if (s.includes("/dispatches")) {
      dispatchBody = String(init?.body || "");
      return new Response(null, { status: 204 });
    }
    throw new Error("unexpected url: " + s);
  }, async () => {
    const res = await checkAndDispatch(ENV);
    assert.equal(res.action, "dispatched");
    assert.equal(res.target, "2.1.358");
    assert.deepEqual(JSON.parse(dispatchBody), { ref: "main", inputs: { version: "2.1.358" } });
  });
});

test("fails closed when GitHub contents API returns 5xx", async () => {
  await withMockFetch(async (url) => {
    const s = String(url);
    if (s.endsWith("/latest")) return new Response("2.1.358");
    if (s.endsWith("/stable")) return new Response("2.1.352");
    if (s.includes("/contents/data/channels.json")) return new Response("bad gateway", { status: 502 });
    throw new Error("should not continue after 502");
  }, async () => {
    await assert.rejects(() => checkAndDispatch(ENV), /HTTP 502/);
  });
});

test("HTTP fetch handler returns 404", () => {
  assert.equal(worker.fetch().status, 404);
});
