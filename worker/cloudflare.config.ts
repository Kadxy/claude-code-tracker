import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "claude-code-tracker-watcher",
    compatibilityDate: "2026-12-01",
    entrypoint: "src/index.ts",
    observability: {
      enabled: true,
    },
    triggers: [
      triggers.scheduled({
        schedule: "*/2 * * * *",
      }),
    ],
    env: {
      GH_REPO: bindings.text("Kadxy/claude-code-tracker"),
      GH_WORKFLOW: bindings.text("track.yml"),
      GH_REF: bindings.text("main"),
      RELEASE_BASE_URL: bindings.text("https://downloads.claude.ai/claude-code-releases"),
      STATE: bindings.kv({
        id: process.env.CF_KV_NAMESPACE_ID || "REPLACE_WITH_KV_NAMESPACE_ID",
      }),
    },
  },
});
