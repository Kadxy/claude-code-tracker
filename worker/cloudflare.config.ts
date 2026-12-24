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
        schedule: "*/1 * * * *",
      }),
    ],
    env: {
      GH_REPO: bindings.text("Kadxy/claude-code-tracker"),
      GH_WORKFLOW: bindings.text("track.yml"),
      GH_REF: bindings.text("main"),
      RELEASE_BASE_URL: bindings.text("https://downloads.claude.ai/claude-code-releases"),
    },
  },
});
