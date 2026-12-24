# Claude Code Tracker

Automated, **100% black-box** release & wire-compatibility tracker for official Claude Code CLI builds.

Monitors `downloads.claude.ai/claude-code-releases/latest` every hour (plus `repository_dispatch` & `workflow_dispatch`), runs each new release across Linux (`x64`/`arm64`), macOS (`arm64`), and Windows (`x64`) inside a completely offline local `HTTPS_PROXY` + `NODE_EXTRA_CA_CERTS` harness, and publishes structured JSON snapshots for enterprise proxy / SSL-inspection compatibility monitoring.

_Initial release matrix will be populated automatically by the `Track Claude Code Releases` workflow._
