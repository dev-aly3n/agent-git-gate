# Changelog

## 0.1.0 — 2026-12-14

First release.

- **Layer 1 (Claude Code plugin):** a PreToolUse hook checks `git clone`, `gh repo clone`, `pull`, `fetch` + update, `merge`, `rebase`, `checkout`, `switch` and `reset --hard` before they run, and blocks repositories whose agent config files auto-run commands. It fails closed, and never runs anything you haven't approved.
- **Layer 2 (global git hooks):** checks every pull and checkout, including manual ones, and quarantines suspicious files by renaming them. Your existing hooks keep running.
- **Layer 3 (managed settings):** prints a Claude Code managed-settings drop-in (`allowManagedHooksOnly`) for full lockdown. It never writes it.
- **Skills:** `/agent-git-gate:scan`, `:install-git-hooks`, `:uninstall-git-hooks`, `:managed-settings`.
- **Detects:** Claude/Gemini command hooks and command settings, dangerous `env` keys, Cursor always-rules that run hidden-folder scripts or download-and-run, VS Code folder-open tasks (also in `*.code-workspace`), skill/agent frontmatter hooks, oversized `.github` loaders, symlinked agent configs, and known AI Hulud indicators.
