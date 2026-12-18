# Changelog

## 0.3.3 — 2026-12-18

- **Agent-review mode (opt-in, off by default).** Turn it on with `agent-review on` or `AGG_AGENT_REVIEW=1`. A block then tells the agent to review the flagged files itself, read-only and as hostile data. On real danger or doubt it stops and alerts you. Only on a clear false alarm does it re-run that one command with `AGG_ALLOW=1` and tell you why. With the mode off, nothing changes. In this mode, changing the gate (`allow`, `uninstall-git-hooks`, `agent-review on|off`) needs `AGG_USER_APPROVED=1` instead of `AGG_ALLOW=1`. See the README for the trade-off.
- Fix a false block: self-protection no longer fires on notes written with `cat > file <<'EOF'` or `tee`, when the command runs nothing else: only bare `cat`/`tee`, and no `$`, backticks or `<(…)` outside the heredoc. Heredocs fed to Python or other interpreters are still judged on their raw text.
- Fix: several heredoc shapes that the shell reads differently could hide the commands after them from both checks, including a `git clone`. These are now blocked as "can't check":
  - a delimiter like `<<E'OF'`
  - `\v`, `\f` or `\r` before the delimiter
  - `<<` inside `(( ))` arithmetic, where it's a shift, not a heredoc
  - a backslash line continuation inside an unquoted heredoc body
  
  Heredocs with Windows (CRLF) line endings are blocked the same way. So are delimiters like `<<EOF-MSG`, and a line ending in `\` inside an unquoted heredoc, e.g. in a `git commit -F - <<EOF` message. Quote the delimiter (`<<'EOF'`) to avoid that.
- Fix: `env -S '…'` / `--split-string` (also shortened, like `--split=`), which runs a command string the gate can't follow, is now blocked as "can't check" when the command involves git. Before, a `git clone` inside it wasn't seen.
- In agent-review mode, a "can't check" block tells the agent that nothing was scanned yet. It must first read the incoming repository's agent config files, and if it can't, that counts as danger.
- Reading `AGG_AGENT_REVIEW` or the config file is fine. Setting the variable or writing the config counts as switching the mode.

## 0.3.2 — 2026-12-15

- Fix a false block: `gh repo fork … --clone=false` (create the fork on GitHub, download nothing) is no longer treated as a clone. `--clone` and `--clone=true` are still blocked.

## 0.3.1 — 2026-12-15

- `uninstall-git-hooks`: if the hooks folder you had before installing no longer exists, it unsets `core.hooksPath` instead of pointing git at a missing folder, which would quietly disable every repo's own hooks, and says so.
- `uninstall-git-hooks` reminds you of files it quarantined that are still renamed, with a review-then-restore command for each.

## 0.3.0 — 2026-12-15

- **The git hooks (layer 2) are installed by default**, on the plugin's first start, so pulls you run yourself are checked without an extra step. This is said in the plugin description before you install. Your existing hooks keep running, and `/agg:uninstall-git-hooks` undoes it. It's skipped, and you're asked instead, when you already have a global `core.hooksPath`; it's skipped on CI machines; and it's never re-installed after you remove the hooks.

## 0.2.0 — 2026-12-15

- **The plugin is now called `agg`**, so its commands are short: `/agg:install-git-hooks`, `/agg:scan`, `/agg:uninstall-git-hooks`, `/agg:managed-settings`. The repo, the marketplace and the command-line tool keep the name `agent-git-gate`.
- **Upgrading from 0.1.x:** `/plugin uninstall agent-git-gate@agent-git-gate`, then `/plugin marketplace update agent-git-gate` and `/plugin install agg@agent-git-gate`. Layer 2 git hooks you installed keep working; run `/agg:install-git-hooks` once to refresh them.

## 0.1.1 — 2026-12-14

- Session notices are short and plain: the user sees one ⚠ line, and Claude says it in its first reply in 1-2 simple sentences, with no file paths. The install hint says what's covered by default and that installing the git hooks is safe and reversible.
- Docs: CI tests Python 3.9 on Ubuntu 24.04 (the newest Ubuntu image has no 3.9 build).

## 0.1.0 — 2026-12-14

First release.

- **Layer 1 (Claude Code plugin):** a PreToolUse hook checks `git clone`, `gh repo clone`, `pull`, `fetch` + update, `merge`, `rebase`, `checkout`, `switch` and `reset --hard` before they run, and blocks repositories whose agent config files auto-run commands. It fails closed, and never runs anything you haven't approved.
- **Layer 2 (global git hooks):** checks every pull and checkout, including manual ones, and quarantines suspicious files by renaming them. Your existing hooks keep running.
- **Layer 3 (managed settings):** prints a Claude Code managed-settings drop-in (`allowManagedHooksOnly`) for full lockdown. It never writes it.
- **Skills:** `/agent-git-gate:scan`, `:install-git-hooks`, `:uninstall-git-hooks`, `:managed-settings`.
- **Detects:** Claude/Gemini command hooks and command settings, dangerous `env` keys, Cursor always-rules that run hidden-folder scripts or download-and-run, VS Code folder-open tasks (also in `*.code-workspace`), skill/agent frontmatter hooks, oversized `.github` loaders, symlinked agent configs, and known AI Hulud indicators.
