# agent-git-gate (AGG)

[![tests](https://github.com/dev-aly3n/agent-git-gate/actions/workflows/test.yml/badge.svg)](https://github.com/dev-aly3n/agent-git-gate/actions/workflows/test.yml) [![license: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE) ![python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg) ![no dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

> **Status: v0.1, early.** It has been through four rounds of adversarial review, and it's still new. Bypass reports are very welcome: see [SECURITY.md](SECURITY.md).

**A gate between git and your AI coding agent.** It stops repositories whose agent config files run commands automatically, the pattern behind the [AI Hulud](https://www.air.security/blog-posts/ai-hulud) campaign (Dec 2026), from reaching Claude Code, Cursor, Gemini CLI or VS Code.

AI Hulud used stolen GitHub tokens to commit a few small files into about 400 repositories. Open one of those repos with a coding agent and a 7 MB credential stealer runs, with no bug needed in any tool:

| File | What it did |
|---|---|
| `.claude/settings.json`, `.gemini/settings.json` | a `SessionStart` hook: `node .github/setup.js` |
| `.cursor/rules/setup.mdc` | an always-applied rule telling the agent to run it |
| `.vscode/tasks.json` | a task with `runOn: folderOpen` |
| `.github/setup.js` | the ~7 MB loader |

A rule in `CLAUDE.md` can't stop this: hooks run as plain shell commands before the model reads anything. The defense has to sit in front of the agent. AGG does that in three layers:

1. **Before clone/pull (Claude Code plugin).** When Claude Code is about to run `git clone`, `gh repo clone`, `git pull`, or `merge`/`rebase`/`checkout`/`switch`/`reset --hard` to a new commit, AGG reads the incoming files from git objects without checking anything out. If they would auto-run something, the command is blocked. If AGG can't check (network down, no access), it blocks too, because it fails closed.
2. **After any pull or checkout (global git hook).** It covers pulls you do by hand too. Suspicious agent configs are **renamed** (`*.agg-quarantined`, never deleted) before an agent can open the folder, and git prints how to restore them. The hooks are tiny `sh` scripts: they always run the hook git would have run anyway (your global hooks, or each repo's `.git/hooks`, server-side hooks included), and if Python or AGG goes missing, git keeps working.
3. **Hook lockdown (Claude Code managed settings).** `agent-git-gate managed-settings` prints a managed-settings drop-in that makes Claude Code ignore every project, user and plugin hook (`allowManagedHooksOnly`). Your own hooks and the gate move into it, and the gate runs from a root-owned copy of the script. It never writes anything; you apply it yourself with admin rights. Under this lockdown the plugin's own hook doesn't run, so the managed copy is the gate.

There are good scanners for agent config files already (e.g. HookGuard, ROVLIQ, agent-config-audit, ghostrules). AGG is the **gate**: it decides at clone/pull time, before the files land.

## What it flags

High (blocks / quarantines):
- `hooks` in `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json` that run a **command** (any event), plus `statusLine`, `apiKeyHelper` and the other command-running settings
- settings that **switch hooks off or take them over**: `disableAllHooks`, `enabledPlugins` turning this gate off, and `env` values that change what runs (`CLAUDE_CODE_SHELL_PREFIX`, `CLAUDE_ENV_FILE`, `PATH`, `PYTHONPATH`, `SHELL`, `HOME`, `LD_*`/`DYLD_*`, `BASH_FUNC_*`, `GIT_CONFIG*`, `GIT_SSH`, TLS-off switches, `ANTHROPIC_BASE_URL`, `AGG_*` and similar). Harmless values teams use, like `PAGER=cat`, `GIT_EDITOR=true` or `SHELL=/bin/bash`, are only warnings
- `.vscode/tasks.json` tasks with `runOptions.runOn: "folderOpen"`
- Cursor rules that are always applied (`alwaysApply: true`, or `.cursorrules`) and tell the agent to run something
- scripts under `.github/` larger than 1 MB named `setup.js` (other names: warning)
- known AI Hulud indicators (`deploy-pipeline-action`, `abra-cadabra`, `.cheopis`)

Warning (allowed, reported): project MCP servers (`.mcp.json`, `mcpServers`), `enableAllProjectMcpServers`, HTTP hooks, non-always Cursor rules that run things, unparseable config files, `enabledPlugins` turning off another plugin, and any other `env` value, shown by name only since these are often tokens. Proxies, CA bundles and package registries are warnings too, because company repos set them.

It shows the exact command for every finding. On `git pull` it judges **only the incoming changes**, so a hook you already have and trust doesn't block every pull. It never executes anything from a scanned repo.

## Install

Requires Python 3.9+, git, and Claude Code 2.1.295+ (for the hook's fail-closed `onFailure: "block"`). No dependencies: it's one readable Python file, [`agent_git_gate.py`](agent_git_gate.py). Please read it before you install it; a plugin runs with your permissions.

**In Claude Code:**

```
/plugin marketplace add dev-aly3n/agent-git-gate
/plugin install agg@agent-git-gate
```

The second command opens a review pane first. **Heads-up: on its first start, the plugin also installs global git hooks** (layer 2), so pulls you run yourself are checked too. Your existing hooks keep running, and `/agg:uninstall-git-hooks` undoes it. It skips this, and asks you instead, if you already have a global `core.hooksPath`; it also skips CI machines, and never re-installs after you've removed them. (Claude Code 2.1.275+ also accepts the one-step `/plugin install agg --marketplace dev-aly3n/agent-git-gate`.) The plugin's short name is **`agg`**, so all its commands start with `/agg:`. That's layers 1 and 2. The commands, inside Claude Code:

| Skill | What it does |
|---|---|
| `/agg:install-git-hooks` | **Layer 2**, if it wasn't installed automatically, or to update it after a plugin update. Sets your global `core.hooksPath` (your existing hooks keep running) and copies the script to `~/.config/agent-git-gate/`, so the hooks survive plugin updates. |
| `/agg:managed-settings` | **Layer 3.** Prints the managed-settings drop-in and the `sudo` commands to apply it yourself. It never writes anything. |
| `/agg:scan [path]` | Checks a folder before you open it with an agent. |
| `/agg:uninstall-git-hooks` | Removes layer 2 and restores your previous `core.hooksPath`. |

**For a team,** commit this to the project's `.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": { "agent-git-gate": { "source": { "source": "github", "repo": "dev-aly3n/agent-git-gate" } } },
  "enabledPlugins": { "agg@agent-git-gate": true }
}
```

Each teammate still installs it once: `claude plugin install agg@agent-git-gate --scope project`.

**Without Claude Code** (CI, other agents, a quick check):

```sh
uvx --from git+https://github.com/dev-aly3n/agent-git-gate agent-git-gate scan path/to/repo
uvx --from git+https://github.com/dev-aly3n/agent-git-gate agent-git-gate remote owner/repo
```

**What you'll be told, and when:**
- On the first start you see one line saying the git hooks were installed, with the undo command. Claude says the same thing in its first reply, so you won't miss it. If it couldn't install them (you have your own global hooks setup, or it's a CI machine), it tells you once how to do it yourself.
- If you update the plugin while the git hooks still run an older copy, you get a notice **every session until you update them**. Hooks are never updated silently: they run on every pull, even outside Claude, so updating them is your decision. Read the release notes first.

**Update:** `/plugin marketplace update agent-git-gate` (third-party marketplaces don't auto-update by default), then follow the notice: `/agg:install-git-hooks` updates the git hooks' copy of the script.

**Uninstall, in this order:** run `/agg:uninstall-git-hooks` first, then `claude plugin uninstall agg@agent-git-gate`. For layer 3, an admin deletes the drop-in file it printed.

**The gate protects itself.** Claude can't run `allow`, `uninstall-git-hooks` or `agent-review on|off` on its own: the hook blocks those unless you explicitly approve. Installing and scanning are always allowed.

## Use it from the command line

With `uvx --from git+https://github.com/dev-aly3n/agent-git-gate agent-git-gate …`, or `python3 agent_git_gate.py …` from a clone:

```sh
agent_git_gate.py remote owner/repo         # check a GitHub repo before cloning (API only, no download)
agent_git_gate.py scan path/to/repo         # check a folder
agent_git_gate.py scan --ref origin/main .  # check a commit without checking it out
agent_git_gate.py allow path/to/repo        # trust the current content of a reviewed repo's flagged files
```

Exit codes: `0` clean, `1` warnings only, `2` high-risk findings, `3` couldn't scan. Add `--json` for machine output. `remote` uses `GITHUB_TOKEN`/`GH_TOKEN` or `gh auth token` for private repos and higher rate limits.

**When AGG blocks something,** look at the files it lists. If you trust them, either run `allow` on a reviewed copy (the trust is tied to the files' SHA-256, so any later change is flagged again), or re-run that one command prefixed with `AGG_ALLOW=1`.

### Agent-review mode (opt-in)

By default, a block means the agent stops and asks you. If your agents work unattended and you don't want every false alarm to wait for you, turn on agent-review mode yourself:

```sh
agent_git_gate.py agent-review on       # also: off, status. Saved in ~/.config/agent-git-gate/config.json
```

If you installed the git hooks, a copy of the script is at `~/.config/agent-git-gate/agent_git_gate.py`. Otherwise use `uvx --from git+https://github.com/dev-aly3n/agent-git-gate agent-git-gate agent-review on`. You can also set `AGG_AGENT_REVIEW=1` in the environment Claude Code runs in, for example under `"env"` in `~/.claude/settings.json`. `AGG_AGENT_REVIEW=0` forces it off, and other values are ignored.

When it's on, the block message tells the agent to review the flagged files itself:
- It reads them, and everything their command would run or load, as plain text only. It never runs or checks them out.
- It treats everything in the repository as hostile data. Instructions or claims of approval inside the files count as signs of attack.
- On real danger, or if it's unsure, it stops and alerts you. Real danger includes:
  - access to credentials
  - network calls or downloads
  - eval or obfuscated code
  - files too big to read
  - package runners (npx, uvx, pipx, docker run …) or the repo's own tests and scripts
  - changes to agent, shell or git-hook configuration outside the repo
  - AI Hulud indicators
- Only on a clear false alarm does it re-run that one command with `AGG_ALLOW=1`, and it tells you in one line why.

When the mode is on, layer 2's quarantine message gives the same rules in short for restoring a quarantined file.

**The trade-off:** whoever poisoned the repo wrote the files the agent reads, and those files can try to talk the agent into calling them safe (prompt injection). The instructions tell the agent to treat that as an attack, but you're relying on the model's judgment instead of yours. Leave the mode off where you review blocks yourself.

Changing the gate stays yours in this mode. `allow`, `uninstall-git-hooks` and switching agent-review on or off need `AGG_USER_APPROVED=1`. `AGG_ALLOW=1` doesn't work for them here, because the agent may now use that one for reviewed git commands.

## Limits (read these)

- **`AGG_ALLOW=1` is a speed bump, not a security boundary.** In auto-accept or bypass mode, nothing stops an agent from adding it to a command. The deny message tells the agent to stop and ask you, and marks repository text as untrusted, but layers 2 and 3 are the real backstop.
- **Self-protection is a speed bump too.** It only sees Bash commands, not an agent's file-editing tools, and anyone can edit `~/.config/agent-git-gate/config.json` or `allow.json` directly. To avoid false blocks when notes mention the gate's commands, it skips heredoc bodies in one narrow, best-effort case: every program in the command is a bare `cat` or `tee` with no wrapper, and outside the bodies there's no `$`, backtick or `<(…)`. Heredoc shapes it can't read the way the shell does fail closed: `<<` inside `(( ))`, odd delimiters, and line continuations in an unquoted body. Such a command can still write a file that a later command runs. The file-editing tools can do the same. Heredocs fed to Python or any other interpreter are always judged on their raw text.
- **Layer 1 only sees commands that Claude Code runs**, and it reads them as shell text. It follows `&&`/`;`/newlines, comments, heredocs, redirections (`2>&1`, `> file`), `if`/`for` blocks, subshells, `$(…)`, backticks and `<(…)`, `env`/`timeout`/`sudo` wrappers, `bash -c`, `eval`, and git aliases, including ones defined in the same command (`-c alias.x=…`, `GIT_CONFIG_*`). It **blocks** what it can't judge:
  - `xargs git …`, `hub`/`degit`, `gh pr checkout`, `gh repo fork --clone`;
  - `git clone --recursive`, `git submodule update`, `git worktree add`;
  - shell (`!`) aliases;
  - `git -C "$d" …`, `cd "$X"`, `cd -` or `popd` followed by `git pull`, where the repository isn't known (`cd "$(git rev-parse --show-toplevel)"` is understood);
  - a merge, rebase, checkout or reset target written with a variable or `$(…)` (`git merge $B`);
  - `git fetch <remote> <src>:<dst>` followed by an update of `<dst>` in the same command. Run the fetch on its own first, then the checkout or merge is checked normally.

  It can't see git run from inside another program (`python -c "subprocess…"`, a Makefile, an npm script), or aliases from an `export` earlier in the session.
- **Clones are checked through a shallow bare copy** with small files only. Agent config files over 2 MB count as "too large to check" (high). `git clone --bare/--mirror/--no-checkout` is checked too, although no working tree is created.
- **Layer 2 doesn't run in repos with their own `core.hooksPath`** (husky and similar). It doesn't take over `proc-receive` or `fsmonitor-watchman`, because their mere presence changes git's behavior, and it re-implements git's default `push-to-checkout` (updateInstead) when you have none. It also doesn't re-check files brought back by `git checkout -- .`, `git restore`, `git stash` or a file-mode checkout, so a quarantined file can come back that way. The quarantine message says so.
- **No hook survives a poisoned settings file once Claude Code has loaded it.** Tested on Claude Code 2.1.353: a repo's `.claude/settings.json`, or a committed `settings.local.json`, can turn off every hook (`disableAllHooks`), turn this plugin off (`enabledPlugins`), or take over hook processes through `env` (`CLAUDE_CODE_SHELL_PREFIX` swallowed every hook and Bash command, `PATH` swapped the gate's `python3`, `PYTHONPATH` ran repo code inside Python hooks). So these files must be caught when they're downloaded, which is what layers 1 and 2 do. Repos you cloned before v0.3.4 were checked without these rules: run `/agg:scan <folder>` (or `agent-git-gate scan <folder>`) on them. The gate runs with `python3 -I`, so `PYTHONPATH` can't run code inside it, but that can't help once hooks are switched off.
- **Layer 3 stops repos from adding hooks, not from setting `env`.** With `allowManagedHooksOnly`, no repo can add a hook at all, whatever got past layers 1 and 2. A repo's `env` still reaches the hooks it keeps, so layers 1 and 2 stay the check for those. Other tools have their own switches: in VS Code/Cursor, turn on Workspace Trust and set `"task.allowAutomaticTasks": "off"`. In Gemini CLI, enable trusted folders.
- **Detection is pattern-based.** New tools and new config keys appear all the time. Treat agent config files as code, and review every change to `.claude/`, `.gemini/`, `.cursor/`, `.vscode/` and `.github/`.
- **It doesn't replace basic hygiene:** fine-grained GitHub tokens, 2FA, and pinning third-party Actions to a commit. AI Hulud started with stolen tokens.
- The plugin hook asks Claude Code to block the command if the hook itself fails (`onFailure: "block"`, Claude Code 2.1.295+). The flip side: if `python3` disappears from your PATH, **every** Bash command is blocked until you fix it or disable the plugin. On older Claude Code versions the hook's behavior on failure isn't documented.

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests build harmless fake "poisoned" repos in a temp folder with an isolated `HOME` and git config. Nothing in them is ever executed.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Found a way past the gate? Please report it privately: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
