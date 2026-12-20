---
description: Install agent-git-gate's global git hooks, which check every pull and checkout (including manual ones) and quarantine poisoned agent config files. Changes the global git setting core.hooksPath. Only when the user asks for it in this conversation.
disable-model-invocation: true
---
1. Show the current value by running: git config --global --get core.hooksPath (it may be empty).
2. Tell the user exactly what will change: core.hooksPath will point to ~/.config/agent-git-gate/hooks, a copy of the gate script goes to ~/.config/agent-git-gate/, and their existing hooks keep running (chained). Wait for an explicit yes.
3. Only after a yes, run through the Bash tool (so the normal permission prompt applies) and report the output verbatim:

python3 -I "${CLAUDE_PLUGIN_ROOT}/agent_git_gate.py" install-git-hooks
