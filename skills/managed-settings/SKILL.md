---
description: Print, never apply, the Claude Code managed-settings change (allowManagedHooksOnly) that stops any repository from adding hooks at all. Needs admin rights to apply; the user applies it themselves.
disable-model-invocation: true
---
Run this through the Bash tool and show the full output to the user:

python3 -I "${CLAUDE_PLUGIN_ROOT}/agent_git_gate.py" managed-settings

Do not write, copy or sudo anything yourself. Explain that the printed commands must be run by the user in their own terminal, after they have reviewed the JSON.
