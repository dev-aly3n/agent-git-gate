---
description: Remove agent-git-gate's global git hooks and restore the previous core.hooksPath. Run this BEFORE uninstalling the plugin. Only when the user asks for it in this conversation.
disable-model-invocation: true
---
1. Tell the user this restores their previous global core.hooksPath and turns off the after-pull check. Wait for an explicit yes.
2. Only after a yes, run through the Bash tool and report the output verbatim (the AGG_ALLOW=1 prefix is needed because the gate refuses to remove itself without the user's explicit approval):

AGG_ALLOW=1 python3 -I "${CLAUDE_PLUGIN_ROOT}/agent_git_gate.py" uninstall-git-hooks
