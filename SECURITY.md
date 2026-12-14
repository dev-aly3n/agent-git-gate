# Security policy

agent-git-gate is a security tool, so a bypass is a security bug. Thank you for helping keep it honest.

## Reporting a vulnerability

Please **don't open a public issue** for a bypass or a way to make the gate run code. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository.

Include:
- the exact command or repository layout that gets past the gate (or makes it misbehave);
- which layer is affected (Claude Code plugin hook, git hooks, managed settings);
- your OS, Python, git and Claude Code versions.

Please use harmless payloads (e.g. `echo` or creating a marker file), never real malware or real credentials.

## What counts

- A repository whose agent config files auto-run a command, and that layer 1 lets through or layer 2 doesn't quarantine (beyond the documented limits in the README).
- Anything that makes agent-git-gate itself execute code from a scanned repository or from an agent's command before the user approves it.
- Anything that makes the git hooks break normal git operations.

Documented limits (README → "Limits") are known and not bugs, but ideas to close them are welcome as normal issues.

## Supported versions

Only the latest release gets fixes.
