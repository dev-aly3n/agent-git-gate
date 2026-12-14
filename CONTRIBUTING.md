# Contributing

Thanks for helping. A few rules keep this tool easy to trust:

- **One file, standard library only.** `agent_git_gate.py` must stay readable in one sitting and install with nothing but Python 3.9+. No dependencies.
- **Never execute anything from a scanned repository.** Only parse files and use git plumbing.
- **Fail closed in layer 1, never break git in layer 2.** If the Claude hook can't judge something, it blocks; the git hooks must always run the user's own hooks and exit like git expects.
- **Every fix comes with a test.** Tests build harmless fake repositories in a temp folder with an isolated `HOME` and git config (see `Isolated` in `tests/`). Use `echo` or marker files as payloads, never anything real.
- **Keep versions in sync:** `VERSION` in `agent_git_gate.py`, `.claude-plugin/plugin.json` and `pyproject.toml` (a test checks this).

Run the checks:

```sh
python3 -m unittest discover -s tests
claude plugin validate --strict .
```

Security bypasses go through private reporting, see [SECURITY.md](SECURITY.md).
