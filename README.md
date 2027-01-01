<picture><source media="(prefers-color-scheme: dark)" srcset="assets/banniere-sombre.svg"><img src="assets/banniere-clair.svg" alt="delete guard. Refuses a deletion before the agent runs it." width="100%"></picture>

# agent-delete-guard

For teams running coding agents, this hook blocks accidental deletion or overwrite inside a protected repository.

![The guard refusing three deletions and letting a move and a test run through](docs/demo.gif)

The guard logged 264 refusals over about three days, including 18 guard failures on Hermes. The log omits command text, so it cannot distinguish prevented accidents from false positives.

<picture><source media="(prefers-color-scheme: dark)" srcset="assets/refusals-sombre.svg"><img src="assets/refusals-clair.svg" alt="264 refusals: Codex 110, Antigravity 70, Claude Code 48, Hermes 36." width="100%"></picture>

<sub>Guard log of 2026-11-23, one workstation. 18 of the Hermes refusals are guard failures.</sub>

## What it blocks

Examples below assume the current directory is the protected root. The hook reads each command before execution. If the hook itself fails, it refuses the call.

| Command | Verdict |
|---|---|
| `rm -rf ./build` | refused |
| `Remove-Item docs -Recurse` | refused |
| `git stash`, `git merge feature`, `git pull` on the main tree | refused (worktrees under `.ateliers/` may) |
| `echo x > CLAUDE.md`, `curl -o CLAUDE.md https://...` | refused (protected file) |
| `git config core.hooksPath /tmp/x` | refused (disarms hooks) |
| `git status`, `python -m pytest -q` | allowed |
| `rm -f /tmp/build.log` | allowed (absolute temporary target) |
| `mv docs/a.md docs/b.md` | allowed (move inside the repo) |

## Try it

With Python and pytest installed, exercise the configurable root in temporary directories.

```sh
git clone https://github.com/TimoLeDozo/agent-delete-guard
cd agent-delete-guard
python -m pytest -q tests/test_racine_configurable.py
```

## Limits

From the module docstring: "Ce filtre n'est pas un interpreteur de shell ni une isolation du systeme de fichiers." This filter is not a shell interpreter and not a filesystem sandbox.

- It recognises known destructive forms. A command built at runtime (a variable it cannot resolve, `iex`, an encoded PowerShell command) is refused from inside the repo, but a sufficiently creative program can still delete files. Use it as a seatbelt against accidents, not as a security boundary against a hostile agent.
- The perimeter is name-based: any directory with the same name as the root (a clone, a worktree, a WSL mount) is treated as the repo. Pick a distinctive root name, or expect extra refusals.
- Inline scripts for node, perl, ruby and php are matched by keywords, not parsed. Python is parsed with `ast`.
- Comments and messages in the code are in French. That is where it was written, and translating them would erase the history they carry.
- Only Windows and Python 3.12 are exercised by the author. Linux paths are handled but untested in CI, and Python 3.13 changed `ntpath.isabs` for rooted paths without a drive.

## Install

Tested on Windows with Python 3.12 (older versions untested). Set `GARDE_RACINE` to the absolute path of the repository to protect. Without it, the guard protects the directory it was launched from. On Windows, give it a Windows-style path (`D:/work/project`): Git Bash rewrites `/srv/...` style values.

**Claude Code**, in `.claude/settings.json`:

```json
{
  "env": { "GARDE_RACINE": "D:/work/project" },
  "hooks": { "PreToolUse": [ { "matcher": "Bash|PowerShell",
    "hooks": [ { "type": "command", "command": "python /path/to/garde_suppression.py claude", "timeout": 10 } ] } ] }
}
```

Refusal: message on stderr, exit code 2.

**Codex CLI**, in the Codex user hooks file (export `GARDE_RACINE` in the shell that launches Codex):

```json
{ "hooks": { "PreToolUse": [ { "matcher": "Bash",
  "hooks": [ { "type": "command", "command": "python /path/to/garde_suppression.py codex", "timeout": 10 } ] } ] } }
```

Refusal: `hookSpecificOutput.permissionDecision = "deny"` on stdout, exit code 0. Exit code 2 or `{"continue": false}` did not block Codex 0.160 in testing.

**Antigravity**, in `.agents/hooks.json`:

```json
{ "delete-guard": { "PreToolUse": [ { "matcher": "run_command",
  "hooks": [ { "type": "command", "command": "python /path/to/garde_suppression.py antigravity", "timeout": 10 } ] } ] } }
```

Refusal: `{"decision": "deny"}`. Otherwise `{"decision": "ask"}`, which leaves the choice to Antigravity's own permission policy.

**Hermes Agent**: register `python /path/to/garde_suppression.py hermes` as a `pre_tool_call` shell hook. It reads `{"tool_name", "tool_input", "cwd"}` on stdin and prints `{"decision": "block", "reason": ...}` to refuse.

Refusals are appended to the default trace file (or `GARDE_TRACE`). Summary: `python garde_suppression.py --bilan 7`.

## En français

Le hook lit la commande avant son exécution. Une panne du garde entraîne un refus. Le filtre protège contre les accidents. Un agent hostile exige une isolation du système de fichiers.

## License

[MIT](LICENSE).

---

By [Timothé Cagin](https://github.com/TimoLeDozo) · [ICARUS](https://icarus-ia.fr)
