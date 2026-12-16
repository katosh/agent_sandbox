# Agents

The sandbox supports a growing set of AI coding agents. Each one lives in `agents/<name>/` and is enabled per-user via the `ENABLED_AGENTS` array in `sandbox.conf`. Disabled agents contribute nothing to the sandbox surface — their config dirs stay invisible, so e.g. `~/.pi` doesn't become writable for users who don't run pi.

**Built-in profiles:**

| Agent | Default | Auth dir | Notes |
|-------|---------|----------|-------|
| `claude` | enabled | `~/.claude`, `~/.local/state/claude` (read-only: `~/.claude.json`, `~/.local/share/claude`) | OAuth or `ANTHROPIC_API_KEY` |
| `codex` | enabled | `~/.codex` | OAuth (`codex login`) or `OPENAI_API_KEY` |
| `gemini` | enabled | `~/.gemini` | Google OAuth or `GOOGLE_API_KEY` |
| `aider` | **disabled** | (none — env-var only) | Opt-in: `ENABLED_AGENTS+=("aider")` |
| `opencode` | **disabled** | `~/.config/opencode` + `~/.local/{share,state}/opencode` + `~/.cache/opencode` | Opt-in: `ENABLED_AGENTS+=("opencode")` |
| `pi` | **disabled** | `~/.pi/agent` | Opt-in: `ENABLED_AGENTS+=("pi")` |

The default set is conservative on purpose — every enabled agent expands the writable surface to whatever its `config.conf` declares, so dotdir names that could plausibly belong to unrelated user data (`~/.pi`, `~/.config/opencode`, etc.) stay invisible until you opt in.

**Enabling and disabling agents:** edit `ENABLED_AGENTS` in `sandbox.conf`. Adding a name folds that agent's declared writable/readable/blocked paths into the sandbox surface and runs its instruction-merging overlay; removing a name leaves the agent's paths invisible (no auth persistence, no AGENTS.md hide).

```bash
# Enable pi alongside the defaults:
ENABLED_AGENTS+=("pi")

# Or replace the whole list (e.g. solo-claude profile):
ENABLED_AGENTS=("claude")
```

**How a profile is structured:** each `agents/<name>/` directory contains:

| File | Purpose |
|------|---------|
| `config.conf` | Declarative metadata. Lists the writable/readable paths the agent needs, files to hide (real `AGENTS.md` / `CLAUDE.md` so the sandbox-merged copy wins), env vars used for auth, and auth-marker files. When the agent is enabled, these declarations are folded into `HOME_WRITABLE` / `HOME_READONLY` / `BLOCKED_FILES` automatically. |
| `overlay.sh` | Runs at sandbox start (only for enabled agents). Merges `AGENTS.md` (or `CLAUDE.md`) with the sandbox-integrity snippet from `agent.md` into a `sandbox-config/` dir, then exports an env var like `CLAUDE_CONFIG_DIR` / `CODEX_HOME` / `OPENCODE_CONFIG_DIR` / `PI_CODING_AGENT_DIR` so the agent reads from there instead of its real config dir. Runs in a subshell with a guardrail — cannot mutate permission globals. |
| `agent.md` | The sandbox-integrity instruction snippet. Customize per user via `~/.config/agent-sandbox/agents/<name>/agent.md`. |

**Agent API keys are allowed by default** — `ALLOWED_ENV_VARS` in `sandbox.conf` includes `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `CODEX_API_KEY`, and `GOOGLE_API_KEY` so agents that use env-var auth work on first launch. Comment out any entry to block that key.

**Auth persists across sessions** for enabled agents: their declared writable paths survive sandbox exit, and missing directories are auto-created before sandbox start so first-time in-sandbox auth works even if the agent has never been run outside.

**Silencing warnings:** set `SUPPRESS_AGENT_WARNINGS=("claude")` in `sandbox.conf` to silence one agent, or `SUPPRESS_AGENT_WARNINGS=("all")` to silence every agent.

### Codex and its own sandbox

Codex wraps every command in a bubblewrap sandbox of its own. That cannot work inside agent-sandbox (`bwrap: Failed to make / slave: Operation not permitted`): nested bubblewrap needs `mount(2)` and `pivot_root(2)`, and the seccomp filter denies the mount family on purpose. Loosening it for nesting removes the layer that guards against user-namespace plus mount kernel bugs, and Codex's own sandbox adds little on top of this one, so nesting is off by default. It can be switched on (bwrap backend only) with [`ALLOW_NESTED_SANDBOX`](../configure.md#allow_nested_sandbox); `CODEX_INNER_SANDBOX=auto` still prefers the Landlock mode, and `CODEX_INNER_SANDBOX=keep` lets Codex use its own bubblewrap sandbox once nesting is allowed.

Instead, the `codex` overlay edits the sandbox-private copy of `config.toml` (never your real one), controlled by [`CODEX_INNER_SANDBOX`](../configure.md#codex_inner_sandbox):

- **`landlock`** (the `auto` choice on `bwrap` and `firejail` when the kernel has Landlock, 5.13+) turns on `features.use_legacy_landlock`. Codex keeps its own sandbox, using Landlock, which needs no `mount(2)`.
- **`off`** (the `auto` choice on older kernels and on the `landlock` backend) sets `sandbox_mode = "danger-full-access"`. Codex then runs commands without a sandbox of its own and relies on agent-sandbox, which is unchanged.

If you see the `bwrap` error above, check that the `codex` agent is in `ENABLED_AGENTS` (the overlay only runs for enabled agents) and that `CODEX_INNER_SANDBOX` is not `keep`. A `-c sandbox_mode=...` flag you pass to `codex` yourself, or a project-level Codex config, overrides the overlay.

### Claude Code and its own sandbox

Claude Code can run its Bash commands in a bubblewrap sandbox of its own (`sandbox.enabled`, for example set by `/sandbox`). That fails inside agent-sandbox with the same `bwrap: Failed to make / slave: Operation not permitted` (issue #103). With Claude Code's default `failIfUnavailable: false` the command that triggers it fails and the later ones run without Claude's sandbox.

The `claude` overlay therefore sets `sandbox.enabled` to `false` in the sandbox-private merged `settings.json` (`~/.claude/sandbox-config/settings.json`; your real `~/.claude/settings.json` is never touched), controlled by [`CLAUDE_INNER_SANDBOX`](../configure.md#claude_inner_sandbox): `auto` (the default) switches it off unless [`ALLOW_NESTED_SANDBOX`](../configure.md#allow_nested_sandbox) lets a nested bubblewrap start, `off` always, `keep` never. The copy is rebuilt on every launch.

Two limits. A project's `.claude/settings.local.json` or `.claude/settings.json` that enables the sandbox (what `/sandbox` writes) wins over the user-scope merged copy, because Claude Code's precedence is managed > command line > local > project > user; set `"sandbox": {"enabled": false}` in that project file, or opt in to nesting. And `sandbox.enableWeakerNestedSandbox`, which Claude Code documents for unprivileged Docker, only avoids mounting a fresh `/proc` and does not change the seccomp denial. The "Claude Science" desktop app is a separate product with its own sandbox; Claude Code's documentation does not tie it to the `sandbox.*` settings, so it is not covered here.

### Adding support for a new agent

To add a tool not on the list above, drop a profile into `agents/<name>/` and add `"<name>"` to `ENABLED_AGENTS`. The recipe:

1. **Find the agent's auth/config dir.** Most CLI agents keep credentials and history under a single dotdir (`~/.toolname` or `~/.config/toolname`). Check the tool's docs or strace the binary on first launch. Note all dirs the tool writes to — some use multiple XDG paths (config, data, cache, state).

2. **Find the agent's instruction file** (if any) and an env var that overrides the agent's config dir. Most modern agents support one (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `OPENCODE_CONFIG_DIR`, `PI_CODING_AGENT_DIR`). The sandbox uses this to point the agent at a sandbox-merged copy of `AGENTS.md` / `CLAUDE.md` so sandbox-integrity instructions are authoritative.

3. **Write `agents/<name>/config.conf`** declaring what the agent needs:
   ```bash
   AGENT_CREDENTIAL_ENV_VARS=("MYTOOL_API_KEY")     # for warning when blocked
   AGENT_AUTH_MARKERS=("$HOME/.mytool/auth.json")   # exists ⇒ "authenticated"
   AGENT_REQUIRED_WRITABLE_PATHS=("$HOME/.mytool")  # auto-folded into HOME_WRITABLE
   AGENT_REQUIRED_READABLE_PATHS=()                 # auto-folded into HOME_READONLY
   AGENT_BLOCKED_FILES=("$HOME/.mytool/AGENTS.md")  # auto-folded into BLOCKED_FILES
   AGENT_LOGIN_HINT="run 'mytool login' inside the sandbox"
   ```

4. **Write `agents/<name>/overlay.sh`** modeled on an existing one (codex is the simplest example) — merge instructions into a `sandbox-config/` dir and export the agent's config-dir env var via `_AGENT_ENV_EXPORTS+=(...)`. The overlay runs on the host but writes into a directory the agent can write, so do **all** file operations through the helpers in `agents/overlay-lib.sh` (`_overlay_fs mkdir|sync`, `_overlay_read`, `_overlay_write`) — never `cp`, `>`, `mv`, `ln -sf` or `rm -rf` on paths in the agent's config dir, which follow agent-planted symlinks. Register any host-executed config the agent could tamper with (hooks, MCP servers) via `_overlay_protect_host_file` and give the agent a copy-on-launch copy (`sync --copy NAME`). See [Security → Agent config left behind](security.md#agent-config-left-behind-for-your-next-unsandboxed-session).

5. **Copy `agents/<name>/agent.md`** from another agent (the wording is generic). Customize if you want different sandbox-integrity messaging for this tool.

6. **Add `"<name>"` to `ENABLED_AGENTS`** in `sandbox.conf` and run the agent — first-time auth and config dirs are auto-created.

The `agents/pi/` profile is a complete worked example for a single-binary CLI agent with one config dir and an env-var override; copy it as a starting point.

## Agent Teams / tmux

The outer tmux socket is blocked (escape risk), but a **nested tmux** running inside the sandbox works well: `agent-sandbox tmux new-session claude` (prefix is `Ctrl-a`). On kernels < 5.4, add `DEVICES+=(/dev/pts)` to `sandbox.conf` for pty allocation (see Known Limitations). Customize via `~/.config/agent-sandbox/sandbox-tmux.conf`.

### Notifications

The sandbox ships `sandbox-notify` (in `bin/`, on PATH) which alerts the user via tmux when an agent needs attention or finishes a turn. It emits a single terminal BEL and lets tmux's own propagation flag both the inner and outer status bars — `monitor-bell` on + `bell-action any` (tmux defaults) means a BEL from an inner pane is forwarded to the client's pty automatically, so one emission marks both nested tmux tabs.

Emission is best-effort and tries two paths:

1. **`/dev/tty`** — for interactive shells and any process that inherited a controlling terminal.
2. **`tmux new-window -d -n '•bell' 'printf "\a"'`** — IPC fallback for agent subprocesses (Claude Code's Bash tool, for example) that have no controlling terminal. The ephemeral window's BEL rides the same tmux bell-action chain. No chaperon relay needed.

For Claude Code, hooks are auto-configured via the settings.json overlay: the `Notification` event (agent needs attention) and `Stop` event (agent finished a turn) both trigger `sandbox-notify`, so the user sees tmux tab alerts without any manual setup. Other agents can call `sandbox-notify "message"` directly.

