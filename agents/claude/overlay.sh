# shellcheck shell=bash
# Claude Code agent overlay
#
# Merges CLAUDE.md with sandbox instructions, merges settings.json
# with sandbox permissions, and sets CLAUDE_CONFIG_DIR so Claude Code
# reads from the merged directory instead of ~/.claude/ directly.
#
# Called by prepare_agent_configs() in sandbox-lib.sh.

# _claude_inner_sandbox_mode — what to do about Claude Code's OWN sandbox
# (CLAUDE_INNER_SANDBOX): off | keep, on stdout.
#
# Claude Code can wrap every Bash command in a bubblewrap sandbox of its
# own (`sandbox.enabled` in its settings; off unless someone turned it on,
# e.g. with /sandbox). Inside agent-sandbox that cannot start ("bwrap:
# Failed to make / slave": seccomp denies mount(2) and pivot_root(2);
# firejail blocks user namespaces) unless ALLOW_NESTED_SANDBOX lets a
# nested bubblewrap through on the bwrap backend. A sandbox that cannot
# start only costs: with failIfUnavailable=false the first command fails
# and the rest run unsandboxed; with true Claude Code exits at startup.
# auto therefore switches it off unless it can start, and leaves it alone
# when it can. It never switches it ON.
_claude_inner_sandbox_mode() {
    local _m="${CLAUDE_INNER_SANDBOX:-auto}"
    case "$_m" in
        keep|off) echo "$_m"; return 0 ;;
        auto) ;;
        *) echo "sandbox: warning: claude: CLAUDE_INNER_SANDBOX='$_m' is not auto|off|keep; using auto" >&2 ;;
    esac
    case "${SANDBOX_BACKEND:-}" in
        bwrap)
            # Same truth values as the launcher's _is_true.
            case "${ALLOW_NESTED_SANDBOX:-false}" in
                [Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|1) echo keep ;;
                *)                               echo off ;;
            esac ;;
        firejail|landlock) echo off ;;
        *)                 echo keep ;;
    esac
}

# agent_prepare_config PROJECT_DIR
#   Merges config files and sets up the per-session config directory.
agent_prepare_config() {
    local project_dir="$1"
    _overlay_available claude || return 0

    # --- Determine the real config directory ---
    # Always use ~/.claude as the base (not CLAUDE_CONFIG_DIR, which may
    # already point to sandbox-config from a parent sandbox invocation —
    # e.g., compute-node re-entry via sbatch wrapping).
    #
    # ~/.claude itself is trusted (it is the writable bind / Landlock rule
    # root, so the sandbox cannot replace it). Everything BELOW it is
    # agent-writable, so every read, write and link goes through
    # overlay-fs.py (agents/overlay-lib.sh), which never follows a
    # symlink the agent may have planted there.
    local real_claude_dir="$HOME/.claude"
    local config_dir="$real_claude_dir/sandbox-config"
    [[ -d "$real_claude_dir" ]] || return 0

    # Create sandbox-config (or replace a planted symlink / file at that
    # name) and unlock it for regeneration.
    _overlay_fs mkdir "$real_claude_dir" sandbox-config || return 0
    _overlay_read_policy "$project_dir"

    # --- Merge CLAUDE.md ---
    # User's CLAUDE.md (stale in-place injection from an old backend
    # stripped), then the sandbox snippet. Read-only for everyone (0444)
    # and additionally ro-bound inside the sandbox.
    {
        { _overlay_read "$real_claude_dir" CLAUDE.md || true; } \
            | sed '/^# __SANDBOX_INJECTED_9f3a7c__$/,/^$/d'
        _overlay_snippet claude
    } | _overlay_write "$real_claude_dir" sandbox-config CLAUDE.md 0444 || true

    # --- Merge settings.json ---
    # User settings + sandbox permissions/hooks, then Claude's own sandbox
    # switch (CLAUDE_INNER_SANDBOX). The merged copy is what Claude reads
    # inside (CLAUDE_CONFIG_DIR); it is regenerated from the real file on
    # every launch (so no earlier launch's edit can be inherited), 0444
    # and ro-bound so the agent cannot escalate its own permissions
    # mid-session. The real ~/.claude/settings.json is never written.
    local sandbox_settings inner_mode
    sandbox_settings="$(_agent_file claude settings.json)"
    [[ -f "$sandbox_settings" ]] || sandbox_settings=""
    inner_mode="$(_claude_inner_sandbox_mode)"
    { _overlay_read "$real_claude_dir" settings.json || true; } \
        | python3 -I -c "
import json, sys
raw = sys.stdin.read()
sandbox_file, inner_mode = sys.argv[1], sys.argv[2]
try:
    user = json.loads(raw or '{}')
    if not isinstance(user, dict):
        user = {}
    valid = True
except ValueError:
    user = {}
    valid = False
if not sandbox_file and inner_mode == 'keep':
    # Nothing of ours to add: hand the user's file through as written.
    sys.stdout.write(raw)
    sys.exit(0)
if sandbox_file:
    with open(sandbox_file) as f:
        sandbox = json.load(f)
    # Merge permissions.allow
    user.setdefault('permissions', {})
    existing = user['permissions'].get('allow', [])
    for rule in sandbox.get('permissions', {}).get('allow', []):
        if rule not in existing:
            existing.append(rule)
    user['permissions']['allow'] = existing
    # Merge hooks: for each event type, append sandbox hooks to user hooks
    # (skip duplicates by comparing the command string).
    sandbox_hooks = sandbox.get('hooks', {})
    if sandbox_hooks:
        user.setdefault('hooks', {})
        for event, sandbox_groups in sandbox_hooks.items():
            user_groups = user['hooks'].get(event, [])
            # Collect existing command strings to avoid duplicates
            existing_cmds = set()
            for g in user_groups:
                for h in g.get('hooks', []):
                    if h.get('type') == 'command':
                        existing_cmds.add(h.get('command', ''))
            for g in sandbox_groups:
                new_hooks = [h for h in g.get('hooks', [])
                             if h.get('command', '') not in existing_cmds]
                if new_hooks:
                    user_groups.append({**g, 'hooks': new_hooks})
            user['hooks'][event] = user_groups
if inner_mode == 'off':
    # Claude Code's own bubblewrap sandbox cannot start in here (#103).
    sb = user.get('sandbox')
    if not isinstance(sb, dict):
        sb = {}
    sb['enabled'] = False
    user['sandbox'] = sb
if not valid and not sandbox_file:
    sys.stdout.write(raw)   # not JSON, nothing to merge into: leave it
else:
    json.dump(user, sys.stdout, indent=2)
" "$sandbox_settings" "$inner_mode" \
        | _overlay_write "$real_claude_dir" sandbox-config settings.json 0444 || true

    # --- Protect host-executed config (tamper resistance) ---
    # Inside the sandbox Claude reads only $CLAUDE_CONFIG_DIR, so the REAL
    # ~/.claude/settings.json (hooks, statusLine, apiKeyHelper, env) and
    # ~/.claude.json (mcpServers) are never needed writable there. Both
    # are executed UNSANDBOXED the next time the user runs `claude`
    # outside, so they are ro-bound (bwrap) / --read-only (firejail).
    # ~/.claude.json is also HOME_READONLY via agents/claude/config.conf,
    # which covers Landlock. The placeholder '{}' is only created when
    # nothing exists, so the file can be protected from the first launch.
    _overlay_protect_host_file "$real_claude_dir" "" settings.json '{}'
    if [[ -f "$HOME/.claude.json" && ! -L "$HOME/.claude.json" ]]; then
        _AGENT_PROTECTED_FILES+=("$HOME/.claude.json")
    fi

    # --- Symlink everything else (preserve fresher sandbox copies) ---
    # Claude Code refreshes tokens via write-to-temp + rename, which
    # replaces our symlinks with real files. A real file newer than the
    # outside version is kept (e.g. a refreshed token); a real directory
    # (session data written to a stale copy) is merged no-clobber into
    # the real ~/.claude/<name> and replaced by a symlink. The merge never
    # follows a symlink on either side.
    _overlay_fs sync "$real_claude_dir" sandbox-config "" \
        --skip CLAUDE.md --skip settings.json --skip sandbox-config \
        --skip-glob '*.sandbox-backup.*' --merge-dirs || true

    # Register the config dir for writable bind-mount, and mark the
    # merged files as protected (individual ro-bind inside the sandbox).
    # The directory must be writable so claude can create lock files,
    # session data, MCP caches, etc.
    _AGENT_SANDBOX_CONFIG_DIRS+=("$config_dir")
    _AGENT_PROTECTED_FILES+=("$config_dir/CLAUDE.md")
    [[ -f "$config_dir/settings.json" ]] && _AGENT_PROTECTED_FILES+=("$config_dir/settings.json")

    # Export CLAUDE_CONFIG_DIR so Claude reads from merged config
    _AGENT_ENV_EXPORTS+=("CLAUDE_CONFIG_DIR=$config_dir")
    # The native installer's version store (~/.local/share/claude) is
    # read-only inside (a planted binary there would run unsandboxed on
    # the next outside launch), so an in-sandbox self-update can only
    # fail. Turn it off; update from outside the sandbox (`claude update`).
    _AGENT_ENV_EXPORTS+=("DISABLE_AUTOUPDATER=1")
}

# agent_get_env_exports
#   Returns env var assignments to be exported into the sandbox.
agent_get_env_exports() {
    # CLAUDE_CONFIG_DIR is set by agent_prepare_config via _AGENT_ENV_EXPORTS
    :
}
