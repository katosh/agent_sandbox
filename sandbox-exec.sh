#! /bin/bash --
# sandbox-exec.sh — Run a command inside the sandbox (auto-selects backend)
#
# Usage:
#   sandbox-exec.sh [OPTIONS] -- CMD [ARGS...]
#
# Options:
#   --project-dir DIR         Directory with write access (default: $PWD)
#   --backend BACKEND         Force a specific backend (bwrap, landlock, auto)
#   --dry-run                 Print the sandbox command without executing
#   --cleanup-materialized    Remove BLOCKED_FILES placeholders we created
#                             at launch if they're still empty on exit.
#   --help                    Show this help
#
# Subcommands (host side; first argument):
#   sessions                  List live sandbox sessions
#   reload [ID | --project DIR] [--dry-run] [--force-detach]
#                             Apply a config change to a running bwrap
#                             session (see `reload --help`)
#
# Examples:
#   sandbox-exec.sh -- claude                        # Claude Code sandboxed
#   sandbox-exec.sh -- bash                          # interactive shell
#   sandbox-exec.sh --backend landlock -- bash       # force Landlock backend

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

PROJECT_DIR=""
DRY_RUN=false
# Internal (used by `reload`): load the config and build the mounts as a
# launch would, write the desired mount state to this directory, exit.
PLAN_OUT=""
PLAN_CHAPERON_DIR=""
BACKEND_OVERRIDE=""
CLEANUP_MATERIALIZED_FLAG=""

VERSION="$(cat "$SCRIPT_DIR/VERSION" 2>/dev/null || echo "unknown")"

usage() {
    echo "agent-sandbox $VERSION — kernel-enforced isolation for AI coding agents"
    echo ""
    echo "Usage: sandbox-exec.sh [OPTIONS] -- CMD [ARGS...]"
    echo ""
    echo "Options:"
    echo "  --project-dir DIR         Directory with write access (default: \$PWD)"
    echo "  --backend BACKEND         Force backend: bwrap, landlock, auto (default: auto)"
    echo "  --dry-run                 Print the sandbox command without executing"
    echo "  --cleanup-materialized    Remove BLOCKED_FILES placeholders created at"
    echo "                            launch when they're still empty on sandbox exit."
    echo "                            (Also enabled by CLEANUP_MATERIALIZED_BLOCKED_FILES=1.)"
    echo "  --version                 Show version"
    echo "  --help                    Show this help"
    echo ""
    echo "Subcommands:"
    echo "  sessions                  List the live sandbox sessions of this user"
    echo "  reload [ID | --project DIR] [--dry-run] [--force-detach]"
    echo "                            Apply a config change to a running bwrap session"
    echo "                            without restarting it (see: reload --help)"
    echo ""
    echo "Examples:"
    echo "  sandbox-exec.sh -- claude              # Claude Code in sandbox"
    echo "  sandbox-exec.sh -- bash                # interactive shell"
    echo "  sandbox-exec.sh --backend landlock -- cmd  # force Landlock"
}

# Host-side subcommands. Only as the very first argument, so a program
# of that name is still reachable after `--`. They never start a sandbox:
# the library is loaded without its config phases (see the harness switch
# in sandbox-lib.sh) and each subcommand re-runs the launch-time config
# load in a child where it needs one.
case "${1:-}" in
    sessions|reload)
        _SANDBOX_LIB_NO_INIT=1
        # shellcheck source=sandbox-lib.sh
        source "$SCRIPT_DIR/sandbox-lib.sh"
        _sess_cli "$@" || exit $?
        exit 0
        ;;
esac

while [[ $# -gt 0 ]]; do
    case "$1" in
        --plan-out)
            PLAN_OUT="$2"
            shift 2
            ;;
        --plan-chaperon-dir)
            PLAN_CHAPERON_DIR="$2"
            shift 2
            ;;
        --project-dir)
            PROJECT_DIR="$2"
            shift 2
            ;;
        --backend)
            BACKEND_OVERRIDE="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --cleanup-materialized)
            CLEANUP_MATERIALIZED_FLAG=1
            shift
            ;;
        --version)
            echo "agent-sandbox $VERSION"
            exit 0
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "Error: Unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
        *)
            # No '--' before command — treat first non-option arg as the command
            break
            ;;
    esac
done

# Clear inherited sandbox env vars so Slurm jobs submitted from within a
# sandbox can start a fresh sandbox on the compute node.  This is safe
# because sandbox-exec.sh always sets up its own sandbox from scratch —
# the env vars are informational, not part of the enforcement mechanism
# (which is kernel-level: namespaces, Landlock rules, seccomp).
unset SANDBOX_ACTIVE SANDBOX_BACKEND SANDBOX_PROJECT_DIR

# Test-only switch of sandbox-lib.sh (function-library mode, skips all
# config loading). Never honour it from the environment of a real
# launch.
unset _SANDBOX_LIB_NO_INIT

# Apply backend override before sourcing sandbox-lib.sh
if [[ -n "$BACKEND_OVERRIDE" ]]; then
    export SANDBOX_BACKEND="$BACKEND_OVERRIDE"
fi

# Save env overrides before config loading overwrites them.
# This allows users to override with: SLURM_SCOPE=session sandbox-exec.sh ...
_SLURM_SCOPE_ENV="${SLURM_SCOPE:-}"
_HOME_ACCESS_ENV="${HOME_ACCESS:-}"
_SANDBOX_QUIET_ENV="${SANDBOX_QUIET:-}"
_SANDBOX_NPROC_LIMIT_ENV="${SANDBOX_NPROC_LIMIT:-}"

source "$SCRIPT_DIR/sandbox-lib.sh"

# Default to current directory
if [[ -z "$PROJECT_DIR" ]]; then
    PROJECT_DIR="$(pwd)"
fi

# Resolve to absolute, physical path (follow symlinks).
# This ensures the project path inside the sandbox matches the path
# Claude Code sees outside, so session resume works across both.
PROJECT_DIR="$(cd "$PROJECT_DIR" && pwd -P)"

# Load per-project config overrides (conf.d/*.conf)
load_project_config "$PROJECT_DIR"

# Per-project environment (SANDBOX_ENV from any config layer). Only
# PATH touches the launcher: it is exported here so the backends'
# chaperon/sandbox stub prepends layer on top of it. Every other entry
# is validated (config / launcher-internal / hidden / blocked names are
# rejected) and applied to the sandboxed command only — see the `env`
# wrap just before backend_prepare and _prepare_sandbox_env in
# sandbox-lib.sh. Exporting them here (the old behaviour) let
# SANDBOX_ENV rewrite admin-enforced settings such as
# NETWORK_FILTER_MODE or PRIVATE_TMP after enforcement had run.
_prepare_sandbox_env
if [[ -n "$_SANDBOX_ENV_PATH" ]]; then
    export PATH="$_SANDBOX_ENV_PATH"
fi

# Validate
if [[ ! -d "$PROJECT_DIR" ]]; then
    echo "Error: Project directory does not exist: $PROJECT_DIR" >&2
    exit 1
fi

validate_project_dir "$PROJECT_DIR"

if [[ $# -eq 0 ]]; then
    echo "Error: No command specified after --" >&2
    echo "Hint: sandbox-exec.sh -- bash       (interactive shell)" >&2
    echo "      sandbox-exec.sh -- claude      (Claude Code)" >&2
    exit 1
fi

# Restore env overrides (saved before config loading)
if [[ -n "${_HOME_ACCESS_ENV:-}" ]]; then
    HOME_ACCESS="$_HOME_ACCESS_ENV"
fi
if [[ -n "${_SANDBOX_QUIET_ENV:-}" ]]; then
    SANDBOX_QUIET="$_SANDBOX_QUIET_ENV"
fi
if [[ -n "${_SANDBOX_NPROC_LIMIT_ENV:-}" ]]; then
    SANDBOX_NPROC_LIMIT="$_SANDBOX_NPROC_LIMIT_ENV"
fi

# Validate HOME_ACCESS
case "${HOME_ACCESS:-restricted}" in
    restricted|tmpwrite|read|write) ;;
    *) echo "Error: HOME_ACCESS must be 'restricted', 'tmpwrite', 'read', or 'write' (got '${HOME_ACCESS}')." >&2; exit 1 ;;
esac

# Load user-configured lmod modules (updates PATH for backend detection)
_load_sandbox_modules

# Detect and load backend
detect_backend
_BACKEND_DETECTED=true

# Export so the chaperon process (spawned below as a child) sees which
# backend it's running under. Used by chaperon/handlers/_handler_lib.sh
# to gate features that depend on backend capabilities — e.g. the Slurm
# --output / --error path transformation requires a RO-overlayable
# .sandbox-state/, which landlock cannot provide (additive-rules
# limitation), so the chaperon disables that feature on landlock.
export SANDBOX_BACKEND

# Apply per-agent grants. For each name in ENABLED_AGENTS, fold its
# declared writable/readable/blocked paths (from agents/<name>/config.conf)
# into the sandbox permission arrays. Must run after all config has
# been loaded so user-set ENABLED_AGENTS wins, and before the
# requirement check / overlay execution which both iterate the list.
_apply_agent_profiles

# Capability warnings for the RESOLVED backend. Config validation runs
# before detect_backend, while an auto-detected backend is still "auto";
# after the agent profiles so their BLOCKED_FILES entries count.
_warn_backend_feature_gaps

# Prepare agent profiles (backend-independent). Only agents listed in
# ENABLED_AGENTS are prepared. The requirement check emits warnings
# if declared credentials/paths look unreachable.
_check_agent_requirements
prepare_agent_configs "$PROJECT_DIR"

# Register this launch in the per-host live-launch registry BEFORE
# materializing anything, so a concurrent launch's
# --cleanup-materialized never deletes a placeholder this sandbox is
# about to mount over (see sandbox-lib.sh §Live-launch registry).
if [[ -z "$PLAN_OUT" ]]; then
    _register_live_launch
fi

# Materialize BLOCKED_FILES placeholders, warn on each one we created,
# and track them so the EXIT trap can optionally clean up post-exit.
# Must run AFTER _apply_agent_profiles (so agent-added entries are
# folded in) and BEFORE backend_prepare (so backends see all targets
# as existing). See sandbox-lib.sh §_ensure_blocked_files_exist.
_ensure_blocked_files_exist

# Resolve --cleanup-materialized opt-in. Flag wins; env var is the
# config-file equivalent. Default off. Only meaningful when something
# was actually materialized this launch (the cleanup function is a
# no-op otherwise).
_CLEANUP_MATERIALIZED=0
if [[ "$CLEANUP_MATERIALIZED_FLAG" == "1" ]] \
   || _is_true "${CLEANUP_MATERIALIZED_BLOCKED_FILES:-false}"; then
    _CLEANUP_MATERIALIZED=1
fi

# .sandbox-state/: create (bwrap/firejail) and sanitize (all backends)
# BEFORE backend_prepare, so the read-only overlay covers it from the
# very first session and no symlink planted by an earlier session
# survives into this one. Fail closed. Runs before the per-launch /tmp
# dirs below are created, so a refusal leaves nothing behind. See
# sandbox-lib.sh §.sandbox-state/ for the threat model.
if [[ -z "$PLAN_OUT" ]]; then
    _prepare_sandbox_state_dir "$PROJECT_DIR" "$SANDBOX_BACKEND" || exit 1
fi

# ── Chaperon: create FIFO directory ───────────────────────────────
# Create the FIFO directory BEFORE backend_prepare so backends can
# add bind-mounts for it. The chaperon process is started AFTER
# backend_prepare but before entering the sandbox.

_CHAPERON_PID=""
_CHAPERON_DIR=""

# ── Proxy fallback: per-launch socket dir + daemon ────────────────
# Populated when `resolve_network_filter_mode` (called inside
# backend_prepare) resolves to `proxied`. Backends bind-mount
# $_NETWORK_PROXY_DIR into the sandbox; the proxy daemon spawns
# AFTER backend_prepare so the in-sandbox bind path is settled.
_NETWORK_PROXY_DIR=""
_NETWORK_PROXY_PID=""

# ── Mail-block: per-launch stub symlink-farm dir ──────────────────
# Populated when `resolve_network_mail_block_mode` (called inside
# backend_prepare) resolves to `on`. Holds one symlink per canonical
# mailer name pointing at the universal stub; the backend bind-mounts
# the dir at the same path on both sides of the bwrap boundary
# (mirrors the chaperon FIFO + proxy socket-dir pattern) and prepends
# that path to PATH inside the sandbox. Cleaned up on exit via the
# trap below.
_MAIL_BLOCK_STUBS_DIR=""

# ── Per-launch dir ownership + stale pruning ──────────────────────
# chaperon-*, agent-sandbox-proxy-* and agent-sandbox-mailblock-* dirs
# under $TMPDIR outlive a normal run (the trap below only fires if exec
# fails; the chaperon removes them when it notices parent death, but not
# if it is SIGKILLed). Each dir gets a `.owner` tag
# "<host> <pidns-inode> <pid> <starttime>" naming this launch's PID
# (which survives the exec into the backend). At launch, dirs of ours
# whose tagged owner is gone on this host / PID namespace are removed;
# untagged (pre-upgrade) dirs only once older than 7 days.
_launch_owner_tag() {
    local _pid="$1" _stat _ns
    IFS= read -r _stat < "/proc/$_pid/stat" 2>/dev/null || return 1
    local -a _f
    read -r -a _f <<< "${_stat##*) }"
    _ns="$(stat -L -c %i "/proc/$_pid/ns/pid" 2>/dev/null)" || return 1
    printf '%s %s %s %s' "${HOSTNAME:-$(hostname 2>/dev/null)}" "$_ns" "$_pid" "${_f[19]:-?}"
}
# _launch_owner_alive PID NS STARTTIME — the tagged launcher still runs.
# On firejail the launcher PID exec's into the setuid firejail binary,
# whose /proc/PID/ns/ is not readable by the user (ptrace access check
# against euid 0). A matching start time on this host is then enough:
# treating the owner as dead deleted a LIVE session's chaperon FIFO dir
# whenever the same user started another sandbox (including the nested
# launch of every srun job step), which broke Slurm in that session.
_launch_owner_alive() {
    local _pid="$1" _ns="$2" _st="$3" _stat _cur
    { IFS= read -r _stat < "/proc/$_pid/stat"; } 2>/dev/null || return 1
    local -a _f
    read -r -a _f <<< "${_stat##*) }"
    [[ "${_f[19]:-?}" == "$_st" ]] || return 1
    _cur="$(stat -L -c %i "/proc/$_pid/ns/pid" 2>/dev/null)" || return 0
    [[ "$_cur" == "$_ns" ]]
}
_tag_launch_dir() {
    [[ -n "${1:-}" && -d "$1" && ! -L "$1" ]] || return 0
    { _launch_owner_tag "$$" && echo; } > "$1/.owner" 2>/dev/null || true
}
# Per-user root. The per-launch dirs used to sit directly in $TMPDIR, so
# every launch globbed (and stat'ed) every chaperon-* of every user of a
# shared scratch TMPDIR: with ~3 million leftover dirs of one user, each
# launch of every other user took minutes (#100). They now live in
# $TMPDIR/agent-sandbox-<uid>/ (mode 700), and only that dir is scanned.
# The root itself is never mounted into a sandbox; each launch binds only
# its own dir, as before. Sets _LAUNCH_TMP, or leaves it empty (flat
# $TMPDIR, the old layout) when the root cannot be made safely.
_LAUNCH_TMP=""
_launch_tmp_setup() {
    local _base="${TMPDIR:-/tmp}" _root
    _base="${_base%/}"
    _root="$_base/agent-sandbox-$(id -u)"
    [[ "${1:-}" == nocreate ]] || mkdir -m 700 -- "$_root" 2>/dev/null || true
    if [[ -d "$_root" && ! -L "$_root" && -O "$_root" ]]; then
        [[ "$(stat -c %a -- "$_root" 2>/dev/null)" == 700 ]] || chmod 700 -- "$_root" 2>/dev/null || true
        _LAUNCH_TMP="$_root"
    elif [[ "${1:-}" != nocreate ]] && ! _is_true "${SANDBOX_QUIET:-false}"; then
        echo "sandbox: warning: cannot use $_root for per-launch temp dirs (not a directory owned by you, or a symlink); using $_base directly." >&2
    fi
}

# _prune_launch_dir DIR — remove DIR if its launch is over. Tagged dirs
# of this host and PID namespace go when the owner is gone; tagged dirs
# of another host or PID namespace (liveness unknowable, e.g. a shared
# scratch TMPDIR) and untagged (pre-upgrade) dirs only when older than
# 30 and 7 days.
_prune_launch_dir() {
    local _d="$1" _h _ns _pid _st
    [[ -d "$_d" && ! -L "$_d" && -O "$_d" ]] || return 0
    if [[ -f "$_d/.owner" && ! -L "$_d/.owner" ]]; then
        _h=""; read -r _h _ns _pid _st < "$_d/.owner" 2>/dev/null || [[ -n "$_h" ]] || return 0
        if [[ "$_h" == "$_PRUNE_HOST" && "$_ns" == "$_PRUNE_NS" && "$_pid" =~ ^[0-9]+$ ]]; then
            _launch_owner_alive "$_pid" "$_ns" "$_st" && return 0
        else
            [[ -n "$(find "$_d" -maxdepth 0 -mtime +30 -print 2>/dev/null)" ]] || return 0
        fi
    else
        [[ -n "$(find "$_d" -maxdepth 0 -mtime +7 -print 2>/dev/null)" ]] || return 0
    fi
    rm -rf -- "$_d" 2>/dev/null || true
}

_prune_stale_launch_dirs() {
    local _me _d
    _me="$(_launch_owner_tag "$$")" || return 0
    _PRUNE_HOST="${_me%% *}"; _PRUNE_NS="${_me#* }"; _PRUNE_NS="${_PRUNE_NS%% *}"
    if [[ -n "$_LAUNCH_TMP" ]]; then
        for _d in "$_LAUNCH_TMP"/chaperon-* "$_LAUNCH_TMP"/agent-sandbox-proxy-* "$_LAUNCH_TMP"/agent-sandbox-mailblock-*; do
            _prune_launch_dir "$_d"
        done
        _legacy_sweep_start
    else
        # Flat layout (the root could not be made): the old scan.
        for _d in "${TMPDIR:-/tmp}"/chaperon-* "${TMPDIR:-/tmp}"/agent-sandbox-proxy-* "${TMPDIR:-/tmp}"/agent-sandbox-mailblock-*; do
            _prune_launch_dir "$_d"
        done
    fi
}

# Dirs of earlier versions sit directly in $TMPDIR and would never be
# looked at again. Sweep them once per user in a detached, low-priority
# background job: with millions of them the scan takes a long time, and
# it must not delay (or hold the stdout of) any launch. The marker is
# written when the sweep ends; a lock younger than a day means one runs.
_legacy_sweep_start() {
    local _base="${TMPDIR:-/tmp}" _lock="$_LAUNCH_TMP/.legacy-sweeping"
    [[ -e "$_LAUNCH_TMP/.legacy-swept" ]] && return 0
    if [[ -d "$_lock" ]]; then
        [[ -n "$(find "$_lock" -maxdepth 0 -mmin +1440 -print 2>/dev/null)" ]] || return 0
        rmdir "$_lock" 2>/dev/null || true
    fi
    mkdir -m 700 -- "$_lock" 2>/dev/null || return 0
    (
        trap - EXIT TERM INT HUP ERR
        exec </dev/null >/dev/null 2>&1
        command -v ionice >/dev/null 2>&1 && ionice -c3 -p $BASHPID 2>/dev/null
        renice -n 19 -p $BASHPID >/dev/null 2>&1
        while IFS= read -r -d '' _d; do
            _prune_launch_dir "$_d"
        done < <(find "$_base" -maxdepth 1 -type d -user "$(id -u)" \
                      \( -name 'chaperon-*' -o -name 'agent-sandbox-proxy-*' -o -name 'agent-sandbox-mailblock-*' \) \
                      -print0 2>/dev/null)
        : > "$_LAUNCH_TMP/.legacy-swept"
        rmdir "$_lock" 2>/dev/null
    ) &
    disown 2>/dev/null || true
}
if [[ -n "$PLAN_OUT" ]]; then _launch_tmp_setup nocreate; else _launch_tmp_setup; fi
_prune_stale_launch_dirs

if [[ -n "$PLAN_OUT" ]]; then
    # Plan mode (reload): the running session's chaperon dir, so the
    # backend builds the same bind list. Nothing is created or removed.
    if [[ -n "$PLAN_CHAPERON_DIR" && "${PLAN_CHAPERON_DIR##*/}" == chaperon-* \
          && -d "$PLAN_CHAPERON_DIR" && ! -L "$PLAN_CHAPERON_DIR" ]]; then
        export _CHAPERON_FIFO_DIR="$PLAN_CHAPERON_DIR"
    fi
elif [[ -x "$SCRIPT_DIR/chaperon/chaperon.sh" ]]; then
    _CHAPERON_DIR="$(mktemp -d "${_LAUNCH_TMP:-${TMPDIR:-/tmp}}/chaperon-XXXXXX")"
    chmod 700 "$_CHAPERON_DIR"
    _tag_launch_dir "$_CHAPERON_DIR"

    # request pipe: sandbox writes → chaperon reads
    mkfifo "$_CHAPERON_DIR/req"
    chmod 600 "$_CHAPERON_DIR/req"

    # Export the FIFO directory path — backends read this during prepare
    export _CHAPERON_FIFO_DIR="$_CHAPERON_DIR"
fi

# Apply the validated SANDBOX_ENV entries to the sandboxed command only:
# `env NAME=VALUE… CMD` runs inside the sandbox, after the backend has
# set up and scrubbed the child environment, so these values never
# reach the launcher, the chaperon or the backend binary. Agent profile
# exports (e.g. CLAUDE_CONFIG_DIR) keep precedence, as before.
if [[ ${#_SANDBOX_CHILD_ENV[@]} -gt 0 ]]; then
    _child_env=()
    for _env_entry in "${_SANDBOX_CHILD_ENV[@]}"; do
        _env_name="${_env_entry%%=*}"
        _env_is_agent=false
        for _agent_export in "${_AGENT_ENV_EXPORTS[@]+"${_AGENT_ENV_EXPORTS[@]}"}"; do
            [[ "${_agent_export%%=*}" == "$_env_name" ]] && { _env_is_agent=true; break; }
        done
        if $_env_is_agent; then
            echo "WARNING: SANDBOX_ENV entry '${_env_name}' ignored: set by an enabled agent profile." >&2
            continue
        fi
        _child_env+=("$_env_entry")
    done
    if [[ ${#_child_env[@]} -gt 0 ]]; then
        _env_bin=/usr/bin/env
        [[ -x "$_env_bin" ]] || _env_bin=/bin/env
        set -- "$_env_bin" -- "${_child_env[@]}" "$@"
    fi
    unset _child_env _env_entry _env_name _env_is_agent _agent_export _env_bin
fi

# Live-session registry directory: resolved (and created) before the
# backend runs, because the bwrap backend masks it when it would be
# visible inside the sandbox (sandbox-lib.sh §Live sessions).
if [[ "$DRY_RUN" == true || -n "$PLAN_OUT" ]]; then
    _sess_prepare_base nocreate
else
    _sess_prepare_base
fi

# Prepare sandbox (reads _CHAPERON_FIFO_DIR for bind-mounts)
backend_prepare "$PROJECT_DIR"
_tag_launch_dir "${_NETWORK_PROXY_DIR:-}"
_tag_launch_dir "${_MAIL_BLOCK_STUBS_DIR:-}"

# PRIVATE_TMP=false binds the host /tmp into the sandbox, and the
# chaperon FIFO / proxy socket / mail-block dirs live there too: any
# other sandbox of the same user sharing /tmp can open this launch's
# chaperon FIFO (submitting Slurm jobs as this project) or proxy
# sockets. Nothing else distinguishes them (same uid), so say so.
if [[ -n "$_CHAPERON_DIR" ]] && ! _is_true "${PRIVATE_TMP:-true}" \
   && ! _is_true "${SANDBOX_QUIET:-false}"; then
    case "${SANDBOX_BACKEND:-}" in
        bwrap|firejail)
            echo "sandbox: WARNING — PRIVATE_TMP=false: this session's chaperon FIFO ($_CHAPERON_DIR) and helper sockets are in the shared host /tmp; other sandboxes run by the same user can reach them and submit Slurm jobs through this session's chaperon. Keep PRIVATE_TMP=true unless you need a shared /tmp." >&2
            ;;
    esac
fi

if [[ -n "$PLAN_OUT" ]]; then
    # Reload's planning child: write the mounts and non-mount config this
    # launch WOULD have, then clean up what backend_prepare staged.
    _plan_rc=0
    _sess_plan_dump "$PROJECT_DIR" "$PLAN_OUT" || _plan_rc=$?
    backend_dry_run "$@" >/dev/null 2>&1 || true
    [[ -n "${_NETWORK_PROXY_DIR:-}" ]] && rm -rf "$_NETWORK_PROXY_DIR"
    exit "$_plan_rc"
fi

if [[ "$DRY_RUN" == true ]]; then
    backend_dry_run "$@"
    # Clean up chaperon dir on dry-run
    [[ -n "$_CHAPERON_DIR" ]] && rm -rf "$_CHAPERON_DIR"
    exit 0
fi

# ── Proxy fallback: spawn host-side daemon (only when proxied) ────
#
# When backend_prepare resolved NETWORK_FILTER_MODE=proxied, it set
# _NETWORK_PROXY_DIR (the per-launch Unix-socket dir) and prepared the
# backend's bind-mount + env-var argv to expose it inside the sandbox.
# Spawn the host-side proxy server here, blocking until it writes
# "ready\n" on stdout (so the sandbox doesn't race past the socket
# bind).
#
# Lifecycle: PR_SET_PDEATHSIG (set inside the Python helper as its
# FIRST action) makes the proxy die when this shell dies, which is
# what happens when bwrap exits and the exec'd shell terminates.
# Belt-and-suspenders kill+rm-rf in _sandbox_cleanup covers the
# pre-exec failure window (Ctrl-C between proxy spawn and exec).
if [[ -n "${_NETWORK_PROXY_DIR:-}" ]]; then
    _proxy_py="$SCRIPT_DIR/tools/proxy/agent-sandbox-proxy.py"
    if [[ ! -r "$_proxy_py" ]]; then
        echo "Error: NETWORK_FILTER_MODE=proxied requested but $_proxy_py is missing." >&2
        exit 1
    fi
    # Compose the effective blocklist + exception list as JSON arrays
    # via Python's json.dumps so multi-line / quoted entries can't
    # shell-quote-escape into the argv. The shell pipes one entry per
    # line; Python collects them into a list.
    _proxy_blocklist_json="$(
        effective_network_blocklist | python3 -c 'import json,sys; print(json.dumps([l for l in sys.stdin.read().splitlines() if l]))'
    )"
    _proxy_except_json="$(
        effective_network_exception_list 2>/dev/null \
            | python3 -c 'import json,sys; print(json.dumps([l for l in sys.stdin.read().splitlines() if l]))'
    )"
    # Spawn the server. setsid detaches the daemon from the
    # controlling terminal so Ctrl-C in the parent shell goes to the
    # foreground bwrap, not the daemon — the daemon then dies via
    # PR_SET_PDEATHSIG when the parent exits.
    python3 "$_proxy_py" \
        --server --socket-dir "$_NETWORK_PROXY_DIR" \
        --blocklist-json "$_proxy_blocklist_json" \
        --except-json    "$_proxy_except_json" >"$_NETWORK_PROXY_DIR/ready" 2>"$_NETWORK_PROXY_DIR/proxy.err" &
    _NETWORK_PROXY_PID=$!
    # Wait ≤2s for the daemon to write "ready\n" to its stdout (we
    # tee'd that to a sentinel file). Python startup on cold-cache HPC
    # login nodes can take ~300ms; 2s is comfortable headroom.
    _ready_deadline=$(( SECONDS + 2 ))
    while (( SECONDS < _ready_deadline )); do
        if [[ -s "$_NETWORK_PROXY_DIR/ready" ]] \
           && grep -q '^ready$' "$_NETWORK_PROXY_DIR/ready" 2>/dev/null; then
            break
        fi
        sleep 0.02
    done
    if ! grep -q '^ready$' "$_NETWORK_PROXY_DIR/ready" 2>/dev/null; then
        echo "Error: agent-sandbox-proxy.py did not signal readiness within 2s." >&2
        [[ -s "$_NETWORK_PROXY_DIR/proxy.err" ]] && \
            sed 's/^/  proxy.err: /' "$_NETWORK_PROXY_DIR/proxy.err" >&2
        exit 1
    fi
fi

# Record this launch for `agent-sandbox sessions` / `reload` (the chaperon
# removes the record when the session ends). Not fatal.
_sess_register "$PROJECT_DIR" "$_CHAPERON_DIR" || true

# Start chaperon in background.
# stdout → /dev/null so the chaperon doesn't hold the parent's output
# pipes open (otherwise $() subshells block until the chaperon exits).
# stderr → chaperon.err in the FIFO dir so crashes leave a trace.
# The chaperon's own per-request logging goes to structured log files;
# chaperon.err captures only unexpected failures (set -e, source errors,
# unhandled signals) that kill the process before logging is initialized.
if [[ -n "$_CHAPERON_DIR" ]]; then
    # Config vars the chaperon handlers need. Passed inline on the
    # chaperon invocation below, NOT `export`ed: a global export here
    # bleeds into the sandbox child too (inherit-then-block never
    # re-blocks it), forwarding host-side settings that have no
    # consumer inside (#75). The chaperon is the only intended
    # recipient of these four.
    # Restore env override if the user set SLURM_SCOPE before sandbox launch.
    if [[ -n "${_SLURM_SCOPE_ENV:-}" ]]; then
        SLURM_SCOPE="$_SLURM_SCOPE_ENV"
    fi
    SLURM_SCOPE="${SLURM_SCOPE:-project}"
    CHAPERON_LOG_LEVEL="${CHAPERON_LOG_LEVEL:-info}"
    CHAPERON_LOG_RETAIN_DAYS="${CHAPERON_LOG_RETAIN_DAYS:-7}"

    # Propagate the RESOLVED quiet decision (env > config > default,
    # already settled above) to the chaperon so the jobs it submits stay
    # quiet on the compute node. The chaperon bakes this into the job
    # wrapper as a literal `export SANDBOX_QUIET=...`, which the in-sandbox
    # agent cannot strip (the wrapper runs outside the sandbox, before the
    # agent's script) and `--export=NONE` cannot drop. This is both a
    # UX guarantee ("quiet stays quiet") and a security boundary: it stops
    # an agent from recovering the suppressed startup banner — backend,
    # project dir, home mode, blocked-var counts — by submitting a job and
    # reading its log. Canonicalize to true/false so the chaperon (which
    # does not source sandbox-lib.sh) needs no _is_true helper.
    if _is_true "${SANDBOX_QUIET:-false}"; then
        SANDBOX_QUIET=true
    else
        SANDBOX_QUIET=false
    fi

    # NOTE: if the user exported any of these before launch, the plain
    # assignments above retain the export attribute and the value would
    # still reach the sandbox child via inheritance. The backends scrub
    # that residue: every HIDE_FROM_SANDBOX name (these four are
    # defaults) is --unsetenv'd / unset at exec time.
    SLURM_SCOPE="$SLURM_SCOPE" \
    CHAPERON_LOG_LEVEL="$CHAPERON_LOG_LEVEL" \
    CHAPERON_LOG_RETAIN_DAYS="$CHAPERON_LOG_RETAIN_DAYS" \
    CHAPERON_SESSION_DIR="${_SESS_DIR:-}" \
    SANDBOX_QUIET="$SANDBOX_QUIET" \
        "$SCRIPT_DIR/chaperon/chaperon.sh" \
        "$_CHAPERON_DIR" "$PROJECT_DIR" "$SCRIPT_DIR/sandbox-exec.sh" \
        ${_NETWORK_PROXY_DIR:+"$_NETWORK_PROXY_DIR"} \
        ${_MAIL_BLOCK_STUBS_DIR:+"$_MAIL_BLOCK_STUBS_DIR"} \
        >/dev/null 2>"$_CHAPERON_DIR/chaperon.err" &
    _CHAPERON_PID=$!
    _sess_set "chaperon_pid=$_CHAPERON_PID" \
        "chaperon_start=$(_proc_starttime "$_CHAPERON_PID" 2>/dev/null)" 2>/dev/null || true
fi

# Clean up chaperon + proxy on exit — backend_exec does exec, so this
# only runs if exec fails (e.g., command not found, bwrap error). On
# success, exec replaces this shell and child processes die via
# PR_SET_PDEATHSIG (chaperon and the proxy server both arm it as their
# first action). Belt-and-suspenders: trap kills + cleanup.
_sandbox_cleanup() {
    if [[ -n "${_CHAPERON_PID:-}" ]]; then
        kill "$_CHAPERON_PID" 2>/dev/null || true
        wait "$_CHAPERON_PID" 2>/dev/null || true
    fi
    if [[ -n "${_CHAPERON_DIR:-}" ]]; then
        rm -rf "$_CHAPERON_DIR" 2>/dev/null || true
    fi
    if [[ -n "${_NETWORK_PROXY_PID:-}" ]]; then
        kill "$_NETWORK_PROXY_PID" 2>/dev/null || true
        wait "$_NETWORK_PROXY_PID" 2>/dev/null || true
    fi
    if [[ -n "${_NETWORK_PROXY_DIR:-}" ]]; then
        rm -rf "$_NETWORK_PROXY_DIR" 2>/dev/null || true
    fi
    if [[ -n "${_MAIL_BLOCK_STUBS_DIR:-}" ]]; then
        rm -rf "$_MAIL_BLOCK_STUBS_DIR" 2>/dev/null || true
    fi
    # Materialized BLOCKED_FILES cleanup. The function early-returns
    # when nothing was materialized this launch, so it's safe to call
    # unconditionally. Only reachable in the no-exec path (cleanup
    # mode); the exec'd path never runs the trap.
    if [[ "${_CLEANUP_MATERIALIZED:-0}" == "1" ]]; then
        _cleanup_materialized_blocked_files
    fi
    if [[ -n "${_MOUNT_GUARD_PID:-}" ]]; then
        kill "$_MOUNT_GUARD_PID" 2>/dev/null || true
    fi
    _sess_remove
}
trap _sandbox_cleanup EXIT

# Close inherited file descriptors (3+) to prevent FD-based sandbox bypass.
# Open FDs from the parent process persist across exec and bypass filesystem
# isolation — a parent-opened FD to /etc/shadow would remain readable inside
# the sandbox even if the path is blocked.  Keep only stdin/stdout/stderr.
# EXCEPTION: the chaperon socketpair FD must survive into the sandbox.
if [[ -d /proc/self/fd ]]; then
    for _fd in /proc/self/fd/*; do
        _fd_num="${_fd##*/}"
        if [[ "$_fd_num" -gt 2 ]] 2>/dev/null; then
            eval "exec ${_fd_num}>&-" 2>/dev/null || true
        fi
    done
fi

# Startup banner (disable with SANDBOX_QUIET=true in sandbox.conf or env)
if ! _is_true "${SANDBOX_QUIET:-false}"; then
    case "${HOME_ACCESS:-restricted}" in
        restricted) _home_label="restricted (listed dotfiles only, read-only)" ;;
        tmpwrite)   _home_label="tmpwrite (~ visible, writes to tmpfs — not persisted)" ;;
        read)       _home_label="read (~ visible, read-only)" ;;
        write)      _home_label="write (~ visible, read-write)" ;;
        *)          _home_label="${HOME_ACCESS}" ;;
    esac
    echo "sandbox: $SANDBOX_BACKEND | project: $PROJECT_DIR | home: $_home_label" >&2
fi

# Mount guard: host-side watcher that notices protective mounts
# disappearing from the running sandbox (sandbox-lib.sh §Mount guard).
# Started last, after the FD cleanup, so it holds nothing but /dev/null.
_start_mount_guard "$PROJECT_DIR"

backend_exec "$@"
