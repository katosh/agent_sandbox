#! /bin/bash --
# chaperon/logging.sh — Structured logging for the chaperon process
#
# Provides leveled, timestamped logging to a per-session log file.
# Each chaperon instance gets its own log file, named to be unique
# across multiple sandboxes on the same or different machines sharing
# an NFS home directory.
#
# Log directory:  <project>/.sandbox-state/chaperon/ (bwrap/firejail with a
#                 project dir), else
#                 ${XDG_STATE_HOME:-~/.local/state}/agent-sandbox/chaperon/
# Log filename:   <hostname>_<PID>_<ISO-timestamp>.log
# Retention:      CHAPERON_LOG_RETAIN_DAYS (default: 7) plus a 50 MiB cap,
#                 applied to either location
#
# Usage (sourced by chaperon.sh):
#   source logging.sh
#   chaperon_log_init "$project_dir"    # sets up log file, runs cleanup
#   chaperon_log info "message"         # leveled logging
#   chaperon_log error "message"

# ── Log levels ──────────────────────────────────────────────────

declare -A _CHAPERON_LOG_LEVELS=( [debug]=0 [info]=1 [warn]=2 [error]=3 )

_CHAPERON_LOG_LEVEL_NUM=1   # default: info
_CHAPERON_LOG_FILE=""
_CHAPERON_LOG_DIR=""
_CHAPERON_SESSION_ID=""

# ── Public API ──────────────────────────────────────────────────

# chaperon_log_init <project_dir> [fifo_dir]
#
# Creates the log directory, opens a per-session log file, writes a
# session header, and prunes stale logs in the background.
#
# If the primary log directory (NFS) is unreachable (e.g., inside a
# bwrap namespace where $HOME is tmpfs), falls back to logging in
# <fifo_dir>/chaperon.log so crashes still leave a trace.
chaperon_log_init() {
    local project_dir="${1:-}"
    local fifo_dir="${2:-}"
    local level="${CHAPERON_LOG_LEVEL:-info}"
    local retain_days="${CHAPERON_LOG_RETAIN_DAYS:-7}"

    # Resolve log level
    level="${level,,}"  # lowercase
    if [[ -n "${_CHAPERON_LOG_LEVELS[$level]+x}" ]]; then
        _CHAPERON_LOG_LEVEL_NUM="${_CHAPERON_LOG_LEVELS[$level]}"
    else
        _CHAPERON_LOG_LEVEL_NUM=1  # fallback to info
    fi

    # Log directory selection:
    #
    # 1) On bwrap/firejail with PROJECT_DIR set, prefer the
    #    .sandbox-state/chaperon/ subdir under the project. This puts
    #    the chaperon log inside the sandbox-readable area (the RO
    #    bind-mount overlay protects it from in-sandbox tampering), so
    #    an agent debugging "why was my sbatch denied?" can read the
    #    chaperon's audit messages from inside its own session.
    #    Threat-model is identical to the slurm-output staging case
    #    (see chaperon/handlers/_handler_lib.sh): content is hostile,
    #    but the RO overlay prevents symlink-plant against the
    #    chaperon's own write.
    #
    # 2) Otherwise (landlock, or no PROJECT_DIR), use the XDG-compliant
    #    NFS-shared location for cross-host aggregation. Existing
    #    behavior — predates the .sandbox-state convention.
    #
    # 3) Final fallback: FIFO dir (when neither above can be mkdir'd,
    #    e.g. HOME is tmpfs inside an unusual sandbox config).
    #
    # The .sandbox-state branch goes through _sandbox_state_safe_mkdir
    # (chaperon/handlers/_handler_lib.sh, loaded by chaperon.sh before
    # this runs): a symlinked or foreign-owned component makes us fall
    # through to the XDG location instead of writing through the link.
    # Without the helper (logging.sh sourced standalone) the branch is
    # skipped entirely — fail safe.
    _CHAPERON_LOG_DIR=""
    case "${SANDBOX_BACKEND:-}" in
        bwrap|firejail)
            if [[ -n "$project_dir" && -d "$project_dir" ]] \
               && declare -F _sandbox_state_safe_mkdir >/dev/null; then
                if _sandbox_state_safe_mkdir "$project_dir" ".sandbox-state/chaperon"; then
                    _CHAPERON_LOG_DIR="$project_dir/.sandbox-state/chaperon"
                fi
            fi
            ;;
    esac

    if [[ -z "$_CHAPERON_LOG_DIR" ]]; then
        # Owner-only permissions: logs may contain argument values and
        # handler denial details that could reveal project structure or
        # resource requests. Restrict to owner-only to prevent
        # group/other access on shared NFS.
        _CHAPERON_LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/agent-sandbox/chaperon"
        if ! mkdir -p "$_CHAPERON_LOG_DIR" 2>/dev/null; then
            # Primary log dir unreachable (e.g., $HOME is tmpfs inside bwrap
            # AND the .sandbox-state branch didn't apply). Fall back to FIFO
            # dir which is guaranteed to exist and be writable.
            if [[ -n "$fifo_dir" && -d "$fifo_dir" ]]; then
                _CHAPERON_LOG_DIR="$fifo_dir"
            else
                _CHAPERON_LOG_FILE=""
                return 0
            fi
        fi
    fi
    chmod 700 "$_CHAPERON_LOG_DIR" 2>/dev/null || true

    # Session ID: compact, unique across hosts and PIDs
    local hostname
    hostname="$(hostname -s 2>/dev/null || echo unknown)"
    local timestamp
    timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
    _CHAPERON_SESSION_ID="${hostname}_$$_${timestamp}"

    _CHAPERON_LOG_FILE="${_CHAPERON_LOG_DIR}/${_CHAPERON_SESSION_ID}.log"

    # Write session header
    {
        echo "# chaperon session log"
        echo "# host:       $hostname"
        echo "# pid:        $$"
        echo "# ppid:       $PPID"
        echo "# started:    $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        echo "# project:    ${project_dir:-<unknown>}"
        echo "# slurm_scope: ${SLURM_SCOPE:-<unset>}"
        echo "# log_level:  $level"
        echo "# retain_days: $retain_days"
        echo "#"
    } > "$_CHAPERON_LOG_FILE" 2>/dev/null || {
        _CHAPERON_LOG_FILE=""
        return 0
    }
    chmod 600 "$_CHAPERON_LOG_FILE" 2>/dev/null || true

    # Prune old logs (non-blocking, best-effort) in either real log
    # location: the XDG dir and the project's .sandbox-state/chaperon
    # (#105: that guard used to match only the XDG dir, so bwrap/firejail
    # logs under the project were never pruned despite the documented
    # retention). The FIFO-dir fallback is removed at exit, not pruned.
    if [[ -z "$fifo_dir" || "$_CHAPERON_LOG_DIR" != "$fifo_dir" ]]; then
        _chaperon_log_prune "$retain_days" &
        disown $! 2>/dev/null || true
    fi
}

# chaperon_log <level> <message...>
#
# Write a structured log line. Filters by configured log level.
# Format: ISO-8601 LEVEL message
chaperon_log() {
    local level="${1,,}"
    shift
    local msg="$*"

    local level_num="${_CHAPERON_LOG_LEVELS[$level]:-1}"
    if (( level_num < _CHAPERON_LOG_LEVEL_NUM )); then
        return 0
    fi

    local ts
    ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    local tag="${level^^}"

    local line="$ts [$tag] $msg"

    # Write to log file if available
    if [[ -n "$_CHAPERON_LOG_FILE" ]]; then
        echo "$line" >> "$_CHAPERON_LOG_FILE" 2>/dev/null || true
    fi

    # Also write to stderr (captured per-request or by sandbox-exec redirect)
    echo "$line" >&2
}

# chaperon_log_escape <string>
#
# Print <string> with every control character made visible, so an
# attacker-controlled field (args, cwd, command name, shebang) can never
# start a new log line or smuggle terminal escapes: \n, \r, \t become
# the two-character sequences, backslash is doubled so the encoding is
# unambiguous, and any other C0/DEL byte becomes \xHH.
chaperon_log_escape() {
    local _s="$1" _out="" _c _i _hex
    _s="${_s//\\/\\\\}"
    _s="${_s//$'\n'/\\n}"
    _s="${_s//$'\r'/\\r}"
    _s="${_s//$'\t'/\\t}"
    if [[ "$_s" == *[[:cntrl:]]* ]]; then
        for (( _i = 0; _i < ${#_s}; _i++ )); do
            _c="${_s:_i:1}"
            if [[ "$_c" == [[:cntrl:]] ]]; then
                printf -v _hex '\\x%02X' "'$_c"
                _out+="$_hex"
            else
                _out+="$_c"
            fi
        done
        _s="$_out"
    fi
    printf '%s' "$_s"
}

# chaperon_log_file — returns the current log file path (for diagnostics)
chaperon_log_file() {
    echo "${_CHAPERON_LOG_FILE:-<none>}"
}

# ── Cleanup / Retention ─────────────────────────────────────────

# _chaperon_log_prune <retain_days>
#
# Remove log files older than retain_days. Also enforces a total size
# cap (default 50 MiB) by removing oldest files first.
_chaperon_log_prune() {
    local retain_days="${1:-7}"
    local max_total_bytes=$(( 50 * 1024 * 1024 ))  # 50 MiB

    [[ -d "$_CHAPERON_LOG_DIR" ]] || return 0

    # Phase 1: age-based pruning
    find "$_CHAPERON_LOG_DIR" -maxdepth 1 -name '*.log' -type f \
        -mtime +"$retain_days" -delete 2>/dev/null || true

    # Phase 2: size-based pruning (oldest first)
    # Sum all log file sizes; if over cap, delete oldest until under.
    # (Parsed with read, not a cut per file: this can be hundreds of
    # files on a slow filesystem.)
    local total_bytes=0 _mtime _size _path
    local -a sizes=() paths=()

    while IFS=$'\t' read -r -d '' _mtime _size _path; do
        sizes+=("$_size")
        paths+=("$_path")
        total_bytes=$(( total_bytes + _size ))
    done < <(find "$_CHAPERON_LOG_DIR" -maxdepth 1 -name '*.log' -type f \
        -printf '%T@\t%s\t%p\0' 2>/dev/null | sort -z -n)

    # Remove oldest until under cap
    local i
    for (( i = 0; i < ${#paths[@]}; i++ )); do
        if (( total_bytes <= max_total_bytes )); then
            break
        fi
        # Don't delete the current session's log
        [[ "${paths[i]}" == "$_CHAPERON_LOG_FILE" ]] && continue
        rm -f -- "${paths[i]}" 2>/dev/null || true
        total_bytes=$(( total_bytes - sizes[i] ))
    done
}
