#! /bin/bash --
# backends/bwrap.sh — Bubblewrap sandbox backend
#
# Provides: backend_available, backend_name, backend_prepare, backend_exec
# Sourced by sandbox-lib.sh — has access to all config arrays.

# ── Resolve bwrap binary ────────────────────────────────────────

_resolve_bwrap() {
    if [[ -n "${BWRAP:-}" ]]; then
        : # user override
    elif command -v bwrap &>/dev/null; then
        BWRAP="$(command -v bwrap)"
    else
        BWRAP="$HOME/.linuxbrew/bin/bwrap"
    fi
}

# ── BEGIN probe section (probe-and-explain bwrap startup) ───────
# Inspired by cco's probe_linux_bwrap + explain_linux_bwrap_failure.
# Distinguishes "bwrap not installed" vs "AppArmor-blocked userns" vs
# "kernel too old / userns disabled" without admins reading dmesg, so
# the support loop currently routed through docs/admin/sandbox-help.md
# can self-resolve.
#
# _probe_bwrap captures the smoke-test stderr and maps known signatures
# to actionable explanations. On failure it sets three globals:
#
#   _BWRAP_PROBE_REASON   — token for callers (one of: not-installed,
#                           version-too-old, binary-broken,
#                           apparmor-userns, userns-disabled,
#                           clone-denied, unknown)
#   _BWRAP_PROBE_MESSAGE  — multi-line, user-facing explanation
#   _BWRAP_PROBE_STDERR   — raw stderr from the failing invocation
#
# Auto mode keeps the existing silent-fallthrough behaviour; explicit
# mode (SANDBOX_BACKEND=bwrap) prints the explanation. detect_backend
# in sandbox-lib.sh reads $_BWRAP_PROBE_REASON to render a specific
# bwrap line in the auto-mode "no backend available" diagnostic.

_probe_bwrap() {
    _BWRAP_PROBE_REASON=
    _BWRAP_PROBE_MESSAGE=
    _BWRAP_PROBE_STDERR=
    _resolve_bwrap

    if [[ ! -x "${BWRAP:-}" ]]; then
        _BWRAP_PROBE_REASON=not-installed
        _BWRAP_PROBE_MESSAGE="bwrap is not installed (looked at: ${BWRAP:-(unset)}).
  Install via your distribution package manager:
    sudo apt install bubblewrap        # Debian/Ubuntu
    sudo dnf install bubblewrap        # Fedora/RHEL
    brew install bubblewrap            # user-local, no root needed
  Or set BWRAP=/path/to/bwrap to point at an existing binary."
        return 1
    fi

    local _ver _major _minor _patch
    _ver=$("$BWRAP" --version 2>/dev/null | grep -oP '\d+\.\d+\.\d+') || {
        _BWRAP_PROBE_REASON=binary-broken
        _BWRAP_PROBE_MESSAGE="$BWRAP --version did not produce parseable output.
  The binary may be corrupted, the wrong architecture, or not actually
  bubblewrap. Try: file '$BWRAP'  and  '$BWRAP' --version"
        return 1
    }
    IFS='.' read -r _major _minor _patch <<< "$_ver"
    if (( _major == 0 && _minor < 4 )); then
        _BWRAP_PROBE_REASON=version-too-old
        _BWRAP_PROBE_MESSAGE="bwrap $_ver at $BWRAP is too old.
  agent-sandbox needs ≥ 0.4.0 for --chmod and --unsetenv.
  Upgrade via your package manager, or: brew upgrade bubblewrap"
        return 1
    fi

    # Smoke test: can bwrap create an unprivileged user namespace here?
    # Capture stderr so we can fingerprint the failure mode.
    local _smoke_stderr _exit
    _smoke_stderr=$("$BWRAP" --ro-bind / / true 2>&1 >/dev/null) && return 0
    _exit=$?
    _BWRAP_PROBE_STDERR="$_smoke_stderr"

    # Pattern matchers run against bwrap's canonical English stderr.
    # Order matters: AppArmor's "Permission denied" is more specific than
    # the generic "Operation not permitted" of a disabled userns.
    case "$_smoke_stderr" in
        *"setting up uid map: Permission denied"*)
            _BWRAP_PROBE_REASON=apparmor-userns
            _BWRAP_PROBE_MESSAGE="bwrap $_ver was blocked while writing /proc/self/uid_map.
  This is the canonical signature of an LSM (AppArmor on Ubuntu 24.04+,
  or a SELinux policy) restricting unprivileged user namespaces.

  Diagnose:
    sysctl kernel.apparmor_restrict_unprivileged_userns   # 1 = blocked
    journalctl -k --grep=apparmor | tail                  # last DENIED events

  Fix (pick one, in order of preference):
    1) Install an AppArmor profile that permits bwrap (Ubuntu 24.04+):
         sudo cp /usr/share/apparmor/extra-profiles/bwrap-userns-restrict \\
                 /etc/apparmor.d/
         sudo systemctl reload apparmor
    2) Disable the restriction host-wide (lowers host security):
         sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    3) Fall back to a backend that doesn't need unprivileged userns:
         sandbox-exec.sh --backend landlock -- ..."
            ;;
        *"No permitted_caps"*)
            _BWRAP_PROBE_REASON=userns-disabled
            _BWRAP_PROBE_MESSAGE="bwrap $_ver reports 'No permitted_caps' — it has no capabilities
  to set up the new namespace. The kernel either lacks CONFIG_USER_NS
  or has unprivileged user namespaces disabled.

  Diagnose:
    sysctl kernel.unprivileged_userns_clone   # Debian-family knob
    cat /proc/sys/user/max_user_namespaces    # 0 = userns disabled
    uname -r                                  # need ≥ 3.8 for userns

  Fix (root required):
    sudo sysctl -w kernel.unprivileged_userns_clone=1
    sudo sysctl -w user.max_user_namespaces=15076
  If neither knob exists, the kernel was built without CONFIG_USER_NS;
  fall back to: sandbox-exec.sh --backend landlock -- ..."
            ;;
        *"setting up uid map: Operation not permitted"*|\
        *"creating new user namespace: Operation not permitted"*|\
        *"Creating new namespace failed: Operation not permitted"*|\
        *"clone: Operation not permitted"*|\
        *"clone(): Operation not permitted"*)
            _BWRAP_PROBE_REASON=clone-denied
            _BWRAP_PROBE_MESSAGE="bwrap $_ver could not create the new namespace (EPERM).
  Likely causes:
    • A seccomp filter from the launching process forbids clone/unshare
      (running inside Docker without --privileged, restrictive systemd
      unit, or another sandbox).
    • /proc/sys/user/max_user_namespaces is 0.
    • Kernel built without CONFIG_USER_NS.

  Diagnose:
    cat /proc/sys/user/max_user_namespaces
    cat /proc/self/status | grep -E 'Seccomp|CapEff'

  Fix: run from a less-restricted environment, raise max_user_namespaces,
  or fall back to: sandbox-exec.sh --backend landlock -- ..."
            ;;
        *"Failed to make / slave"*|\
        *"Can't make mount /"*"private"*|\
        *"pivot_root"*"Permission denied"*)
            _BWRAP_PROBE_REASON=mount-namespace-denied
            _BWRAP_PROBE_MESSAGE="bwrap $_ver could not set up its mount namespace.
  This typically means agent-sandbox is being run inside another
  mount-restricted environment — another bwrap, an unprivileged
  container, or a chroot — that blocks the propagation changes
  bwrap needs.

  If this is intentional (developing agent-sandbox itself from
  inside the sandbox): re-run from outside any wrapper.
  Otherwise: sandbox-exec.sh --backend landlock -- ..."
            ;;
        *)
            _BWRAP_PROBE_REASON=unknown
            local _stderr_indented
            _stderr_indented=$(printf '    %s\n' "${_smoke_stderr:-(empty stderr)}")
            _BWRAP_PROBE_MESSAGE="bwrap $_ver smoke test failed (exit $_exit) with an unrecognised
  signature. Raw stderr:
$_stderr_indented
  See docs/admin/sandbox-help.md → \"bwrap startup errors\" for the
  full mapping of known patterns. If your case isn't covered, please
  open an issue with the stderr verbatim and the output of:
    uname -a; '$BWRAP' --version; cat /sys/kernel/security/lsm"
            ;;
    esac
    return 1
}

# ── END probe section ───────────────────────────────────────────

# ── Backend interface ────────────────────────────────────────────

# _bwrap_home_list_binds — append the HOME_READONLY (--ro-bind) and
# HOME_WRITABLE (--bind) entries that exist to BWRAP_ARGS, parents before
# children. bwrap applies mounts in argument order and a later bind on an
# ancestor path covers an earlier one below it, so emitting the two lists
# one after the other let a writable parent (".cache") hide a read-only
# child (".cache/claude") and a directory (".ssh") hide file binds inside
# it: the narrower entry silently stopped applying. Sorting by path depth
# puts every entry on top of its parent; at equal depth the old order is
# kept (read-only list first, then writable, each in list order), so the
# same path in both lists still ends up writable. Entries that are also
# HOME_SEEDED_FILES are skipped (the seeded copy wins).
_bwrap_home_list_binds() {
    local _subdir _s _seeded _rec _seq=0 _depth _p
    local -a _recs=() _sorted=()
    for _subdir in "${HOME_READONLY[@]}"; do
        _seeded=false
        for _s in "${HOME_SEEDED_FILES[@]}"; do
            [[ "$_subdir" == "$_s" ]] && { _seeded=true; break; }
        done
        $_seeded && continue
        [[ -e "$HOME/$_subdir" ]] || continue
        _p="${_subdir%/}"; _depth="${_p//[^\/]/}"
        _recs+=("${#_depth}"$'\t'"$_seq"$'\t'"--ro-bind"$'\t'"$HOME/$_subdir")
        _seq=$((_seq + 1))
    done
    for _subdir in "${HOME_WRITABLE[@]}"; do
        [[ -e "$HOME/$_subdir" ]] || continue
        _p="${_subdir%/}"; _depth="${_p//[^\/]/}"
        _recs+=("${#_depth}"$'\t'"$_seq"$'\t'"--bind"$'\t'"$HOME/$_subdir")
        _seq=$((_seq + 1))
    done
    (( ${#_recs[@]} )) || return 0
    mapfile -t _sorted < <(printf '%s\n' "${_recs[@]}" | sort -t $'\t' -k1,1n -k2,2n)
    for _rec in "${_sorted[@]}"; do
        _rec="${_rec#*$'\t'}"; _rec="${_rec#*$'\t'}"
        BWRAP_ARGS+=("${_rec%%$'\t'*}" "${_rec#*$'\t'}" "${_rec#*$'\t'}")
    done
}

backend_available() {
    if _probe_bwrap; then
        return 0
    fi

    # Auto mode: silent — detect_backend renders one line via
    # $_BWRAP_PROBE_REASON in the consolidated diagnostic, so a noisy
    # warning here would confuse users who end up on a working
    # landlock/firejail backend.
    # Explicit mode (SANDBOX_BACKEND=bwrap): print the full explanation.
    if [[ "${SANDBOX_BACKEND:-auto}" != "auto" && -n "${_BWRAP_PROBE_MESSAGE:-}" ]]; then
        echo "sandbox: ${_BWRAP_PROBE_MESSAGE}" >&2
    fi
    return 1
}

backend_name() {
    echo "bubblewrap"
}


backend_prepare() {
    local project_dir="$1"
    _resolve_bwrap
    BWRAP_ARGS=()
    # HOME_SEEDED_FILES staging — always initialised so backend_exec /
    # backend_dry_run can iterate the array unconditionally even when
    # the seeded-files path isn't taken (e.g. HOME_ACCESS=read/write).
    _SEED_TMPFILES=()
    _SEED_DESTS=()

    # --- Network filter ---
    # Resolve mode (open|filtered|isolated) given backend + fallback policy.
    # Sets _NETWORK_FILTER_RESOLVED, _NETWORK_FILTER_REASON,
    # _NETWORK_FILTER_HELPER. May exit on irrecoverable mismatch
    # (strict policy, or stricter with no stricter mode available).
    resolve_network_filter_mode bwrap
    # Resolve the mail-block layer (auto|on|off → on|off). Reads
    # _NETWORK_FILTER_RESOLVED so it must follow the line above.
    resolve_network_mail_block_mode
    _NETWORK_FILTER_BWRAP_PENDING=0
    _NETWORK_FILTER_PROXIED_PENDING=0
    _NETWORK_FILTER_PASTA_TCP_SPEC=""
    _NETWORK_FILTER_PASTA_UDP_SPEC=""
    case "$_NETWORK_FILTER_RESOLVED" in
        proxied)
            # Empty netns; the agent reaches the host-side HTTP CONNECT
            # + SOCKS5 daemons via two layers — bind-mounted Unix
            # sockets (host-side, --ro-bind so the agent cannot
            # unlink/replace them) plus an in-sandbox Python bridge
            # (`tools/proxy/agent-sandbox-proxy.py --bridge`) that
            # listens on the sandbox's empty netns at 127.0.0.1:44889
            # (HTTP) and :44890 (SOCKS5) and forwards into the Unix
            # sockets. Standard HTTP_PROXY/HTTPS_PROXY env handles
            # client-side proxy selection.
            BWRAP_ARGS+=(--unshare-net)
            # Per-launch socket dir under $TMPDIR. Deliberately avoids
            # $XDG_RUNTIME_DIR (typically /run/user/<uid>) because the
            # later `--tmpfs /run` would mask any bind whose path falls
            # under /run. Mirrors the chaperon FIFO location
            # (sandbox-exec.sh::_CHAPERON_DIR). The actual bind-mount
            # is added below, AFTER the `--tmpfs /tmp` + `--tmpfs /run`
            # lines, paired with the chaperon FIFO bind — same path on
            # both sides means no path-rewriting inside the helper, and
            # late ordering restores the path through the surrounding
            # tmpfs masks.
            _NETWORK_PROXY_DIR="$(mktemp -d "${_LAUNCH_TMP:-${TMPDIR:-/tmp}}/agent-sandbox-proxy-XXXXXX")"
            chmod 700 "$_NETWORK_PROXY_DIR"
            # Standard proxy env vars. NO_PROXY exempts loopback (the
            # agent's own services, e.g. a Jupyter kernel it spawns)
            # AND the bridge listener addresses themselves (so tools
            # don't recursively proxy through themselves — this last
            # bit is load-bearing).
            BWRAP_ARGS+=(--setenv HTTP_PROXY  "http://127.0.0.1:44889")
            BWRAP_ARGS+=(--setenv HTTPS_PROXY "http://127.0.0.1:44889")
            BWRAP_ARGS+=(--setenv http_proxy  "http://127.0.0.1:44889")
            BWRAP_ARGS+=(--setenv https_proxy "http://127.0.0.1:44889")
            BWRAP_ARGS+=(--setenv ALL_PROXY   "socks5h://127.0.0.1:44890")
            BWRAP_ARGS+=(--setenv all_proxy   "socks5h://127.0.0.1:44890")
            BWRAP_ARGS+=(--setenv NO_PROXY    "127.0.0.1,localhost,::1,[::1]")
            BWRAP_ARGS+=(--setenv no_proxy    "127.0.0.1,localhost,::1,[::1]")
            _NETWORK_FILTER_PROXIED_PENDING=1
            ;;
        isolated)
            BWRAP_ARGS+=(--unshare-net)
            ;;
        filtered)
            # pasta owns the netns: it spawns a new netns + user-ns,
            # provisions a tap inside, and forwards general outbound
            # TCP/UDP/DNS to the host network. bwrap then runs INSIDE
            # pasta's netns (no --unshare-net — that would create a
            # second, empty netns and break pasta's tap). The port-
            # level blocklist is enforced at pasta's own forwarding
            # boundary via the -T (TCP) and -U (UDP) flags with the
            # `~N` exclusion syntax. No nftables dependency.
            #
            # Compute the exclusion SPECs NOW so we know the final
            # pasta argv at exec time. The generator is a pure
            # function over effective_network_blocklist +
            # effective_network_exception_list.
            local _specs _line
            _specs="$(generate_pasta_port_exclusions)"
            while IFS= read -r _line; do
                case "$_line" in
                    TCP:*) _NETWORK_FILTER_PASTA_TCP_SPEC="${_line#TCP:}" ;;
                    UDP:*) _NETWORK_FILTER_PASTA_UDP_SPEC="${_line#UDP:}" ;;
                esac
            done <<< "$_specs"
            _NETWORK_FILTER_BWRAP_PENDING=1
            ;;
        open)
            : # share host network (default; no args added)
            ;;
    esac

    # --- Kernel filesystems ---
    BWRAP_ARGS+=(--proc /proc)

    # Start with bwrap's minimal devtmpfs, then bind in only the device
    # nodes the user (and admin DEVICES_BLACKLIST) approve.
    # _resolve_devices populates DEVICES_RESOLVED — see
    # sandbox-lib.sh::_resolve_devices and docs/reference/device-passthrough.md.
    # The legacy BIND_DEV_PTS=true toggle is rewritten to
    # DEVICES+=(/dev/pts) earlier in sandbox-lib.sh.
    BWRAP_ARGS+=(--dev /dev)
    _resolve_devices
    local _devnode
    for _devnode in "${DEVICES_RESOLVED[@]}"; do
        BWRAP_ARGS+=(--dev-bind "$_devnode" "$_devnode")
    done

    # /tmp isolation: default is private tmpfs. Set PRIVATE_TMP=false in
    # sandbox.conf for MPI/NCCL workloads that need shared /tmp.
    if _is_true "${PRIVATE_TMP:-true}"; then
        BWRAP_ARGS+=(--tmpfs /tmp --chmod 1777 /tmp)
    else
        BWRAP_ARGS+=(--bind /tmp /tmp)
    fi

    # --- Read-only system mounts ---
    for mount in "${READONLY_MOUNTS[@]}"; do
        if [[ -d "$mount" || -f "$mount" ]]; then
            BWRAP_ARGS+=(--ro-bind "$mount" "$mount")
        fi
    done

    # --- Slurm binary blocking ---
    # Block all Slurm submission binaries inside the sandbox.
    # The chaperon proxy (via stubs in PATH) is the only way to submit jobs.
    # Block Slurm binaries (list derived from chaperon/stubs/ + defaults)
    _build_chaperon_blocked_binaries
    for bin in "${CHAPERON_BLOCKED_BINARIES[@]}"; do
        if [[ -x "/usr/bin/$bin" ]]; then
            BWRAP_ARGS+=(--ro-bind /dev/null "/usr/bin/$bin")
        fi
    done

    # --- Mail-block layer (NETWORK_MAIL_BLOCK) ---
    # Defense-in-depth above the network filter's port-level SMTP block.
    # When resolved on:
    #   1. Bind-mount `tools/mail-block/mail-block-stub.sh` over every
    #      canonical mailer path that exists on the host (sendmail,
    #      mail, mailx, mutt, msmtp, …). Catches absolute-path
    #      invocations (e.g. `/usr/sbin/sendmail -t`). These binds go
    #      directly to absolute paths under /usr/{bin,sbin,lib} and
    #      /var/qmail/bin — none under /run or /tmp — so ordering
    #      doesn't matter and they're emitted here.
    #   2. Build a per-launch symlink farm in $_MAIL_BLOCK_STUBS_DIR
    #      (under $TMPDIR — same as the chaperon FIFO and proxy socket
    #      dirs; avoids /run/user/<uid> which the later `--tmpfs /run`
    #      would mask). The actual bind for that dir is emitted LATER,
    #      after `--tmpfs /tmp` + `--tmpfs /run`, paired with the
    #      chaperon FIFO bind, at the same path on both sides of the
    #      bwrap boundary. PATH is prepended with $_MAIL_BLOCK_STUBS_DIR
    #      so name-lookup finds the stubs first (catches Lmod-injected
    #      /app/software/<pkg>/bin/<name>, /usr/local/bin/<name>, etc.).
    # The two mechanisms compose: an attacker bypassing one still
    # hits the other.
    _MAIL_BLOCK_STUBS_DIR=""
    if [[ "${_MAIL_BLOCK_RESOLVED:-off}" == "on" ]]; then
        local _mb_stub="$SANDBOX_DIR/tools/mail-block/mail-block-stub.sh"
        if [[ ! -x "$_mb_stub" ]]; then
            echo "sandbox: WARNING — NETWORK_MAIL_BLOCK resolved to 'on' but $_mb_stub is missing or not executable; mail-block layer disabled." >&2
        else
            # (1) Absolute-path bind-mounts.
            local _mb_path
            while IFS= read -r _mb_path; do
                [[ -n "$_mb_path" ]] || continue
                if [[ -e "$_mb_path" && ! -L "$_mb_path" ]]; then
                    # Skip symlinks at the literal path — bwrap's
                    # ensure_file rejects S_IFLNK destinations.
                    BWRAP_ARGS+=(--ro-bind "$_mb_stub" "$_mb_path")
                elif [[ -L "$_mb_path" ]]; then
                    local _mb_resolved
                    _mb_resolved="$(readlink -f "$_mb_path" 2>/dev/null || true)"
                    if [[ -n "$_mb_resolved" && -e "$_mb_resolved" ]]; then
                        BWRAP_ARGS+=(--ro-bind "$_mb_stub" "$_mb_resolved")
                    fi
                fi
            done < <(_mail_block_target_paths)

            # (2) Symlink farm — bound below alongside the chaperon FIFO.
            _MAIL_BLOCK_STUBS_DIR="$(mktemp -d "${_LAUNCH_TMP:-${TMPDIR:-/tmp}}/agent-sandbox-mailblock-XXXXXX")"
            chmod 700 "$_MAIL_BLOCK_STUBS_DIR"
            local _mb_name
            for _mb_name in "${_MAIL_BLOCK_STUB_NAMES[@]}"; do
                # Symlinks point at the in-sandbox path of the stub.
                # $SANDBOX_DIR is ro-bound at the same path inside the
                # sandbox, so the absolute symlink target resolves
                # identically on both sides of the bwrap boundary.
                ln -s "$_mb_stub" "$_MAIL_BLOCK_STUBS_DIR/$_mb_name"
            done
        fi
    fi


    # Block Slurm config (leaks controller address)
    for _slurm_conf in /etc/slurm /etc/slurm-llnl; do
        if [[ -d "$_slurm_conf" ]]; then
            BWRAP_ARGS+=(--tmpfs "$_slurm_conf")
        fi
    done

    # --- Home directory ---
    # restricted/tmpwrite: tmpfs HOME + selective mounts from lists
    # read/write: bind real HOME + hide credential dirs
    if [[ "${HOME_ACCESS:-restricted}" == "restricted" || "${HOME_ACCESS}" == "tmpwrite" ]]; then
        # Blank home with tmpfs, selectively re-mount listed paths
        BWRAP_ARGS+=(--tmpfs "$HOME")

        # HOME_SEEDED_FILES: copy host file CONTENT into the tmpfs as a
        # writable file. The agent can edit it (gh auth setup-git, IDE
        # plugins, git config --global) without affecting the host file.
        # bwrap's --file FD DEST reads the data off an FD and writes a
        # regular file at DEST inside the new mount namespace, so the
        # result lives in the tmpfs and is discarded on sandbox exit.
        # The FDs are opened in backend_exec(), after sandbox-exec.sh's
        # FD-cleanup pass; here we stash temp files and emit placeholder
        # markers in BWRAP_ARGS that backend_exec() rewrites.
        local _seed_idx=0
        local seedf
        for seedf in "${HOME_SEEDED_FILES[@]}"; do
            local _src="$HOME/$seedf"
            local _dst="$HOME/$seedf"
            [[ -f "$_src" ]] || continue
            local _staged
            _staged="$(mktemp "${TMPDIR:-/tmp}/bwrap-seed.XXXXXX")"
            cp -- "$_src" "$_staged"
            chmod 600 "$_staged"
            _SEED_TMPFILES+=("$_staged")
            _SEED_DESTS+=("$_dst")
            BWRAP_ARGS+=(--file "__SEED_FD_${_seed_idx}__" "$_dst")
            _seed_idx=$((_seed_idx + 1))
        done

        _bwrap_home_list_binds
    else
        # read/write: bind real HOME, then hide credential dirs
        if [[ "${HOME_ACCESS}" == "read" ]]; then
            BWRAP_ARGS+=(--ro-bind "$HOME" "$HOME")
        else
            BWRAP_ARGS+=(--bind "$HOME" "$HOME")
        fi

        # In read mode, writable paths still need explicit rw bind
        if [[ "${HOME_ACCESS}" == "read" ]]; then
            for subdir in "${HOME_WRITABLE[@]}"; do
                local full_path="$HOME/$subdir"
                if [[ -e "$full_path" ]]; then
                    BWRAP_ARGS+=(--bind "$full_path" "$full_path")
                fi
            done
        fi

        # Always hide credential paths (_home_blocked_paths). Emitted
        # AFTER the HOME_WRITABLE binds so a writable ancestor (e.g.
        # `.config` over `.config/gh`) cannot re-expose them (bwrap:
        # later wins). Directories get a tmpfs; files get /dev/null
        # (a tmpfs cannot be mounted on a file). A symlinked file is
        # masked at its resolved path — bwrap refuses to bind onto a
        # symlink destination; reads through the link hit the mask.
        local _bp _blocked_sub
        while IFS= read -r _blocked_sub; do
            _bp="$HOME/$_blocked_sub"
            if [[ -d "$_bp" ]]; then
                BWRAP_ARGS+=(--tmpfs "$_bp")
            elif [[ -e "$_bp" ]]; then
                [[ -L "$_bp" ]] && _bp="$(readlink -f "$_bp")"
                BWRAP_ARGS+=(--ro-bind /dev/null "$_bp")
            fi
        done < <(_home_blocked_paths)
    fi

    # Sandbox install dir: read-only. Emitted here only when the project
    # lives inside it (developing agent-sandbox itself), so the later
    # writable project bind still wins for the project subtree.
    # Otherwise it is emitted AFTER the project / EXTRA_WRITABLE_PATHS
    # binds below, so a project or extra dir that CONTAINS the install
    # dir cannot make the sandbox's own scripts writable.
    local _sandbox_dir_ro_late=true
    if _path_under "$project_dir" "$SANDBOX_DIR"; then
        BWRAP_ARGS+=(--ro-bind "$SANDBOX_DIR" "$SANDBOX_DIR")
        _sandbox_dir_ro_late=false
    fi

    # Bind the project dir writable. Emitted HERE — before the
    # BLOCKED_FILES / EXTRA_BLOCKED_PATHS overlays and the .sandbox-state
    # RO-overlay below — so those protective overlays win at an
    # overlapping path (bwrap applies args left-to-right, last wins),
    # whether or not the project is under $HOME. Previously a project
    # OUTSIDE $HOME was bound later (after the overlays), which silently
    # re-exposed any BLOCKED_FILES / EXTRA_BLOCKED_PATHS that lived
    # inside the project tree. Comes after the READONLY_MOUNTS above, so
    # it still overlays a read-only ancestor correctly.
    #
    # Guard against project_dir == $HOME exactly: binding all of $HOME
    # would overlay the credential masks and tmpfs-home blank slate set
    # up above, re-exposing ~/.ssh etc. validate_project_dir already
    # rejects project_dir == $HOME; this is defense-in-depth so a bypass
    # of that check still cannot re-bind the whole home.
    if [[ "$project_dir" != "$HOME" ]]; then
        BWRAP_ARGS+=(--bind "$project_dir" "$project_dir")
    fi

    # Additional writable directories. Emitted HERE, with the project
    # bind and BEFORE every protective overlay below (BLOCKED_FILES,
    # agent config RO files, EXTRA_BLOCKED_PATHS, .sandbox-state RO), so
    # those overlays win at overlapping paths (bwrap: last wins).
    # Previously they were bound after the overlays and silently
    # re-exposed anything masked beneath them. Entries equal to or
    # above $HOME are dropped by _effective_extra_writable_paths.
    local _extra_rw
    while IFS= read -r _extra_rw; do
        if [[ -d "$_extra_rw" ]]; then
            BWRAP_ARGS+=(--bind "$_extra_rw" "$_extra_rw")
        fi
    done < <(_effective_extra_writable_paths)

    if $_sandbox_dir_ro_late; then
        BWRAP_ARGS+=(--ro-bind "$SANDBOX_DIR" "$SANDBOX_DIR")
    fi

    # read/write HOME modes: re-apply the credential masks after the
    # writable binds above, so an extra/project dir that contains one
    # of them (e.g. a project dir that is a parent of ~/.ssh's target)
    # cannot re-expose it.
    if [[ "${HOME_ACCESS:-restricted}" == "read" || "${HOME_ACCESS:-restricted}" == "write" ]]; then
        for _blocked_sub in "${_HOME_ALWAYS_BLOCKED[@]}"; do
            local _bp="$HOME/$_blocked_sub"
            [[ -e "$_bp" ]] && BWRAP_ARGS+=(--tmpfs "$_bp")
        done
    fi

    # Always-read-only $HOME paths (_HOME_ALWAYS_READONLY, e.g. the
    # sandbox's own ~/.config/agent-sandbox), every HOME_ACCESS mode.
    # Emitted AFTER all writable binds above (HOME=write, HOME_WRITABLE,
    # project dir, EXTRA_WRITABLE_PATHS) so none of them can re-expose
    # it (bwrap: later wins), and BEFORE the BLOCKED_FILES /
    # EXTRA_BLOCKED_PATHS overlays below so those still mask inside it.
    local _aro
    while IFS= read -r _aro; do
        [[ -n "$_aro" ]] && BWRAP_ARGS+=(--ro-bind "$_aro" "$_aro")
    done < <(_home_always_readonly_targets "$project_dir")

    # Agent-specific file hiding (e.g., CLAUDE.md, AGENTS.md) is handled
    # by BLOCKED_FILES, populated from agents/*/config.conf by _apply_agent_profiles().
    #
    # Two binds per BLOCKED_FILES entry to close a symlink-bypass class:
    #
    #   1. The LITERAL path. Required when an ancestor of the BLOCKED_FILE
    #      is a symlink that lives inside a writable bind. Concrete shape:
    #      ~/.claude is in HOME_WRITABLE and exists on the host as a
    #      symlink to ~/dotfiles/claude/. bwrap's `--bind ~/.claude
    #      ~/.claude` follows the source symlink and surfaces the
    #      resolved directory's contents at the literal path, so
    #      ~/.claude/CLAUDE.md inside the sandbox is a real file dentry.
    #      The literal-path mount overlays /dev/null exactly where the
    #      agent opens the file. Without this bind, mount overlays are
    #      path-keyed (not inode-keyed): a /dev/null mount at
    #      ~/dotfiles/claude/CLAUDE.md does NOT apply when the agent
    #      reaches the same inode via ~/.claude/CLAUDE.md, so the
    #      BLOCKED_FILES rule was silently bypassed.
    #
    #   2. The RESOLVED path. Required when the BLOCKED_FILE itself is
    #      a symlink (test.sh::S04). bwrap's ensure_file rejects S_IFLNK
    #      destinations with ENOTSUP, so we cannot mount on the literal
    #      symlink — readlink -f gives a real-file path bwrap can mount.
    #      Read-via-symlink follows the symlink to the resolved path and
    #      hits the /dev/null overlay there.
    #
    # Both binds are emitted unless they collapse to the same path. Two
    # binds at the same destination are accepted by bwrap (later wins),
    # but the duplicate is needless work — skip when identical. The
    # literal bind is itself skipped when the leaf is a symlink, since
    # bwrap rejects ensure_file on S_IFLNK; the resolved bind covers
    # that case.
    #
    # No [[ -e ]] guard: sandbox-lib's _ensure_blocked_files_exist (called
    # from sandbox-exec.sh before backend_prepare) has already either
    # materialized a placeholder for every entry or refused to start.
    # See #73.
    #
    # Ordering: this loop MUST run BEFORE the `--remount-ro $HOME` op
    # below. bwrap processes setup ops in order; once the tmpfs $HOME is
    # remounted read-only, a subsequent `--ro-bind /dev/null <path-under-HOME>`
    # cannot ensure_file in the RO tmpfs and the bind silently no-ops on
    # bwrap 0.9.x (ubuntu-latest's apt version) — the overlay never
    # materializes inside the sandbox. Empirically verified in
    # settylab/agent_container CI on 2026-05-27.
    local _bf_literal _bf_resolved
    for blocked in "${BLOCKED_FILES[@]}"; do
        _bf_literal="$blocked"
        _bf_resolved="$(readlink -f "$blocked")"

        if [[ ! -L "$_bf_literal" ]]; then
            BWRAP_ARGS+=(--ro-bind /dev/null "$_bf_literal")
        fi
        if [[ "$_bf_resolved" != "$_bf_literal" ]]; then
            BWRAP_ARGS+=(--ro-bind /dev/null "$_bf_resolved")
        fi
    done

    # In restricted mode, lock down the tmpfs HOME as read-only.
    # In tmpwrite mode, the tmpfs stays writable (ephemeral writes).
    # Must come AFTER the BLOCKED_FILES loop above so the per-entry
    # /dev/null binds can ensure_file in the still-RW tmpfs.
    if [[ "${HOME_ACCESS:-restricted}" == "restricted" ]]; then
        # Prepare the session registry mount point before locking HOME.
        # Without XDG_RUNTIME_DIR, the registry may reside under HOME.
        if [[ -n "${_SESS_BASE:-}" && -d "${_SESS_BASE:-}" && "$_SESS_BASE" == "$HOME/"* ]]; then
            BWRAP_ARGS+=(--dir "$_SESS_BASE")
        fi

        # Same for an EXTRA_BLOCKED_PATHS directory under HOME: its
        # `--tmpfs` mask is emitted after this remount (below), and bwrap
        # cannot create the mount point on a read-only tmpfs HOME.
        local _xb
        for _xb in "${EXTRA_BLOCKED_PATHS[@]}"; do
            if [[ -d "$_xb" && "$_xb" == "$HOME/"* ]]; then
                BWRAP_ARGS+=(--dir "$_xb")
            fi
        done

        BWRAP_ARGS+=(--remount-ro "$HOME")
    fi

    # Mount agent sandbox-config directories writable so the agent can
    # create lock files, session data, caches, etc.  Then overlay the
    # merged instruction files (CLAUDE.md, settings.json) as individual
    # read-only bind-mounts so the agent cannot modify them.
    #
    # All config dirs first, then each protected file exactly once: a
    # protected file inside a config dir bound LATER would otherwise be
    # covered by that dir's writable bind (previously papered over by
    # re-emitting every protected file after every dir, which stacked
    # one mount per enabled agent on each file).
    local _any_agent_dir=false
    for _agent_dir in "${_AGENT_SANDBOX_CONFIG_DIRS[@]:-}"; do
        if [[ -n "$_agent_dir" && -d "$_agent_dir" ]]; then
            BWRAP_ARGS+=(--bind "$_agent_dir" "$_agent_dir")
            _any_agent_dir=true
        fi
    done
    if $_any_agent_dir; then
        # Protect merged config files — agent must not modify these
        local -A _protected_seen=()
        for _protected in "${_AGENT_PROTECTED_FILES[@]:-}"; do
            [[ -n "$_protected" && -z "${_protected_seen[$_protected]:-}" ]] || continue
            _protected_seen[$_protected]=1
            if [[ -f "$_protected" ]]; then
                BWRAP_ARGS+=(--ro-bind "$_protected" "$_protected")
            fi
        done
    fi

    for blocked in "${EXTRA_BLOCKED_PATHS[@]}"; do
        if [[ -d "$blocked" ]]; then
            BWRAP_ARGS+=(--tmpfs "$blocked")
        fi
    done

    # (Project dir is bound writable earlier — before the overlays — so
    # BLOCKED_FILES / EXTRA_BLOCKED_PATHS inside it stay masked.)

    # .sandbox-state/ — chaperon-owned state subdir, RO-overlaid AFTER
    # the writable project / extra binds (path-keyed, later wins) so the
    # agent can't tamper with the chaperon's slurm-log staging area or
    # the chaperon diagnostic log. Threat-model framing + the distinction
    # from reverted PR #50 is documented at sandbox-lib.sh's
    # `.sandbox-state/` section. sandbox-exec.sh creates and sanitizes
    # the dir (_prepare_sandbox_state_dir) BEFORE backend_prepare, so it
    # always exists here; a missing dir means that step was bypassed and
    # we fail closed rather than start with a writable staging area.
    local _state_dir="$project_dir/.sandbox-state"
    if [[ ! -d "$_state_dir" || -L "$_state_dir" ]]; then
        _prepare_sandbox_state_dir "$project_dir" bwrap || exit 1
    fi
    BWRAP_ARGS+=(--ro-bind "$_state_dir" "$_state_dir")

    # Mount /run as a tmpfs, then selectively bind only what's needed.
    # Mounting all of /run exposes D-Bus, systemd user sockets, and
    # containerd sockets — allowing sandbox escape via
    # systemd-run --user.
    BWRAP_ARGS+=(--tmpfs /run)

    # Munge socket: BLOCKED inside sandbox (chaperon handles auth outside).
    # /run/munge is not mounted — hidden by the /run tmpfs above.
    # This is intentionally blocked even on compute nodes: exposing munge
    # would allow crafting arbitrary Slurm submissions that bypass the
    # chaperon and don't inherit sandbox restrictions.

    # Note: real srun is NOT exposed inside the sandbox.  The srun stub
    # proxies through the chaperon, which runs outside and has munge access.

    # nscd socket (required for user/group lookups on NFS/LDAP systems).
    # When FILTER_PASSWD is enabled, skip nscd — we overlay nsswitch.conf
    # to use "files" only, so nscd is unnecessary and would leak LDAP data.
    if [[ -d /run/nscd ]] && ! _is_true "${FILTER_PASSWD:-true}"; then
        BWRAP_ARGS+=(--ro-bind /run/nscd /run/nscd)
    fi

    # systemd-resolved stub (DNS — /etc/resolv.conf often symlinks here)
    if [[ -d /run/systemd/resolve ]]; then
        BWRAP_ARGS+=(--ro-bind /run/systemd/resolve /run/systemd/resolve)
    fi

    if [[ -L /var/run ]]; then
        BWRAP_ARGS+=(--symlink /run /var/run)
    elif [[ -d /var/run ]]; then
        BWRAP_ARGS+=(--tmpfs /var/run)
    fi

    # --- Passwd/group filtering (LDAP/AD user enumeration prevention) ---
    # Overlay /etc/passwd, /etc/group, and /etc/nsswitch.conf with filtered
    # versions containing only system accounts + current user and disable LDAP.
    if _is_true "${FILTER_PASSWD:-true}"; then
        # Fail closed: FILTER_PASSWD is a hardening setting, and a passwd
        # lacking the current user breaks getpwuid() (ssh/git) (#79).
        generate_filtered_passwd || exit 1
        if [[ -n "${_FILTERED_PASSWD:-}" && -f "${_FILTERED_PASSWD:-}" ]]; then
            BWRAP_ARGS+=(--ro-bind "$_FILTERED_PASSWD" /etc/passwd)
            BWRAP_ARGS+=(--ro-bind "$_FILTERED_GROUP" /etc/group)
            BWRAP_ARGS+=(--ro-bind "$_FILTERED_NSSWITCH" /etc/nsswitch.conf)
        fi
    fi

    BWRAP_ARGS+=(--unshare-pid)

    # IPC namespace isolation: gives sandbox its own SysV IPC + /dev/shm.
    # Disable via PRIVATE_IPC=false in sandbox.conf if you need cross-sandbox
    # or host-to-sandbox shared memory (rare — MPI within a single job is fine
    # because all ranks share the same sandbox).
    if _is_true "${PRIVATE_IPC:-true}"; then
        BWRAP_ARGS+=(--unshare-ipc)
        BWRAP_ARGS+=(--tmpfs /dev/shm --chmod 1777 /dev/shm)
    fi

    BWRAP_ARGS+=(--die-with-parent)

    # --- Seccomp filter (block io_uring, userfaultfd, kexec) ---
    # Generated at runtime because HPC nodes sharing an NFS install may
    # have different architectures (x86_64 vs aarch64) — the BPF bytecode
    # is architecture-specific.
    #
    # bwrap --seccomp FD reads raw BPF instructions from a file descriptor.
    # The FD is NOT opened here — sandbox-exec.sh closes FDs > 2 before
    # calling backend_exec().  We store the temp file path and open the FD
    # in backend_exec() just before exec.
    #
    # Null bytes in the BPF binary mean we MUST use a temp file — bash
    # variables silently truncate at \0.
    #
    # Every path that ends WITHOUT a filter warns loudly (not gated by
    # SANDBOX_QUIET): previously a missing python3 skipped the filter
    # silently, leaving io_uring / userfaultfd / TIOCSTI etc. reachable
    # with no indication.
    _SECCOMP_TMPFILE=
    local _seccomp_py="${SANDBOX_DIR}/backends/generate-seccomp.py"
    local _seccomp_skip=""
    if [[ ! -f "$_seccomp_py" ]]; then
        _seccomp_skip="generator $_seccomp_py is missing"
    elif ! command -v python3 &>/dev/null; then
        _seccomp_skip="python3 is not on PATH (needed to generate the BPF filter)"
    else
        _SECCOMP_TMPFILE="$(mktemp "${TMPDIR:-/tmp}/bwrap-seccomp.XXXXXX")"
        # ALLOW_NESTED_SANDBOX (opt-in, default off): let a nested
        # bubblewrap start by not denying mount, umount2 and pivot_root.
        local -a _seccomp_args=()
        _is_true "${ALLOW_NESTED_SANDBOX:-false}" && _seccomp_args+=(--allow-nested-sandbox)
        if python3 "$_seccomp_py" "${_seccomp_args[@]+"${_seccomp_args[@]}"}" > "$_SECCOMP_TMPFILE" 2>/dev/null; then
            local _bpf_size
            _bpf_size="$(stat -c%s "$_SECCOMP_TMPFILE" 2>/dev/null || echo 0)"
            if (( _bpf_size >= 8 )); then
                # Placeholder — replaced with real FD in backend_exec()
                BWRAP_ARGS+=(--seccomp __SECCOMP_FD__)
            else
                _seccomp_skip="the generated BPF filter is empty"
            fi
        else
            _seccomp_skip="filter generation failed ($(uname -m) unsupported?)"
        fi
        if [[ -n "$_seccomp_skip" ]]; then
            rm -f "$_SECCOMP_TMPFILE"
            _SECCOMP_TMPFILE=
        fi
    fi
    if [[ -n "$_seccomp_skip" ]]; then
        echo "sandbox: WARNING — running WITHOUT the seccomp filter: $_seccomp_skip." >&2
        echo "  io_uring, userfaultfd, kexec, bpf, mount, ioctl(TIOCSTI) and the rest of the" >&2
        echo "  denylist are NOT blocked in this session. Install python3 to restore it." >&2
    fi

    # Honor an inherited $SLURM_SUBMIT_DIR when it canonicalizes under
    # $project_dir — see sandbox-lib.sh::_resolve_inherited_cwd. Falls
    # back to $project_dir otherwise (unset, missing, or out-of-envelope).
    BWRAP_ARGS+=(--chdir "$(_resolve_inherited_cwd "$project_dir")")

    # --- Environment ---
    # Inherit the host environment, then block sensitive vars.
    # This is more robust than --clearenv + explicit passthrough,
    # which breaks whenever a new tool or module adds env vars.
    BWRAP_ARGS+=(--setenv SANDBOX_ACTIVE 1)
    BWRAP_ARGS+=(--setenv SANDBOX_BACKEND bwrap)
    BWRAP_ARGS+=(--setenv SANDBOX_PROJECT_DIR "$project_dir")
    # Prepend chaperon stubs + (optionally) mail-block stubs to PATH.
    # Mail-block first when active so its name-shadowing wins over any
    # mailer the host PATH-resolution chain would otherwise reach
    # (chaperon stubs / SANDBOX_DIR/bin / system PATH). Without an
    # active mail-block layer, the chaperon order is unchanged.
    local _mb_path_prefix=""
    if [[ "${_MAIL_BLOCK_RESOLVED:-off}" == "on" && -n "$_MAIL_BLOCK_STUBS_DIR" ]]; then
        # Same path on both sides of the bwrap boundary (see the
        # mail-block bind above), so the PATH entry resolves the symlink
        # farm whether the lookup happens inside or outside the sandbox.
        _mb_path_prefix="$_MAIL_BLOCK_STUBS_DIR:"
    fi
    BWRAP_ARGS+=(--setenv PATH "${_mb_path_prefix}$SANDBOX_DIR/chaperon/stubs:$SANDBOX_DIR/bin:${PATH}")

    # Bind-mount chaperon FIFO directory into the sandbox (writable for
    # per-request response FIFOs created by stubs)
    if [[ -n "${_CHAPERON_FIFO_DIR:-}" && -d "${_CHAPERON_FIFO_DIR:-}" ]]; then
        BWRAP_ARGS+=(--bind "$_CHAPERON_FIFO_DIR" "$_CHAPERON_FIFO_DIR")
        BWRAP_ARGS+=(--setenv _CHAPERON_FIFO_DIR "$_CHAPERON_FIFO_DIR")
    fi

    # Bind-mount proxy socket directory (proxied mode only) at the same
    # path on both sides — the in-sandbox bridge opens the same socket
    # paths the host-side server bound. Placed here, AFTER --tmpfs /tmp
    # and --tmpfs /run, so the surrounding tmpfs masks don't shadow it.
    # --ro-bind prevents the agent from unlinking/replacing the sockets
    # to MITM its own egress; Unix-socket connect needs traverse on the
    # dir, not write, so the agent can still use the proxy.
    if [[ -n "${_NETWORK_PROXY_DIR:-}" && -d "${_NETWORK_PROXY_DIR:-}" ]]; then
        BWRAP_ARGS+=(--ro-bind "$_NETWORK_PROXY_DIR" "$_NETWORK_PROXY_DIR")
    fi

    # Bind-mount mail-block symlink farm (mail-block layer 2) at the
    # same path on both sides. Same reasoning as the proxy bind: late
    # placement restores the path through `--tmpfs /tmp` (the dir lives
    # under $TMPDIR), --ro-bind keeps the agent from rewriting the
    # symlink farm. PATH is prepended with this dir (see PATH setenv
    # below) so name-resolution lands here before any host-PATH mailer.
    if [[ -n "${_MAIL_BLOCK_STUBS_DIR:-}" && -d "${_MAIL_BLOCK_STUBS_DIR:-}" ]]; then
        BWRAP_ARGS+=(--ro-bind "$_MAIL_BLOCK_STUBS_DIR" "$_MAIL_BLOCK_STUBS_DIR")
    fi

    # Live-session registry (sandbox-lib.sh §Live sessions). The default
    # location under $XDG_RUNTIME_DIR is hidden by the `--tmpfs /run`
    # above. A registry anywhere else (the $HOME fallback when there is no
    # XDG_RUNTIME_DIR) would be visible, and with a writable $HOME writable:
    # an empty tmpfs hides it. Placed late so no earlier bind shows it.
    if [[ -n "${_SESS_BASE:-}" && -d "${_SESS_BASE:-}" && "${_SESS_BASE:-}" != /run/* ]]; then
        BWRAP_ARGS+=(--tmpfs "$_SESS_BASE")
    fi


    # Agent-specific environment exports (e.g., CLAUDE_CONFIG_DIR)
    for _agent_export in "${_AGENT_ENV_EXPORTS[@]}"; do
        local _key="${_agent_export%%=*}"
        local _val="${_agent_export#*=}"
        BWRAP_ARGS+=(--setenv "$_key" "$_val")
        export "$_key=$_val"
    done

    # Warn about pattern-blocked vars (helps users diagnose missing env vars)
    _warn_pattern_blocked_vars

    for var in "${BLOCKED_ENV_VARS[@]}"; do
        _is_allowed_env "$var" || BWRAP_ARGS+=(--unsetenv "$var")
    done

    # Block credential-pattern vars (SSH_*, *_TOKEN, CI_*, etc.) from BLOCKED_ENV_PATTERNS.
    # To let a specific variable through, add it to ALLOWED_ENV_VARS.
    while IFS='=' read -r name _; do
        _is_blocked_by_pattern "$name" && BWRAP_ARGS+=(--unsetenv "$name") || true
    done < <(env)

    # Hide sandbox-setting vars (HIDE_FROM_SANDBOX) from the child.
    # Emitted AFTER the SANDBOX_* marker --setenvs on purpose: bwrap
    # applies its argv left-to-right with last-wins precedence, so an
    # admin-listed marker stays hidden. No ALLOWED_ENV_VARS exemption —
    # the list is admin-enforced (see _hide_from_sandbox_names).
    while IFS= read -r _hv; do
        BWRAP_ARGS+=(--unsetenv "$_hv")
    done < <(_hide_from_sandbox_names)

}

# backend_mount_expectations — the mounts BWRAP_ARGS asks for, one
# "<kind> <dest>" per line (kind: rw | ro | mask), for the mount guard
# (sandbox-lib.sh §Mount guard). Device nodes, /dev and /proc are left
# out. A kind may carry ":<how>", telling MOUNT_GUARD=repair how to
# re-create it: mask:null (--ro-bind /dev/null), mask:tmpfs (--tmpfs),
# ro:same / rw:same (--ro-bind / --bind of a path onto itself). Binds from
# another source are not repairable (the source is usually not visible
# inside, and a bind must come from the sandbox's own mount table). An option this parser does not know makes it print nothing (the
# guard then stays off rather than guess the argument layout).
backend_mount_expectations() {
    local -a _a=("${BWRAP_ARGS[@]}") _out=()
    local _i=0 _o _n=${#_a[@]}
    while (( _i < _n )); do
        _o="${_a[_i]}"
        case "$_o" in
            --bind|--bind-try|--dev-bind|--dev-bind-try)
                if [[ "${_a[_i+2]:-}" == /dev || "${_a[_i+2]:-}" == /dev/* ]]; then
                    :
                elif [[ "$_o" == --bind* && "${_a[_i+1]}" == "${_a[_i+2]}" ]]; then
                    _out+=("rw:same ${_a[_i+2]}")
                else
                    _out+=("rw ${_a[_i+2]}")
                fi
                _i=$((_i + 3)) ;;
            --ro-bind|--ro-bind-try)
                if [[ "${_a[_i+1]}" == /dev/null ]]; then
                    _out+=("mask:null ${_a[_i+2]}")
                elif [[ "${_a[_i+1]}" == "${_a[_i+2]}" ]]; then
                    _out+=("ro:same ${_a[_i+2]}")
                else
                    _out+=("ro ${_a[_i+2]}")
                fi
                _i=$((_i + 3)) ;;
            --tmpfs)
                [[ "${_a[_i+1]}" == /dev/* ]] || _out+=("mask:tmpfs ${_a[_i+1]}")
                _i=$((_i + 2)) ;;
            --setenv|--file|--bind-data|--ro-bind-data|--symlink|--chmod)
                _i=$((_i + 3)) ;;
            --unsetenv|--chdir|--proc|--dev|--dir|--remount-ro|--seccomp|--add-seccomp-fd|--perms|--size|--mqueue|--hostname|--uid|--gid|--lock-file|--sync-fd|--info-fd|--json-status-fd|--block-fd|--userns-block-fd|--cap-add|--cap-drop|--argv0|--exec-label|--file-label|--userns|--userns2|--pidns|--args)
                _i=$((_i + 2)) ;;
            --unshare-*|--share-net|--die-with-parent|--as-pid-1|--new-session|--clearenv|--disable-userns|--assert-userns-disabled)
                _i=$((_i + 1)) ;;
            *)
                return 0 ;;
        esac
    done
    (( ${#_out[@]} )) && printf '%s\n' "${_out[@]}"
    return 0
}

backend_exec() {
    # Scrub sensitive vars from OUR environment before exec'ing bwrap.
    # --unsetenv only cleans the child (PID 2); bwrap itself is PID 1
    # inside --unshare-pid and its /proc/1/environ retains whatever the
    # parent had.  By unsetting here, bwrap inherits a clean environment
    # and /proc/1/environ is safe.  The --unsetenv flags remain as
    # defense-in-depth.
    for _var in "${BLOCKED_ENV_VARS[@]}"; do
        _is_allowed_env "$_var" || unset "$_var" 2>/dev/null || true
    done
    # Credential-pattern vars (SSH_*, *_TOKEN, CI_*, etc.) — same set as backend_prepare
    while IFS='=' read -r _name _; do
        _is_blocked_by_pattern "$_name" && { unset "$_name" 2>/dev/null || true; } || true
    done < <(env)

    # filtered mode: pasta closes every inherited fd above 2 before it
    # starts its command, so fds opened here would reach bwrap as "Bad file
    # descriptor" (`bwrap: Can't read seccomp data`). The files are then
    # opened by a small launcher that runs INSIDE pasta (see below).
    local _via_pasta=0
    if [[ "${_NETWORK_FILTER_BWRAP_PENDING:-0}" == "1" \
          && -n "${_NETWORK_FILTER_HELPER:-}" ]]; then
        _via_pasta=1
    fi

    # Open seccomp FD now (after sandbox-exec.sh's FD cleanup) and
    # replace the placeholder with the actual FD number.
    if (( ! _via_pasta )) && [[ -n "${_SECCOMP_TMPFILE:-}" && -f "${_SECCOMP_TMPFILE:-}" ]]; then
        local _seccomp_fd
        exec {_seccomp_fd}<"$_SECCOMP_TMPFILE"
        rm -f "$_SECCOMP_TMPFILE"
        BWRAP_ARGS=("${BWRAP_ARGS[@]/__SECCOMP_FD__/$_seccomp_fd}")
    fi

    # Open HOME_SEEDED_FILES FDs (also after FD cleanup). bwrap reads
    # the bytes off each FD and creates a regular file at DEST inside
    # the sandbox's tmpfs HOME. We rm the staged temp file as soon as
    # the FD is open — the inode persists for the FD's lifetime, and
    # bwrap inherits the FD across exec.
    if (( ! _via_pasta )) && [[ ${#_SEED_TMPFILES[@]} -gt 0 ]]; then
        local _i _seed_fd
        for ((_i=0; _i<${#_SEED_TMPFILES[@]}; _i++)); do
            exec {_seed_fd}<"${_SEED_TMPFILES[$_i]}"
            rm -f "${_SEED_TMPFILES[$_i]}"
            BWRAP_ARGS=("${BWRAP_ARGS[@]/__SEED_FD_${_i}__/$_seed_fd}")
        done
    fi

    # Fork bomb defense-in-depth: set per-UID RLIMIT_NPROC before exec.
    # Inherited by bwrap and all child processes inside the sandbox.
    if [[ -n "${SANDBOX_NPROC_LIMIT:-}" ]]; then
        ulimit -u "$SANDBOX_NPROC_LIMIT" 2>/dev/null || true
    fi

    # Hidden sandbox-setting vars (HIDE_FROM_SANDBOX): scrub from OUR
    # environment too — same /proc/1/environ reasoning as the
    # BLOCKED_ENV_VARS scrub above. Placed after the ulimit block,
    # which is the last host-side consumer (SANDBOX_NPROC_LIMIT is a
    # default hide entry).
    while IFS= read -r _hv; do
        unset "$_hv" 2>/dev/null || true
    done < <(_hide_from_sandbox_names)

    # ── filtered-mode composition: pasta wraps bwrap ───────────────
    #
    # When backend_prepare resolved `filtered` mode, build a pasta
    # argv that:
    #   - excludes blocklisted outbound ports via -T ~N,~M / -U ~K
    #   - forwards DNS to the host resolver (pasta default behaviour)
    #   - then exec's bwrap inside pasta's netns (no --unshare-net —
    #     pasta already owns the netns).
    if [[ "${_NETWORK_FILTER_BWRAP_PENDING:-0}" == "1" \
          && -n "${_NETWORK_FILTER_HELPER:-}" ]]; then
        local _pasta="$_NETWORK_FILTER_HELPER"

        # Only pasta is ever resolved as the filtered-mode helper
        # (_resolve_network_helper); slirp4netns-only hosts go through
        # the normal NETWORK_FILTER_FALLBACK policy instead.

        local _pasta_args=(--foreground --quiet)
        if [[ -n "${_NETWORK_FILTER_PASTA_TCP_SPEC:-}" ]]; then
            _pasta_args+=(-T "$_NETWORK_FILTER_PASTA_TCP_SPEC")
        fi
        if [[ -n "${_NETWORK_FILTER_PASTA_UDP_SPEC:-}" ]]; then
            _pasta_args+=(-U "$_NETWORK_FILTER_PASTA_UDP_SPEC")
        fi
        # The launcher runs inside pasta, opens the seccomp and seed files
        # there (fds do not survive pasta), swaps the __*_FD__ placeholders
        # for the fd numbers, removes the staged files and execs bwrap.
        # The paths travel in variables that the launcher unsets before
        # bwrap (and so the sandbox) can see them.
        local _launcher='_f=${_ASB_SECCOMP_FILE:-}; _s=${_ASB_SEED_FILES:-}
unset _ASB_SECCOMP_FILE _ASB_SEED_FILES
a=("$@")
if [[ -n $_f ]]; then
    exec {_sfd}<"$_f" || exit 1
    rm -f "$_f"
    a=("${a[@]/__SECCOMP_FD__/$_sfd}")
fi
_i=0
while IFS= read -r _p; do
    [[ -n $_p ]] || continue
    exec {_sd}<"$_p" || exit 1
    rm -f "$_p"
    a=("${a[@]/__SEED_FD_${_i}__/$_sd}")
    _i=$(( _i + 1 ))
done <<<"$_s"
exec "${a[@]}"'
        local _seed_list=""
        if [[ ${#_SEED_TMPFILES[@]} -gt 0 ]]; then
            _seed_list="$(printf '%s\n' "${_SEED_TMPFILES[@]}")"
        fi
        _ASB_SECCOMP_FILE="${_SECCOMP_TMPFILE:-}" _ASB_SEED_FILES="$_seed_list" \
        _exec_or_run_sandbox "$_pasta" "${_pasta_args[@]}" -- \
            bash -c "$_launcher" _asb_launcher "$BWRAP" "${BWRAP_ARGS[@]}" -- "$@"
        exit $?
    fi

    # ── proxied-mode composition: in-sandbox bridge wraps agent ────
    #
    # The host-side proxy daemon was spawned by sandbox-exec.sh BEFORE
    # backend_exec, listening on Unix sockets in $_NETWORK_PROXY_DIR.
    # The dir is `--ro-bind`'d at the same path on both sides of the
    # bwrap boundary (mirrors the chaperon FIFO pattern), so the bridge
    # opens the same `$_NETWORK_PROXY_DIR/http.sock` path that the
    # host-side server bound. The in-sandbox bridge listens on
    # TCP 127.0.0.1:44889 / :44890 and forwards bytes into the
    # bind-mounted Unix sockets. The agent runs as the bridge's child
    # and uses HTTP_PROXY / HTTPS_PROXY / ALL_PROXY to reach the bridge.
    if [[ "${_NETWORK_FILTER_PROXIED_PENDING:-0}" == "1" ]]; then
        _exec_or_run_sandbox "$BWRAP" "${BWRAP_ARGS[@]}" -- \
            python3 "$SANDBOX_DIR/tools/proxy/agent-sandbox-proxy.py" \
                --bridge \
                --socket-dir "$_NETWORK_PROXY_DIR" \
                --http-port 44889 \
                --socks-port 44890 \
                -- "$@"
        exit $?
    fi

    _exec_or_run_sandbox "$BWRAP" "${BWRAP_ARGS[@]}" -- "$@"
    exit $?
}

backend_dry_run() {
    echo "# Backend: bubblewrap"
    echo "# Binary: $BWRAP"
    if [[ "${_NETWORK_FILTER_BWRAP_PENDING:-0}" == "1" \
          && -n "${_NETWORK_FILTER_HELPER:-}" ]]; then
        echo "# Network filter: filtered mode (pasta -T port-exclusions) — wrapping bwrap"
        echo "# pasta:    $_NETWORK_FILTER_HELPER"
        echo "# TCP excl: ${_NETWORK_FILTER_PASTA_TCP_SPEC:-(none)}"
        echo "# UDP excl: ${_NETWORK_FILTER_PASTA_UDP_SPEC:-(none)}"
        printf '%s \\\n' "$_NETWORK_FILTER_HELPER"
        printf '  --foreground --quiet \\\n'
        [[ -n "${_NETWORK_FILTER_PASTA_TCP_SPEC:-}" ]] && \
            printf '  -T %s \\\n' "$_NETWORK_FILTER_PASTA_TCP_SPEC"
        [[ -n "${_NETWORK_FILTER_PASTA_UDP_SPEC:-}" ]] && \
            printf '  -U %s \\\n' "$_NETWORK_FILTER_PASTA_UDP_SPEC"
        printf '  -- \\\n'
    fi
    if [[ "${_NETWORK_FILTER_PROXIED_PENDING:-0}" == "1" ]]; then
        echo "# Network filter: proxied mode (host-side HTTP+SOCKS daemon)"
        echo "# proxy:     $SANDBOX_DIR/tools/proxy/agent-sandbox-proxy.py"
        echo "# sockets:   $_NETWORK_PROXY_DIR (--ro-bind, same path inside sandbox)"
        echo "# in-sandbox bridge: 127.0.0.1:44889 (HTTP), 127.0.0.1:44890 (SOCKS5)"
    fi
    if [[ "${_MAIL_BLOCK_RESOLVED:-off}" == "on" ]]; then
        echo "# Mail-block: on (${_MAIL_BLOCK_REASON:-})"
        echo "# stub:       $SANDBOX_DIR/tools/mail-block/mail-block-stub.sh"
        [[ -n "${_MAIL_BLOCK_STUBS_DIR:-}" ]] && \
            echo "# stubs dir:  $_MAIL_BLOCK_STUBS_DIR (--ro-bind, same path inside sandbox; PATH-prefixed)"
    fi
    printf '%s \\\n' "$BWRAP"
    for arg in "${BWRAP_ARGS[@]}"; do
        printf '  %s \\\n' "$arg"
    done
    if [[ "${_NETWORK_FILTER_PROXIED_PENDING:-0}" == "1" ]]; then
        printf '  -- python3 %s --bridge --socket-dir %s \\\n' \
            "$SANDBOX_DIR/tools/proxy/agent-sandbox-proxy.py" \
            "$_NETWORK_PROXY_DIR"
        printf '    --http-port 44889 --socks-port 44890 -- %s\n' "$*"
    else
        printf '  -- %s\n' "$*"
    fi
    # Clean up seccomp temp file (dry-run doesn't exec)
    [[ -n "${_SECCOMP_TMPFILE:-}" ]] && rm -f "$_SECCOMP_TMPFILE" 2>/dev/null || true
    # Clean up HOME_SEEDED_FILES staged temp files (dry-run doesn't exec)
    if [[ ${#_SEED_TMPFILES[@]} -gt 0 ]]; then
        local _f
        for _f in "${_SEED_TMPFILES[@]}"; do
            rm -f "$_f" 2>/dev/null || true
        done
    fi
    # Clean up mail-block stubs dir (dry-run doesn't exec; sandbox-exec.sh
    # trap covers the exec path).
    if [[ -n "${_MAIL_BLOCK_STUBS_DIR:-}" ]]; then
        rm -rf "$_MAIL_BLOCK_STUBS_DIR" 2>/dev/null || true
    fi
}
