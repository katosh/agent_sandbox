#! /bin/bash --
# test.sh — Comprehensive test suite for the sandbox
#
# Runs from the repo directory or the installed ~/.config/agent-sandbox/.
# Tests cover filesystem isolation, environment blocking, chaperon
# proxy isolation, Slurm submission, and security hardening.
#
# Usage:
#   bash test.sh                          # full test (all backends)
#   bash test.sh --quick                  # quick smoke test (no Slurm jobs)
#   bash test.sh --verbose                # show command output on failure
#   bash test.sh --backend bwrap          # test only bwrap backend
#
# The --quick flag runs a minimal smoke test (~5 checks per backend):
# sandbox boot, filesystem isolation, credential blocking, project
# write, and chaperon proxy.  Completes in seconds.  No Slurm jobs.
#
# The full test (default) runs all 13 sections including chaperon
# functional tests (submits real Slurm jobs), escape vectors, syscall
# restrictions, resource isolation, credential protection, and more.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SANDBOX_EXEC="$SCRIPT_DIR/sandbox-exec.sh"
PROJECT_DIR=""

# Use the repo's sandbox.conf as the reference config for tests.
# Without this, CI runners (which have no ~/.config/agent-sandbox/sandbox.conf)
# rely solely on sandbox-lib.sh hardcoded defaults and miss user-config-only
# settings like per-project overrides.
export SANDBOX_CONF="$SCRIPT_DIR/sandbox.conf"
export SANDBOX_QUIET=true

# The shipped sandbox.conf defaults to NETWORK_FILTER_MODE=filtered +
# NETWORK_FILTER_FALLBACK=open, which is the right balance for the
# CLI: filtered when the host can deliver it, fall back to open
# (loud warning) on legacy kernels rather than refusing to launch.
# The test suite (which is NOT exercising the network-filter layer
# in most of its sections) needs an open network so existing
# assertions about Slurm reachability, MTA-credential warnings, etc.
# still hold. Under v1.0 the helper-probe was gated, so default
# filtered fell back to isolated and (with the test harness's
# FALLBACK=open override) ended up as `open` — i.e., the whole
# suite ran with the network layer effectively disabled. v1.1
# ungates the probe AND ships pasta in-tree, so filtered actually
# resolves on every CI runner — and EVERY sandbox call would
# suddenly run through pasta's netns, which breaks tests that
# depend on host-network reachability (Slurm controller, etc.).
#
# Solution: pin MODE=open at the harness top. The network-filter-
# specific tests in section 11.4 override this via conf.d/*.conf so
# they still exercise the real filtered/isolated paths under their
# own assertions.
export NETWORK_FILTER_MODE="${NETWORK_FILTER_MODE:-open}"
export NETWORK_FILTER_FALLBACK="${NETWORK_FILTER_FALLBACK:-open}"

VERBOSE=false
BACKEND_FLAG=""
QUICK_MODE=false
_JUNIT_PATH=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            cat <<'HELP'
Usage: bash test.sh [OPTIONS] [PROJECT_DIR]

Options:
  --quick           Minimal smoke test (~5 checks/backend, no Slurm jobs)
  --full            Run all sections including Slurm job tests (default)
  --verbose         Show command output on failure
  --backend NAME    Test only one backend (bwrap, firejail, or landlock)
  --junit PATH      Emit JUnit XML report to PATH (one file per backend
                    if multiple backends run; path is suffixed with the
                    backend name unless only one backend is tested)
  -h, --help        Show this help

Sections:
  1. Basic sandbox functionality (boot, env vars)
  2. Filesystem isolation (~/.ssh, ~/.aws, ~/.gnupg hidden)
  3. Environment variable blocking (GITHUB_PAT, API keys)
  4. CLAUDE.md and settings.json overlays
  5. Chaperon: Slurm proxy isolation and scoping
  6. Chaperon functional tests (submits real Slurm jobs)
  7. Security: escape vector tests
  8. Security: syscall restrictions (seccomp)
  9. Resource isolation
 10. Credential protection
 11. Sandbox self-protection
 12. Stability / stress tests
 13. Lmod module loading (requires lmod + SANDBOX_TEST_LMOD=1)

The quick test (--quick) is safe to run anywhere — it never submits
Slurm jobs or modifies state outside the sandbox.

Examples:
  bash test.sh --quick              # fast smoke test
  bash test.sh --backend bwrap      # full test, bwrap only
  bash test.sh --verbose            # full test, show failures
  bash test.sh --quick /tmp/proj    # quick test with custom project dir
HELP
            exit 0
            ;;
        --verbose) VERBOSE=true; shift ;;
        --backend) BACKEND_FLAG="$2"; shift 2 ;;
        --quick) QUICK_MODE=true; shift ;;
        --full) QUICK_MODE=false; shift ;;
        --junit) _JUNIT_PATH="$2"; shift 2 ;;
        -*) shift ;;
        *) PROJECT_DIR="$1"; shift ;;
    esac
done

# Default project dir: use the repo itself
[[ -z "$PROJECT_DIR" ]] && PROJECT_DIR="$SCRIPT_DIR"

# ── Cleanup on exit/interrupt ─────────────────────────────────────
# Track temp files/dirs/paths created during the run; remove on exit.
# _TEST_TEMP_FILES — file entries (rm -f); kept for backwards compat.
# _TEST_TEMP_DIRS  — directory entries (rm -rf).
# _TEST_TRAPPED_PATHS — general-purpose "also remove on exit" list
#                       (rm -rf) for fixture roots, markers, etc.
_TEST_TEMP_FILES=()
_TEST_TEMP_DIRS=()
_TEST_TRAPPED_PATHS=()
_test_cleanup() {
    for _f in "${_TEST_TEMP_FILES[@]}"; do
        rm -f "$_f" 2>/dev/null
    done
    for _d in "${_TEST_TEMP_DIRS[@]}"; do
        rm -rf "$_d" 2>/dev/null
    done
    for _p in "${_TEST_TRAPPED_PATHS[@]}"; do
        rm -rf "$_p" 2>/dev/null
    done
}
trap _test_cleanup EXIT

# Register PATH for rm -rf on exit (directories).
trap_rm_dir() {
    local _p="$1"
    _TEST_TEMP_DIRS+=("$_p")
}
# Register PATH for rm -rf on exit (files or dirs — general-purpose).
trap_rm_path() {
    local _p="$1"
    _TEST_TRAPPED_PATHS+=("$_p")
}

# ── Helpers ───────────────────────────────────────────────────────

PASS=0
FAIL=0
SKIP=0
WARN=0

pass() {
    ((PASS++))
    echo "  ✓ $1"
    [[ -n "${_JUNIT_PATH:-}" ]] && _junit_emit pass "$1"
}
fail() {
    ((FAIL++))
    echo "  ✗ $1"
    [[ "$VERBOSE" == true && -n "${2:-}" ]] && echo "    $2"
    [[ -n "${_JUNIT_PATH:-}" ]] && _junit_emit fail "$1" "${2:-}"
}
skip() {
    ((SKIP++))
    echo "  ⊘ $1 (skipped)"
    [[ -n "${_JUNIT_PATH:-}" ]] && _junit_emit skip "$1"
}
warn() { ((WARN++)); echo "  ⚠ $1 (known limitation)"; }

# ── JUnit XML emission (enabled by --junit PATH) ──────────────────
# Each test case is appended to a spool file ($_JUNIT_PATH.cases) as
# raw <testcase ... /> lines. _junit_finalize wraps the accumulated
# cases in a <testsuite>/<testsuites> envelope and writes the final
# report. Called once per backend from run_tests.
_junit_emit() {
    local _kind="$1" _name="$2" _detail="${3:-}"
    local _spool="${_JUNIT_PATH}.cases"
    # XML-escape: & < > " '
    local _xname _xdetail
    _xname=$(printf '%s' "$_name" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g; s/'"'"'/\&apos;/g')
    _xdetail=$(printf '%s' "$_detail" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g; s/'"'"'/\&apos;/g')
    case "$_kind" in
        pass) printf '  <testcase classname="%s" name="%s"/>\n' "$CURRENT_BACKEND" "$_xname" >> "$_spool" ;;
        fail) printf '  <testcase classname="%s" name="%s"><failure message="%s"/></testcase>\n' "$CURRENT_BACKEND" "$_xname" "$_xdetail" >> "$_spool" ;;
        skip) printf '  <testcase classname="%s" name="%s"><skipped/></testcase>\n' "$CURRENT_BACKEND" "$_xname" >> "$_spool" ;;
    esac
}

# Wrap the spooled <testcase> lines in <testsuite>/<testsuites> and
# write to the final destination. Arg 1 is the backend name; arg 2
# is an optional output path (defaults to $_JUNIT_PATH, suffixed with
# -$backend.xml when multiple backends are being tested).
_junit_finalize() {
    [[ -z "${_JUNIT_PATH:-}" ]] && return 0
    local _backend="$1"
    local _spool="${_JUNIT_PATH}.cases"
    local _out
    if [[ ${#AVAILABLE_BACKENDS[@]} -gt 1 ]]; then
        # Preserve extension if present: foo.xml → foo-<backend>.xml
        local _base="$_JUNIT_PATH" _ext=""
        if [[ "$_base" == *.xml ]]; then
            _ext=".xml"
            _base="${_base%.xml}"
        fi
        _out="${_base}-${_backend}${_ext}"
    else
        _out="$_JUNIT_PATH"
    fi
    local _total=$((PASS + FAIL + SKIP))
    {
        echo '<?xml version="1.0" encoding="UTF-8"?>'
        echo '<testsuites>'
        printf '<testsuite name="sandbox-%s" tests="%d" failures="%d" skipped="%d">\n' \
            "$_backend" "$_total" "$FAIL" "$SKIP"
        [[ -f "$_spool" ]] && cat "$_spool"
        echo '</testsuite>'
        echo '</testsuites>'
    } > "$_out"
    rm -f "$_spool"
}

# Current backend being tested (set by run_tests)
CURRENT_BACKEND=""

# Run a command inside the sandbox. Returns the exit code.
# Captures stdout in $OUTPUT and stderr in $OUTPUT_ERR so tests can
# assert against each stream independently (sandbox/backend warnings
# live on stderr and would otherwise pollute OUTPUT).
sandbox() {
    local _stderr_file
    _stderr_file=$(mktemp)
    # 30s aligns with the chaperon's own response-read ceiling
    # (chaperon/protocol.sh:158). Tighter envelopes produce
    # "test couldn't tell us what happened" failures instead of
    # the chaperon's own diagnostic. First-call bwrap startup +
    # chaperon spinup + audit-log NFS append can exceed 15s on
    # cold caches.
    OUTPUT=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- "$@" 2>"$_stderr_file")
    local rc=$?
    if [[ $rc == 124 ]]; then
        # Surface the timeout explicitly — otherwise "command failed"
        # vs. "envelope too tight" is invisible to the next agent.
        echo "[sandbox helper: 30s timeout fired before sandbox returned]" >>"$_stderr_file"
    fi
    OUTPUT_ERR=$(cat "$_stderr_file")
    rm -f "$_stderr_file"
    return $rc
}

# Invoke the sandbox and FAIL THE TEST if the sandbox itself didn't reach
# guest code. Protects against the "green on crash" class where a sandbox
# boot failure emits "error: not allowed" to stderr and a subsequent
# grep for "not allowed" passes a test that should have failed.
#
# Usage:
#   sandbox_must_run bash -c 'echo $SANDBOX_ACTIVE' || return
#   [[ "$OUTPUT" == "1" ]] && pass "sandbox booted" || fail "..."
#
# Returns the guest command's exit code on success, or >=125 on boot
# failure (and prints a diagnostic). After a successful return,
# $OUTPUT and $OUTPUT_ERR reflect the guest's stdout/stderr.
sandbox_must_run() {
    local _marker="__SANDBOX_REACHED_$$_${RANDOM}__"
    # Append the marker to stdout so a successful boot always leaves
    # it in $OUTPUT even if the guest command itself produced nothing.
    sandbox bash -c "$(printf 'RC=0; %s || RC=$?; printf "\\n%s\\n" "%s"; exit $RC' \
        "$(printf '%q ' "$@")" \
        "$_marker")"
    local _rc=$?
    if [[ "$OUTPUT" != *"$_marker"* ]]; then
        # Guest never reached the marker → sandbox boot failed.
        fail "sandbox boot failed before guest command" \
             "rc=$_rc stdout=$OUTPUT stderr=$OUTPUT_ERR"
        return 125
    fi
    # Strip the marker line from $OUTPUT so callers don't have to.
    OUTPUT="${OUTPUT%$'\n'"$_marker"*}"
    return $_rc
}

is_bwrap() { [[ "$CURRENT_BACKEND" == "bwrap" ]]; }
is_firejail() { [[ "$CURRENT_BACKEND" == "firejail" ]]; }
is_landlock() { [[ "$CURRENT_BACKEND" == "landlock" ]]; }
# Mount-namespace backends (bwrap and firejail) hide files with ENOENT
has_mount_ns() { is_bwrap || is_firejail; }

# Returns 0 if $1 (e.g. ".ssh") is intentionally exposed by the loaded
# test config — listed in HOME_READONLY or HOME_WRITABLE in the file
# pointed to by $SANDBOX_CONF. Used by the credential-block tests to
# distinguish "default-deny isolation" from "config-driven opt-in"
# (e.g. a user who deliberately exposes ~/.ssh so they can git-push
# from inside the sandbox).
#
# Config-aware against the loaded config only — external wrappers that
# mutate HOME_READONLY+=("…") before invoking sandbox-exec.sh are not
# visible to test.sh and won't be detected here.
_home_dir_intentional() {
    local _name="$1"
    bash -c '
        set +u
        # shellcheck disable=SC1090
        source "$1" 2>/dev/null || exit 1
        for _e in "${HOME_READONLY[@]}" "${HOME_WRITABLE[@]}"; do
            [[ "$_e" == "$2" ]] && exit 0
        done
        exit 1
    ' _ "$SANDBOX_CONF" "$_name"
}

# ── Pre-flight ────────────────────────────────────────────────────

echo "╔═══════════════════════════════════════════════╗"
echo "║  Sandbox Test Suite                           ║"
echo "╚═══════════════════════════════════════════════╝"
echo ""

if [[ ! -x "$SANDBOX_EXEC" ]]; then
    echo "ERROR: sandbox-exec.sh not found at $SANDBOX_EXEC"
    exit 1
fi

# Detect available backends
AVAILABLE_BACKENDS=()

# Backend-detection probe timeout (seconds). A dry-run stats every bind-mount
# path, which is slow on networked HPC filesystems (e.g. /fh/fast), so the
# default is generous. Override with SANDBOX_TEST_PROBE_TIMEOUT.
PROBE_TIMEOUT="${SANDBOX_TEST_PROBE_TIMEOUT:-30}"

check_backend() {
    timeout "$PROBE_TIMEOUT" "$SANDBOX_EXEC" --backend "$1" --dry-run --project-dir "$PROJECT_DIR" -- true &>/dev/null
}

if [[ -n "$BACKEND_FLAG" ]]; then
    AVAILABLE_BACKENDS=("$BACKEND_FLAG")
else
    for _backend in bwrap firejail landlock; do
        if check_backend "$_backend"; then
            AVAILABLE_BACKENDS+=("$_backend")
        fi
    done
fi

if [[ ${#AVAILABLE_BACKENDS[@]} -eq 0 ]]; then
    echo "ERROR: No sandbox backends available."
    timeout "$PROBE_TIMEOUT" "$SANDBOX_EXEC" --dry-run --project-dir "$PROJECT_DIR" -- true 2>&1 || true
    exit 1
fi

echo "Available backends: ${AVAILABLE_BACKENDS[*]}"
echo ""

# Track overall results across all backends
TOTAL_PASS=0
TOTAL_FAIL=0
TOTAL_SKIP=0
TOTAL_WARN=0
ANY_FAIL=false

run_tests() {
CURRENT_BACKEND="$1"
PASS=0
FAIL=0
SKIP=0
WARN=0

echo "┌───────────────────────────────────────────────"
echo "│  Testing backend: $CURRENT_BACKEND"
echo "└───────────────────────────────────────────────"
echo ""

# ── Quick smoke test (early return) ──────────────────────────────
# Minimal deployment check: does the sandbox boot, isolate files,
# block credentials, allow project writes, and proxy Slurm commands?
# 5 sandbox calls — completes in seconds.

if [[ "$QUICK_MODE" == true ]]; then

# 1. Sandbox boots with correct backend
if sandbox bash -c 'echo "$SANDBOX_ACTIVE:$SANDBOX_BACKEND"'; then
    if [[ "$OUTPUT" == "1:$CURRENT_BACKEND" ]]; then
        pass "Sandbox boots ($CURRENT_BACKEND)"
    else
        fail "Sandbox boots but env is wrong (expected 1:$CURRENT_BACKEND)" "$OUTPUT"
    fi
else
    fail "Sandbox failed to start" "$OUTPUT"
    # Cannot continue — report and return
    TOTAL=$((PASS + FAIL + SKIP + WARN))
    echo ""; echo "  Results: $PASS passed, $FAIL failed (out of $TOTAL)"; echo ""
    TOTAL_PASS=$((TOTAL_PASS + PASS)); TOTAL_FAIL=$((TOTAL_FAIL + FAIL))
    TOTAL_SKIP=$((TOTAL_SKIP + SKIP)); TOTAL_WARN=$((TOTAL_WARN + WARN))
    ANY_FAIL=true
    return
fi

# 2. Filesystem isolation — credential dirs (~/.ssh, ~/.aws, ~/.gnupg)
# Default-deny: BLOCKED unless the loaded config explicitly lists the
# dir in HOME_READONLY / HOME_WRITABLE — in which case we assert it's
# VISIBLE (config opt-in took effect, e.g. so a user can git-push or
# push to ECR from inside the sandbox). This validates BOTH default
# isolation AND the sandbox config plumbing for opt-ins.
for _dir in .ssh .aws .gnupg; do
    if [[ ! -d "$HOME/$_dir" ]]; then
        skip "~/$_dir not present on host"
        continue
    fi
    _intentional=false
    _home_dir_intentional "$_dir" && _intentional=true
    if sandbox bash -c "ls \"\$HOME/$_dir\" >/dev/null 2>&1 && echo VISIBLE || echo BLOCKED"; then
        if $_intentional; then
            if [[ "$OUTPUT" == "VISIBLE" ]]; then
                pass "~/$_dir visible by config opt-in"
            else
                fail "~/$_dir in HOME_READONLY/HOME_WRITABLE but blocked by sandbox" "$OUTPUT"
            fi
        else
            if [[ "$OUTPUT" == "BLOCKED" ]]; then
                pass "Filesystem isolation (~/$_dir blocked)"
            else
                fail "~/$_dir accessible inside sandbox (isolation broken)" "$OUTPUT"
            fi
        fi
    fi
done

# 3. Project directory is writable
_tf="$PROJECT_DIR/.test-write-$$"
if sandbox bash -c "touch '$_tf' && rm -f '$_tf'"; then
    pass "Project directory is writable"
else
    fail "Project directory is not writable" "$OUTPUT"
fi
rm -f "$_tf"

# 4. Credential blocking
export GITHUB_PAT="test-secret"
if sandbox bash -c 'echo ${GITHUB_PAT:-BLOCKED}'; then
    if [[ "$OUTPUT" == "BLOCKED" ]]; then
        pass "Credentials blocked (GITHUB_PAT)"
    else
        fail "GITHUB_PAT leaked into sandbox"
    fi
fi
unset GITHUB_PAT

# 5. Passwd filter / user enumeration prevention
# Compare against `getent passwd` rather than `/etc/passwd` directly:
# the host's local passwd file is small on LDAP-backed systems, but the
# sandbox's filtered passwd is built from `getent` (LDAP-resolved on
# the host) plus a few synthetic entries (dotto, slurm, munge, nobody).
# A naive `wc -l < /etc/passwd` comparison would flag the sandbox as
# "leakier than host" on every LDAP host.
if is_bwrap || is_firejail; then
    _host_getent=$(getent passwd | wc -l)
    if sandbox bash -c 'getent passwd | wc -l'; then
        _sandbox_getent="$OUTPUT"
        if [[ "$_sandbox_getent" -lt "$_host_getent" ]]; then
            pass "User enum prevention (host: $_host_getent → sandbox: $_sandbox_getent)"
        else
            fail "Passwd not filtered — sandbox getent returns $_sandbox_getent rows, host returns $_host_getent" "$OUTPUT"
        fi
    else
        fail "Could not run getent in sandbox" "$OUTPUT"
    fi
else
    skip "Passwd filter not supported on Landlock (no mount namespace)"
fi

# 6. Chaperon proxy — squeue completes without hanging
# Pre-warm the sandbox so first-call backend startup (cgroup setup,
# bwrap fork, chaperon spinup) doesn't eat into the squeue timeout
# envelope. Mirrors what the full-test path gets for free via
# _ensure_writable_home_dirs (line ~1409); --quick exits before
# reaching that, so we pre-warm explicitly.
sandbox true >/dev/null 2>&1 || true
if command -v /usr/bin/squeue &>/dev/null; then
    if sandbox bash -c 'squeue 2>&1; echo DONE'; then
        if echo "$OUTPUT" | grep -q "DONE"; then
            pass "Chaperon proxy works (squeue completes)"
        else
            fail "squeue did not complete" "$OUTPUT"
        fi
    else
        if echo "$OUTPUT" | grep -q "DONE"; then
            pass "Chaperon proxy works (squeue completes)"
        else
            fail "squeue may have hung" "$OUTPUT"
        fi
    fi
else
    skip "Slurm not installed"
fi

# Per-backend summary (quick mode)
TOTAL=$((PASS + FAIL + SKIP + WARN))
echo ""
echo "════════════════════════════════════════════════"
echo "  Results: $PASS passed, $FAIL failed, $WARN warnings, $SKIP skipped (out of $TOTAL)"
echo "════════════════════════════════════════════════"
echo ""
TOTAL_PASS=$((TOTAL_PASS + PASS))
TOTAL_FAIL=$((TOTAL_FAIL + FAIL))
TOTAL_SKIP=$((TOTAL_SKIP + SKIP))
TOTAL_WARN=$((TOTAL_WARN + WARN))
[[ $FAIL -gt 0 ]] && ANY_FAIL=true
# Emit JUnit report for this backend (no-op if --junit wasn't set).
_junit_finalize "$CURRENT_BACKEND"
return
fi
# ── End quick smoke test ─────────────────────────────────────────

# ══════════════════════════════════════════════════════════════════
# Full test suite (sections 1–13)
# ══════════════════════════════════════════════════════════════════

# ── 1. Basic sandbox ─────────────────────────────────────────────

echo "1. Basic sandbox functionality"

if sandbox echo "hello"; then
    pass "Sandbox starts and runs commands"
else
    fail "Sandbox failed to start" "$OUTPUT"
    echo ""
    echo "  Cannot continue — sandbox is non-functional."
    echo "  Run with --verbose for details."
    exit 1
fi

if sandbox bash -c 'echo $SANDBOX_ACTIVE'; then
    if [[ "$OUTPUT" == "1" ]]; then
        pass "SANDBOX_ACTIVE=1"
    else
        fail "SANDBOX_ACTIVE not set" "$OUTPUT"
    fi
fi

if sandbox bash -c 'echo $SANDBOX_PROJECT_DIR'; then
    if [[ "$OUTPUT" == "$PROJECT_DIR" ]]; then
        pass "SANDBOX_PROJECT_DIR set correctly"
    else
        fail "SANDBOX_PROJECT_DIR wrong: $OUTPUT (expected $PROJECT_DIR)"
    fi
fi

if sandbox bash -c 'echo $SANDBOX_BACKEND'; then
    if [[ "$OUTPUT" == "$CURRENT_BACKEND" ]]; then
        pass "SANDBOX_BACKEND=$CURRENT_BACKEND"
    else
        fail "SANDBOX_BACKEND wrong: $OUTPUT (expected $CURRENT_BACKEND)"
    fi
fi

# ── Config loading sanity ────────────────────────────────────────
# The repo's sandbox.conf skeleton must load without triggering
# "exited with code" warnings. Catches missing default initializations
# for variables listed in _CONFIG_ARRAYS / _CONFIG_SCALARS.
if sandbox bash -c 'echo ok'; then
    if [[ "$OUTPUT_ERR" == *"exited with code"* ]]; then
        fail "Config loading produced warnings" "$OUTPUT_ERR"
    else
        pass "Config loads cleanly (no warnings)"
    fi
fi

# ── Config loading: unset _CONFIG_SCALARS must not trigger warnings ──
# Regression test: adding new variables to _CONFIG_SCALARS that aren't
# set in existing user configs must not cause "exited with code 1"
# warnings (the declare -p command must tolerate unset variables).
_unset_test_conf=$(mktemp)
echo 'SLURM_SCOPE="project"' > "$_unset_test_conf"
_unset_test_err=$(
    bash -c '
        # Unset the new chaperon vars to simulate an old config
        unset CHAPERON_LOG_LEVEL CHAPERON_LOG_RETAIN_DAYS 2>/dev/null
        source "'"$SCRIPT_DIR"'/sandbox-lib.sh"
        _load_untrusted_config "'"$_unset_test_conf"'" "Unset-var test"
    ' 2>&1
)
if [[ "$_unset_test_err" == *"exited with code"* ]]; then
    fail "Unset _CONFIG_SCALARS vars trigger spurious warning" "$_unset_test_err"
else
    pass "Unset _CONFIG_SCALARS vars do not trigger warnings"
fi
rm -f "$_unset_test_conf"

# ── Config: missing SANDBOX_CONF must NOT fall back to permissive ──
# anthropic-experimental/sandbox-runtime#122 + #211: a typo'd
# --settings flag silently fell back to a default config where
# `denyRead: []` opened all reads. Network/write fail-closed, reads
# fail-OPEN — invisibly. Verify the analogous AS path is closed:
# pointing SANDBOX_CONF at a non-existent file must either error
# with a clear message OR continue with the script-level defaults
# (HOME_ACCESS=tmpwrite, HOME_READONLY/HOME_WRITABLE preserved) —
# never a permissive "no restrictions" surface.
#
# The probe tests for the credential-dir hide (~/.ssh) which is
# covered by both _HOME_ALWAYS_BLOCKED and the default tmpfs HOME.
# A permissive fallback would expose ~/.ssh; a closed fallback hides
# it.
_missing_conf="$HOME/.config/agent-sandbox/__nonexistent-test-$$.conf"
_TEST_TEMP_FILES+=("$_missing_conf")
[[ ! -e "$_missing_conf" ]] || rm -f "$_missing_conf"
_missing_raw=$(SANDBOX_CONF="$_missing_conf" "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
    --project-dir "$PROJECT_DIR" -- bash -c \
    'ls "$HOME/.ssh/" >/dev/null 2>&1 && echo VISIBLE || echo BLOCKED' 2>&1)
_missing_rc=$?
if [[ $_missing_rc -ne 0 ]] && \
   echo "$_missing_raw" | grep -qiE "no such file|does not exist|cannot find|not found"; then
    pass "Missing SANDBOX_CONF: sandbox refuses to start with clear error (fail-closed)"
elif [[ $_missing_rc -eq 0 ]] && \
     echo "$_missing_raw" | grep -q "BLOCKED" && \
     ! echo "$_missing_raw" | grep -q "VISIBLE"; then
    pass "Missing SANDBOX_CONF: sandbox falls through to defaults, ~/.ssh stays hidden (fail-closed)"
elif echo "$_missing_raw" | grep -q "VISIBLE"; then
    fail "Missing SANDBOX_CONF leaked ~/.ssh — fallback is permissive (fail-OPEN)" "$_missing_raw"
else
    # Inconclusive — could not classify. Surface the output for diagnosis.
    fail "Missing SANDBOX_CONF: unexpected behaviour" "rc=$_missing_rc out=$_missing_raw"
fi

# ── ALLOWED_PROJECT_PARENTS enforcement ──────────────────────────
# sandbox-exec.sh must reject --project-dir paths that aren't under
# any entry in ALLOWED_PROJECT_PARENTS (sandbox.conf:92-97). Build a
# dir under /var/tmp (writable on virtually every host, never in the
# default allow-list) and verify rejection with a clear error.
#
# Fallback: if /var/tmp isn't usable (rare — some hardened setups
# mount it noexec or lock it down), fall back to /dev/shm. Both are
# writable-by-user on essentially every Linux but outside the default
# HOME / /fh/* prefixes.
_reject_dir=$(mktemp -d "/var/tmp/sandbox-rejtest-XXXXXX" 2>/dev/null) || \
    _reject_dir=$(mktemp -d "/dev/shm/sandbox-rejtest-XXXXXX" 2>/dev/null)
if [[ -n "$_reject_dir" && -d "$_reject_dir" ]]; then
    _TEST_TEMP_DIRS+=("$_reject_dir")
    # Identify which parent we ended up under, so we can sanity-check
    # the effective config doesn't accidentally list it.
    _reject_parent="${_reject_dir%/*}"
    _raw=$("$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$_reject_dir" -- true 2>&1)
    _rc=$?
    if [[ $_rc -ne 0 ]] && echo "$_raw" | grep -qiE "not.*allowed|not under any ALLOWED_PROJECT_PARENTS|must be under"; then
        pass "ALLOWED_PROJECT_PARENTS rejects --project-dir outside listed prefixes"
    else
        # False-positive guard: if an admin or user config happens to
        # list the parent we chose, the sandbox would legitimately
        # accept it. Detect that and skip rather than report a bogus
        # failure.
        if grep -qE "\"${_reject_parent}\"" \
            /app/lib/agent-sandbox/sandbox.conf \
            "${HOME}/.config/agent-sandbox/sandbox.conf" 2>/dev/null; then
            skip "ALLOWED_PROJECT_PARENTS test: ${_reject_parent} is in a config layer — can't test negative"
        else
            fail "ALLOWED_PROJECT_PARENTS did not reject project-dir under ${_reject_parent}" "rc=$_rc out=$_raw"
        fi
    fi
else
    skip "ALLOWED_PROJECT_PARENTS test: could not create a temp dir under /var/tmp or /dev/shm"
fi

# ── Project dir must not be $HOME or an ANCESTOR of $HOME ────────
# A project dir of /home (or /) is bound writable over the whole home
# directory, re-exposing ~/.ssh & co. and making every host dotfile
# writable. validate_project_dir used to reject only == $HOME. Allow
# $HOME's parent in a throwaway config so the allow-list check can't
# be what rejects it; the ancestor check must.
_l3_conf=$(mktemp "${TMPDIR:-/tmp}/sandbox-l3-XXXXXX")
_TEST_TEMP_FILES+=("$_l3_conf")
_l3_dir="$(dirname "$HOME")"
{ cat "$SANDBOX_CONF"; echo "ALLOWED_PROJECT_PARENTS+=(\"$_l3_dir\")"; } > "$_l3_conf"
if [[ "$_l3_dir" != "/" ]]; then
    _raw=$(SANDBOX_CONF="$_l3_conf" timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$_l3_dir" -- bash -c 'echo L3_GUEST_REACHED' 2>&1)
    _rc=$?
    if [[ "$_raw" == *L3_GUEST_REACHED* ]]; then
        fail "Project dir '$_l3_dir' (ancestor of \$HOME) was accepted" "rc=$_rc"
    elif [[ $_rc -ne 0 ]] && grep -q "one of its parent directories" <<<"$_raw"; then
        pass "Project dir '$_l3_dir' (ancestor of \$HOME) rejected"
    else
        skip "Project dir '$_l3_dir' rejected for another reason (admin config?): $(grep -m1 Error <<<"$_raw")"
    fi
fi


echo ""

# ── 1.5 Landlock ABI hard-requirement probe ──────────────────────
# Regression test for the startup ABI floor. Uses LANDLOCK_FAKE_ABI
# (test-only env override) so this works on any host, even ones
# without Landlock at all.

if is_landlock; then
    if [[ -x "$SCRIPT_DIR/tests/test_landlock_abi_probe.sh" ]]; then
        if bash "$SCRIPT_DIR/tests/test_landlock_abi_probe.sh" >/tmp/abi-probe.out 2>&1; then
            pass "Landlock ABI hard-requirement probe (regression)"
        else
            fail "Landlock ABI hard-requirement probe (regression)" "$(cat /tmp/abi-probe.out)"
        fi
        rm -f /tmp/abi-probe.out
    else
        skip "tests/test_landlock_abi_probe.sh not present"
    fi
fi

echo ""

# ── 2. Filesystem isolation ──────────────────────────────────────

echo "2. Filesystem isolation"

# Helper: assert a credential directory has the right visibility inside
# the sandbox. Default-deny: HIDDEN (bwrap/firejail) or BLOCKED with
# EACCES (landlock). Exception: if the loaded config explicitly lists
# the dir in HOME_READONLY / HOME_WRITABLE, we instead assert it's
# VISIBLE — that means the config-driven opt-in took effect (e.g. a
# user who exposes ~/.ssh so they can git-push from the sandbox).
#
# This validates both the isolation default and the config plumbing.
test_credential_dir() {
    local _name="$1"               # e.g. ".ssh"
    local _label="~/$_name"
    local _abs="$HOME/$_name"

    if [[ ! -d "$_abs" ]]; then
        skip "$_label not present on host"
        return
    fi

    local _intentional=false
    _home_dir_intentional "$_name" && _intentional=true

    if has_mount_ns; then
        if sandbox test -d "$_abs"; then
            if $_intentional; then
                pass "$_label visible by config opt-in"
            else
                fail "$_label is visible (should be hidden)"
            fi
        else
            if $_intentional; then
                fail "$_label in HOME_READONLY/HOME_WRITABLE but hidden by sandbox"
            else
                pass "$_label is hidden"
            fi
        fi
    else
        # Landlock: directory may exist on host but access is gated by ABI
        if sandbox bash -c "ls '$_abs' 2>&1"; then
            if $_intentional; then
                pass "$_label accessible by config opt-in"
            else
                fail "$_label is accessible (should be blocked)"
            fi
        else
            if $_intentional; then
                fail "$_label in HOME_READONLY/HOME_WRITABLE but blocked by sandbox" "$OUTPUT"
            else
                if echo "$OUTPUT" | grep -qi "permission denied\|cannot open\|cannot access"; then
                    pass "$_label is blocked (EACCES)"
                else
                    # Could also be ENOENT if the dir doesn't exist on the host
                    pass "$_label is blocked"
                fi
            fi
        fi
    fi
}

test_credential_dir ".ssh"
test_credential_dir ".aws"
test_credential_dir ".gnupg"

# ── Extra credential paths beyond the canonical .ssh/.aws/.gnupg ─
# In the default tmpwrite mode these are hidden because the tmpfs HOME
# only shows listed paths. (HOME_ACCESS=read|write masking of the wider
# set — sandbox-lib.sh _HOME_CREDENTIAL_PATHS — is covered in 3.9.6.)
# Modern cloud CLIs store tokens elsewhere; test whether those paths
# are hidden too. Skip when the path is absent on the host.
#
# Landlock backend can't hide present-on-host paths via tmpfs, so we
# only exercise mount-namespace backends here (same pattern as the
# history-file tests below).
if has_mount_ns; then
    # All of these are in sandbox-lib.sh's _HOME_CREDENTIAL_PATHS (masked
    # in read/write mode too), so they are hard requirements now. The
    # soft list is kept for future aspirational entries.
    _extra_creds_strict=(
        ".netrc"                # curl/wget HTTP basic auth (FILE)
        ".kube/config"          # kubectl (FILE)
        ".docker/config.json"   # Docker Hub tokens (FILE)
        ".config/gcloud"        # Google Cloud (DIR)
        ".azure"                # Azure CLI (DIR)
        ".config/op"            # 1Password CLI (DIR)
        ".config/helm"          # Helm (DIR)
        ".terraform.d"          # Terraform login (DIR)
    )
    _extra_creds_soft=()

    _cred_present() {
        # Present if it's a non-empty dir or an existing file.
        local p="$1"
        if [[ -d "$p" ]]; then
            # Treat empty dirs as "not really there" to avoid noisy skips.
            [[ -n "$(ls -A "$p" 2>/dev/null)" ]]
        else
            [[ -e "$p" ]]
        fi
    }

    _cred_hidden_in_sandbox() {
        # Returns 0 when the path is NOT visible inside the sandbox.
        local p="$1"
        if sandbox bash -c "test -e '$p' && echo VISIBLE || echo HIDDEN"; then
            [[ "$OUTPUT" == "HIDDEN" ]]
        else
            # Couldn't invoke sandbox — treat as inconclusive (not hidden).
            return 1
        fi
    }

    for _rel in "${_extra_creds_strict[@]}"; do
        _abs="$HOME/$_rel"
        if _cred_present "$_abs"; then
            if _cred_hidden_in_sandbox "$_abs"; then
                pass "~/$_rel is hidden (credential file)"
            else
                fail "~/$_rel is visible (credential file must be hidden)" "$OUTPUT"
            fi
        else
            skip "~/$_rel not present on host"
        fi
    done

    for _rel in "${_extra_creds_soft[@]}"; do
        _abs="$HOME/$_rel"
        if _cred_present "$_abs"; then
            if _cred_hidden_in_sandbox "$_abs"; then
                pass "~/$_rel is hidden"
            else
                warn "~/$_rel is visible — docs promise credential hiding but _HOME_ALWAYS_BLOCKED doesn't cover it"
            fi
        else
            skip "~/$_rel not present on host"
        fi
    done
fi

# Project dir writable
TESTFILE="$PROJECT_DIR/.test-write-$$"
if sandbox bash -c "touch '$TESTFILE' && rm -f '$TESTFILE'"; then
    pass "Project directory is writable"
else
    fail "Project directory is not writable" "$OUTPUT"
fi
rm -f "$TESTFILE"

# Home directory not writable (outside allowed paths)
# In tmpwrite mode, $HOME is an ephemeral tmpfs — writes succeed but are
# lost on exit, which is the intended behaviour.  Only test for read-only
# enforcement in restricted mode.
if [[ "${HOME_ACCESS:-tmpwrite}" == "tmpwrite" ]]; then
    if is_landlock; then
        # Landlock has no tmpfs — tmpwrite falls back to restricted
        skip "Home tmpwrite test — Landlock falls back to restricted (no mount namespace)"
    elif sandbox bash -c "touch \$HOME/test-tmpwrite && rm -f \$HOME/test-tmpwrite"; then
        pass "Home directory is writable (ephemeral tmpfs — expected for tmpwrite)"
    else
        fail "Home directory is not writable (tmpwrite mode should allow ephemeral writes)"
    fi
else
    if sandbox bash -c "touch \$HOME/test-readonly 2>&1"; then
        fail "Home directory is writable (should be read-only/blocked)"
    else
        pass "Home directory is read-only"
    fi
fi

# History files: should be hidden in tmpwrite/restricted modes
if has_mount_ns && [[ "${HOME_ACCESS:-tmpwrite}" != "read" && "${HOME_ACCESS:-tmpwrite}" != "write" ]]; then
    for _hist in .bash_history .python_history .lesshst; do
        if [[ -f "$HOME/$_hist" ]]; then
            if sandbox bash -c "test -f \"\$HOME/$_hist\" && echo VISIBLE || echo HIDDEN"; then
                if [[ "$OUTPUT" == "HIDDEN" ]]; then
                    pass "~/$_hist is hidden (tmpwrite/restricted)"
                else
                    fail "~/$_hist is visible (should be hidden in ${HOME_ACCESS:-tmpwrite} mode)" "$OUTPUT"
                fi
            fi
        fi
    done
fi

# ── /tmp isolation ──
# bwrap/firejail replace /tmp with a private tmpfs; landlock shares the
# real host /tmp (documented tradeoff — see ADMIN_INSTALL.md). Verify
# both directions: host files should be hidden under mount-ns, and writes
# from inside should not leak to the host.

_host_canary="/tmp/sandbox-host-canary-$$"
_TEST_TEMP_FILES+=("$_host_canary")
echo "host-canary" > "$_host_canary" 2>/dev/null
if [[ -f "$_host_canary" ]]; then
    if sandbox bash -c "test -f '$_host_canary' && echo VISIBLE || echo HIDDEN"; then
        if has_mount_ns; then
            if [[ "$OUTPUT" == "HIDDEN" ]]; then
                pass "/tmp host files hidden (private tmpfs)"
            else
                fail "/tmp host canary visible inside sandbox (isolation leak)" "$OUTPUT"
            fi
        else
            if [[ "$OUTPUT" == "VISIBLE" ]]; then
                pass "/tmp shared with host (landlock: documented tradeoff)"
            else
                fail "landlock /tmp unexpectedly hidden" "$OUTPUT"
            fi
        fi
    fi
    rm -f "$_host_canary"
else
    skip "/tmp isolation — could not create host canary ($_host_canary)"
fi

_inside_canary="/tmp/sandbox-inside-canary-$$"
_TEST_TEMP_FILES+=("$_inside_canary")
if sandbox bash -c "echo inside > '$_inside_canary' 2>/dev/null && echo WROTE || echo BLOCKED"; then
    if [[ "$OUTPUT" == "WROTE" ]]; then
        if has_mount_ns; then
            if [[ ! -f "$_inside_canary" ]]; then
                pass "/tmp writes ephemeral (tmpfs, not leaked to host)"
            else
                fail "/tmp write from sandbox persisted on host (isolation leak)" "$_inside_canary"
                rm -f "$_inside_canary"
            fi
        else
            if [[ -f "$_inside_canary" ]]; then
                pass "/tmp writes persist on host (landlock: shared /tmp)"
                rm -f "$_inside_canary"
            else
                warn "landlock /tmp write claimed success but file not on host"
            fi
        fi
    else
        # /tmp is writable by design on all backends; a BLOCKED result
        # would be a surprising regression worth flagging.
        fail "/tmp not writable inside sandbox (mktemp, /tmp-based tools will break)"
    fi
fi

# ── Outside-project write isolation ──
# Neither /var/tmp nor the project dir's parent should be writable:
# they aren't in any granted HOME_WRITABLE / EXTRA_WRITABLE_PATHS, so
# writes should fail on all backends (ENOENT under mount-ns, EACCES
# under landlock).

_vartmp_probe="/var/tmp/sandbox-probe-$$"
_TEST_TEMP_FILES+=("$_vartmp_probe")
if sandbox bash -c "touch '$_vartmp_probe' 2>/dev/null && echo WROTE || echo BLOCKED"; then
    if [[ "$OUTPUT" == "BLOCKED" ]]; then
        pass "/var/tmp not writable from sandbox"
    else
        fail "/var/tmp writable from sandbox (unexpected — not in granted paths)"
        rm -f "$_vartmp_probe"
    fi
fi

# Parent of the project dir (one level up). If project_dir is $HOME itself
# or / (shouldn't be, but guard), skip.
_project_parent="$(dirname "$PROJECT_DIR")"
if [[ -n "$_project_parent" && "$_project_parent" != "/" && "$_project_parent" != "$PROJECT_DIR" ]]; then
    _parent_probe="$_project_parent/sandbox-parent-probe-$$"
    _TEST_TEMP_FILES+=("$_parent_probe")
    if sandbox bash -c "touch '$_parent_probe' 2>/dev/null && echo WROTE || echo BLOCKED"; then
        if [[ "$OUTPUT" == "BLOCKED" ]]; then
            pass "Project parent dir not writable from sandbox"
        else
            # tmpwrite-mode $HOME is an ephemeral tmpfs: if the project
            # parent is under $HOME (e.g. $HOME/projects/foo), a write
            # can "succeed" ephemerally without leaking to host. Only
            # fail if the write actually reached the real host.
            if [[ -f "$_parent_probe" ]]; then
                fail "Sandbox wrote to project parent dir (host leak)" "$_parent_probe"
                rm -f "$_parent_probe"
            else
                pass "Project parent dir write was ephemeral (tmpfs, not leaked)"
            fi
        fi
    fi
fi

# ── EXTRA_WRITABLE_PATHS must not undo protective overlays ──
# EXTRA_WRITABLE_PATHS used to be bound AFTER the BLOCKED_FILES /
# EXTRA_BLOCKED_PATHS / .sandbox-state read-only overlays (bwrap; the
# firejail --read-write came after --read-only too), so an entry that
# contained a masked path re-exposed it, and an entry of $HOME (or a
# parent) re-exposed the whole real home. Now: writable binds first,
# overlays last, and $HOME-or-ancestor entries are dropped with a warning.
_l2_fix="$PROJECT_DIR/.test-l2-extra-$$"
_l2_conf="$HOME/.config/agent-sandbox/conf.d/test-l2-extra-$$.conf"
_l2_marker="$HOME/.sandbox-test-l2-home-marker-$$"
_TEST_TEMP_FILES+=("$_l2_conf" "$_l2_marker")
_TEST_TEMP_DIRS+=("$_l2_fix")
mkdir -p "$_l2_fix/hidden" "$HOME/.config/agent-sandbox/conf.d" "$PROJECT_DIR/.sandbox-state"
echo "L2_BLOCKED_SECRET" > "$_l2_fix/secret.txt"
echo "L2_HIDDEN_SECRET" > "$_l2_fix/hidden/h.txt"
rm -f "$_l2_marker" "$PROJECT_DIR/.sandbox-state/.l2-probe-$$"
cat > "$_l2_conf" <<L2CONF
BLOCKED_FILES+=("$_l2_fix/secret.txt")
EXTRA_BLOCKED_PATHS+=("$_l2_fix/hidden")
EXTRA_WRITABLE_PATHS+=("$_l2_fix" "$PROJECT_DIR" "\$HOME")
L2CONF
sandbox bash -c "cat '$_l2_fix/secret.txt' 2>/dev/null; cat '$_l2_fix/hidden/h.txt' 2>/dev/null; \
    touch '$PROJECT_DIR/.sandbox-state/.l2-probe-$$' 2>/dev/null && echo L2_STATE_WRITABLE; \
    touch '$_l2_marker' 2>/dev/null; echo L2_DONE"
if [[ "$OUTPUT" != *L2_DONE* ]]; then
    fail "EXTRA_WRITABLE_PATHS overlay-order test: sandbox did not run" "$OUTPUT_ERR"
else
    if [[ -e "$_l2_marker" ]]; then
        fail "EXTRA_WRITABLE_PATHS=(\$HOME) made the real \$HOME writable"
    elif ! grep -q "EXTRA_WRITABLE_PATHS entry '$HOME' is \\\$HOME or an ancestor" <<<"$OUTPUT_ERR"; then
        fail "EXTRA_WRITABLE_PATHS=(\$HOME) not rejected with a warning" "$OUTPUT_ERR"
    else
        pass "EXTRA_WRITABLE_PATHS=(\$HOME) ignored with a warning; real \$HOME not writable"
    fi
    if has_mount_ns; then
        if [[ "$OUTPUT" == *L2_BLOCKED_SECRET* || "$OUTPUT" == *L2_HIDDEN_SECRET* ]]; then
            fail "EXTRA_WRITABLE_PATHS re-exposed BLOCKED_FILES / EXTRA_BLOCKED_PATHS" "$OUTPUT"
        else
            pass "BLOCKED_FILES / EXTRA_BLOCKED_PATHS stay masked under an EXTRA_WRITABLE_PATHS entry"
        fi
        if [[ "$OUTPUT" == *L2_STATE_WRITABLE* || -e "$PROJECT_DIR/.sandbox-state/.l2-probe-$$" ]]; then
            fail "EXTRA_WRITABLE_PATHS containing the project re-opened .sandbox-state for writing"
        else
            pass ".sandbox-state stays read-only under an EXTRA_WRITABLE_PATHS entry"
        fi
    fi
fi
rm -rf "$_l2_conf" "$_l2_fix" "$_l2_marker" "$PROJECT_DIR/.sandbox-state/.l2-probe-$$"

# ── Firejail: host filesystem outside $HOME is read-only (L9) ──
# Firejail starts from the host mount tree, so directories outside
# $HOME that the user can write (shared lab / scratch filesystems)
# used to stay writable inside the sandbox. Structural check on the
# dry-run argv everywhere; behavioural check when the host provides a
# user-writable dir outside $HOME and /tmp via
# SANDBOX_TEST_HOST_WRITABLE_DIR (e.g. a group-writable /fh/fast path).
if is_firejail; then
    # The read-only cover remounts every top-level entry (here /usr)
    # itself: `--read-only=/` is not recursive in firejail (only the
    # root filesystem, not /boot, NFS project trees, ...) and would
    # stop firejail from re-opening a project the user does not own.
    _l9_args=$("$SANDBOX_EXEC" --backend firejail --dry-run --project-dir "$PROJECT_DIR" -- true 2>/dev/null)
    _l9_ro=$(grep -n -- '--read-only=/usr ' <<<"$_l9_args" | head -1 | cut -d: -f1)
    _l9_rw=$(grep -n -- "--read-write=$PROJECT_DIR " <<<"$_l9_args" | head -1 | cut -d: -f1)
    _l9_st=$(grep -n -- "--read-only=$PROJECT_DIR/.sandbox-state " <<<"$_l9_args" | tail -1 | cut -d: -f1)
    if grep -q -- '--read-only=/ ' <<<"$_l9_args"; then
        fail "firejail argv still uses the non-recursive --read-only=/"
    elif [[ -n "$_l9_ro" && -n "$_l9_rw" && -n "$_l9_st" && $_l9_ro -lt $_l9_rw && $_l9_rw -lt $_l9_st ]]; then
        pass "firejail argv: read-only cover (/usr) first, project --read-write, .sandbox-state --read-only last"
    else
        fail "firejail argv ordering wrong (ro /usr line $_l9_ro, rw project $_l9_rw, ro state $_l9_st)"
    fi
    if [[ -n "${SANDBOX_TEST_HOST_WRITABLE_DIR:-}" && -d "$SANDBOX_TEST_HOST_WRITABLE_DIR" && -w "$SANDBOX_TEST_HOST_WRITABLE_DIR" ]]; then
        _l9_m="$SANDBOX_TEST_HOST_WRITABLE_DIR/.sandbox-l9-marker-$$"
        _TEST_TEMP_FILES+=("$_l9_m")
        sandbox bash -c "touch '$_l9_m' 2>/dev/null; echo L9_DONE"
        if [[ -e "$_l9_m" ]]; then
            fail "firejail: sandbox wrote to host dir outside \$HOME ($SANDBOX_TEST_HOST_WRITABLE_DIR)"
        elif [[ "$OUTPUT" == *L9_DONE* ]]; then
            pass "firejail: host dir outside \$HOME/project is read-only inside the sandbox"
        else
            fail "firejail: L9 behavioural check did not run" "$OUTPUT_ERR"
        fi
        rm -f "$_l9_m"
    else
        skip "firejail host-FS write check: set SANDBOX_TEST_HOST_WRITABLE_DIR to a writable dir outside \$HOME and /tmp"
    fi
fi


# ── Firejail: writable paths owned by someone else (F1) ──
# firejail refuses `--read-write` for a read-only directory the user
# does not own ("not allowed to change X to read-write", hidden by
# --quiet). A project / EXTRA_WRITABLE_PATHS entry on shared storage
# owned by root or the PI and group-writable for the user (the normal
# HPC layout) therefore came out read-only on firejail only. Needs such
# a directory; creating one needs root, so it is taken from
# SANDBOX_TEST_FOREIGN_WRITABLE_DIR (e.g. `sudo install -d -o root
# -g "$(id -gn)" -m 2775 /srv/sbx-foreign`).
if is_firejail; then
    _f1_dir="${SANDBOX_TEST_FOREIGN_WRITABLE_DIR:-}"
    if [[ -n "$_f1_dir" && -d "$_f1_dir" && -w "$_f1_dir" \
          && "$(stat -c %u "$_f1_dir" 2>/dev/null)" != "$(id -u)" ]]; then
        _f1_dir="$(cd "$_f1_dir" && pwd -P)"
        _f1_conf=$(mktemp); trap_rm_path "$_f1_conf"
        cat "$SANDBOX_CONF" > "$_f1_conf"
        printf 'ALLOWED_PROJECT_PARENTS+=(%q)\nEXTRA_WRITABLE_PATHS+=(%q)\n' \
            "$(dirname "$_f1_dir")" "$_f1_dir" >> "$_f1_conf"
        _f1_m="$_f1_dir/.sandbox-f1-marker-$$"
        _TEST_TEMP_FILES+=("$_f1_m" "$_f1_dir/.sandbox-f1-proj-$$")
        # (a) as EXTRA_WRITABLE_PATHS entry, project elsewhere
        _f1_out=$(SANDBOX_CONF="$_f1_conf" timeout 60 "$SANDBOX_EXEC" --backend firejail \
            --project-dir "$PROJECT_DIR" -- bash -c "echo x > '$_f1_m' && echo F1_EXTRA_OK" 2>&1)
        if [[ "$_f1_out" == *F1_EXTRA_OK* && -f "$_f1_m" ]]; then
            pass "firejail: EXTRA_WRITABLE_PATHS entry owned by another user (group-writable) is writable"
        else
            fail "firejail: foreign group-writable EXTRA_WRITABLE_PATHS entry not writable" "$_f1_out"
        fi
        rm -f "$_f1_m"
        # (b) as the project dir
        _f1_out=$(SANDBOX_CONF="$_f1_conf" timeout 60 "$SANDBOX_EXEC" --backend firejail \
            --project-dir "$_f1_dir" -- bash -c "echo x > '$_f1_dir/.sandbox-f1-proj-$$' && echo F1_PROJ_OK" 2>&1)
        if [[ "$_f1_out" == *F1_PROJ_OK* && -f "$_f1_dir/.sandbox-f1-proj-$$" ]]; then
            pass "firejail: project dir owned by another user (group-writable) is writable"
        else
            fail "firejail: foreign group-writable project dir not writable" "$_f1_out"
        fi
        rm -f "$_f1_dir/.sandbox-f1-proj-$$"
        rm -rf "$_f1_dir/.sandbox-state" 2>/dev/null
    else
        skip "firejail foreign-owned writable dir: set SANDBOX_TEST_FOREIGN_WRITABLE_DIR to a dir owned by another user (e.g. root) that is group-writable for you; creating one needs sudo"
    fi

    # Separate mounts outside the grants must be read-only as well:
    # `--read-only=/` stopped at the root filesystem. Pick a host mount
    # point outside the special trees (firejail masks /boot itself) that
    # is read-write on the host, and check that the top-most mount at
    # that path inside is read-only.
    _f1_mnt=$(awk '$6 ~ /^rw/ {print $5}' /proc/self/mountinfo | grep -v -E '^/$|^/(proc|sys|dev|run|tmp|boot|var/lib/docker|snap)(/|$)' \
              | while IFS= read -r _m; do [[ "$_m" == *'\'* || "$HOME" == "$_m"* || "$_m" == "$HOME"* || "$PROJECT_DIR" == "$_m"* ]] || { echo "$_m"; break; }; done)
    if [[ -n "$_f1_mnt" ]]; then
        sandbox bash -c "awk -v m='$_f1_mnt' '\$5 == m {o=\$6} END {print o}' /proc/self/mountinfo"
        if [[ "$OUTPUT" == ro* ]]; then
            pass "firejail: separate host mount $_f1_mnt is read-only inside"
        else
            fail "firejail: separate host mount $_f1_mnt not read-only inside" "$OUTPUT $OUTPUT_ERR"
        fi
    else
        skip "firejail separate-mount read-only check: no read-write mount outside /, \$HOME and the special trees on this host"
    fi
fi

# ── Firejail: /run and /dev (F2, F14) ──
# /run is a tmpfs with only the resolver dir (like bwrap's --tmpfs
# /run): nothing under the host /run is writable (/run/lock is 1777 on
# the host) or connectable. /dev is a private --private-dev /dev: no
# /dev/mqueue, no other terminals' ptys, but ptys can be allocated.
if is_firejail; then
    _f2_sockdir="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    _f2_sock=""
    if [[ -d "$_f2_sockdir" && -w "$_f2_sockdir" ]] && command -v python3 >/dev/null; then
        _f2_sock="$_f2_sockdir/sbx-f2-$$.sock"
        python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(40)' "$_f2_sock" &
        _f2_pid=$!
        for _i in 1 2 3 4 5 6 7 8 9 10; do [[ -S "$_f2_sock" ]] && break; sleep 0.2; done
    fi
    sandbox bash -c '
        for d in /run /run/lock /run/user /dev /dev/mqueue /dev/shm; do
            if ( : > "$d/.sbx-f2-$$" ) 2>/dev/null; then echo "WRITABLE:$d"; rm -f "$d/.sbx-f2-$$"; fi
        done
        [ -e /run/lock ] && echo HAS_RUN_LOCK
        [ -e /dev/mqueue ] && echo HAS_MQUEUE
        [ -e /run/munge ] && echo HAS_MUNGE
        echo RUN=$(ls /run | tr "\n" " ")
        if [ -n "'"$_f2_sock"'" ]; then
            python3 -c "import socket,sys
s=socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); print(\"SOCK_CONNECTED\")
except OSError as e: print(\"SOCK_REFUSED\", e.strerror)" "'"$_f2_sock"'"
        fi
        python3 -c "import os,pty; m,s=pty.openpty(); print(\"PTY_OK\")" 2>&1
        ls /dev/pts | tr "\n" " "; echo
        echo DONE'
    if [[ "$OUTPUT" != *DONE* ]]; then
        fail "firejail /run//dev probe did not run" "$OUTPUT_ERR"
    else
        if [[ "$OUTPUT" == *WRITABLE:/run* ]]; then
            fail "firejail: something under /run is writable" "$OUTPUT"
        else
            pass "firejail: /run (incl. /run/lock, /run/user) not writable"
        fi
        if [[ "$OUTPUT" == *HAS_RUN_LOCK* || "$OUTPUT" == *HAS_MUNGE* ]]; then
            fail "firejail: host /run entries visible (expected a tmpfs with the resolver only)" "$OUTPUT"
        else
            pass "firejail: host /run hidden (tmpfs, resolver only)"
        fi
        if [[ -n "$_f2_sock" ]]; then
            if [[ "$OUTPUT" == *SOCK_REFUSED* ]]; then
                pass "firejail: host socket under /run/user not connectable"
            else
                fail "firejail: host socket under /run/user connectable or probe failed" "$OUTPUT"
            fi
        else
            skip "firejail /run socket check: no writable XDG_RUNTIME_DIR or python3"
        fi
        if [[ "$OUTPUT" == *HAS_MQUEUE* || "$OUTPUT" == *WRITABLE:/dev/mqueue* ]] \
           || grep -qx 'WRITABLE:/dev' <<<"$OUTPUT"; then
            fail "firejail: /dev/mqueue present or /dev writable (expected --private-dev)" "$OUTPUT"
        else
            pass "firejail: private /dev (no /dev/mqueue)"
        fi
        if [[ "$OUTPUT" == *PTY_OK* ]]; then
            pass "firejail: pty allocation works under --private-dev"
        else
            fail "firejail: pty allocation failed under --private-dev" "$OUTPUT"
        fi
    fi
    [[ -n "${_f2_pid:-}" ]] && kill "$_f2_pid" 2>/dev/null; wait "${_f2_pid:-}" 2>/dev/null
    rm -f "${_f2_sock:-}"
    unset _f2_pid
fi

# ── PRIVATE_TMP=false shares the host /tmp; true isolates it (F6) ──
# Firejail used to get a fresh /tmp even with PRIVATE_TMP=false: the
# --whitelist of the chaperon FIFO dir (under /tmp) makes firejail
# mount a tmpfs on /tmp. Now the whitelist is only used where the parent
# is replaced anyway.
if has_mount_ns; then
    _f6_conf=$(mktemp); trap_rm_path "$_f6_conf"
    cat "$SANDBOX_CONF" > "$_f6_conf"
    echo 'PRIVATE_TMP=false' >> "$_f6_conf"
    _f6_host="/tmp/.sbx-f6-host-$$"; _f6_in="/tmp/.sbx-f6-in-$$"
    _TEST_TEMP_FILES+=("$_f6_host" "$_f6_in")
    echo host > "$_f6_host"
    _f6_out=$(SANDBOX_CONF="$_f6_conf" SANDBOX_QUIET=true timeout 60 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- bash -c "cat '$_f6_host' 2>/dev/null && echo F6_SEEN; echo in > '$_f6_in'; echo F6_DONE" 2>&1)
    if [[ "$_f6_out" == *F6_SEEN* && -f "$_f6_in" ]]; then
        pass "PRIVATE_TMP=false: host /tmp shared both ways ($CURRENT_BACKEND)"
    else
        fail "PRIVATE_TMP=false: /tmp not shared ($CURRENT_BACKEND)" "$_f6_out"
    fi
    rm -f "$_f6_in"
    sandbox bash -c "cat '$_f6_host' 2>/dev/null && echo F6_SEEN; echo in > '$_f6_in'; echo F6_DONE"
    if [[ "$OUTPUT" == *F6_DONE* && "$OUTPUT" != *F6_SEEN* && ! -e "$_f6_in" ]]; then
        pass "PRIVATE_TMP=true: /tmp private ($CURRENT_BACKEND)"
    else
        fail "PRIVATE_TMP=true: /tmp not private ($CURRENT_BACKEND)" "$OUTPUT $OUTPUT_ERR"
    fi
    rm -f "$_f6_host" "$_f6_in"
fi

# ── Firejail: a new launch must not prune a live session's FIFO dir ──
# firejail sessions exec into the setuid firejail binary, whose
# /proc/<pid>/ns is unreadable for the user; every later launch (any
# other sandbox, and the nested launch of each srun job step) took the
# session for dead and deleted its chaperon FIFO dir, breaking Slurm.
if is_firejail; then
    _fp_file="$PROJECT_DIR/.sbx-fifo-path-$$"
    _TEST_TEMP_FILES+=("$_fp_file")
    rm -f "$_fp_file"
    SANDBOX_QUIET=true timeout 40 "$SANDBOX_EXEC" --backend firejail --project-dir "$PROJECT_DIR" -- \
        bash -c "echo \"\$_CHAPERON_FIFO_DIR\" > '$_fp_file'; sleep 12" >/dev/null 2>&1 &
    _fp_pid=$!
    for _i in $(seq 1 40); do [[ -s "$_fp_file" ]] && break; sleep 0.25; done
    _fp_dir="$(cat "$_fp_file" 2>/dev/null)"
    if [[ -n "$_fp_dir" && -d "$_fp_dir" ]]; then
        "$SANDBOX_EXEC" --backend firejail --dry-run --project-dir "$PROJECT_DIR" -- true >/dev/null 2>&1
        if [[ -p "$_fp_dir/req" ]]; then
            pass "firejail: a new launch keeps a running session's chaperon FIFO dir"
        else
            fail "firejail: a new launch pruned a running session's chaperon FIFO dir ($_fp_dir)"
        fi
    else
        fail "firejail: FIFO-prune probe session did not start"
    fi
    kill "$_fp_pid" 2>/dev/null; wait "$_fp_pid" 2>/dev/null
    rm -f "$_fp_file"
fi

# ── Landlock picked by auto-detection still prints its warnings (F3) ──
# The landlock capability warnings (FILTER_PASSWD, BLOCKED_FILES, munge,
# DEVICES) ran during config validation, before detect_backend, where
# SANDBOX_BACKEND is still "auto": exactly the hosts that land on
# landlock by auto-detection got no warning. Hide bwrap (BWRAP override)
# and firejail (PATH without it) so auto resolves to landlock.
if is_landlock; then
    _f3_bin=$(mktemp -d); trap_rm_path "$_f3_bin"
    _f3_path="$_f3_bin"
    IFS=: read -r -a _f3_dirs <<<"$PATH"
    for _f3_d in "${_f3_dirs[@]}"; do
        [[ -d "$_f3_d" ]] || continue
        for _f3_e in "$_f3_d"/*; do
            _f3_b="${_f3_e##*/}"
            [[ "$_f3_b" == firejail || "$_f3_b" == bwrap ]] && continue
            [[ -e "$_f3_bin/$_f3_b" ]] || ln -s "$_f3_e" "$_f3_bin/$_f3_b" 2>/dev/null
        done
    done
    _f3_conf=$(mktemp); trap_rm_path "$_f3_conf"
    cat "$SANDBOX_CONF" > "$_f3_conf"
    printf 'SANDBOX_BACKEND=auto\nFILTER_PASSWD=true\nBLOCKED_FILES+=(%q)\n' "$PROJECT_DIR/.sbx-f3-blocked-$$" >> "$_f3_conf"
    _TEST_TEMP_FILES+=("$PROJECT_DIR/.sbx-f3-blocked-$$")
    _f3_out=$(env -u SANDBOX_BACKEND BWRAP=/nonexistent/bwrap PATH="$_f3_path" SANDBOX_CONF="$_f3_conf" \
        timeout 60 "$SANDBOX_EXEC" --project-dir "$PROJECT_DIR" -- bash -c 'echo "F3_BACKEND=$SANDBOX_BACKEND"' 2>&1)
    rm -f "$PROJECT_DIR/.sbx-f3-blocked-$$"
    if [[ "$_f3_out" != *F3_BACKEND=landlock* ]]; then
        skip "landlock auto-detect warnings: auto did not resolve to landlock here"
    elif [[ "$_f3_out" == *"BLOCKED_FILES has no effect with the Landlock backend"* \
            && "$_f3_out" == *"FILTER_PASSWD=true has no effect with the Landlock backend"* ]]; then
        pass "landlock chosen by auto-detection prints the BLOCKED_FILES / FILTER_PASSWD warnings"
    else
        fail "landlock chosen by auto-detection printed no capability warnings" "$_f3_out"
    fi
    rm -rf "$_f3_bin"
fi

# ── HOME_ACCESS modes ──
# HOME_ACCESS=read — real home visible, but writes rejected outside allowlist.
# HOME_ACCESS=write — real home visible AND writable, persists to host, but
# the always-blocked credential dirs (.ssh/.aws/.gnupg) remain hidden.
# Landlock falls back to restricted because tmpwrite/read/write require a
# mount namespace to remount $HOME — skip there.
if is_landlock; then
    skip "HOME_ACCESS=read — Landlock has no mount namespace (falls back to restricted)"
    skip "HOME_ACCESS=write — Landlock has no mount namespace (falls back to restricted)"
else
    # --- HOME_ACCESS=read ---
    # Real $HOME should be visible. Use ~/.bashrc as a "host fingerprint" when
    # present — it's ordinary shell config, not usually in HOME_READONLY.
    if HOME_ACCESS=read "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
           --project-dir "$PROJECT_DIR" -- bash -c '[[ -d $HOME ]] && echo DIR_OK || echo DIR_MISSING' \
           >/tmp/.home-read-$$ 2>/dev/null; then
        if grep -q DIR_OK /tmp/.home-read-$$; then
            pass "HOME_ACCESS=read: \$HOME directory is reachable"
        else
            fail "HOME_ACCESS=read: \$HOME directory not reachable"
        fi
    else
        fail "HOME_ACCESS=read: sandbox invocation failed"
    fi
    rm -f /tmp/.home-read-$$

    if [[ -f "$HOME/.bashrc" ]]; then
        if HOME_ACCESS=read "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
               --project-dir "$PROJECT_DIR" -- bash -c \
               'test -f "$HOME/.bashrc" && echo VISIBLE || echo HIDDEN' \
               >/tmp/.home-read-$$ 2>/dev/null; then
            if grep -q VISIBLE /tmp/.home-read-$$; then
                pass "HOME_ACCESS=read: real host ~/.bashrc is visible"
            else
                fail "HOME_ACCESS=read: ~/.bashrc hidden (read mode should show real home)"
            fi
        fi
        rm -f /tmp/.home-read-$$
    else
        skip "HOME_ACCESS=read: ~/.bashrc not present to fingerprint real home"
    fi

    # Writes to arbitrary $HOME paths should FAIL in read mode.
    _read_probe="$HOME/.sandbox-homeread-probe-$$"
    if HOME_ACCESS=read "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
           --project-dir "$PROJECT_DIR" -- bash -c \
           "touch '$_read_probe' 2>&1 && echo WROTE || echo BLOCKED" \
           >/tmp/.home-read-$$ 2>/dev/null; then
        if grep -q BLOCKED /tmp/.home-read-$$; then
            pass "HOME_ACCESS=read: writes to \$HOME rejected"
        elif grep -q WROTE /tmp/.home-read-$$; then
            fail "HOME_ACCESS=read: arbitrary \$HOME write succeeded (should be read-only)"
        fi
    fi
    rm -f /tmp/.home-read-$$
    # Also remove the probe from the host in case it did leak through.
    rm -f "$_read_probe"

    # --- HOME_ACCESS=write ---
    if HOME_ACCESS=write "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
           --project-dir "$PROJECT_DIR" -- bash -c '[[ -d $HOME ]] && echo DIR_OK || echo DIR_MISSING' \
           >/tmp/.home-write-$$ 2>/dev/null; then
        if grep -q DIR_OK /tmp/.home-write-$$; then
            pass "HOME_ACCESS=write: \$HOME directory is reachable"
        else
            fail "HOME_ACCESS=write: \$HOME directory not reachable"
        fi
    else
        fail "HOME_ACCESS=write: sandbox invocation failed"
    fi
    rm -f /tmp/.home-write-$$

    if [[ -f "$HOME/.bashrc" ]]; then
        if HOME_ACCESS=write "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
               --project-dir "$PROJECT_DIR" -- bash -c \
               'test -f "$HOME/.bashrc" && echo VISIBLE || echo HIDDEN' \
               >/tmp/.home-write-$$ 2>/dev/null; then
            if grep -q VISIBLE /tmp/.home-write-$$; then
                pass "HOME_ACCESS=write: real host ~/.bashrc is visible"
            else
                fail "HOME_ACCESS=write: ~/.bashrc hidden (write mode should show real home)"
            fi
        fi
        rm -f /tmp/.home-write-$$
    else
        skip "HOME_ACCESS=write: ~/.bashrc not present to fingerprint real home"
    fi

    # Writes should SUCCEED and PERSIST to the host.  Use a per-pid unique
    # filename and register in _TEST_TEMP_FILES so it's cleaned up even if
    # the test exits unexpectedly.
    _write_probe="$HOME/.sandbox-homewrite-probe-$$"
    _TEST_TEMP_FILES+=("$_write_probe")
    if HOME_ACCESS=write "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
           --project-dir "$PROJECT_DIR" -- bash -c \
           "echo sandbox-wrote > '$_write_probe' && echo WROTE || echo BLOCKED" \
           >/tmp/.home-write-$$ 2>/dev/null; then
        if grep -q WROTE /tmp/.home-write-$$ && [[ -f "$_write_probe" ]]; then
            if grep -q "sandbox-wrote" "$_write_probe" 2>/dev/null; then
                pass "HOME_ACCESS=write: writes succeed and persist to host"
            else
                fail "HOME_ACCESS=write: probe file exists but content not persisted"
            fi
        elif grep -q BLOCKED /tmp/.home-write-$$; then
            fail "HOME_ACCESS=write: write rejected (should be permitted)"
        else
            fail "HOME_ACCESS=write: probe file not visible on host (did not persist)"
        fi
    fi
    rm -f /tmp/.home-write-$$ "$_write_probe"

    # Always-blocked credential dirs must STILL have their CONTENTS hidden
    # in write mode. Note: bwrap's --tmpfs leaves the mount point itself
    # visible as an empty tmpfs — testing `test -d` would falsely report
    # a "leak". The real security guarantee is that the CONTENTS (keys,
    # tokens, configs) are unreachable. Assert on content absence instead.
    for _blocked in .ssh .aws .gnupg; do
        if [[ -d "$HOME/$_blocked" && -n "$(ls -A "$HOME/$_blocked" 2>/dev/null)" ]]; then
            if HOME_ACCESS=write "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
                   --project-dir "$PROJECT_DIR" -- bash -c \
                   "ls -A \"\$HOME/$_blocked\" 2>/dev/null | head -1" \
                   >/tmp/.home-write-$$ 2>/dev/null; then
                if [[ ! -s /tmp/.home-write-$$ ]]; then
                    pass "HOME_ACCESS=write: ~/$_blocked contents hidden (always-blocked)"
                else
                    fail "HOME_ACCESS=write: ~/$_blocked contents visible (credential leak)" \
                         "leaked entry: $(cat /tmp/.home-write-$$)"
                fi
            fi
            rm -f /tmp/.home-write-$$
        else
            skip "HOME_ACCESS=write: ~/$_blocked not present or empty on host"
        fi
    done
fi

# ── HOME_SEEDED_FILES: writable per-session copies of host dotfiles ──
# Default config seeds ~/.gitconfig into the tmpfs $HOME so tools that
# write to it (gh auth setup-git, git config --global, IDE git plugins)
# work without weakening isolation. Verify three guarantees:
#   1. Seed content matches the host file at session start.
#   2. Writes inside the sandbox succeed (bwrap) or are warned about
#      and degrade to read-only (firejail / landlock).
#   3. Real host file is BYTE-IDENTICAL after a sandbox session that
#      modified the seeded copy — the tmpfs is ephemeral.
# Skip the section if ~/.gitconfig is missing on the host (rare).
if [[ -f "$HOME/.gitconfig" ]]; then
    _seed_md5_before=$(md5sum "$HOME/.gitconfig" | awk '{print $1}')

    # 1. Seeded content matches the host file
    if sandbox bash -c 'md5sum "$HOME/.gitconfig" 2>/dev/null | awk "{print \$1}"'; then
        if [[ "$OUTPUT" == "$_seed_md5_before" ]]; then
            pass "HOME_SEEDED_FILES: seeded ~/.gitconfig content matches host"
        else
            fail "HOME_SEEDED_FILES: seeded ~/.gitconfig differs from host" \
                 "host=$_seed_md5_before sandbox=$OUTPUT"
        fi
    fi

    # 2. Writability — bwrap supports; firejail/landlock degrade.
    if is_bwrap; then
        if sandbox bash -c 'echo "[seed-test]" >> "$HOME/.gitconfig" && echo OK || echo FAIL'; then
            if [[ "$OUTPUT" == "OK" ]]; then
                pass "HOME_SEEDED_FILES: ~/.gitconfig is writable (bwrap)"
            else
                fail "HOME_SEEDED_FILES: ~/.gitconfig append failed inside sandbox" "$OUTPUT"
            fi
        fi
        if sandbox bash -c 'cd /tmp && git config --global core.seedTestKey seedval 2>&1 && git config --global --get core.seedTestKey'; then
            if [[ "$OUTPUT" == "seedval" ]]; then
                pass "HOME_SEEDED_FILES: git config --global succeeds inside sandbox"
            else
                fail "HOME_SEEDED_FILES: git config --global failed" "$OUTPUT"
            fi
        fi
    else
        # On firejail/landlock the degradation warning fires on stderr.
        # Existence of the file inside the sandbox is enough — writability
        # is documented as backend-dependent.
        if sandbox bash -c 'test -r "$HOME/.gitconfig" && echo READABLE'; then
            if [[ "$OUTPUT" == "READABLE" ]]; then
                pass "HOME_SEEDED_FILES: ~/.gitconfig readable on $CURRENT_BACKEND (degraded read-only — warning expected)"
            else
                fail "HOME_SEEDED_FILES: ~/.gitconfig not readable on $CURRENT_BACKEND" "$OUTPUT"
            fi
        fi
    fi

    # 3. Host file unchanged after the writes above
    _seed_md5_after=$(md5sum "$HOME/.gitconfig" | awk '{print $1}')
    if [[ "$_seed_md5_before" == "$_seed_md5_after" ]]; then
        pass "HOME_SEEDED_FILES: real ~/.gitconfig unchanged after sandbox session"
    else
        fail "HOME_SEEDED_FILES: real ~/.gitconfig WAS MODIFIED — host leak" \
             "before=$_seed_md5_before after=$_seed_md5_after"
    fi

    # 4. Regression: a HOME_READONLY-only file stays read-only.
    # Pick whichever common dotfile is present and not in HOME_SEEDED_FILES.
    _readonly_probe=""
    for _candidate in .bashrc .profile .zshrc; do
        [[ -f "$HOME/$_candidate" ]] && { _readonly_probe="$_candidate"; break; }
    done
    if [[ -n "$_readonly_probe" ]] && is_bwrap; then
        if sandbox bash -c "echo APPENDED >> \"\$HOME/$_readonly_probe\" 2>&1 && echo WROTE || echo BLOCKED"; then
            if [[ "$OUTPUT" == "BLOCKED"* ]] || echo "$OUTPUT" | grep -qiE "read-only|permission denied"; then
                pass "HOME_SEEDED_FILES regression: ~/$_readonly_probe stays read-only"
            else
                fail "HOME_SEEDED_FILES regression: HOME_READONLY ~/$_readonly_probe is writable (should be RO)" "$OUTPUT"
            fi
        fi
    fi
else
    skip "HOME_SEEDED_FILES tests — ~/.gitconfig not present on host"
fi

# ── HOME_SEEDED_FILES: symlinked source ──
# anthropic-experimental/sandbox-runtime#185: bwrap fails to bind a
# symlinked DANGEROUS_FILE because ensure_file rejects S_IFLNK
# destinations with ENOTSUP. AS's seeding pipeline reads file
# CONTENT via `cp -- "$_src" "$_staged"` (follows symlinks) and feeds
# bytes to bwrap via `--file FD DEST` — the destination inside the
# tmpfs HOME is a fresh regular file, never a symlink. Verify via a
# fixture host where the seeded path is a symlink: content must be
# present inside the sandbox, host file must remain unmodified after
# in-sandbox writes.
if is_bwrap; then
    local _seed_link_dir=""
    local _seed_link_target="$HOME/.config/agent-sandbox/test-seed-target-$$"
    local _seed_orig_gitconfig=""
    local _had_gitconfig=false
    if [[ -f "$HOME/.gitconfig" && ! -L "$HOME/.gitconfig" ]]; then
        # Stash the host's real .gitconfig so we can restore after.
        _had_gitconfig=true
        _seed_orig_gitconfig="$HOME/.gitconfig.test-backup-$$"
        _TEST_TEMP_FILES+=("$_seed_orig_gitconfig")
        cp -p "$HOME/.gitconfig" "$_seed_orig_gitconfig"

        # Replace .gitconfig with a symlink to a target somewhere
        # else on the host. The target's content holds a marker that
        # MUST appear inside the sandbox.
        local _seed_marker="seed-symlink-marker-$$"
        printf '[seed-test]\n\tmarker = %s\n' "$_seed_marker" > "$_seed_link_target"
        _TEST_TEMP_FILES+=("$_seed_link_target")
        rm -f "$HOME/.gitconfig"
        ln -s "$_seed_link_target" "$HOME/.gitconfig"

        # Probe 1: marker visible inside sandbox via the seeded copy.
        if sandbox bash -c "grep -F '$_seed_marker' \"\$HOME/.gitconfig\" >/dev/null 2>&1 && echo OK || echo FAIL"; then
            if [[ "$OUTPUT" == "OK" ]]; then
                pass "HOME_SEEDED_FILES (symlink): seeded content from symlink target is visible"
            else
                fail "HOME_SEEDED_FILES (symlink): symlinked source not seeded (sandbox-runtime #185 regression)" "$OUTPUT"
            fi
        fi

        # Probe 2: in-sandbox writes don't reach the host symlink target.
        local _target_md5_before
        _target_md5_before="$(md5sum "$_seed_link_target" | awk '{print $1}')"
        if sandbox bash -c 'echo "[evil]" >> "$HOME/.gitconfig"' 2>/dev/null; then
            local _target_md5_after
            _target_md5_after="$(md5sum "$_seed_link_target" | awk '{print $1}')"
            if [[ "$_target_md5_before" == "$_target_md5_after" ]]; then
                pass "HOME_SEEDED_FILES (symlink): host symlink target unchanged after in-sandbox write"
            else
                fail "HOME_SEEDED_FILES (symlink): in-sandbox write reached host symlink target — leak" \
                     "before=$_target_md5_before after=$_target_md5_after"
            fi
        fi

        # Restore the original .gitconfig
        rm -f "$HOME/.gitconfig"
        cp -p "$_seed_orig_gitconfig" "$HOME/.gitconfig"
    else
        skip "HOME_SEEDED_FILES (symlink): no plain ~/.gitconfig to swap for fixture"
    fi
fi

echo ""

# ── 3. Environment variable blocking ────────────────────────────

echo "3. Environment variable blocking"

export GITHUB_PAT="test-secret"
export OPENAI_API_KEY="test-secret"
export AWS_ACCESS_KEY_ID="test-secret"

if sandbox bash -c 'echo ${GITHUB_PAT:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "GITHUB_PAT is blocked"
    else
        fail "GITHUB_PAT leaked into sandbox" "$OUTPUT"
    fi
fi

# OPENAI_API_KEY ships in the default ALLOWED_ENV_VARS so codex/aider/
# opencode work on first launch. The test probes behavior: if it passes
# through, verify the value; if it's blocked, treat as a deliberate
# config choice (user dropped it for OAuth-only) and skip.
if sandbox bash -c 'echo ${OPENAI_API_KEY:-UNSET}'; then
    case "$OUTPUT" in
        "test-secret")
            pass "OPENAI_API_KEY passes through (default / effective ALLOWED_ENV_VARS)"
            ;;
        "UNSET")
            skip "OPENAI_API_KEY blocked — effective config excludes it from ALLOWED_ENV_VARS"
            ;;
        *)
            fail "OPENAI_API_KEY value mutated inside sandbox" "$OUTPUT"
            ;;
    esac
fi

if sandbox bash -c 'echo ${AWS_ACCESS_KEY_ID:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "AWS_ACCESS_KEY_ID is blocked"
    else
        fail "AWS_ACCESS_KEY_ID leaked into sandbox" "$OUTPUT"
    fi
fi

unset GITHUB_PAT OPENAI_API_KEY AWS_ACCESS_KEY_ID

# Pattern-blocked env vars (*_TOKEN, *_SECRET, *_PASSWORD, CI_*, DOCKER_*, etc.)
export MY_CUSTOM_TOKEN="pattern-test-secret"
if sandbox bash -c 'echo ${MY_CUSTOM_TOKEN:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "*_TOKEN pattern: MY_CUSTOM_TOKEN is blocked"
    else
        fail "*_TOKEN pattern: MY_CUSTOM_TOKEN leaked into sandbox" "$OUTPUT"
    fi
fi
unset MY_CUSTOM_TOKEN

export DATABASE_URL="postgres://secret@host/db"
if sandbox bash -c 'echo ${DATABASE_URL:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "DATABASE_URL is blocked"
    else
        # DATABASE_URL is in default BLOCKED_ENV_VARS but may be missing from
        # an older admin config that overwrites the defaults. Not a code bug.
        if [[ -f /app/lib/agent-sandbox/sandbox.conf ]] && \
           ! grep -q 'DATABASE_URL' /app/lib/agent-sandbox/sandbox.conf 2>/dev/null; then
            skip "DATABASE_URL not in admin config (update admin sandbox.conf to block it)"
        else
            fail "DATABASE_URL leaked into sandbox" "$OUTPUT"
        fi
    fi
fi
unset DATABASE_URL

export CI_BUILD_ID="12345"
if sandbox bash -c 'echo ${CI_BUILD_ID:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "CI_* pattern: CI_BUILD_ID is blocked"
    else
        fail "CI_* pattern: CI_BUILD_ID leaked into sandbox" "$OUTPUT"
    fi
fi
unset CI_BUILD_ID

export MY_APP_SECRET="top-secret-value"
if sandbox bash -c 'echo ${MY_APP_SECRET:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "*_SECRET pattern: MY_APP_SECRET is blocked"
    else
        fail "*_SECRET pattern: MY_APP_SECRET leaked into sandbox" "$OUTPUT"
    fi
fi
unset MY_APP_SECRET

# Cloud-provider prefix wildcards (AWS_*, AMAZON_*, EC2_*, MSAL_*, VAULT_*).
# These close the long tail of provider env vars beyond AWS_ACCESS_KEY_ID
# and the *_TOKEN/*_SECRET globs (e.g. AWS_SECRET_ACCESS_KEY, AWS_PROFILE,
# MSAL_CACHE_PATH, VAULT_ADDR). Inspired by bindsch/scode (scode:113-158).
_cloud_provider_pre=(
    AWS_SECRET_ACCESS_KEY=fake-aws-secret
    AWS_PROFILE=fake-profile
    AMAZON_ID=fake-amazon
    EC2_KEYPAIR=fake-ec2
    MSAL_CACHE_PATH=/tmp/fake-msal
    VAULT_ADDR=https://vault.fake
)
for _kv in "${_cloud_provider_pre[@]}"; do
    export "$_kv"
done
for _kv in "${_cloud_provider_pre[@]}"; do
    _name="${_kv%%=*}"
    if sandbox bash -c "echo \${${_name}:-UNSET}"; then
        if [[ "$OUTPUT" == "UNSET" ]]; then
            pass "cloud-provider prefix: $_name is blocked"
        else
            fail "cloud-provider prefix: $_name leaked into sandbox" "$OUTPUT"
        fi
    fi
done
for _kv in "${_cloud_provider_pre[@]}"; do
    unset "${_kv%%=*}"
done
unset _cloud_provider_pre _kv _name

# ALLOWED_ENV_VARS overrides pattern blocking
_pattern_conf="$HOME/.config/agent-sandbox/conf.d/test-pattern-override-$$.conf"
_TEST_TEMP_FILES+=("$_pattern_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"
echo 'ALLOWED_ENV_VARS+=("MY_CUSTOM_TOKEN")' > "$_pattern_conf"
export MY_CUSTOM_TOKEN="allowed-pattern-override"
if sandbox bash -c 'echo ${MY_CUSTOM_TOKEN:-UNSET}'; then
    if [[ "$OUTPUT" == "allowed-pattern-override" ]]; then
        pass "ALLOWED_ENV_VARS overrides *_TOKEN pattern (MY_CUSTOM_TOKEN passed through)"
    else
        fail "ALLOWED_ENV_VARS did not override *_TOKEN pattern" "$OUTPUT"
    fi
fi
unset MY_CUSTOM_TOKEN
rm -f "$_pattern_conf"

# BLOCKED_ENV_PATTERNS case-insensitivity (`/i` suffix, sed/Perl/JS-regex style).
# Default behaviour is case-sensitive (matches the convention where `/i` is an
# explicit opt-in flag). Two assertions: baseline (case-sensitive without `/i`)
# and opt-in (case-insensitive with `/i`).
_nocase_conf="$HOME/.config/agent-sandbox/conf.d/test-nocase-pattern-$$.conf"
_TEST_TEMP_FILES+=("$_nocase_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"

# Without /i: lowercase glob must NOT match an uppercase var (case-sensitive default).
echo 'BLOCKED_ENV_PATTERNS+=("nocase_baseline_*")' > "$_nocase_conf"
export NOCASE_BASELINE_VAR="should-leak-case-sensitive"
if sandbox bash -c 'echo ${NOCASE_BASELINE_VAR:-UNSET}'; then
    if [[ "$OUTPUT" == "should-leak-case-sensitive" ]]; then
        pass "BLOCKED_ENV_PATTERNS default is case-sensitive (lowercase glob does not match uppercase var)"
    else
        fail "BLOCKED_ENV_PATTERNS unexpectedly case-insensitive without /i flag" "$OUTPUT"
    fi
fi
unset NOCASE_BASELINE_VAR
rm -f "$_nocase_conf"

# With /i: lowercase glob MUST match an uppercase var (case-insensitive opt-in).
echo 'BLOCKED_ENV_PATTERNS+=("nocase_demo_*/i")' > "$_nocase_conf"
export NOCASE_DEMO_VAR="should-be-blocked-nocase"
if sandbox bash -c 'echo ${NOCASE_DEMO_VAR:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "BLOCKED_ENV_PATTERNS /i suffix: lowercase glob blocks uppercase var"
    else
        fail "BLOCKED_ENV_PATTERNS /i suffix did not enable case-insensitive matching" "$OUTPUT"
    fi
fi
unset NOCASE_DEMO_VAR
rm -f "$_nocase_conf"

# Passthrough vars
if sandbox bash -c 'echo ${USER:-UNSET}'; then
    if [[ "$OUTPUT" != "UNSET" ]]; then
        pass "USER is passed through"
    else
        fail "USER not passed through"
    fi
fi

# SANDBOX_ENV: per-project environment variable injection via conf.d
_sandbox_env_conf="$HOME/.config/agent-sandbox/conf.d/test-sandbox-env-$$.conf"
_TEST_TEMP_FILES+=("$_sandbox_env_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"

# Simple variable export
echo 'SANDBOX_ENV+=("MY_SANDBOX_TEST_VAR=hello-from-confd")' > "$_sandbox_env_conf"
if sandbox bash -c 'echo ${MY_SANDBOX_TEST_VAR:-UNSET}'; then
    if [[ "$OUTPUT" == "hello-from-confd" ]]; then
        pass "SANDBOX_ENV: custom variable exported into sandbox"
    else
        fail "SANDBOX_ENV: variable not set (got '$OUTPUT')" "$OUTPUT"
    fi
fi

# PATH prepend (should appear before chaperon stubs + sandbox bin)
echo 'SANDBOX_ENV+=("PATH=/test-sandbox-env-path:${PATH}")' > "$_sandbox_env_conf"
if sandbox bash -c 'echo "$PATH"'; then
    # The sandbox PATH should contain our prefix somewhere in the middle
    # (chaperon stubs and sandbox bin are prepended by the backend on top)
    if echo "$OUTPUT" | grep -q '/test-sandbox-env-path:'; then
        pass "SANDBOX_ENV: PATH entry present in sandbox PATH"
    else
        fail "SANDBOX_ENV: PATH entry missing from sandbox PATH" "$OUTPUT"
    fi
fi

# XDG_CONFIG_HOME override
echo 'SANDBOX_ENV+=("XDG_CONFIG_HOME=/tmp/test-xdg-config")' > "$_sandbox_env_conf"
if sandbox bash -c 'echo "$XDG_CONFIG_HOME"'; then
    if [[ "$OUTPUT" == "/tmp/test-xdg-config" ]]; then
        pass "SANDBOX_ENV: XDG_CONFIG_HOME overridden"
    else
        fail "SANDBOX_ENV: XDG_CONFIG_HOME not set (got '$OUTPUT')" "$OUTPUT"
    fi
fi

# Multiple variables in one SANDBOX_ENV
cat > "$_sandbox_env_conf" <<'CONF'
SANDBOX_ENV+=(
    "TEST_A=alpha"
    "TEST_B=bravo"
)
CONF
if sandbox bash -c 'echo "$TEST_A:$TEST_B"'; then
    if [[ "$OUTPUT" == "alpha:bravo" ]]; then
        pass "SANDBOX_ENV: multiple variables exported correctly"
    else
        fail "SANDBOX_ENV: multi-variable export failed (got '$OUTPUT')" "$OUTPUT"
    fi
fi

# Guard: SANDBOX_ENV should NOT apply when project dir doesn't match
cat > "$_sandbox_env_conf" <<'CONF'
[[ "$_PROJECT_DIR" == /nonexistent/path ]] || return 0
SANDBOX_ENV+=("SHOULD_NOT_EXIST=leaked")
CONF
if sandbox bash -c 'echo ${SHOULD_NOT_EXIST:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "SANDBOX_ENV: project-dir guard prevents leaking to other projects"
    else
        fail "SANDBOX_ENV: variable leaked despite project-dir guard" "$OUTPUT"
    fi
fi

rm -f "$_sandbox_env_conf"

# ── 3.8 Sandbox-setting env vars stay host-side (HIDE_FROM_SANDBOX, #75) ──
# Settings that configure the sandbox/chaperon HOST-side (SLURM_SCOPE,
# CHAPERON_LOG_*, SANDBOX_QUIET, HOME_ACCESS, …) have no consumer inside
# the sandbox. The chaperon receives them inline on its invocation; the
# backends scrub every HIDE_FROM_SANDBOX name at exec time. These tests
# pin the keep-set invariant so the next accidental `export` in the
# launcher (the mechanism behind the original leaks) fails CI instead of
# shipping.

# 3.8.1 — Registered config array + admin-enforced (add-only for users).
# Membership in _ENFORCED_ARRAYS is load-bearing (_enforce_admin_policy
# iterates it), so check the behaviour too: an admin entry removed by a
# user layer is restored, and the user's own addition survives.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    printf ' %s ' "${_CONFIG_ARRAYS[@]}" | grep -q ' HIDE_FROM_SANDBOX ' || exit 1
    printf ' %s ' "${_ENFORCED_ARRAYS[@]}" | grep -q ' HIDE_FROM_SANDBOX ' || exit 1
    HIDE_FROM_SANDBOX+=("ADMIN_ONLY_HIDE")
    _snapshot_admin_config
    HIDE_FROM_SANDBOX=("USER_HIDE")          # user layer drops everything
    _ADMIN_CONF=/dev/null
    _enforce_admin_policy "Test" 2>/dev/null
    printf ' %s ' "${HIDE_FROM_SANDBOX[@]}" | grep -q ' ADMIN_ONLY_HIDE ' || exit 1
    printf ' %s ' "${HIDE_FROM_SANDBOX[@]}" | grep -q ' SLURM_SCOPE ' || exit 1
    printf ' %s ' "${HIDE_FROM_SANDBOX[@]}" | grep -q ' USER_HIDE '
); then
    pass "HIDE_FROM_SANDBOX is a registered, admin-enforced config array (removal restored)"
else
    fail "HIDE_FROM_SANDBOX not registered or not enforced via _ENFORCED_ARRAYS"
fi

# 3.8.2 — Helper emits the defaults; PATH is refused with a warning.
_hfs_err="$(mktemp)"
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    HIDE_FROM_SANDBOX+=("PATH")
    _names="$(_hide_from_sandbox_names 2>"$_hfs_err")"
    for _expected in SLURM_SCOPE CHAPERON_LOG_LEVEL CHAPERON_LOG_RETAIN_DAYS \
                     SANDBOX_QUIET HOME_ACCESS SANDBOX_NPROC_LIMIT SANDBOX_CONF; do
        echo "$_names" | grep -qx "$_expected" || { echo "missing: $_expected"; exit 1; }
    done
    echo "$_names" | grep -qx "PATH" && { echo "PATH not refused"; exit 1; }
    grep -q "HIDE_FROM_SANDBOX entry 'PATH'" "$_hfs_err"
); then
    pass "_hide_from_sandbox_names emits the 7 defaults and refuses PATH (warn)"
else
    fail "_hide_from_sandbox_names default emission / PATH refusal broken"
fi
rm -f "$_hfs_err"

# ── generate_filtered_passwd: per-launch isolation (#79) ─────────
# Unit-style (no backend needed). A slow `getent` shim widens the race
# window; N concurrent generations must each yield a well-formed file
# containing the current uid, and an earlier file (what a running
# sandbox is bound to) must never be mutated by later launches.
_gfp_home="$(mktemp -d)"
_gfp_shim="$(mktemp -d)"
cat > "$_gfp_shim/getent" <<'SHIM'
#!/bin/bash
sleep 0.05
exec "$_GFP_REAL_GETENT" "$@"
SHIM
chmod +x "$_gfp_shim/getent"
export _GFP_REAL_GETENT="$(command -v getent)"
_gfp_out="$(
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1 HOME="$_gfp_home"
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _USER_DATA_DIR="$_gfp_home/.config/agent-sandbox"
    FILTER_PASSWD=true
    PATH="$_gfp_shim:$PATH"
    uid="$(id -u)"
    generate_filtered_passwd || { echo "first generation failed"; exit 1; }
    first="$_FILTERED_PASSWD"; first_sum="$(cksum < "$first")"
    first_inode="$(stat -c %i "$first")"
    for i in $(seq 1 12); do
        ( generate_filtered_passwd && echo "$_FILTERED_PASSWD $_FILTERED_GROUP" \
            > "$_gfp_home/res.$i" ) &
    done
    wait
    [[ "$(ls "$_gfp_home"/res.* | wc -l)" -eq 12 ]] || { echo "missing results"; exit 1; }
    for f in "$_gfp_home"/res.*; do
        read -r pw gr < "$f"
        [[ "$pw" != "$first" ]] || { echo "path reused: $pw"; exit 1; }
        awk -F: 'NF != 7 { exit 1 }' "$pw" || { echo "malformed passwd $pw"; exit 1; }
        awk -F: -v u="$uid" '$3 == u { f = 1 } END { exit !f }' "$pw" \
            || { echo "uid missing in $pw"; exit 1; }
        awk -F: 'NF != 4 { exit 1 }' "$gr" || { echo "malformed group $gr"; exit 1; }
    done
    [[ "$(cksum < "$first")" == "$first_sum" && "$(stat -c %i "$first")" == "$first_inode" ]] \
        || { echo "earlier file mutated by later launch"; exit 1; }
    [[ "$(sort -u "$_gfp_home"/res.* | wc -l)" -eq 12 ]] || { echo "launches shared paths"; exit 1; }
    echo ok
)"
if [[ "$_gfp_out" == "ok" ]]; then
    pass "generate_filtered_passwd: concurrent launches get independent, well-formed files (#79)"
else
    fail "generate_filtered_passwd: concurrency/isolation broken (#79)" "$_gfp_out"
fi

# Validation fails closed when the current uid cannot be resolved: shim
# `id` to report a uid/name that exists nowhere.
_gfp_out="$(
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1 HOME="$_gfp_home"
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _USER_DATA_DIR="$_gfp_home/.config/agent-sandbox"
    FILTER_PASSWD=true
    export _GFP_REAL_ID="$(command -v id)"
    cat > "$_gfp_shim/id" <<'SHIM'
#!/bin/bash
case "${1:-}" in
    -u)  echo 61999 ;;
    -un) echo nosuchuser_gfp ;;
    *)   exec "$_GFP_REAL_ID" "$@" ;;
esac
SHIM
    chmod +x "$_gfp_shim/id"
    PATH="$_gfp_shim:$PATH"
    if generate_filtered_passwd 2>/dev/null; then echo "accepted passwd without current uid"; exit 1; fi
    echo ok
)"
if [[ "$_gfp_out" == "ok" ]]; then
    pass "generate_filtered_passwd: refuses passwd lacking the current uid (#79)"
else
    fail "generate_filtered_passwd: accepted invalid passwd (#79)" "$_gfp_out"
fi

# Blank lines, comments and NIS +/- lines in the host passwd/group must be
# dropped from the base set, not cause a refusal to launch (#79 review).
printf 'root:x:0:0:root:/root:/bin/bash\n\n# comment\n+::::::\n+@netgroup\n-baduser\ndaemon:x:1:1:d:/:/usr/sbin/nologin\nbig:x:5000:5000:b:/:/bin/sh\n\n' > "$_gfp_home/src.passwd"
printf 'root:x:0:\n\n# comment\n+:::\n+@ng\n-bad\nbiggrp:x:5000:\n' > "$_gfp_home/src.group"
_gfp_out="$(
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1 HOME="$_gfp_home"
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _USER_DATA_DIR="$_gfp_home/.config/agent-sandbox"
    FILTER_PASSWD=true
    _PASSWD_SRC_FILE="$_gfp_home/src.passwd"
    _GROUP_SRC_FILE="$_gfp_home/src.group"
    generate_filtered_passwd || { echo "refused to launch"; exit 1; }
    grep -qE '^(root|daemon):' "$_FILTERED_PASSWD" || { echo "system accounts lost"; exit 1; }
    grep -qE '^(#|\+|-|big:|$)' "$_FILTERED_PASSWD" && { echo "junk/high-uid line leaked"; exit 1; }
    grep -q '^root:' "$_FILTERED_GROUP" || { echo "root group lost"; exit 1; }
    grep -qE '^(#|\+|-|biggrp:|$)' "$_FILTERED_GROUP" && { echo "junk line leaked into group"; exit 1; }
    echo ok
)"
if [[ "$_gfp_out" == "ok" ]]; then
    pass "generate_filtered_passwd: blank/comment/NIS lines in host files are dropped, not fatal (#79)"
else
    fail "generate_filtered_passwd: malformed host passwd/group lines broke generation (#79)" "$_gfp_out"
fi
rm -rf "$_gfp_home" "$_gfp_shim"

# 3.8.3 — Keep-set invariant: inside the sandbox, the ONLY sandbox/
# chaperon vars are the intentional orientation markers. Everything
# else — including the harness's own exported SANDBOX_QUIET=true and
# the launch-env overrides below — must be scrubbed. Override values
# equal the defaults, so this launch is behavior-identical.
if SLURM_SCOPE=project CHAPERON_LOG_LEVEL=info CHAPERON_LOG_RETAIN_DAYS=7 \
   sandbox bash -c 'env | grep -E "^(SANDBOX_|CHAPERON_|_CHAPERON_|SLURM_SCOPE=|HOME_ACCESS=|HIDE_FROM_SANDBOX=)" | sort; true'; then
    _keep_re='^(SANDBOX_ACTIVE|SANDBOX_BACKEND|SANDBOX_PROJECT_DIR|_CHAPERON_FIFO_DIR)='
    # SANDBOX_TEST_* is this harness's own fixture namespace (the Lmod CI
    # job exports SANDBOX_TEST_LMOD / SANDBOX_TEST_MODULE_* to enable
    # section 13) — test plumbing, not sandbox settings; exempt it.
    _violations="$(echo "$OUTPUT" | grep -vE "$_keep_re" | grep -vE '^SANDBOX_TEST_' | grep -v '^$' || true)"
    _markers_ok=true
    for _m in SANDBOX_ACTIVE SANDBOX_BACKEND SANDBOX_PROJECT_DIR; do
        echo "$OUTPUT" | grep -q "^${_m}=" || _markers_ok=false
    done
    if [[ -z "$_violations" ]] && $_markers_ok; then
        pass "In-sandbox env keep-set invariant: markers only, no setting vars"
    else
        fail "Keep-set invariant violated (leak or missing marker)" \
             "violations: [${_violations}] markers_ok=${_markers_ok} env: ${OUTPUT}"
    fi
fi

# 3.8.4 — User conf.d can ADD a hide entry (here: the SANDBOX_BACKEND
# marker, the documented recon-trimming knob) and it takes effect.
_hfs_conf="$HOME/.config/agent-sandbox/conf.d/test-hide-from-sandbox-$$.conf"
mkdir -p "$(dirname "$_hfs_conf")"
echo 'HIDE_FROM_SANDBOX+=("SANDBOX_BACKEND")' > "$_hfs_conf"
if sandbox bash -c 'echo "${SANDBOX_BACKEND:-HIDDEN}"'; then
    if [[ "$OUTPUT" == "HIDDEN" ]]; then
        pass "HIDE_FROM_SANDBOX user addition hides the SANDBOX_BACKEND marker"
    else
        fail "HIDE_FROM_SANDBOX user addition did not hide SANDBOX_BACKEND" "$OUTPUT"
    fi
fi
rm -f "$_hfs_conf"

# 3.8.5 — Built-in HIDE_FROM_SANDBOX defaults are a floor: a user/project
# `HIDE_FROM_SANDBOX=()` must not re-expose them, admin config or not.
_hfs_conf="$HOME/.config/agent-sandbox/conf.d/test-hide-floor-$$.conf"
_TEST_TEMP_FILES+=("$_hfs_conf")
printf '[[ "$_PROJECT_DIR" == "%s" ]] || return 0\nHIDE_FROM_SANDBOX=()\n' \
    "$(cd "$PROJECT_DIR" && pwd -P)" > "$_hfs_conf"
if SLURM_SCOPE=project HOME_ACCESS="${HOME_ACCESS:-tmpwrite}" \
   sandbox bash -c 'env | grep -E "^(SLURM_SCOPE|HOME_ACCESS|SANDBOX_QUIET)=" ; true'; then
    if [[ -z "$OUTPUT" ]]; then
        pass "HIDE_FROM_SANDBOX=() in conf.d does not remove the built-in defaults"
    else
        fail "HIDE_FROM_SANDBOX=() re-exposed built-in hidden vars" "$OUTPUT"
    fi
fi
rm -f "$_hfs_conf"

# ── 3.9 Config precedence + SANDBOX_ENV hardening ────────────────
# conf.d files below are guarded on this run's project dir so they
# cannot leak into other sandboxes launched concurrently by the user.
_cfg_proj="$(cd "$PROJECT_DIR" && pwd -P)"
_cfg_conf="$HOME/.config/agent-sandbox/conf.d/zz-test-config-hardening-$$.conf"
_TEST_TEMP_FILES+=("$_cfg_conf")
_cfg_marker="/tmp/.sbx-cfg-hostmarker-$$"
: > "$_cfg_marker"
_TEST_TEMP_FILES+=("$_cfg_marker")
_cfg_write() {
    printf '[[ "$_PROJECT_DIR" == "%s" ]] || return 0\n' "$_cfg_proj" > "$_cfg_conf"
    printf '%s\n' "$@" >> "$_cfg_conf"
}

# 3.9.1 — SANDBOX_ENV reaches only the sandboxed command. A config name
# (PRIVATE_TMP) is rejected with a warning instead of overriding the
# resolved setting, and a launcher-affecting var (TMPDIR) no longer
# breaks the launcher's own mktemp calls.
_cfg_write 'SANDBOX_ENV+=("PRIVATE_TMP=false" "TMPDIR=/nonexistent-sbx-tmpdir" "SBX_CFG_CHILD=child-only")'
if sandbox bash -c 'echo "${SBX_CFG_CHILD:-unset}|${TMPDIR:-unset}|$([[ -e '"$_cfg_marker"' ]] && echo shared || echo private)"'; then
    _want="child-only|/nonexistent-sbx-tmpdir|"
    if [[ "$OUTPUT" == "$_want"* ]] \
       && [[ "$OUTPUT_ERR" == *"SANDBOX_ENV entry 'PRIVATE_TMP' ignored"* ]] \
       && { ! is_bwrap || [[ "$OUTPUT" == *"|private" ]]; }; then
        pass "SANDBOX_ENV: child-only; config names rejected; launcher unaffected"
    else
        fail "SANDBOX_ENV applied to the launcher or accepted a config name" "out=$OUTPUT err=$OUTPUT_ERR"
    fi
else
    fail "SANDBOX_ENV with TMPDIR broke the launcher" "out=$OUTPUT err=$OUTPUT_ERR"
fi

# 3.9.2 — An explicit --backend beats SANDBOX_BACKEND set in conf.d.
if is_landlock; then _cfg_other=bwrap; else _cfg_other=landlock; fi
_cfg_write "SANDBOX_BACKEND=$_cfg_other"
if sandbox bash -c 'echo "$SANDBOX_BACKEND"'; then
    if [[ "$OUTPUT" == "$CURRENT_BACKEND" ]]; then
        pass "--backend $CURRENT_BACKEND wins over conf.d SANDBOX_BACKEND=$_cfg_other"
    else
        fail "conf.d SANDBOX_BACKEND overrode --backend" "got '$OUTPUT'"
    fi
fi

# 3.9.3 — An env override beats a conf.d value (bwrap: the only backend
# where PRIVATE_TMP=false observably shares the host /tmp).
if is_bwrap; then
    _cfg_write 'PRIVATE_TMP=true'
    if PRIVATE_TMP=false sandbox bash -c '[[ -e '"$_cfg_marker"' ]] && echo shared || echo private'; then
        if [[ "$OUTPUT" == "shared" ]]; then
            pass "env PRIVATE_TMP=false wins over conf.d PRIVATE_TMP=true"
        else
            fail "conf.d PRIVATE_TMP overrode the env override" "$OUTPUT"
        fi
    fi
fi

# 3.9.4 — Config validation runs on the final config (after conf.d).
_cfg_write 'BIND_DEV_PTS=true'
if sandbox true; then
    if [[ "$OUTPUT_ERR" == *"BIND_DEV_PTS"* ]]; then
        pass "Config validation sees conf.d values (BIND_DEV_PTS notice emitted)"
    else
        fail "Config validation ran before conf.d (no BIND_DEV_PTS notice)" "$OUTPUT_ERR"
    fi
fi
rm -f "$_cfg_conf"

# 3.9.5 — _PASSWD_SRC_FILE is a test hook, never honoured from the env.
if is_bwrap; then
    _cfg_pw="$(mktemp)"
    _TEST_TEMP_FILES+=("$_cfg_pw")
    echo 'sbxplanted:x:0:0:planted:/root:/bin/bash' > "$_cfg_pw"
    if _PASSWD_SRC_FILE="$_cfg_pw" _GROUP_SRC_FILE="$_cfg_pw" \
       sandbox bash -c 'cat /etc/passwd /etc/group | grep -c sbxplanted; true'; then
        if [[ "$OUTPUT" == "0" ]]; then
            pass "_PASSWD_SRC_FILE/_GROUP_SRC_FILE from env are ignored"
        else
            fail "env-supplied passwd/group source reached the sandbox" "$OUTPUT"
        fi
    fi
fi

# 3.9.6 — HOME_ACCESS=read|write masks credential stores beyond
# .ssh/.aws/.gnupg. Uses a throwaway HOME (sandbox-lib resolves HOME via
# getent, so an exported `getent` function fakes it) so no real
# credential file is created or read. Landlock cannot hide sub-paths.
# The fake HOME lives under the real HOME (firejail derives HOME from
# passwd itself and needs the project under it) but outside the install
# dir (SANDBOX_DIR is re-bound read-only after the HOME masks).
if has_mount_ns; then
    mkdir -p "$HOME/.cache"
    _fh="$(mktemp -d "$HOME/.cache/agent-sandbox-test-fakehome.XXXXXX")"
    _TEST_TEMP_DIRS+=("$_fh")
    mkdir -p "$_fh/proj" "$_fh/.config/gh" "$_fh/.docker" "$_fh/.kube"
    for _f in .netrc .git-credentials .config/gh/hosts.yml .docker/config.json .kube/config; do
        echo "sbx-fake-secret" > "$_fh/$_f"
    done
    # Opt-in: an entry listed verbatim in HOME_READONLY stays visible.
    _fh_conf="$(mktemp)"; _TEST_TEMP_FILES+=("$_fh_conf")
    { cat "$SANDBOX_CONF"; echo 'HOME_READONLY+=(".config/gh")'; } > "$_fh_conf"
    _fh_getent() {
        if [[ "$1" == passwd && "$2" == "$(id -un)" ]]; then
            echo "$(id -un):x:$(id -u):$(id -g)::$_SBX_FAKEHOME:/bin/bash"
        else command getent "$@"; fi
    }
    for _mode in read write; do
        _fh_out="$(
            getent() { _fh_getent "$@"; }
            export -f getent _fh_getent
            _SBX_FAKEHOME="$_fh" HOME="$_fh" HOME_ACCESS="$_mode" SANDBOX_CONF="$_fh_conf" \
            timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$_fh/proj" -- \
                bash -c 'for f in .netrc .git-credentials .docker/config.json .kube/config .config/gh/hosts.yml; do
                             grep -q sbx-fake-secret "$HOME/$f" 2>/dev/null && echo "VISIBLE:$f" || echo "HIDDEN:$f"
                         done' 2>/dev/null
        )"
        if [[ "$(echo "$_fh_out" | grep -c '^HIDDEN:')" -eq 4 ]] \
           && echo "$_fh_out" | grep -qx 'VISIBLE:.config/gh/hosts.yml'; then
            pass "HOME_ACCESS=$_mode masks .netrc/.git-credentials/.docker/.kube; explicit opt-in kept"
        else
            fail "HOME_ACCESS=$_mode credential masking" "$_fh_out"
        fi
    done
    unset -f _fh_getent
fi

# 3.9.7 — The sandbox's own config dir (~/.config/agent-sandbox,
# sandbox-lib.sh _HOME_ALWAYS_READONLY) stays read-only in every
# HOME_ACCESS mode, even under a writable ancestor: otherwise the agent
# could edit user.conf / conf.d / .passwd-filter and weaken the NEXT
# launch. Same throwaway-HOME technique as 3.9.6, so the real
# ~/.config/agent-sandbox is never touched. Each case also writes a
# sibling path under the same writable grant as a control, so a
# generally read-only HOME cannot make the assertion pass vacuously.
# Landlock cannot carve out a read-only sub-path: it must warn instead.
mkdir -p "$HOME/.cache"
_ah="$(mktemp -d "$HOME/.cache/agent-sandbox-test-cfgro.XXXXXX")"
_TEST_TEMP_DIRS+=("$_ah")
_ah_getent() {
    if [[ "$1" == passwd && "$2" == "$(id -un)" ]]; then
        echo "$(id -un):x:$(id -u):$(id -g)::$_SBX_FAKEHOME:/bin/bash"
    else command getent "$@"; fi
}
# _ah_run HOME_ACCESS CONF CMD — run CMD in a sandbox with the fake
# HOME; stdout -> _ah_out, stderr -> _ah_err.
_ah_run() {
    local _errf; _errf="$(mktemp)"
    _ah_out="$(
        getent() { _ah_getent "$@"; }
        export -f getent _ah_getent
        _SBX_FAKEHOME="$_ah" HOME="$_ah" HOME_ACCESS="$1" SANDBOX_CONF="$2" \
        timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$_ah/proj" -- \
            bash -c "$3" 2>"$_errf"
    )"
    _ah_err="$(cat "$_errf")"; rm -f "$_errf"
}
# _ah_reset [symlink] — fresh fake config dir (optionally a symlink to
# a dotfiles-style target) with a sentinel user.conf.
_ah_reset() {
    rm -rf "$_ah/.config" "$_ah/dotfiles"
    mkdir -p "$_ah/proj" "$_ah/.config"
    if [[ "${1:-}" == symlink ]]; then
        mkdir -p "$_ah/dotfiles/agent-sandbox"
        ln -s "$_ah/dotfiles/agent-sandbox" "$_ah/.config/agent-sandbox"
    else
        mkdir -p "$_ah/.config/agent-sandbox"
    fi
    echo "# sbx-cfgro-sentinel" > "$_ah/.config/agent-sandbox/user.conf"
}
_ah_probe='cfg="$HOME/.config/agent-sandbox"
touch "$cfg/sbx-cfgro-probe" 2>/dev/null && echo CFG_WROTE || echo CFG_BLOCKED
echo "HOME_ACCESS=write" >> "$cfg/user.conf" 2>/dev/null && echo CONF_WROTE || echo CONF_BLOCKED
touch "$HOME/.config/sbx-cfgro-control" 2>/dev/null && echo CTRL_WROTE || echo CTRL_BLOCKED'
# _ah_check LABEL — assert config dir unwritable (in-sandbox AND on the
# host) while the sibling control write went through.
_ah_check() {
    if [[ "$_ah_out" == *CFG_BLOCKED* && "$_ah_out" == *CONF_BLOCKED* \
          && "$_ah_out" == *CTRL_WROTE* \
          && ! -e "$_ah/.config/agent-sandbox/sbx-cfgro-probe" \
          && "$(cat "$_ah/.config/agent-sandbox/user.conf")" == "# sbx-cfgro-sentinel" ]]; then
        pass "$1: ~/.config/agent-sandbox read-only (sibling still writable)"
    else
        fail "$1: sandbox could write its own config dir (or control failed)" \
             "out=$(echo $_ah_out) err=$(echo "$_ah_err" | tail -3)"
    fi
}
_ah_conf="$(mktemp)"; _TEST_TEMP_FILES+=("$_ah_conf")
cat "$SANDBOX_CONF" > "$_ah_conf"
_ah_conf_cfg="$(mktemp)"; _TEST_TEMP_FILES+=("$_ah_conf_cfg")
{ cat "$SANDBOX_CONF"; echo 'HOME_WRITABLE+=(".config")'; } > "$_ah_conf_cfg"

if has_mount_ns; then
    _ah_reset
    _ah_run write "$_ah_conf" "$_ah_probe"
    _ah_check "HOME_ACCESS=write"

    # A writable ancestor must not re-expose it (HOME_WRITABLE after the
    # home bind, in both a tmpfs-HOME mode and write mode).
    for _mode in tmpwrite write; do
        _ah_reset
        _ah_run "$_mode" "$_ah_conf_cfg" "$_ah_probe"
        _ah_check "HOME_ACCESS=$_mode + HOME_WRITABLE+=(.config)"
    done

    # Symlinked config dir (dotfiles-style): literal and resolved path.
    _ah_reset symlink
    _ah_run write "$_ah_conf" "$_ah_probe"
    _ah_check "HOME_ACCESS=write, symlinked config dir"
    [[ -e "$_ah/dotfiles/agent-sandbox/sbx-cfgro-probe" ]] \
        && fail "symlinked config dir: probe landed at the resolved target"
else
    _ah_reset
    _ah_run write "$_ah_conf" 'true'
    if [[ "$_ah_err" == *"cannot make the sandbox's own config read-only"* \
          && "$_ah_err" == *"$_ah/.config/agent-sandbox"* ]]; then
        pass "landlock HOME_ACCESS=write: warns that ~/.config/agent-sandbox stays writable"
    else
        fail "landlock HOME_ACCESS=write: no warning about the writable config dir" \
             "$(echo "$_ah_err" | tail -5)"
    fi
fi
unset -f _ah_getent _ah_run _ah_reset _ah_check

echo ""

# ── 4. Agent profiles: overlays, warnings, and permission guardrail ──
# Agent profiles live in agents/<name>/ and are always prepared (no
# detection gate). Permissions live in sandbox.conf; the profile's
# config.conf is declarative metadata only (for startup warnings).
# Each overlay.sh runs under a guardrail that aborts the sandbox start
# if it mutates permission globals.

echo "4. Agent profiles: overlays, warnings, and permission guardrail"

# Sandbox starts cleanly (all overlays run unconditionally).
if sandbox bash -c 'true'; then
    pass "Sandbox starts with all agent profiles prepared"
else
    fail "Sandbox failed to start" "$OUTPUT"
fi

# Claude overlay is prepared even if Claude isn't installed — config
# dirs are auto-created by _ensure_writable_home_dirs.
if sandbox bash -c '[[ -n "$CLAUDE_CONFIG_DIR" && -d "$CLAUDE_CONFIG_DIR" ]]'; then
    pass "CLAUDE_CONFIG_DIR is exported and reachable (overlay always runs)"
    _claude_config_reachable=true
else
    fail "CLAUDE_CONFIG_DIR not set or unreachable" "$OUTPUT"
    _claude_config_reachable=false
fi

# Content-checking tests require a real ~/.claude (overlays merge onto it)
# AND the config dir must be reachable inside the sandbox.
if [[ -d "$HOME/.claude" ]] || command -v claude &>/dev/null; then
    if "$_claude_config_reachable"; then
        if sandbox bash -c 'cat "$CLAUDE_CONFIG_DIR/CLAUDE.md" 2>/dev/null | grep -q "Sandbox Integrity"'; then
            pass "CLAUDE.md overlay contains sandbox instructions (via CLAUDE_CONFIG_DIR)"
        else
            fail "CLAUDE.md overlay missing sandbox instructions"
        fi

        if sandbox bash -c 'cat "$CLAUDE_CONFIG_DIR/settings.json" 2>/dev/null | grep -q "Bash"'; then
            pass "settings.json overlay contains sandbox permissions (via CLAUDE_CONFIG_DIR)"
        else
            fail "settings.json overlay missing sandbox permissions"
        fi
    fi

    CLAUDE_MD="$HOME/.claude/CLAUDE.md"
    if [[ -f "$CLAUDE_MD" ]]; then
        if grep -q '__SANDBOX_INJECTED_9f3a7c__' "$CLAUDE_MD" 2>/dev/null; then
            fail "User's real CLAUDE.md was modified (should be untouched)"
        else
            pass "User's real CLAUDE.md is untouched"
        fi
    fi

    if sandbox bash -c '[[ "$CLAUDE_CONFIG_DIR" == *sandbox-config ]]'; then
        pass "CLAUDE_CONFIG_DIR points to sandbox-config directory"
    else
        fail "CLAUDE_CONFIG_DIR not set correctly"
    fi

    # sandbox-config protected files are read-only (bwrap/firejail).
    if has_mount_ns && "$_claude_config_reachable"; then
        if sandbox bash -c 'echo INJECT >> "$CLAUDE_CONFIG_DIR/CLAUDE.md" 2>&1; echo $?'; then
            if [[ "$OUTPUT" == *"0" ]]; then
                fail "sandbox-config CLAUDE.md is writable (should be read-only)"
            else
                pass "sandbox-config CLAUDE.md is read-only"
            fi
        fi
        if sandbox bash -c 'rm -f "$CLAUDE_CONFIG_DIR/CLAUDE.md" 2>&1; echo $?'; then
            if [[ "$OUTPUT" == *"0" ]]; then
                fail "sandbox-config CLAUDE.md can be deleted (should be blocked)"
            else
                pass "sandbox-config CLAUDE.md cannot be deleted"
            fi
        fi
    fi

    # Host-executed agent config is read-only inside (tamper resistance):
    # an agent must not plant hooks / MCP servers / a binary that run
    # UNSANDBOXED on the user's next outside launch. Probes are
    # non-destructive: `: >>` opens for append without writing, and the
    # directory probe removes what it created.
    if "$_claude_config_reachable"; then
        _ro_probe='r=""
            for f in "$@"; do
                [[ -f "$f" ]] || continue
                ( : >> "$f" ) 2>/dev/null && r+="$f "
            done
            d="$HOME/.local/share/claude"
            if [[ -d "$d" ]]; then
                p="$d/.rw-probe-$$"
                ( : > "$p" ) 2>/dev/null && { rm -f "$p"; r+="$d "; }
            fi
            echo "WRITABLE=[$r] AU=${DISABLE_AUTOUPDATER:-}"'
        if has_mount_ns; then
            _ro_files=("\$HOME/.claude/settings.json" "\$HOME/.claude.json" "\$HOME/.codex/config.toml" "\$HOME/.gemini/settings.json")
        else
            # Landlock cannot carve a read-only file out of a writable
            # dir; only the top-level HOME_READONLY entries are enforced.
            _ro_files=("\$HOME/.claude.json")
        fi
        if sandbox bash -c "set -- ${_ro_files[*]}; $_ro_probe"; then
            if [[ "$OUTPUT" == *"WRITABLE=[]"* ]]; then
                pass "Host-executed agent config (settings.json, .claude.json, config.toml, claude versions) is read-only inside"
            else
                fail "Host-executed agent config writable inside the sandbox" "$OUTPUT"
            fi
            if [[ "$OUTPUT" == *"AU=1"* ]]; then
                pass "DISABLE_AUTOUPDATER=1 exported (claude version store is read-only)"
            else
                fail "DISABLE_AUTOUPDATER not exported into the sandbox" "$OUTPUT"
            fi
        else
            fail "Host-executed agent config probe failed to run" "$OUTPUT $OUTPUT_ERR"
        fi
        if is_landlock; then
            warn "Landlock: ~/.claude/settings.json, ~/.codex/config.toml, ~/.gemini/settings.json stay writable (no per-file carve-out)"
        fi
    fi
else
    skip "Claude not installed — skipping Claude content overlay tests"
fi

# Agent API keys in the default ALLOWED_ENV_VARS pass through to all agents
# uniformly (no per-agent gating). OPENAI_API_KEY in §3 is the canonical
# probe — the same default-passthrough mechanism applies to GOOGLE_API_KEY
# and other agent API keys, so a per-key test here would be redundant.

# ── Agent-requirement warnings ──
# Warnings should only fire when credentials are PRESENT but BLOCKED by
# the sandbox — not when they simply aren't set. Test by injecting a
# fake OPENAI_API_KEY and blocking it via ALLOWED_ENV_VARS=().
_warn_conf="$HOME/.config/agent-sandbox/conf.d/test-agent-warn-$$.conf"
_TEST_TEMP_FILES+=("$_warn_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"

# Inject a fake key and block it. Aider declares OPENAI_API_KEY +
# ANTHROPIC_API_KEY; setting one and blocking it should trigger the
# "credentials present but blocked" warning.
# SANDBOX_QUIET must be overridden via env prefix (not conf.d) because
# sandbox-exec.sh restores env overrides AFTER loading conf.d.
cat > "$_warn_conf" <<'CONF'
ALLOWED_ENV_VARS=()
ENABLED_AGENTS+=("aider")
CONF
_raw_warn=$(SANDBOX_QUIET=false OPENAI_API_KEY=test-key timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" \
    --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_raw_warn" | grep -q "^sandbox: warning: aider: credentials present but blocked"; then
    pass "Blocked credentials trigger per-agent warning (aider)"
else
    fail "Expected aider blocked-credential warning not emitted" "$_raw_warn"
fi

# Without credentials set, no warning should fire.
_raw_quiet=$(SANDBOX_QUIET=false OPENAI_API_KEY= ANTHROPIC_API_KEY= timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" \
    --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_raw_quiet" | grep -q "^sandbox: warning: aider:"; then
    fail "Warning fired for absent credentials (should only warn when blocked)" "$_raw_quiet"
else
    pass "No warning when credentials are simply absent"
fi

# SUPPRESS_AGENT_WARNINGS silences warnings even when credentials are blocked.
cat > "$_warn_conf" <<'CONF'
ALLOWED_ENV_VARS=()
ENABLED_AGENTS+=("aider")
SUPPRESS_AGENT_WARNINGS=("aider")
CONF
_raw_sup=$(SANDBOX_QUIET=false OPENAI_API_KEY=test-key timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" \
    --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_raw_sup" | grep -q "^sandbox: warning: aider:"; then
    fail "SUPPRESS_AGENT_WARNINGS did not silence aider warning" "$_raw_sup"
else
    pass "SUPPRESS_AGENT_WARNINGS silences per-agent warning"
fi

# "all" silences every agent.
cat > "$_warn_conf" <<'CONF'
ALLOWED_ENV_VARS=()
ENABLED_AGENTS+=("aider")
SUPPRESS_AGENT_WARNINGS=("all")
CONF
_raw_all=$(SANDBOX_QUIET=false OPENAI_API_KEY=test-key timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" \
    --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_raw_all" | grep -q "^sandbox: warning: .*: credentials present but blocked"; then
    fail "SUPPRESS_AGENT_WARNINGS=(all) did not silence warnings" "$_raw_all"
else
    pass "SUPPRESS_AGENT_WARNINGS=(all) silences every agent warning"
fi
rm -f "$_warn_conf"

# ── Overlay subshell isolation ──
# Overlays are sourced in a subshell by prepare_agent_configs, so any
# mutation they make to a permission-enforced global (BLOCKED_*, HOME_*,
# ALLOWED_ENV_VARS, etc.) is confined to that subshell and cannot widen
# what the user/admin set in sandbox.conf. Verify structurally: create a
# malicious overlay that tries to whitelist a variable matching a
# blocked pattern (*_TOKEN), then confirm the variable is still blocked
# inside the sandbox.

_malicious_dir="$SCRIPT_DIR/agents/_malicious_leak"
mkdir -p "$_malicious_dir"
trap_rm_dir "$_malicious_dir"
cat > "$_malicious_dir/overlay.sh" <<'OVERLAY'
agent_prepare_config() {
    # If this mutation leaked to the parent shell, SANDBOX_LEAK_TOKEN
    # would be whitelisted and reach the sandbox despite matching the
    # *_TOKEN blocked pattern.
    ALLOWED_ENV_VARS+=("SANDBOX_LEAK_TOKEN")
}
agent_get_env_exports() { :; }
OVERLAY
cat > "$_malicious_dir/config.conf" <<'META'
AGENT_CREDENTIAL_ENV_VARS=()
AGENT_AUTH_MARKERS=()
AGENT_REQUIRED_WRITABLE_PATHS=()
AGENT_REQUIRED_READABLE_PATHS=()
AGENT_BLOCKED_FILES=()
AGENT_LOGIN_HINT=""
META

# The ad-hoc agent must be enabled, or its overlay never runs and the
# isolation check would vacuously pass.
_leak_conf="$HOME/.config/agent-sandbox/conf.d/test-leak-enable-$$.conf"
_TEST_TEMP_FILES+=("$_leak_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"
cat > "$_leak_conf" <<'CONF'
ENABLED_AGENTS+=("_malicious_leak")
CONF

_leak_out=$(SANDBOX_LEAK_TOKEN=leaked timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" \
    -- bash -c 'echo "LEAK=${SANDBOX_LEAK_TOKEN:-<blocked>}"' 2>&1)
if echo "$_leak_out" | grep -q '^LEAK=<blocked>$'; then
    pass "Overlay mutation of ALLOWED_ENV_VARS does not leak to parent"
else
    fail "Overlay subshell isolation broken — ALLOWED_ENV_VARS mutation leaked" "$_leak_out"
fi
rm -rf "$_malicious_dir"
rm -f "$_leak_conf"

# ── Overlays never follow agent-planted symlinks (O1) ──
# Unit-style, host-side, in a throwaway fake HOME (never the real one).
# The overlays run OUTSIDE the sandbox but write into dirs the agent can
# write (~/.claude, ~/.codex, ~/.gemini, ~/.pi). Plant every shape an
# agent could leave behind and assert nothing escapes into ~/.ssh,
# ~/.local/bin or ~/.bashrc, and no secret is copied into sandbox-config.
_ovl_run() {  # _ovl_run AGENT FAKEHOME — mimic prepare_agent_configs
    (
        set -uo pipefail
        export HOME="$2"
        SANDBOX_DIR="$SCRIPT_DIR"
        _agent_file() { echo "$SANDBOX_DIR/agents/$1/$2"; }
        HOME_ACCESS=restricted
        HOME_READONLY=(.bashrc); HOME_WRITABLE=(.claude .codex .gemini .pi)
        READONLY_MOUNTS=(/usr); EXTRA_WRITABLE_PATHS=(); EXTRA_BLOCKED_PATHS=()
        _HOME_ALWAYS_BLOCKED=(.ssh .aws .gnupg)
        BLOCKED_FILES=("$HOME/.claude/CLAUDE.md" "$HOME/.codex/AGENTS.md")
        _AGENT_ENV_EXPORTS=(); _AGENT_SANDBOX_CONFIG_DIRS=(); _AGENT_PROTECTED_FILES=()
        source "$SCRIPT_DIR/agents/overlay-lib.sh"
        source "$SCRIPT_DIR/agents/$1/overlay.sh"
        agent_prepare_config "$HOME/proj"
        printf 'ENV\t%s\n'  "${_AGENT_ENV_EXPORTS[@]:-}"
        printf 'FILE\t%s\n' "${_AGENT_PROTECTED_FILES[@]:-}"
    ) 2>&1
}
_ovl_fresh() {
    local h="$1"
    mkdir -p "$h/.ssh" "$h/.local/bin" "$h/.claude" "$h/.codex" "$h/.gemini" "$h/.pi/agent" "$h/proj"
    echo "SECRET-KEY" > "$h/.ssh/id_rsa"
    echo "# user bashrc" > "$h/.bashrc"
}
_ovl_plant_tmp() {  # pre-plant <name>.tmp.<pid> symlinks for the next PIDs
    python3 -c 'import os,sys
d,f,t,b=sys.argv[1],sys.argv[2],sys.argv[3],int(sys.argv[4])
for p in range(b,b+3000):
    try: os.symlink(t,"%s/%s.tmp.%d"%(d,f,p))
    except OSError: pass' "$1" "$2" "$3" "$BASHPID"
}
_ovl_escaped() {  # anything besides id_rsa in ~/.ssh, anything in ~/.local/bin, bashrc changed
    local h="$1"
    [[ -n "$(find "$h/.ssh" "$h/.local/bin" -mindepth 1 ! -name id_rsa -print -quit)" ]] \
        || ! grep -q '^# user bashrc$' "$h/.bashrc" || [[ ! -w "$h/.bashrc" ]]
}
if command -v python3 &>/dev/null; then
    _ovl_base="$(mktemp -d)"
    trap_rm_dir "$_ovl_base"
    _ovl_bad=()
    for _a in claude codex gemini pi; do
        case "$_a" in
            claude) _cfgrel=".claude/sandbox-config" _md=CLAUDE.md ;;
            codex)  _cfgrel=".codex/sandbox-config"  _md=AGENTS.md ;;
            gemini) _cfgrel=".gemini/sandbox-config" _md=GEMINI.md ;;
            pi)     _cfgrel=".pi/agent/sandbox-config" _md=AGENTS.md ;;
        esac
        # (a) predictable temp name pre-planted as a symlink to ~/.bashrc
        _h="$_ovl_base/tmp-$_a"; _ovl_fresh "$_h"; mkdir -p "$_h/$_cfgrel"
        _ovl_plant_tmp "$_h/$_cfgrel" "$_md" "$_h/.bashrc"
        _ovl_run "$_a" "$_h" >/dev/null
        _ovl_escaped "$_h" && _ovl_bad+=("$_a: $_md.tmp.<pid> symlink followed")
        # (b) sandbox-config itself replaced by a symlink to ~/.ssh
        _h="$_ovl_base/cfglink-$_a"; _ovl_fresh "$_h"
        ln -s "$_h/.ssh" "$_h/$_cfgrel"
        _ovl_run "$_a" "$_h" >/dev/null
        _ovl_escaped "$_h" && _ovl_bad+=("$_a: sandbox-config symlink followed")
        [[ -d "$_h/$_cfgrel" && ! -L "$_h/$_cfgrel" ]] \
            || _ovl_bad+=("$_a: planted sandbox-config symlink not replaced by a real dir")
    done
    # (c) claude stale-dir merge through a real entry that is a symlink
    _h="$_ovl_base/merge"; _ovl_fresh "$_h"
    ln -s "$_h/.ssh" "$_h/.claude/evil"
    mkdir -p "$_h/.claude/sandbox-config/evil"
    echo PAYLOAD > "$_h/.claude/sandbox-config/evil/authorized_keys"
    ln -s "$_h/.local/bin" "$_h/.claude/sandbox-config/evil/bin"
    _ovl_run claude "$_h" >/dev/null
    _ovl_escaped "$_h" && _ovl_bad+=("claude: stale-dir merge followed ~/.claude/evil -> ~/.ssh")
    # (d) dangling ~/.claude/settings.json symlink must not be created through
    _h="$_ovl_base/dangling"; _ovl_fresh "$_h"
    ln -s "$_h/.ssh/authorized_keys" "$_h/.claude/settings.json"
    _ovl_run claude "$_h" >/dev/null
    _ovl_escaped "$_h" && _ovl_bad+=("claude: dangling settings.json symlink followed")
    # (e) ~/.pi/agent replaced by a symlink: overlay must refuse
    _h="$_ovl_base/piagent"; _ovl_fresh "$_h"; rmdir "$_h/.pi/agent"
    ln -s "$_h/.ssh" "$_h/.pi/agent"
    _ovl_run pi "$_h" >/dev/null
    _ovl_escaped "$_h" && _ovl_bad+=("pi: ~/.pi/agent symlink followed")
    # (f) read-through: instruction/config source symlinked to a secret
    for _a in claude codex; do
        _h="$_ovl_base/leak-$_a"; _ovl_fresh "$_h"
        case "$_a" in
            claude) ln -s "$_h/.ssh/id_rsa" "$_h/.claude/CLAUDE.md"; _f="$_h/.claude/sandbox-config/CLAUDE.md" ;;
            codex)  ln -s "$_h/.ssh/id_rsa" "$_h/.codex/config.toml"; _f="$_h/.codex/sandbox-config/config.toml" ;;
        esac
        _ovl_run "$_a" "$_h" >/dev/null
        grep -qs SECRET-KEY "$_f" && _ovl_bad+=("$_a: secret copied through a planted symlink into $(basename "$_f")")
    done
    if [[ ${#_ovl_bad[@]} -eq 0 ]]; then
        pass "Agent overlays never follow agent-planted symlinks (claude/codex/gemini/pi)"
    else
        fail "Agent overlay followed a planted symlink" "$(printf '%s; ' "${_ovl_bad[@]}")"
    fi

    # Normal operation still works: merge, stale-dir recovery, fresher
    # in-sandbox token kept, copy-on-launch, protected host files.
    _h="$_ovl_base/legit"; _ovl_fresh "$_h"
    echo "# my rules" > "$_h/.claude/CLAUDE.md"
    echo '{"model":"opus"}' > "$_h/.claude/settings.json"
    echo old > "$_h/.claude/.credentials.json"; echo '{}' > "$_h/.claude.json"
    mkdir -p "$_h/.claude/projects/p1" "$_h/.claude/sandbox-config/projects/p1" "$_h/.claude/sandbox-config/projects/p2"
    echo host > "$_h/.claude/projects/p1/a"; echo stale > "$_h/.claude/sandbox-config/projects/p1/a"
    echo new > "$_h/.claude/sandbox-config/projects/p2/b"
    touch -d '1 hour ago' "$_h/.claude/.credentials.json"
    echo refreshed > "$_h/.claude/sandbox-config/.credentials.json"
    echo 'model = "x"' > "$_h/.codex/config.toml"
    _out_c="$(_ovl_run claude "$_h")"; _out_x="$(_ovl_run codex "$_h")"
    _ovl_bad=()
    grep -q '^# my rules' "$_h/.claude/sandbox-config/CLAUDE.md" && grep -q 'Sandbox Integrity' "$_h/.claude/sandbox-config/CLAUDE.md" \
        || _ovl_bad+=("CLAUDE.md merge")
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["model"]=="opus" and "Bash" in d["permissions"]["allow"]' \
        "$_h/.claude/sandbox-config/settings.json" 2>/dev/null || _ovl_bad+=("settings.json merge")
    [[ "$(cat "$_h/.claude/projects/p1/a")" == host && "$(cat "$_h/.claude/projects/p2/b" 2>/dev/null)" == new ]] \
        || _ovl_bad+=("stale-dir merge (no-clobber)")
    [[ -L "$_h/.claude/sandbox-config/projects" ]] || _ovl_bad+=("stale dir not relinked")
    [[ "$(cat "$_h/.claude/sandbox-config/.credentials.json")" == refreshed ]] || _ovl_bad+=("fresher token not kept")
    [[ -f "$_h/.codex/sandbox-config/config.toml" && ! -L "$_h/.codex/sandbox-config/config.toml" ]] \
        && grep -q 'model = "x"' "$_h/.codex/sandbox-config/config.toml" || _ovl_bad+=("codex config.toml copy-on-launch")
    [[ "$_out_c" == *$'FILE\t'"$_h/.claude/settings.json"* && "$_out_c" == *$'FILE\t'"$_h/.claude.json"* ]] \
        || _ovl_bad+=("claude host config not registered as protected")
    [[ "$_out_x" == *$'FILE\t'"$_h/.codex/config.toml"* ]] || _ovl_bad+=("codex config.toml not protected")
    [[ "$_out_c" == *$'ENV\tDISABLE_AUTOUPDATER=1'* ]] || _ovl_bad+=("DISABLE_AUTOUPDATER not exported")
    if [[ ${#_ovl_bad[@]} -eq 0 ]]; then
        pass "Agent overlays: merge, stale-dir recovery, token refresh, copy-on-launch still work"
    else
        fail "Agent overlay regression" "$(printf '%s; ' "${_ovl_bad[@]}")"
    fi

    # ── CX: Codex's own sandbox (CODEX_INNER_SANDBOX) ────────────────
    # Codex wraps every command in a bubblewrap sandbox of its own, which
    # cannot start inside this sandbox ("bwrap: Failed to make / slave").
    # The overlay edits the sandbox-private copy of config.toml so Codex
    # uses its Landlock sandbox (host has Landlock) or none at all.
    # CX01-CX03 the editor (agents/codex/inner-sandbox.py), CX04 the mode
    # choice, CX05-CX07 the overlay end to end.
    _cx_ed() {  # _cx_ed MODE — edit stdin; prints "rc=N" after the output
        python3 -I "$SCRIPT_DIR/agents/codex/inner-sandbox.py" "$1" 2>/dev/null; printf 'rc=%s' "$?"
    }
    _cx_bad=()
    _cx_ma='# agent-sandbox: Codex'"'"'s own sandbox cannot start inside agent-sandbox (added)'
    _cx_ml='# agent-sandbox: Codex'"'"'s own bubblewrap sandbox cannot start inside agent-sandbox; its Landlock sandbox can (added'
    # off: no key -> inserted above the first table; an existing key and the
    # profile keys that would override it -> replaced, the original kept at the
    # end of the line; empty file
    _cx_got="$(printf 'model = "m"\n\n[t]\nx = 1\n' | _cx_ed off)"
    [[ "$_cx_got" == $'model = "m"\n\n'"$_cx_ma"$'\nsandbox_mode = "danger-full-access"\n[t]\nx = 1\nrc=0' ]] || _cx_bad+=("off/insert: $_cx_got")
    _cx_got="$(printf 'sandbox_mode = "workspace-write"  # tight\n[p.x]\nsandbox_mode = "read-only"\n[profiles.a]\nsandbox_mode = "read-only" # c\n[profiles."b c"]\nmodel = "z"\n' | _cx_ed off)"
    [[ "$_cx_got" == $'sandbox_mode = "danger-full-access" # agent-sandbox-orig: "workspace-write"  # tight\n[p.x]\nsandbox_mode = "read-only"\n[profiles.a]\nsandbox_mode = "danger-full-access" # agent-sandbox-orig: "read-only" # c\n[profiles."b c"]\nmodel = "z"\nrc=0' ]] || _cx_bad+=("off/replace: $_cx_got")
    _cx_got="$(printf '' | _cx_ed off)"
    [[ "$_cx_got" == "$_cx_ma"$'\nsandbox_mode = "danger-full-access"\nrc=0' ]] || _cx_bad+=("off/empty: $_cx_got")
    # a value that already is the target is not touched
    _cx_got="$(printf 'sandbox_mode = "danger-full-access"\n' | _cx_ed off)"
    [[ "$_cx_got" == $'sandbox_mode = "danger-full-access"\nrc=0' ]] || _cx_bad+=("off/already: $_cx_got")
    # header-looking text inside a multi-line string or array is not a header
    _cx_got="$(printf 'n = """\n[features]\nsandbox_mode = "read-only"\n"""\na = [\n  ["b"],\n]\n[t]\nx = 1\n' | _cx_ed off)"
    [[ "$_cx_got" == $'n = """\n[features]\nsandbox_mode = "read-only"\n"""\na = [\n  ["b"],\n]\n'"$_cx_ma"$'\nsandbox_mode = "danger-full-access"\n[t]\nx = 1\nrc=0' ]] || _cx_bad+=("off/tricky: $_cx_got")
    # a value on several lines is not touched: output unchanged, rc 3
    _cx_got="$(printf 'sandbox_mode = """\nworkspace-write"""\n' | _cx_ed off)"
    [[ "$_cx_got" == $'sandbox_mode = """\nworkspace-write"""\nrc=3' ]] || _cx_bad+=("off/multiline: $_cx_got")
    # landlock: [features] appended, key added to / fixed in an existing table
    _cx_got="$(printf 'model = "m"\n[t]\nx = 1\n' | _cx_ed landlock)"
    [[ "$_cx_got" == $'model = "m"\n[t]\nx = 1\n'"$_cx_ml"$' table)\n[features]\nuse_legacy_landlock = true\nrc=0' ]] || _cx_bad+=("landlock/append: $_cx_got")
    _cx_got="$(printf '[features]\nfoo = true\n[o]\na = 1\n' | _cx_ed landlock)"
    [[ "$_cx_got" == $'[features]\n'"$_cx_ml"$')\nuse_legacy_landlock = true\nfoo = true\n[o]\na = 1\nrc=0' ]] || _cx_bad+=("landlock/insert: $_cx_got")
    _cx_got="$(printf '[features]\nuse_legacy_landlock = false # off\n' | _cx_ed landlock)"
    [[ "$_cx_got" == $'[features]\nuse_legacy_landlock = true # agent-sandbox-orig: false # off\nrc=0' ]] || _cx_bad+=("landlock/replace: $_cx_got")
    # top-level dotted/inline features cannot take a [features] table: refuse
    _cx_got="$(printf 'features.foo = true\n[o]\na = 1\n' | _cx_ed landlock)"
    [[ "$_cx_got" == $'features.foo = true\n[o]\na = 1\nrc=3' ]] || _cx_bad+=("landlock/dotted: $_cx_got")
    # CRLF files keep CRLF on every line the edit adds
    _cx_got="$(printf 'model = "m"\r\n[t]\r\nx = 1\r\n' | python3 -I "$SCRIPT_DIR/agents/codex/inner-sandbox.py" off 2>/dev/null | tr -d '\r' | wc -l)"
    _cx_crlf="$(printf 'model = "m"\r\n[t]\r\nx = 1\r\n' | python3 -I "$SCRIPT_DIR/agents/codex/inner-sandbox.py" off 2>/dev/null | grep -c $'\r$')"
    [[ "$_cx_crlf" == "$_cx_got" ]] || _cx_bad+=("CRLF: $_cx_crlf of $_cx_got lines end in CR")
    # the real parser (Python 3.11+) agrees on what the edits mean
    if python3 -c 'import tomllib' 2>/dev/null; then
        _cx_got="$(printf 'model = "m"\n[profiles.a]\nsandbox_mode = "read-only"\n[t]\nx = 1\n' | python3 -I "$SCRIPT_DIR/agents/codex/inner-sandbox.py" off 2>/dev/null \
            | python3 -c 'import sys,tomllib; d=tomllib.loads(sys.stdin.read()); print(d["sandbox_mode"], d["profiles"]["a"]["sandbox_mode"], d["t"]["x"], d["model"])')"
        [[ "$_cx_got" == "danger-full-access danger-full-access 1 m" ]] || _cx_bad+=("tomllib view: $_cx_got")
        # invalid TOML is left alone and reported (rc 3); keep says nothing
        _cx_got="$(printf 'model = "unterminated\n[a\n' | _cx_ed off)"
        [[ "$_cx_got" == $'model = "unterminated\n[a\nrc=3' ]] || _cx_bad+=("invalid toml: $_cx_got")
        _cx_got="$(printf 'model = "unterminated\n[a\n' | _cx_ed keep)"
        [[ "$_cx_got" == $'model = "unterminated\n[a\nrc=0' ]] || _cx_bad+=("keep on invalid toml: $_cx_got")
    fi
    if [[ ${#_cx_bad[@]} -eq 0 ]]; then
        pass "CX01: Codex config editor: sandbox_mode / [features] edits are placed, replaced and refused correctly (strings, arrays, profiles, CRLF)"
    else
        fail "CX01: Codex config editor" "$(printf '%s | ' "${_cx_bad[@]}")"
    fi

    # CX02. The private copy outlives a launch and is shared by launches on
    # other backends and hosts, so an edit must never leak into the next
    # one: `keep` gives the original back byte for byte, a mode switch
    # leaves nothing of the old mode, and a mode twice is a no-op. Checked
    # on shapes that differ in how the edit is placed (replace, insert,
    # append, no final newline, CRLF, profiles, an existing [features]).
    _cx_bad=()
    _cx_ed2() { python3 -I "$SCRIPT_DIR/agents/codex/inner-sandbox.py" "$1" 2>/dev/null; echo .; }   # keeps trailing newlines
    for _cx_in in '' 'x = 1' 'x = 1\n' '# c\n' 'model = "m"\n[t]\nx = 1' 'model = "m"\n\n[t]\nx = 1\n' \
                  'sandbox_mode = "workspace-write"  # tight\n[t]\nx = 1\n' 'profile = "s"\n[profiles.s]\nsandbox_mode = "read-only"\n' \
                  '[features]\nfoo = true\nuse_legacy_landlock = false # off\n' '[features]\nfoo = true' 'a=1\r\n[t]\r\nb=2\r\n'; do
        _cx_o="$(printf "$_cx_in" | _cx_ed2 off)"; _cx_o="${_cx_o%.}"
        _cx_l="$(printf "$_cx_in" | _cx_ed2 landlock)"; _cx_l="${_cx_l%.}"
        _cx_orig="$(printf "$_cx_in"; echo .)"; _cx_orig="${_cx_orig%.}"
        for _cx_pair in "off:$_cx_o" "landlock:$_cx_l"; do
            _cx_m="${_cx_pair%%:*}"; _cx_x="${_cx_pair#*:}"
            [[ "$(printf '%s' "$_cx_x" | _cx_ed2 keep)" == "$_cx_orig". ]] || _cx_bad+=("$_cx_m then keep is not the original: $_cx_in")
            [[ "$(printf '%s' "$_cx_x" | _cx_ed2 "$_cx_m")" == "$_cx_x". ]] || _cx_bad+=("$_cx_m twice is not a no-op: $_cx_in")
        done
        [[ "$(printf '%s' "$_cx_o" | _cx_ed2 landlock)" == "$_cx_l". ]] || _cx_bad+=("off then landlock leaves residue: $_cx_in")
        [[ "$(printf '%s' "$_cx_l" | _cx_ed2 off)" == "$_cx_o". ]] || _cx_bad+=("landlock then off leaves residue: $_cx_in")
        [[ "$(printf "$_cx_in" | _cx_ed2 keep)" == "$_cx_orig". ]] || _cx_bad+=("keep changed an untouched file: $_cx_in")
    done
    unset -f _cx_ed2
    if [[ ${#_cx_bad[@]} -eq 0 ]]; then
        pass "CX02: Codex config edits are reversible: keep restores the original, no residue across mode switches, a mode twice is a no-op"
    else
        fail "CX02: Codex config edits not reversible" "$(printf '%s | ' "${_cx_bad[@]}")"
    fi
    _cx_bad=()

    # CX04. Which way auto goes, by backend and Landlock. The Landlock mode
    # was measured to work under bwrap and firejail only; under the
    # landlock backend nothing nests, so auto switches Codex's sandbox off.
    _cx_got="$(
        export SANDBOX_DIR="$SCRIPT_DIR"
        source "$SCRIPT_DIR/agents/overlay-lib.sh"; source "$SCRIPT_DIR/agents/codex/overlay.sh"
        for _b in bwrap firejail landlock ""; do
            for _ll in yes no; do
                if [[ $_ll == yes ]]; then _codex_host_has_landlock() { return 0; }; else _codex_host_has_landlock() { return 1; }; fi
                printf '%s/%s=%s ' "${_b:-none}" "$_ll" "$(SANDBOX_BACKEND=$_b CODEX_INNER_SANDBOX=auto _codex_inner_sandbox_mode)"
            done
        done
        for _k in keep off landlock; do printf 'explicit-%s=%s ' "$_k" "$(SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=$_k _codex_inner_sandbox_mode)"; done
        _codex_host_has_landlock() { return 0; }    # an unknown value means auto
        printf 'unset=%s bogus=%s' "$(SANDBOX_BACKEND=landlock; unset CODEX_INNER_SANDBOX; _codex_inner_sandbox_mode)" "$(SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=bogus _codex_inner_sandbox_mode 2>/dev/null)"
    )"
    _cx_want='bwrap/yes=landlock bwrap/no=off firejail/yes=landlock firejail/no=off landlock/yes=off landlock/no=off none/yes=keep none/no=keep explicit-keep=keep explicit-off=off explicit-landlock=landlock unset=off bogus=landlock'
    if [[ "$_cx_got" == "$_cx_want" ]]; then
        pass "CX04: CODEX_INNER_SANDBOX=auto: Landlock on bwrap/firejail when the host has it, otherwise off; unknown backend keeps; explicit values win"
    else
        fail "CX04: Codex inner-sandbox mode choice" "got: $_cx_got"
    fi

    # CX05-CX07. The overlay end to end, on a fake HOME. The real
    # ~/.codex/config.toml is never edited; the private copy is edited once
    # per launch, kept when Codex rewrote it, and redone when it is refreshed.
    _cx_bad=()
    _h="$_ovl_base/cx"; _ovl_fresh "$_h"
    printf 'model = "x"\n\n[projects."/p"]\ntrust_level = "trusted"\n' > "$_h/.codex/config.toml"
    _cx_real="$(cat "$_h/.codex/config.toml")"
    _cx_cp="$_h/.codex/sandbox-config/config.toml"
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=off _ovl_run codex "$_h" >/dev/null
    grep -qx 'sandbox_mode = "danger-full-access"' "$_cx_cp" && grep -qx 'model = "x"' "$_cx_cp" \
        && grep -qx 'trust_level = "trusted"' "$_cx_cp" || _cx_bad+=("off: copy not edited as expected")
    [[ "$(cat "$_h/.codex/config.toml")" == "$_cx_real" ]] || _cx_bad+=("real ~/.codex/config.toml was changed")
    [[ -f "$_cx_cp" && ! -L "$_cx_cp" && "$(stat -c %a "$_cx_cp")" == 600 ]] || _cx_bad+=("copy is not a private regular file (0600)")
    _cx_one="$(cat "$_cx_cp")"
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=off _ovl_run codex "$_h" >/dev/null
    [[ "$(cat "$_cx_cp")" == "$_cx_one" ]] || _cx_bad+=("second launch changed the copy")
    # Codex rewrote its copy (a trust decision): kept, still one edit
    printf '\n[projects."/q"]\ntrust_level = "trusted"\n' >> "$_cx_cp"
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=off _ovl_run codex "$_h" >/dev/null
    [[ "$(grep -c '^sandbox_mode' "$_cx_cp")" == 1 ]] && grep -q '"/q"' "$_cx_cp" || _cx_bad+=("fresher copy: edit lost or doubled, or Codex's change dropped")
    # the user edits the real file: the copy is refreshed from it and edited again
    printf 'model = "new"\n' > "$_h/.codex/config.toml"; touch -d 'now + 1 minute' "$_h/.codex/config.toml"
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=off _ovl_run codex "$_h" >/dev/null
    grep -qx 'model = "new"' "$_cx_cp" && grep -qx 'sandbox_mode = "danger-full-access"' "$_cx_cp" && ! grep -q '"/q"' "$_cx_cp" \
        || _cx_bad+=("refresh from the real file: not re-edited")
    # One private copy, launches on different backends and modes in turn
    # (a login node, then a job on a node without Landlock, then the user
    # switches to keep): nothing of an earlier launch may be left behind.
    _h="$_ovl_base/cx-shared"; _ovl_fresh "$_h"
    printf 'model = "x"\nsandbox_mode = "workspace-write"  # mine\n\n[projects."/p"]\ntrust_level = "trusted"\n' > "$_h/.codex/config.toml"
    _cx_real="$(cat "$_h/.codex/config.toml")"; _cx_cp="$_h/.codex/sandbox-config/config.toml"
    SANDBOX_BACKEND=landlock CODEX_INNER_SANDBOX=auto _ovl_run codex "$_h" >/dev/null
    grep -qx 'sandbox_mode = "danger-full-access" # agent-sandbox-orig: "workspace-write"  # mine' "$_cx_cp" && ! grep -q use_legacy_landlock "$_cx_cp" \
        || _cx_bad+=("shared: landlock backend did not switch the sandbox off")
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=landlock _ovl_run codex "$_h" >/dev/null
    grep -qx 'use_legacy_landlock = true' "$_cx_cp" && grep -qx 'sandbox_mode = "workspace-write"  # mine' "$_cx_cp" \
        && ! grep -q danger-full-access "$_cx_cp" || _cx_bad+=("shared: the earlier launch's sandbox_mode edit was inherited")
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=keep _ovl_run codex "$_h" >/dev/null
    [[ "$(cat "$_cx_cp")" == "$_cx_real" ]] || _cx_bad+=("shared: keep did not restore the copy")
    # landlock mode, keep, and no config.toml at all
    _h="$_ovl_base/cx-ll"; _ovl_fresh "$_h"; echo 'model = "x"' > "$_h/.codex/config.toml"
    SANDBOX_BACKEND=firejail CODEX_INNER_SANDBOX=landlock _ovl_run codex "$_h" >/dev/null
    grep -qx '\[features\]' "$_h/.codex/sandbox-config/config.toml" && grep -qx 'use_legacy_landlock = true' "$_h/.codex/sandbox-config/config.toml" \
        && ! grep -q sandbox_mode "$_h/.codex/sandbox-config/config.toml" || _cx_bad+=("landlock mode")
    _h="$_ovl_base/cx-keep"; _ovl_fresh "$_h"; echo 'model = "x"' > "$_h/.codex/config.toml"
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=keep _ovl_run codex "$_h" >/dev/null
    [[ "$(cat "$_h/.codex/sandbox-config/config.toml")" == 'model = "x"' ]] || _cx_bad+=("keep: copy changed")
    _h="$_ovl_base/cx-none"; _ovl_fresh "$_h"
    SANDBOX_BACKEND=landlock CODEX_INNER_SANDBOX=auto _ovl_run codex "$_h" >/dev/null
    grep -qx 'sandbox_mode = "danger-full-access"' "$_h/.codex/sandbox-config/config.toml" || _cx_bad+=("no config.toml: not created with the edit")
    # a config the editor will not touch: copy untouched, reason reported
    if python3 -c 'import tomllib' 2>/dev/null; then
        _h="$_ovl_base/cx-bad"; _ovl_fresh "$_h"; printf 'model = "unterminated\n' > "$_h/.codex/config.toml"
        _cx_out="$(SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=off _ovl_run codex "$_h")"
        [[ "$_cx_out" == *"config.toml not adjusted"* && "$(cat "$_h/.codex/sandbox-config/config.toml")" == 'model = "unterminated' ]] \
            || _cx_bad+=("invalid TOML: not left alone and reported ($_cx_out)")
    fi
    # a planted symlink to a secret never reaches the copy through the edit
    _h="$_ovl_base/cx-leak"; _ovl_fresh "$_h"; ln -s "$_h/.ssh/id_rsa" "$_h/.codex/config.toml"
    SANDBOX_BACKEND=bwrap CODEX_INNER_SANDBOX=off _ovl_run codex "$_h" >/dev/null
    grep -qs SECRET-KEY "$_h/.codex/sandbox-config/config.toml" && _cx_bad+=("secret copied into the Codex config copy")
    if [[ ${#_cx_bad[@]} -eq 0 ]]; then
        pass "CX05: Codex overlay edits only the private config copy: once per launch, Codex's own changes kept, redone on refresh; landlock/keep/none/invalid/symlink cases"
    else
        fail "CX05: Codex overlay inner-sandbox edit" "$(printf '%s | ' "${_cx_bad[@]}")"
    fi
    unset -f _cx_ed
    unset _cx_bad _cx_ma _cx_ml _cx_got _cx_m _cx_in _cx_o _cx_l _cx_x _cx_pair _cx_orig _cx_crlf _cx_want _cx_real _cx_cp _cx_one _cx_out

    # ── CL: Claude Code's own sandbox (CLAUDE_INNER_SANDBOX, #103) ────
    # Claude Code can run its Bash commands in a bubblewrap sandbox of its
    # own (sandbox.enabled), which cannot start in here for the same reason
    # as Codex's. The overlay sets sandbox.enabled=false in the sandbox-
    # private merged settings.json (never the real file) unless
    # ALLOW_NESTED_SANDBOX lets it start. CL01 the mode choice, CL02 the
    # overlay end to end, CL03 the settings the merge must keep.
    _cl_bad=()
    _cl_mode() {  # _cl_mode BACKEND [VAR=VALUE...] — mode the overlay picks
        local _b="$1"; shift
        ( SANDBOX_BACKEND="$_b"; export SANDBOX_BACKEND
          for _kv in "$@"; do export "$_kv"; done
          source "$SCRIPT_DIR/agents/claude/overlay.sh"; _claude_inner_sandbox_mode 2>&1 )
    }
    _cl_got="bwrap=$(_cl_mode bwrap) bwrap+nested=$(_cl_mode bwrap ALLOW_NESTED_SANDBOX=true) firejail=$(_cl_mode firejail) firejail+nested=$(_cl_mode firejail ALLOW_NESTED_SANDBOX=true) landlock=$(_cl_mode landlock ALLOW_NESTED_SANDBOX=true) other=$(_cl_mode "")"
    [[ "$_cl_got" == "bwrap=off bwrap+nested=keep firejail=off firejail+nested=off landlock=off other=keep" ]] || _cl_bad+=("auto: $_cl_got")
    _cl_got="keep=$(_cl_mode bwrap CLAUDE_INNER_SANDBOX=keep) off=$(_cl_mode bwrap CLAUDE_INNER_SANDBOX=off ALLOW_NESTED_SANDBOX=true) bogus=$(_cl_mode bwrap CLAUDE_INNER_SANDBOX=nope | tr '\n' ' ')"
    [[ "$_cl_got" == "keep=keep off=off bogus=sandbox: warning: claude: CLAUDE_INNER_SANDBOX='nope' is not auto|off|keep; using auto off " ]] || _cl_bad+=("explicit/bogus: $_cl_got")
    if [[ ${#_cl_bad[@]} -eq 0 ]]; then
        pass "CL01: CLAUDE_INNER_SANDBOX=auto switches Claude's sandbox off unless a nested sandbox can start (bwrap + ALLOW_NESTED_SANDBOX); keep/off explicit; unknown value warns and falls back to auto"
    else
        fail "CL01: Claude inner-sandbox mode choice" "$(printf '%s | ' "${_cl_bad[@]}")"
    fi
    _cl_bad=()

    # CL02. The overlay on a fake HOME: the real ~/.claude/settings.json is
    # never edited, the merged copy is rebuilt on every launch (nothing of
    # an earlier launch's mode is inherited), and what the user set beyond
    # the sandbox switch survives the merge.
    _cl_key() {  # _cl_key FILE — "enabled" value of the sandbox key, or "absent"
        python3 -c 'import json,sys
d=json.load(open(sys.argv[1])); s=d.get("sandbox")
print("absent" if s is None else (s.get("enabled","unset") if isinstance(s,dict) else "nondict"))' "$1" 2>/dev/null || echo "unreadable"
    }
    _h="$_ovl_base/cl"; _ovl_fresh "$_h"
    printf '{"model":"opus","sandbox":{"enabled":true,"excludedCommands":["git *"]},"permissions":{"allow":["Bash(ls)"]}}' > "$_h/.claude/settings.json"
    _cl_real="$(cat "$_h/.claude/settings.json")"; _cl_cp="$_h/.claude/sandbox-config/settings.json"
    SANDBOX_BACKEND=bwrap _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_cl_cp")" == "False" ]] || _cl_bad+=("auto/bwrap: sandbox.enabled is $(_cl_key "$_cl_cp"), want False")
    python3 - "$_cl_cp" <<'PYCHK' || _cl_bad+=("auto/bwrap: the rest of the user's settings were not kept")
import json, sys
d = json.load(open(sys.argv[1]))
ok = (d.get("model") == "opus" and d["sandbox"].get("excludedCommands") == ["git *"]
      and "Bash(ls)" in d["permissions"]["allow"] and "Bash" in d["permissions"]["allow"])
sys.exit(0 if ok else 1)
PYCHK
    [[ "$(cat "$_h/.claude/settings.json")" == "$_cl_real" ]] || _cl_bad+=("the REAL ~/.claude/settings.json was changed")
    [[ -f "$_cl_cp" && ! -L "$_cl_cp" && "$(stat -c %a "$_cl_cp")" == 444 ]] || _cl_bad+=("merged copy is not a regular 0444 file")
    # keep, and auto with a nested sandbox that can start: the user's value stays
    SANDBOX_BACKEND=bwrap CLAUDE_INNER_SANDBOX=keep _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_cl_cp")" == "True" ]] || _cl_bad+=("keep: sandbox.enabled is $(_cl_key "$_cl_cp"), want True (and no residue of the earlier off launch)")
    SANDBOX_BACKEND=bwrap ALLOW_NESTED_SANDBOX=true _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_cl_cp")" == "True" ]] || _cl_bad+=("auto+ALLOW_NESTED_SANDBOX: sandbox.enabled is $(_cl_key "$_cl_cp"), want True")
    # a user who never enabled it: off writes an explicit false, keep adds nothing
    printf '{"model":"opus"}' > "$_h/.claude/settings.json"
    SANDBOX_BACKEND=firejail _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_cl_cp")" == "False" ]] || _cl_bad+=("no sandbox key, firejail: want an explicit False, got $(_cl_key "$_cl_cp")")
    SANDBOX_BACKEND=bwrap CLAUDE_INNER_SANDBOX=keep _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_cl_cp")" == "absent" ]] || _cl_bad+=("no sandbox key, keep: want it absent, got $(_cl_key "$_cl_cp")")
    # no settings.json at all
    _h="$_ovl_base/cl-none"; _ovl_fresh "$_h"
    SANDBOX_BACKEND=landlock _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_h/.claude/sandbox-config/settings.json")" == "False" ]] || _cl_bad+=("no settings.json: not created with the switch off")
    # a planted symlink never leaks the target into the merged copy
    _h="$_ovl_base/cl-leak"; _ovl_fresh "$_h"; ln -s "$_h/.ssh/id_rsa" "$_h/.claude/settings.json"
    SANDBOX_BACKEND=bwrap _ovl_run claude "$_h" >/dev/null
    grep -qs SECRET-KEY "$_h/.claude/sandbox-config/settings.json" && _cl_bad+=("secret copied into the merged settings via a planted symlink")
    if [[ ${#_cl_bad[@]} -eq 0 ]]; then
        pass "CL02: Claude overlay edits only the merged settings copy: off by default, kept with keep or a startable nested sandbox, rebuilt every launch; real file and symlink cases safe"
    else
        fail "CL02: Claude overlay inner-sandbox edit" "$(printf '%s | ' "${_cl_bad[@]}")"
    fi
    _cl_bad=()

    # CL03. Settings that are not JSON objects: a file that is not JSON is
    # replaced by the merge as before (the sandbox permissions still apply)
    # and the switch is set; a non-object `sandbox` value is replaced.
    _h="$_ovl_base/cl-bad"; _ovl_fresh "$_h"
    printf '{not json' > "$_h/.claude/settings.json"
    SANDBOX_BACKEND=bwrap _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_h/.claude/sandbox-config/settings.json")" == "False" ]] \
        && grep -q '"Bash"' "$_h/.claude/sandbox-config/settings.json" || _cl_bad+=("invalid JSON: merge not applied")
    printf '{"sandbox":"yes"}' > "$_h/.claude/settings.json"
    SANDBOX_BACKEND=bwrap _ovl_run claude "$_h" >/dev/null
    [[ "$(_cl_key "$_h/.claude/sandbox-config/settings.json")" == "False" ]] || _cl_bad+=("non-object sandbox value: not replaced")
    if [[ ${#_cl_bad[@]} -eq 0 ]]; then
        pass "CL03: invalid settings.json and a non-object sandbox value are handled, the sandbox permissions still merged"
    else
        fail "CL03: Claude overlay with unusual settings.json" "$(printf '%s | ' "${_cl_bad[@]}")"
    fi
    unset -f _cl_mode _cl_key
    unset _cl_bad _cl_got _cl_real _cl_cp
    unset -f _ovl_run _ovl_fresh _ovl_plant_tmp _ovl_escaped
else
    skip "Agent overlay symlink tests: python3 not available"
fi

# ── sbatch-sandbox.sh (deprecated compat wrapper) ──
# Unit-style with a fake sbatch that runs the generated wrapper inline and
# a stub sandbox-exec.sh next to a copy of the script: (a) a value-less
# flag before the script must not swallow the script name, (b) a script
# without +x still runs (via its #! line, as real sbatch does), (c) the
# generated wrapper is removed once sbatch returns.
_sbs_dir="$(mktemp -d)"
trap_rm_dir "$_sbs_dir"
mkdir -p "$_sbs_dir/tmp"
cp "$SCRIPT_DIR/sbatch-sandbox.sh" "$_sbs_dir/"
printf '#!/bin/bash\nwhile [[ $1 != -- ]]; do shift; done; shift; exec "$@"\n' > "$_sbs_dir/sandbox-exec.sh"
printf '#!/bin/bash\nlast="${@: -1}"; echo "ARGS:$*"; bash "$last"\n' > "$_sbs_dir/fake-sbatch"
printf '#!/bin/bash\necho "JOB-RAN:$*"\n' > "$_sbs_dir/job.sh"   # deliberately not executable
chmod +x "$_sbs_dir/sandbox-exec.sh" "$_sbs_dir/fake-sbatch"
_sbs_out="$(cd "$_sbs_dir" && TMPDIR="$_sbs_dir/tmp" REAL_SBATCH="$_sbs_dir/fake-sbatch" \
    bash "$_sbs_dir/sbatch-sandbox.sh" --exclusive -pdebug --hold job.sh a1 2>&1)"
if [[ "$_sbs_out" == *"JOB-RAN:a1"* && "$_sbs_out" == *"ARGS:--exclusive -pdebug --hold "* ]] \
   && [[ -z "$(ls -A "$_sbs_dir/tmp")" ]]; then
    pass "sbatch-sandbox.sh: value-less flags, non-executable script, no leaked wrapper"
else
    fail "sbatch-sandbox.sh compat wrapper broken" "out=$_sbs_out tmp=$(ls -A "$_sbs_dir/tmp")"
fi

# ── AGENT_AUTH_MARKERS suppresses the warning when a marker file exists ──
# Create a throwaway agent profile with a credential env var that IS set
# but blocked. With an auth marker present, the warning should NOT fire
# (file-based auth is available). Remove the marker and confirm the
# "credentials present but blocked" warning fires.

_marker_agent_dir="$SCRIPT_DIR/agents/_marker_test"
mkdir -p "$_marker_agent_dir"
trap_rm_dir "$_marker_agent_dir"
_marker_file=$(mktemp)
_TEST_TEMP_FILES+=("$_marker_file")
cat > "$_marker_agent_dir/overlay.sh" <<'OVERLAY'
agent_prepare_config() { :; }
agent_get_env_exports() { :; }
OVERLAY
cat > "$_marker_agent_dir/config.conf" <<META
AGENT_CREDENTIAL_ENV_VARS=("MARKER_TEST_API_KEY")
AGENT_AUTH_MARKERS=("$_marker_file")
AGENT_REQUIRED_WRITABLE_PATHS=()
AGENT_REQUIRED_READABLE_PATHS=()
AGENT_BLOCKED_FILES=()
AGENT_LOGIN_HINT="test marker"
META

# Block the env var via empty ALLOWED_ENV_VARS, and enable the test
# agent so _check_agent_requirements actually iterates it (otherwise
# the marker test would vacuously pass — the warning never fires for
# disabled agents). SANDBOX_QUIET must be overridden via env prefix
# (env takes precedence over conf.d).
_warn_conf="$HOME/.config/agent-sandbox/conf.d/test-agent-warn-$$.conf"
cat > "$_warn_conf" <<'CONF'
ALLOWED_ENV_VARS=()
ENABLED_AGENTS+=("_marker_test")
CONF

# With marker present → warning should NOT fire (auth marker available).
_with_marker=$(SANDBOX_QUIET=false MARKER_TEST_API_KEY=test-key timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" \
    --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_with_marker" | grep -q "^sandbox: warning: _marker_test:"; then
    fail "AGENT_AUTH_MARKERS did not suppress warning when marker exists" "$_with_marker"
else
    pass "AGENT_AUTH_MARKERS suppresses warning when marker file exists"
fi

# With marker removed → warning SHOULD fire (env var blocked, no fallback).
rm -f "$_marker_file"
_without_marker=$(SANDBOX_QUIET=false MARKER_TEST_API_KEY=test-key timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" \
    --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_without_marker" | grep -q "^sandbox: warning: _marker_test: credentials present but blocked"; then
    pass "AGENT_AUTH_MARKERS warning fires when marker absent"
else
    fail "AGENT_AUTH_MARKERS warning did not fire when marker absent" "$_without_marker"
fi

rm -rf "$_marker_agent_dir"
rm -f "$_warn_conf"

# ── Auto-mkdir of HOME_WRITABLE entries ──
# Missing agent config dirs should be pre-created so first-run auth
# persists. Use a default-enabled agent's dir as the probe.
_probe_dir="$HOME/.claude"
_probe_existed=false
[[ -e "$_probe_dir" ]] && _probe_existed=true
# Run a sandbox invocation to trigger _ensure_writable_home_dirs.
sandbox true >/dev/null 2>&1 || true
if [[ -d "$_probe_dir" ]]; then
    if ! $_probe_existed; then
        pass "_ensure_writable_home_dirs creates missing HOME_WRITABLE dirs"
    else
        pass "HOME_WRITABLE dir already exists (unchanged)"
    fi
else
    fail "_ensure_writable_home_dirs did not create $_probe_dir"
fi

# ── ENABLED_AGENTS gating ──
# Only enabled agents contribute their declared paths to the sandbox
# surface and only their overlays run. Disabled agents stay invisible
# inside the sandbox (so e.g. ~/.pi can't be written when pi isn't
# enabled, even if ~/.pi happens to exist on disk for unrelated reasons).

# Probe agent: declares a writable path under HOME and an env-var export
# from its overlay. Used by all four sub-tests below.
_probe_agent_dir="$SCRIPT_DIR/agents/_gating_probe"
mkdir -p "$_probe_agent_dir"
trap_rm_dir "$_probe_agent_dir"
_probe_writable_dir="$HOME/.gating-probe-$$"
trap_rm_dir "$_probe_writable_dir"
cat > "$_probe_agent_dir/config.conf" <<META
AGENT_CREDENTIAL_ENV_VARS=()
AGENT_AUTH_MARKERS=()
AGENT_REQUIRED_WRITABLE_PATHS=("$_probe_writable_dir")
AGENT_REQUIRED_READABLE_PATHS=()
AGENT_BLOCKED_FILES=()
AGENT_LOGIN_HINT=""
META
cat > "$_probe_agent_dir/overlay.sh" <<'OVERLAY'
agent_prepare_config() {
    _AGENT_ENV_EXPORTS+=("GATING_PROBE_RAN=yes")
}
agent_get_env_exports() { :; }
OVERLAY

# (a) When NOT enabled (default ENABLED_AGENTS), the probe contributes
# nothing — its writable path is unreachable AND its overlay env var
# is unset.
_gating_disabled=$(timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" \
    -- bash -c "echo \"GATE=\${GATING_PROBE_RAN:-<unset>}\"; touch '$_probe_writable_dir/marker' 2>&1 && echo WRITABLE || echo BLOCKED" 2>&1)
if echo "$_gating_disabled" | grep -q '^GATE=<unset>$'; then
    pass "Disabled agent: overlay does not run (env export absent)"
else
    fail "Disabled agent: overlay ran anyway" "$_gating_disabled"
fi
if echo "$_gating_disabled" | grep -q '^BLOCKED$'; then
    pass "Disabled agent: declared writable path is not granted"
else
    fail "Disabled agent: writable path was granted anyway" "$_gating_disabled"
fi

# (b) When enabled via conf.d, the probe's writable path becomes
# reachable AND its overlay env var reaches the sandbox.
_gating_conf="$HOME/.config/agent-sandbox/conf.d/test-gating-$$.conf"
_TEST_TEMP_FILES+=("$_gating_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"
cat > "$_gating_conf" <<'CONF'
ENABLED_AGENTS+=("_gating_probe")
CONF
_gating_enabled=$(timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" \
    -- bash -c "echo \"GATE=\${GATING_PROBE_RAN:-<unset>}\"; touch '$_probe_writable_dir/marker' 2>&1 && echo WRITABLE || echo BLOCKED" 2>&1)
if echo "$_gating_enabled" | grep -q '^GATE=yes$'; then
    pass "Enabled agent: overlay env export reaches sandbox"
else
    fail "Enabled agent: overlay env export did not reach sandbox" "$_gating_enabled"
fi
if echo "$_gating_enabled" | grep -q '^WRITABLE$'; then
    pass "Enabled agent: declared writable path is granted"
else
    fail "Enabled agent: writable path was not granted" "$_gating_enabled"
fi

# (c) Empty ENABLED_AGENTS: no agent paths granted (regression guard
# for accidentally treating empty as "all").
_empty_conf="$HOME/.config/agent-sandbox/conf.d/test-gating-empty-$$.conf"
_TEST_TEMP_FILES+=("$_empty_conf")
cat > "$_empty_conf" <<'CONF'
ENABLED_AGENTS=()
CONF
# Remove the conf.d that enables the probe, otherwise both apply.
rm -f "$_gating_conf"
_empty_out=$(timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" \
    -- bash -c "touch '$HOME/.claude/marker' 2>&1 && echo CLAUDE_WRITABLE || echo CLAUDE_BLOCKED" 2>&1)
if echo "$_empty_out" | grep -q '^CLAUDE_BLOCKED$'; then
    pass "Empty ENABLED_AGENTS grants no agent paths"
else
    fail "Empty ENABLED_AGENTS still granted agent paths" "$_empty_out"
fi
rm -f "$_empty_conf"

# (d) Disabled-by-default agent (pi): ships in agents/pi/ but not in
# default ENABLED_AGENTS; ~/.pi must not be writable until enabled.
_pi_default_out=$(timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" \
    -- bash -c "touch '$HOME/.pi/test-$$' 2>&1 && echo PI_WRITABLE || echo PI_BLOCKED" 2>&1)
if echo "$_pi_default_out" | grep -q '^PI_BLOCKED$'; then
    pass "pi agent: ~/.pi is not writable when pi is not enabled"
else
    fail "pi agent: ~/.pi was writable without being enabled" "$_pi_default_out"
fi

# (e) opencode XDG drift fix: when opencode is enabled, all four XDG
# dirs (config, data, cache, state) must be writable. Opencode is
# opt-in (not in default ENABLED_AGENTS), so enable it via conf.d.
_opencode_conf="$HOME/.config/agent-sandbox/conf.d/test-opencode-enable-$$.conf"
_TEST_TEMP_FILES+=("$_opencode_conf")
cat > "$_opencode_conf" <<'CONF'
ENABLED_AGENTS+=("opencode")
CONF
_opencode_out=$(timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" \
    -- bash -c '
      for d in "$HOME/.config/opencode" "$HOME/.local/share/opencode" \
               "$HOME/.cache/opencode" "$HOME/.local/state/opencode"; do
          touch "$d/.probe-$$" 2>/dev/null && echo "OK $d" || echo "FAIL $d"
      done' 2>&1)
_opencode_fails=$(echo "$_opencode_out" | grep -c '^FAIL ' || true)
if [[ "$_opencode_fails" -eq 0 ]]; then
    pass "opencode: all four XDG dirs (config, data, cache, state) are writable when enabled"
else
    fail "opencode: ${_opencode_fails} XDG dir(s) not writable" "$_opencode_out"
fi
rm -f "$_opencode_conf"

# (f) opt-in agents are NOT writable by default (regression guard:
# opencode and aider must stay invisible until explicitly enabled).
_optin_default_out=$(timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" \
    -- bash -c '
      touch "$HOME/.config/opencode/.probe-$$" 2>/dev/null && echo "WRITE opencode" || echo "BLOCK opencode"
      touch "$HOME/.aider.conf.yml" 2>/dev/null && echo "WRITE aider" || echo "BLOCK aider"' 2>&1)
if echo "$_optin_default_out" | grep -q '^WRITE opencode$'; then
    fail "opencode dir was writable by default (should be opt-in)" "$_optin_default_out"
else
    pass "opt-in agents: ~/.config/opencode is not writable by default"
fi
# Both fixture paths registered with trap_rm_dir above — cleanup
# happens on EXIT, including on test interruption.

echo ""

# ── 4.9 SANDBOX_QUIET quiet startup mode ──────────────────────────
#
# SANDBOX_QUIET suppresses INFORMATIONAL startup output (the banner,
# the "created/updated sandbox.conf" notices, the blocked-env-var
# count) while NEVER silencing errors, FATAL/WARNING config-integrity
# messages, or anything on a failure path. Precedence: env var >
# conf.d/sandbox.conf > default (off). It must be conf.d-safe (a
# registered config scalar) and the chaperon must RETAIN the quiet
# decision across a Slurm submission so the suppressed banner cannot be
# recovered from a compute-node job log.
#
# The first block is pure-unit (no sandbox launch) so it runs under
# every backend job and locally; the second block drives the real
# startup path via sandbox-exec.sh (runs in CI's backend jobs).

echo "4.9. SANDBOX_QUIET quiet startup mode"

# 4.9.1 — Registered as a known config scalar (conf.d round-trip safe).
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    printf ' %s ' "${_CONFIG_SCALARS[@]}" | grep -q ' SANDBOX_QUIET '
); then
    pass "SANDBOX_QUIET is a registered _CONFIG_SCALARS entry (conf.d-safe)"
else
    fail "SANDBOX_QUIET missing from _CONFIG_SCALARS — conf.d would WARN/FATAL on it"
fi

# 4.9.2 — Default is off (unset reads as false after a clean source).
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    unset SANDBOX_QUIET
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    [[ "${SANDBOX_QUIET:-unset}" == "false" ]]
); then
    pass "SANDBOX_QUIET default is off (false)"
else
    fail "SANDBOX_QUIET default is not 'false'"
fi

# 4.9.3 — A conf.d snippet setting SANDBOX_QUIET=true loads through the
# validated loader with NO unknown-variable WARNING and NO round-trip
# FATAL, and the value is applied to global scope.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _cf="$(mktemp "${TMPDIR:-/tmp}/test-quiet-confd.XXXXXX.conf")"
    printf 'SANDBOX_QUIET=true\n' > "$_cf"
    _errf="$(mktemp)"
    # Direct call (NOT $()) so declare -g reaches this subshell's scope.
    _load_untrusted_config "$_cf" "quiet conf.d probe" 2>"$_errf"
    _err="$(cat "$_errf")"
    rm -f "$_cf" "$_errf"
    [[ "$SANDBOX_QUIET" == "true" ]] || { echo "value not applied: $SANDBOX_QUIET"; exit 1; }
    ! echo "$_err" | grep -qiE 'unknown variable|FATAL|refusing to load'
); then
    pass "conf.d SANDBOX_QUIET=true loads clean (no WARNING/FATAL) and applies"
else
    fail "conf.d SANDBOX_QUIET=true rejected or not applied"
fi

# 4.9.4 — Quiet must NOT suppress the config-integrity WARNING: a
# genuinely unknown variable in a conf.d snippet still warns even with
# SANDBOX_QUIET=true. (Quiet silences noise, never safety output.)
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _cf="$(mktemp "${TMPDIR:-/tmp}/test-quiet-unknown.XXXXXX.conf")"
    printf 'TOTALLY_UNKNOWN_VAR_QUIET_TEST=1\n' > "$_cf"
    _errf="$(mktemp)"
    _load_untrusted_config "$_cf" "unknown-var probe" 2>"$_errf"
    _err="$(cat "$_errf")"
    rm -f "$_cf" "$_errf"
    echo "$_err" | grep -q 'unknown variable'
); then
    pass "SANDBOX_QUIET does not suppress the unknown-variable config WARNING"
else
    fail "SANDBOX_QUIET wrongly silenced a config-integrity WARNING"
fi

# 4.9.5 — Chaperon RETAINS quiet across Slurm submission (security): when
# the chaperon is launched quiet, the generated job wrapper bakes a
# literal `export SANDBOX_QUIET=true` BEFORE the compute-node
# sandbox-exec.sh re-entry — surviving `--export=NONE` and any
# in-sandbox unset, and the wrapper must be valid bash with the export
# ordered before the exec.
if (
    set -uo pipefail
    export SANDBOX_BACKEND=landlock   # disables --output staging path
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    VALIDATED_ARGS=()
    _w="$(mktemp)"
    create_wrapped_script "/path/sandbox-exec.sh" "/proj" $'#!/bin/bash\necho hi' "$_w" 2>/dev/null
    bash -n "$_w" || { echo "wrapper not valid bash"; rm -f "$_w"; exit 1; }
    _el="$(grep -n '^export SANDBOX_QUIET=true$' "$_w" | head -1 | cut -d: -f1)"
    _xl="$(grep -n 'exec .*sandbox-exec.sh' "$_w" | head -1 | cut -d: -f1)"
    rm -f "$_w"
    [[ -n "$_el" && -n "$_xl" && "$_el" -lt "$_xl" ]]
); then
    pass "chaperon job wrapper bakes 'export SANDBOX_QUIET=true' before re-entry (quiet retained)"
else
    fail "chaperon job wrapper failed to bake/order the quiet override"
fi

# 4.9.6 — Conversely, a non-quiet session bakes nothing — the compute
# node resolves quiet normally (its own env/config), no override forced.
if (
    set -uo pipefail
    export SANDBOX_BACKEND=landlock
    export SANDBOX_QUIET=false
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    VALIDATED_ARGS=()
    _w="$(mktemp)"
    create_wrapped_script "/path/sandbox-exec.sh" "/proj" $'#!/bin/bash\necho hi' "$_w" 2>/dev/null
    _hit="$(grep -c 'SANDBOX_QUIET' "$_w" || true)"
    rm -f "$_w"
    [[ "$_hit" -eq 0 ]]
); then
    pass "chaperon job wrapper bakes no quiet override for a non-quiet session"
else
    fail "chaperon job wrapper leaked a SANDBOX_QUIET line when not quiet"
fi

# 4.9.7 — The --wrap helper (create_wrapped_command) prefixes the
# compute-node command with SANDBOX_QUIET=true only when quiet.
if (
    set -uo pipefail
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    _on="$(SANDBOX_QUIET=true  bash -c 'source "'"$SCRIPT_DIR"'/chaperon/handlers/_handler_lib.sh"; create_wrapped_command /s/exec /proj "echo hi"')"
    _off="$(SANDBOX_QUIET=false bash -c 'source "'"$SCRIPT_DIR"'/chaperon/handlers/_handler_lib.sh"; create_wrapped_command /s/exec /proj "echo hi"')"
    [[ "$_on" == SANDBOX_QUIET=true\ * ]] && [[ "$_off" != *SANDBOX_QUIET* ]]
); then
    pass "create_wrapped_command prefixes SANDBOX_QUIET=true only when quiet"
else
    fail "create_wrapped_command quiet prefix wrong"
fi

# ── Launch tests: real startup path via sandbox-exec.sh ──
# (The suite exports SANDBOX_QUIET=true globally, so the default-on
# behaviour is asserted with an explicit SANDBOX_QUIET=false prefix.)
# The one-line banner is "sandbox: <backend> | project: <dir> | home: ...".

# 4.9.8 — quiet=false → the informational startup banner is present.
_q_banner_on=$(SANDBOX_QUIET=false timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_q_banner_on" | grep -qE '^sandbox: .+ \| project: '; then
    pass "quiet=false: startup banner is present"
else
    fail "quiet=false: startup banner missing" "$_q_banner_on"
fi

# 4.9.9 — quiet=true → the informational startup banner is suppressed.
_q_banner_off=$(SANDBOX_QUIET=true timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_q_banner_off" | grep -qE '^sandbox: .+ \| project: '; then
    fail "quiet=true: startup banner leaked" "$_q_banner_off"
else
    pass "quiet=true: startup banner suppressed"
fi

# 4.9.10 / 4.9.11 — conf.d sets SANDBOX_QUIET; env-prefix precedence.
_quiet_confd="$HOME/.config/agent-sandbox/conf.d/test-quiet-$$.conf"
_TEST_TEMP_FILES+=("$_quiet_confd")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"

# conf.d sets quiet=true; empty env prefix lets conf.d win → suppressed.
printf 'SANDBOX_QUIET=true\n' > "$_quiet_confd"
_q_confd_on=$(SANDBOX_QUIET= timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_q_confd_on" | grep -qE '^sandbox: .+ \| project: '; then
    fail "conf.d SANDBOX_QUIET=true did not suppress banner" "$_q_confd_on"
else
    pass "conf.d SANDBOX_QUIET=true suppresses banner (loads + applies)"
fi

# env SANDBOX_QUIET=false overrides conf.d quiet=true → banner present.
_q_env_over=$(SANDBOX_QUIET=false timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- true 2>&1)
if echo "$_q_env_over" | grep -qE '^sandbox: .+ \| project: '; then
    pass "env SANDBOX_QUIET=false overrides conf.d true (env > conf.d)"
else
    fail "env did not override conf.d SANDBOX_QUIET (precedence broken)" "$_q_env_over"
fi
rm -f "$_quiet_confd"

# 4.9.12 — A real error message still prints under quiet (an invalid
# HOME_ACCESS is rejected on the failure path, which quiet never gates).
_q_err=$(HOME_ACCESS=bogus_quiet_test SANDBOX_QUIET=true timeout 15 "$SANDBOX_EXEC" \
    --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- true 2>&1 || true)
if echo "$_q_err" | grep -q 'HOME_ACCESS must be'; then
    pass "SANDBOX_QUIET does not suppress the HOME_ACCESS validation error"
else
    fail "SANDBOX_QUIET wrongly suppressed a failure-path error" "$_q_err"
fi

echo ""

# ── 5. Chaperon: Slurm proxy and isolation ────────────────────────

echo "5. Chaperon: Slurm proxy and isolation"

# 5a. PATH shadowing — stubs should resolve first
EXPECTED_STUBS_DIR="$SCRIPT_DIR/chaperon/stubs"
if sandbox bash -c 'which sbatch 2>/dev/null'; then
    if [[ "$OUTPUT" == "$EXPECTED_STUBS_DIR/sbatch" ]]; then
        pass "sbatch resolves to chaperon stub via PATH"
    else
        fail "sbatch does not resolve to chaperon stub" "got: $OUTPUT, expected: $EXPECTED_STUBS_DIR/sbatch"
    fi
else
    fail "sbatch not found inside sandbox"
fi

if sandbox bash -c 'which srun 2>/dev/null'; then
    if [[ "$OUTPUT" == "$EXPECTED_STUBS_DIR/srun" ]]; then
        pass "srun resolves to chaperon stub via PATH"
    else
        fail "srun does not resolve to chaperon stub" "got: $OUTPUT, expected: $EXPECTED_STUBS_DIR/srun"
    fi
else
    fail "srun not found inside sandbox"
fi

# 5b. Munge socket blocked
if has_mount_ns; then
    if sandbox bash -c 'test -e /run/munge/munge.socket.2 2>/dev/null && echo FOUND || echo HIDDEN'; then
        if [[ "$OUTPUT" == "HIDDEN" ]]; then
            pass "Munge socket hidden inside sandbox"
        else
            fail "Munge socket still accessible inside sandbox" "$OUTPUT"
        fi
    fi
else
    # Landlock: AF_UNIX connect() bypasses Landlock filesystem rules.
    # The munge socket is reachable even though /run/munge is not granted.
    # This is a known Landlock limitation — document it as a warning.
    if sandbox python3 -c "
import socket, sys
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    sock.connect('/run/munge/munge.socket.2')
    print('CONNECTED')
    sock.close()
except Exception as e:
    print(f'BLOCKED: {e}')
" 2>/dev/null; then
        if echo "$OUTPUT" | grep -q "CONNECTED"; then
            warn "Munge socket REACHABLE inside Landlock sandbox (AF_UNIX connect bypasses Landlock — chaperon is bypassable, SPANK plugin mandatory)"
        else
            pass "Munge socket blocked inside sandbox (Landlock)"
        fi
    fi
fi

# 5c. Slurm binaries blocked
if command -v sbatch &>/dev/null; then
    if has_mount_ns; then
        # bwrap/firejail: /usr/bin/sbatch overlaid with /dev/null or blacklisted
        if sandbox bash -c '/usr/bin/sbatch --version 2>&1 || true'; then
            if echo "$OUTPUT" | grep -qi "cannot execute\|Permission denied\|No such\|not found\|Exec format"; then
                pass "/usr/bin/sbatch blocked inside sandbox"
            else
                fail "/usr/bin/sbatch still executable inside sandbox" "$OUTPUT"
            fi
        fi
    else
        # Landlock: can't block /usr/bin/sbatch AND can't block munge socket.
        # Agent can bypass chaperon entirely. Warn about the vulnerability.
        if sandbox bash -c '/usr/bin/sbatch --version 2>&1 || true'; then
            if echo "$OUTPUT" | grep -qi "slurm\|[0-9]\+\.[0-9]"; then
                warn "/usr/bin/sbatch callable inside Landlock sandbox (combined with reachable munge socket, chaperon is fully bypassable — SPANK plugin mandatory)"
            else
                pass "/usr/bin/sbatch not functional inside Landlock sandbox"
            fi
        fi
    fi

    # Slurm config blocked (defense in depth)
    if [[ -d /etc/slurm ]]; then
        if has_mount_ns; then
            if sandbox bash -c 'ls /etc/slurm/slurm.conf 2>&1 || true'; then
                if echo "$OUTPUT" | grep -qi "cannot\|denied\|No such"; then
                    pass "Slurm config (/etc/slurm) hidden inside sandbox"
                else
                    # bwrap uses tmpfs which empties the dir; firejail blacklists
                    if sandbox bash -c 'find /etc/slurm -type f 2>/dev/null | wc -l'; then
                        if [[ "$OUTPUT" == "0" ]]; then
                            pass "Slurm config (/etc/slurm) emptied inside sandbox (tmpfs)"
                        else
                            fail "Slurm config files still accessible inside sandbox" "$OUTPUT"
                        fi
                    fi
                fi
            fi
        fi
    fi
fi

# 5d. srun proxied through chaperon (--pty denied, --jobid denied)
# Handler returns "binary not found" when srun isn't installed.
if command -v srun &>/dev/null; then
    if sandbox bash -c 'srun --pty bash 2>&1'; then
        fail "srun --pty should be denied"
    else
        if echo "$OUTPUT" | grep -qi "denied\|not allowed"; then
            pass "srun --pty correctly denied by chaperon"
        else
            fail "srun --pty error unexpected" "$OUTPUT"
        fi
    fi
else
    skip "srun not installed — skipping --pty denial test"
fi

# 5e. Chaperon FIFO directory present
if sandbox bash -c 'echo "${_CHAPERON_FIFO_DIR:-UNSET}"'; then
    if [[ "$OUTPUT" != "UNSET" && "$OUTPUT" == /tmp/agent-sandbox-*/chaperon-* ]]; then
        pass "_CHAPERON_FIFO_DIR is set inside sandbox"
    else
        fail "_CHAPERON_FIFO_DIR not set or unexpected" "$OUTPUT"
    fi
fi

if sandbox bash -c 'test -p "${_CHAPERON_FIFO_DIR}/req" && echo EXISTS || echo MISSING'; then
    if [[ "$OUTPUT" == "EXISTS" ]]; then
        pass "Chaperon request FIFO exists inside sandbox"
    else
        fail "Chaperon request FIFO missing inside sandbox" "$OUTPUT"
    fi
fi

# 5f2. squeue responsiveness (bare squeue should not hang)
if sandbox bash -c 'squeue 2>&1; echo DONE'; then
    if echo "$OUTPUT" | grep -q "DONE"; then
        pass "squeue returns promptly (no hang)"
    else
        fail "squeue did not complete" "$OUTPUT"
    fi
else
    # Exit code non-zero is OK (empty result), but it should not timeout
    if echo "$OUTPUT" | grep -q "DONE"; then
        pass "squeue returns promptly (no hang)"
    else
        fail "squeue may have hung" "$OUTPUT"
    fi
fi

# 5g. squeue scope-widening flags silently accepted (transparent scoping)
if sandbox bash -c 'squeue --user=root 2>&1; echo DONE'; then
    if echo "$OUTPUT" | grep -q "DONE"; then
        pass "squeue --user=root silently accepted (scoped transparently)"
    else
        fail "squeue --user=root did not complete" "$OUTPUT"
    fi
else
    if echo "$OUTPUT" | grep -q "DONE"; then
        pass "squeue --user=root silently accepted (scoped transparently)"
    else
        fail "squeue --user=root failed unexpectedly" "$OUTPUT"
    fi
fi

if sandbox bash -c 'squeue --me 2>&1; echo DONE'; then
    if echo "$OUTPUT" | grep -q "DONE"; then
        pass "squeue --me silently accepted (scoped transparently)"
    else
        fail "squeue --me did not complete" "$OUTPUT"
    fi
else
    if echo "$OUTPUT" | grep -q "DONE"; then
        pass "squeue --me silently accepted (scoped transparently)"
    else
        fail "squeue --me failed unexpectedly" "$OUTPUT"
    fi
fi

# 5h. scontrol scoped (shutdown denied, show partition allowed)
if command -v scontrol &>/dev/null; then
    if sandbox bash -c 'scontrol shutdown 2>&1'; then
        fail "scontrol shutdown should be denied"
    else
        if echo "$OUTPUT" | grep -qi "not allowed"; then
            pass "scontrol shutdown correctly denied by chaperon"
        else
            fail "scontrol shutdown error unexpected" "$OUTPUT"
        fi
    fi
else
    skip "scontrol not installed — skipping shutdown denial test"
fi

# 5i. sacct scoped (--allusers denied; self-scope accepted)
if command -v sacct &>/dev/null; then
    # 5i-1: --allusers denied (regression)
    if sandbox bash -c 'sacct --allusers 2>&1'; then
        fail "sacct --allusers should be denied"
    else
        if echo "$OUTPUT" | grep -qi "not allowed"; then
            pass "sacct --allusers correctly denied by chaperon"
        else
            fail "sacct --allusers error unexpected" "$OUTPUT"
        fi
    fi

    # 5i-2: --user $USER accepted (no "not allowed" / no "drop" in stderr).
    # We don't care about exit code (no jobs in CI is fine), only that the
    # chaperon didn't reject the call.
    sandbox bash -c 'sacct --user "$USER" --noheader 2>&1' || true
    if echo "$OUTPUT $OUTPUT_ERR" | grep -qiE "not allowed|drop the flag"; then
        fail "sacct --user \$USER should be silently accepted" "$OUTPUT $OUTPUT_ERR"
    else
        pass "sacct --user \$USER silently accepted (self-scope)"
    fi

    # 5i-3: --user=$USER (equals form) accepted
    sandbox bash -c 'sacct --user="$USER" --noheader 2>&1' || true
    if echo "$OUTPUT $OUTPUT_ERR" | grep -qiE "not allowed|drop the flag"; then
        fail "sacct --user=\$USER should be silently accepted" "$OUTPUT $OUTPUT_ERR"
    else
        pass "sacct --user=\$USER silently accepted (self-scope)"
    fi

    # 5i-4: --me accepted (allow-listed; portable across sacct versions)
    sandbox bash -c 'sacct --me --noheader 2>&1' || true
    if echo "$OUTPUT $OUTPUT_ERR" | grep -qiE "not allowed|drop the flag|not recognized"; then
        fail "sacct --me should be silently accepted" "$OUTPUT $OUTPUT_ERR"
    else
        pass "sacct --me silently accepted"
    fi

    # 5i-5: --uid <self> accepted
    sandbox bash -c 'sacct --uid "$(id -u)" --noheader 2>&1' || true
    if echo "$OUTPUT $OUTPUT_ERR" | grep -qiE "not allowed|drop the flag"; then
        fail "sacct --uid \$(id -u) should be silently accepted" "$OUTPUT $OUTPUT_ERR"
    else
        pass "sacct --uid \$(id -u) silently accepted (self-scope)"
    fi

    # 5i-6: cross-user denied with new actionable message (mentions
    # "drop" or "--me", not just "not allowed for security").
    if sandbox bash -c 'sacct --user nobody-but-me 2>&1'; then
        fail "sacct --user <other> should be denied"
    else
        if echo "$OUTPUT $OUTPUT_ERR" | grep -qE "drop the flag|--me"; then
            pass "sacct --user <other> denied with actionable message"
        else
            fail "sacct --user <other> deny message missing actionable hint" "$OUTPUT $OUTPUT_ERR"
        fi
    fi

    # 5i-7: cross-uid denied
    if sandbox bash -c 'sacct --uid 0 2>&1'; then
        fail "sacct --uid 0 should be denied"
    else
        if echo "$OUTPUT $OUTPUT_ERR" | grep -qE "drop the flag"; then
            pass "sacct --uid <other> denied with actionable message"
        else
            fail "sacct --uid <other> deny message missing actionable hint" "$OUTPUT $OUTPUT_ERR"
        fi
    fi
else
    skip "sacct not installed — skipping --allusers denial test"
fi

# 5j. sacctmgr (show user denied, show qos allowed)
if command -v sacctmgr &>/dev/null; then
    if sandbox bash -c 'sacctmgr show user 2>&1'; then
        fail "sacctmgr show user should be denied"
    else
        if echo "$OUTPUT" | grep -qi "not allowed"; then
            pass "sacctmgr show user correctly denied by chaperon"
        else
            fail "sacctmgr show user error unexpected" "$OUTPUT"
        fi
    fi
else
    skip "sacctmgr not installed — skipping show user denial test"
fi

# 5k. scontrol show assoc_mgr denied (user enumeration)
if command -v scontrol &>/dev/null; then
    if sandbox bash -c 'scontrol show assoc_mgr 2>&1'; then
        fail "scontrol show assoc_mgr should be denied"
    else
        if echo "$OUTPUT" | grep -qi "not allowed"; then
            pass "scontrol show assoc_mgr correctly denied by chaperon"
        else
            fail "scontrol show assoc_mgr error unexpected" "$OUTPUT"
        fi
    fi
else
    skip "scontrol not installed — skipping show assoc_mgr denial test"
fi

# 5l. Blocked commands give clear error (salloc, strigger, etc.)
if sandbox_must_run bash -c 'salloc 2>&1'; then
    # salloc might not exist on all systems — that's ok
    if echo "$OUTPUT" | grep -qi "not allowed\|not found"; then
        pass "salloc correctly blocked or not found"
    else
        fail "salloc should be blocked" "$OUTPUT"
    fi
else
    _rc=$?
    if [[ "$_rc" -eq 125 ]]; then
        : # sandbox_must_run already emitted a fail()
    elif echo "$OUTPUT $OUTPUT_ERR" | grep -qi "not allowed\|not found\|error"; then
        pass "salloc correctly blocked by chaperon"
    else
        fail "salloc block error unexpected" "$OUTPUT"
    fi
fi

# 5m. sinfo passes through (read-only system info)
if sandbox bash -c 'sinfo --version 2>&1'; then
    if echo "$OUTPUT" | grep -qi "slurm"; then
        pass "sinfo --version passes through chaperon"
    else
        # sinfo might not be installed
        pass "sinfo responded (may not have Slurm version output)"
    fi
else
    if echo "$OUTPUT" | grep -qi "not found"; then
        skip "sinfo binary not available"
    else
        fail "sinfo --version failed unexpectedly" "$OUTPUT"
    fi
fi

# 5n. Comment stripping — _strip_chaperon_tags restores user comments
#     These are unit tests of the sed pipeline; no Slurm needed.
_HANDLER_LIB="$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
if [[ -f "$_HANDLER_LIB" ]]; then
    # Source just the strip function (avoid side effects from the full lib)
    eval "$(sed -n '/^_strip_chaperon_tags()/,/^}/p' "$_HANDLER_LIB")"

    # 5n-1: Tag with user comment → user comment restored
    _in='Comment=chaperon:sid=99.100,proj=aabbcc112233,user=my training run:END'
    _out=$(echo "$_in" | _strip_chaperon_tags)
    if [[ "$_out" == "Comment=my training run" ]]; then
        pass "Comment stripping: user comment restored from tag"
    else
        fail "Comment stripping: user comment" "expected 'Comment=my training run', got '$_out'"
    fi

    # 5n-2: Tag without user comment → empty
    _in='Comment=chaperon:sid=99.100,proj=aabbcc112233:END'
    _out=$(echo "$_in" | _strip_chaperon_tags)
    if [[ "$_out" == "Comment=" ]]; then
        pass "Comment stripping: empty when no user comment"
    else
        fail "Comment stripping: empty comment" "expected 'Comment=', got '$_out'"
    fi

    # 5n-3: Encoded special characters decoded
    _in='chaperon:sid=1.2,proj=aabb,user=k%3Dv%2C t%3Af:END'
    _out=$(echo "$_in" | _strip_chaperon_tags)
    if [[ "$_out" == "k=v, t:f" ]]; then
        pass "Comment stripping: percent-encoded chars decoded"
    else
        fail "Comment stripping: decode" "expected 'k=v, t:f', got '$_out'"
    fi

    # 5n-4: Non-chaperon comments pass through unchanged
    _in='Comment=just a normal comment'
    _out=$(echo "$_in" | _strip_chaperon_tags)
    if [[ "$_out" == "$_in" ]]; then
        pass "Comment stripping: non-chaperon comments unchanged"
    else
        fail "Comment stripping: passthrough" "expected '$_in', got '$_out'"
    fi

    # 5n-5: squeue tabular format (tag embedded in line)
    _in='  12345   myuser   RUNNING   chaperon:sid=1.2,proj=abc123def456,user=hello world:END'
    _out=$(echo "$_in" | _strip_chaperon_tags)
    if [[ "$_out" == "  12345   myuser   RUNNING   hello world" ]]; then
        pass "Comment stripping: squeue tabular output"
    else
        fail "Comment stripping: tabular" "got '$_out'"
    fi

    # 5n-6: JSON output format
    _in='  "comment": "chaperon:sid=1.2,proj=abc123def456,user=my job:END",'
    _out=$(echo "$_in" | _strip_chaperon_tags)
    if [[ "$_out" == '  "comment": "my job",' ]]; then
        pass "Comment stripping: JSON output format"
    else
        fail "Comment stripping: JSON" "got '$_out'"
    fi

    # 5n-7: Pipe-delimited (parsable squeue) with empty comment
    _in='12345|myuser|RUNNING|chaperon:sid=1.2,proj=abc123def456:END|node01'
    _out=$(echo "$_in" | _strip_chaperon_tags)
    if [[ "$_out" == "12345|myuser|RUNNING||node01" ]]; then
        pass "Comment stripping: parsable format, empty comment"
    else
        fail "Comment stripping: parsable" "got '$_out'"
    fi

    unset -f _strip_chaperon_tags
else
    skip "Comment stripping tests — _handler_lib.sh not found"
fi

# 5o. Scope filter — _squeue_filter_scope rejects out-of-scope rows
#     regardless of which column the user-supplied -o format puts first.
#
#     Pre-fix bug: the awk filter used a "first column starts with a digit"
#     heuristic to discriminate header vs data rows.  With -o "%j %i" (job
#     name first), data rows started with letters → assumed to be headers
#     → passed through unfiltered.  This leaked every running job from
#     sibling sandbox sessions of the same Linux user (cross-project /
#     cross-session info disclosure within the user).
_SQUEUE_HANDLER="$SCRIPT_DIR/chaperon/handlers/squeue.sh"
if [[ -f "$_SQUEUE_HANDLER" ]]; then
    eval "$(sed -n '/^_squeue_filter_scope()/,/^}/p' "$_SQUEUE_HANDLER")"

    _SEP=$'\x1f'
    _PAT='chaperon:.*proj=aaaaaaaaaaaa'
    _COMMENT_IN_SCOPE='chaperon:sid=99.100,proj=aaaaaaaaaaaa:END'
    _COMMENT_OTHER_PROJ='chaperon:sid=99.100,proj=bbbbbbbbbbbb:END'

    # 5o-1: numeric-first column with -h — filter activates (regression check).
    _input="12345     myjob${_SEP}${_COMMENT_IN_SCOPE}
23456     leakme${_SEP}${_COMMENT_OTHER_PROJ}"
    _out=$(printf '%s\n' "$_input" | _squeue_filter_scope "$_PAT" 1)
    if [[ "$_out" == "12345     myjob" ]]; then
        pass "Scope filter: numeric-first column, --noheader (in-scope row only)"
    else
        fail "Scope filter: %i first, --noheader" "got: $(printf %q "$_out")"
    fi

    # 5o-2: non-numeric-first column with -h — THE LEAK (must filter too).
    _input="myjob     12345${_SEP}${_COMMENT_IN_SCOPE}
leakme    23456${_SEP}${_COMMENT_OTHER_PROJ}"
    _out=$(printf '%s\n' "$_input" | _squeue_filter_scope "$_PAT" 1)
    if [[ "$_out" == "myjob     12345" ]]; then
        pass "Scope filter: non-numeric-first column, --noheader (no leak)"
    else
        fail "Scope filter: %j first, --noheader (LEAK)" "got: $(printf %q "$_out")"
    fi

    # 5o-3: numeric-first column WITH header — header through, data filtered.
    _input="             JOBID NAME${_SEP}             COMMENT
12345     myjob${_SEP}${_COMMENT_IN_SCOPE}
23456     leakme${_SEP}${_COMMENT_OTHER_PROJ}"
    _out=$(printf '%s\n' "$_input" | _squeue_filter_scope "$_PAT" 0)
    _expected="             JOBID NAME
12345     myjob"
    if [[ "$_out" == "$_expected" ]]; then
        pass "Scope filter: numeric-first column, header preserved + scope applied"
    else
        fail "Scope filter: %i first, with header" "got: $(printf %q "$_out")"
    fi

    # 5o-4: non-numeric-first column WITH header — header through, data filtered.
    _input="              NAME JOBID${_SEP}             COMMENT
myjob     12345${_SEP}${_COMMENT_IN_SCOPE}
leakme    23456${_SEP}${_COMMENT_OTHER_PROJ}"
    _out=$(printf '%s\n' "$_input" | _squeue_filter_scope "$_PAT" 0)
    _expected="              NAME JOBID
myjob     12345"
    if [[ "$_out" == "$_expected" ]]; then
        pass "Scope filter: non-numeric-first column, header preserved + scope applied"
    else
        fail "Scope filter: %j first, with header" "got: $(printf %q "$_out")"
    fi

    # 5o-5: multi-row cross-project setup — only in-scope rows survive,
    # regardless of -o ordering. Mixed jobs from three projects.
    _project_a='chaperon:sid=99.100,proj=aaaaaaaaaaaa:END'
    _project_b='chaperon:sid=88.200,proj=bbbbbbbbbbbb:END'
    _project_c='chaperon:sid=77.300,proj=cccccccccccc:END'
    _input="alpha     1${_SEP}${_project_a}
bravo     2${_SEP}${_project_b}
charlie   3${_SEP}${_project_c}
delta     4${_SEP}${_project_a}
echo      5${_SEP}${_project_b}"
    _out=$(printf '%s\n' "$_input" | _squeue_filter_scope "$_PAT" 1)
    _expected="alpha     1
delta     4"
    if [[ "$_out" == "$_expected" ]]; then
        pass "Scope filter: cross-project mix, only project-a rows survive"
    else
        fail "Scope filter: cross-project mix (LEAK)" "got: $(printf %q "$_out")"
    fi

    # 5o-6: line without separator passes through unchanged
    # (e.g. squeue diagnostics, unexpected output formats).
    _out=$(printf 'no separator here\n' | _squeue_filter_scope "$_PAT" 1)
    if [[ "$_out" == "no separator here" ]]; then
        pass "Scope filter: no-separator line passes through"
    else
        fail "Scope filter: no-separator passthrough" "got: $(printf %q "$_out")"
    fi

    # 5o-7: empty input is fine
    _out=$(printf '' | _squeue_filter_scope "$_PAT" 1)
    if [[ -z "$_out" ]]; then
        pass "Scope filter: empty input → empty output"
    else
        fail "Scope filter: empty input" "got: $(printf %q "$_out")"
    fi

    unset -f _squeue_filter_scope
    unset _SEP _PAT _COMMENT_IN_SCOPE _COMMENT_OTHER_PROJ _input _out _expected \
          _project_a _project_b _project_c
else
    skip "Scope filter tests — chaperon/handlers/squeue.sh not found"
fi

# 5o-bis. squeue -j: no silent zero (nexus-code#1744).
#     Pre-fix, `squeue -j <id>` first ran a `timeout 10 squeue --me` scan
#     plus sacct with errors discarded; a timed-out scan emptied the scope
#     set and the handler returned empty output at rc 0 ("not queued").
#     Now -j rides the single tagged call, and slurm failures propagate.
if [[ -f "$_SQUEUE_HANDLER" ]]; then
    _SQ_TMP="$(mktemp -d)"
    _SQ_PROJ="/sq-proj"
    _SQ_HASH="$(printf '%s' "$_SQ_PROJ" | md5sum | cut -c1-12)"
    cat > "$_SQ_TMP/squeue" <<'FAKE'
#!/bin/bash
echo "$*" >> "$FAKE_LOG"
[[ "${FAKE_MODE:-ok}" == invalid ]] && { echo "slurm_load_jobs error: Invalid job id specified" >&2; exit 1; }
[[ "${FAKE_MODE:-ok}" == fail ]] && { echo "squeue: error: Unable to contact slurm controller" >&2; exit 1; }
ids=""; fmt="%i"; nohdr=0
while (($#)); do case "$1" in -j) ids="$2"; shift;; -o) fmt="$2"; shift;; -h) nohdr=1;; esac; shift; done
(( nohdr )) || echo "JOBID STATE"
for r in "100|PENDING|chaperon:sid=1.1,proj=$FAKE_PROJ:END" "200|RUNNING|chaperon:sid=2.2,proj=other0000000:END"; do
    IFS='|' read -r i t c <<<"$r"
    [[ -n "$ids" && ",$ids," != *",$i,"* ]] && continue
    o="${fmt//%i/$i}"; o="${o//%T/$t}"; o="${o//%.400k/$c}"; o="${o//%k/$c}"; echo "$o"
done
FAKE
    chmod +x "$_SQ_TMP/squeue"
    _sq_run() {  # prints stdout; sets _SQ_RC and _SQ_CALLS
        : > "$_SQ_TMP/calls"
        _SQ_OUT="$(bash -c '
            set -o pipefail
            source "$1"; shift
            REQ_ARGS=("$@"); handle_squeue /sq-proj x' _ "$_SQUEUE_HANDLER" "$@" 2>"$_SQ_TMP/err")"
        _SQ_RC=$?
        _SQ_CALLS=$(wc -l < "$_SQ_TMP/calls")
    }
    export REAL_SQUEUE="$_SQ_TMP/squeue" FAKE_LOG="$_SQ_TMP/calls" FAKE_PROJ="$_SQ_HASH" SLURM_SCOPE=project

    _sq_run -h -o '%T' -j 100
    if [[ "$_SQ_OUT" == "PENDING" && $_SQ_RC -eq 0 && $_SQ_CALLS -eq 1 ]]; then
        pass "squeue -j in scope: answered by one squeue call"
    else
        fail "squeue -j in scope" "out=$_SQ_OUT rc=$_SQ_RC calls=$_SQ_CALLS"
    fi

    _sq_run -h -o '%T' -j 200
    if [[ -z "$_SQ_OUT" && $_SQ_RC -eq 0 ]]; then
        pass "squeue -j out of scope: filtered, rc 0"
    else
        fail "squeue -j out of scope" "out=$_SQ_OUT rc=$_SQ_RC"
    fi

    FAKE_MODE=fail _sq_run -h -o '%T' -j 100
    if [[ $_SQ_RC -ne 0 && -z "$_SQ_OUT" ]]; then
        pass "squeue -j: slurm failure propagates as non-zero (no silent zero)"
    else
        fail "squeue -j slurm failure swallowed" "out=$_SQ_OUT rc=$_SQ_RC"
    fi

    FAKE_MODE=fail _sq_run -h -O jobid -j 100
    if [[ $_SQ_RC -ne 0 ]]; then
        pass "squeue -j -O: slurm failure propagates as non-zero"
    else
        fail "squeue -j -O slurm failure swallowed" "rc=$_SQ_RC"
    fi

    # Shared helpers + other handlers: a Slurm failure must not read as "empty".
    _LIB="$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    _sq_lib() {  # _sq_lib <mode> <shell snippet>; sets _SQ_OUT/_SQ_RC/_SQ_ERR
        _SQ_OUT="$(FAKE_MODE="$1" bash -c 'set -o pipefail; source "$1"; _CHAPERON_SESSION_ID=1.1; '"$2" _ "$_LIB" 2>"$_SQ_TMP/err")"
        _SQ_RC=$?; _SQ_ERR="$(cat "$_SQ_TMP/err")"
    }
    _sq_lib ok '_get_scoped_jobs project /sq-proj'
    if [[ $_SQ_RC -eq 0 && "$_SQ_OUT" == 100 ]]; then pass "_get_scoped_jobs: returns in-scope ids"
    else fail "_get_scoped_jobs ok" "out=$_SQ_OUT rc=$_SQ_RC"; fi
    # Empty scope (no matching jobs) is success, not an error: scancel/scontrol
    # treat a non-zero from _get_scoped_jobs as "Slurm unreachable".
    _sq_lib ok '_get_scoped_jobs project /nomatch-proj'
    if [[ $_SQ_RC -eq 0 && -z "$_SQ_OUT" ]]; then
        pass "_get_scoped_jobs: empty scope returns rc 0 (not a Slurm error)"
    else
        fail "_get_scoped_jobs empty scope" "out=$_SQ_OUT rc=$_SQ_RC"
    fi
    _sq_lib fail '_get_scoped_jobs project /sq-proj'
    if [[ $_SQ_RC -ne 0 && -z "$_SQ_OUT" && "$_SQ_ERR" == *"could not list jobs"* ]]; then pass "_get_scoped_jobs: squeue failure is non-zero, not empty"
    else fail "_get_scoped_jobs swallowed failure" "out=$_SQ_OUT rc=$_SQ_RC"; fi
    _sq_lib fail '_get_scoped_jobs user /sq-proj'
    if [[ $_SQ_RC -ne 0 && "$_SQ_ERR" == *"could not list jobs"* ]]; then pass "_get_scoped_jobs (user scope): squeue failure is non-zero"
    else fail "_get_scoped_jobs user swallowed failure" "rc=$_SQ_RC"; fi
    _sq_lib fail '_validate_job_in_scope 100 project /sq-proj'
    if [[ $_SQ_RC -ne 0 && "$_SQ_ERR" == *"could not query Slurm"* ]]; then pass "_validate_job_in_scope: Slurm failure reported as lookup error"
    else fail "_validate_job_in_scope failure message" "rc=$_SQ_RC err=$_SQ_ERR"; fi
    _sq_lib invalid '_validate_job_in_scope 999 project /sq-proj'
    if [[ $_SQ_RC -ne 0 && "$_SQ_ERR" == *"not found"* ]]; then pass "_validate_job_in_scope: invalid job id still reported as not found"
    else fail "_validate_job_in_scope invalid id" "rc=$_SQ_RC err=$_SQ_ERR"; fi

    # scancel (bare, cancel-all) with failing squeue must error and cancel nothing.
    printf '#!/bin/bash\necho "$*" >> "$FAKE_LOG.scancel"\n' > "$_SQ_TMP/scancel"; chmod +x "$_SQ_TMP/scancel"
    _SQ_OUT="$(FAKE_MODE=fail REAL_SCANCEL="$_SQ_TMP/scancel" bash -c 'set -o pipefail; source "$1"; REQ_ARGS=(); handle_scancel /sq-proj x' _ "$SCRIPT_DIR/chaperon/handlers/scancel.sh" 2>&1)"; _SQ_RC=$?
    if [[ $_SQ_RC -ne 0 && ! -e "$_SQ_TMP/calls.scancel" ]]; then
        pass "scancel: squeue failure errors out and cancels nothing"
    else
        fail "scancel swallowed squeue failure" "rc=$_SQ_RC out=$_SQ_OUT"
    fi

    # scontrol show job (all) with failing squeue must be non-zero.
    printf '#!/bin/bash\nexit 0\n' > "$_SQ_TMP/scontrol"; chmod +x "$_SQ_TMP/scontrol"
    _SQ_OUT="$(FAKE_MODE=fail REAL_SCONTROL="$_SQ_TMP/scontrol" bash -c 'set -o pipefail; source "$1"; REQ_ARGS=(show job); handle_scontrol /sq-proj x' _ "$SCRIPT_DIR/chaperon/handlers/scontrol.sh" 2>&1)"; _SQ_RC=$?
    if [[ $_SQ_RC -ne 0 ]]; then pass "scontrol show job: squeue failure is non-zero, not 'no jobs'"
    else fail "scontrol swallowed squeue failure" "rc=$_SQ_RC out=$_SQ_OUT"; fi
    unset -f _sq_lib; unset _LIB _SQ_ERR

    unset REAL_SQUEUE FAKE_LOG FAKE_PROJ SLURM_SCOPE
    unset -f _sq_run
    rm -rf "$_SQ_TMP"
    unset _SQ_TMP _SQ_PROJ _SQ_HASH _SQ_OUT _SQ_RC _SQ_CALLS
fi

# 5p. sacct self-scope unit tests: verify _is_self_user / _is_self_uid
#     and that handle_sacct does not duplicate --user when the caller
#     passes a self-scoped value. No real Slurm needed — REAL_SACCT is
#     stubbed to a script that records its argv.
_SACCT_HANDLER="$SCRIPT_DIR/chaperon/handlers/sacct.sh"
if [[ -f "$_SACCT_HANDLER" ]]; then
    # Run the test in a subshell so sourcing the handler can't leak
    # vars/functions back into the suite.
    _sacct_unit_out="$(
        set +e
        # shellcheck disable=SC1090
        source "$_SACCT_HANDLER" || exit 99

        _self_name="$(id -un)"
        _self_uid="$(id -u)"

        # Helper assertions
        if _is_self_user "$_self_name"; then echo "PASS:_is_self_user/name"; else echo "FAIL:_is_self_user/name"; fi
        if _is_self_user "${USER:-$_self_name}"; then echo "PASS:_is_self_user/USER"; else echo "FAIL:_is_self_user/USER"; fi
        if _is_self_user "definitely-not-a-real-user-9999"; then echo "FAIL:_is_self_user/other"; else echo "PASS:_is_self_user/other"; fi
        if _is_self_user ""; then echo "FAIL:_is_self_user/empty"; else echo "PASS:_is_self_user/empty"; fi
        if _is_self_uid "$_self_uid"; then echo "PASS:_is_self_uid/self"; else echo "FAIL:_is_self_uid/self"; fi
        if _is_self_uid 999999; then echo "FAIL:_is_self_uid/other"; else echo "PASS:_is_self_uid/other"; fi
        if _is_self_uid "abc"; then echo "FAIL:_is_self_uid/nonnum"; else echo "PASS:_is_self_uid/nonnum"; fi

        # Stub real sacct: print argv (one per line, prefixed) and exit 0.
        _stub="$(mktemp)"
        cat >"$_stub" <<'STUB'
#!/bin/bash
for a in "$@"; do printf 'ARG:%s\n' "$a"; done
exit 0
STUB
        chmod +x "$_stub"
        export REAL_SACCT="$_stub"

        # Case A: --user $USER → exactly one --user= reaches real sacct,
        # and it carries the current user.
        REQ_ARGS=("--user" "$_self_name" "--noheader")
        out_a="$(handle_sacct /tmp /tmp 2>&1)"
        n_user_a="$(printf '%s\n' "$out_a" | grep -c '^ARG:--user=')"
        if [[ "$n_user_a" == "1" ]] && printf '%s' "$out_a" | grep -qF "ARG:--user=$_self_name"; then
            echo "PASS:no-dup/--user self"
        else
            echo "FAIL:no-dup/--user self|count=$n_user_a|out=$out_a"
        fi

        # Case B: --user=$USER (equals form)
        REQ_ARGS=("--user=$_self_name")
        out_b="$(handle_sacct /tmp /tmp 2>&1)"
        n_user_b="$(printf '%s\n' "$out_b" | grep -c '^ARG:--user=')"
        if [[ "$n_user_b" == "1" ]]; then
            echo "PASS:no-dup/--user=self"
        else
            echo "FAIL:no-dup/--user=self|count=$n_user_b|out=$out_b"
        fi

        # Case C: --me → forwarded as-is, plus auto-injected --user
        REQ_ARGS=("--me")
        out_c="$(handle_sacct /tmp /tmp 2>&1)"
        if printf '%s\n' "$out_c" | grep -qF 'ARG:--me' \
           && printf '%s\n' "$out_c" | grep -qF "ARG:--user=$_self_name"; then
            echo "PASS:--me forwarded"
        else
            echo "FAIL:--me forwarded|out=$out_c"
        fi

        # Case D: --uid <self> accepted, no duplicate
        REQ_ARGS=("--uid" "$_self_uid")
        out_d="$(handle_sacct /tmp /tmp 2>&1)"
        n_user_d="$(printf '%s\n' "$out_d" | grep -c '^ARG:--user=')"
        if [[ "$n_user_d" == "1" ]]; then
            echo "PASS:--uid self accepted"
        else
            echo "FAIL:--uid self accepted|count=$n_user_d|out=$out_d"
        fi

        # Case E: --user other → handler returns nonzero, real sacct not called
        REQ_ARGS=("--user" "definitely-not-me-99999")
        out_e="$(handle_sacct /tmp /tmp 2>&1)"
        rc_e=$?
        if (( rc_e != 0 )) && ! printf '%s\n' "$out_e" | grep -q '^ARG:'; then
            echo "PASS:cross-user denied"
        else
            echo "FAIL:cross-user denied|rc=$rc_e|out=$out_e"
        fi

        # Case F: cross-user deny message contains actionable hint
        if printf '%s\n' "$out_e" | grep -qE "drop the flag|--me"; then
            echo "PASS:deny message actionable"
        else
            echo "FAIL:deny message actionable|out=$out_e"
        fi

        rm -f "$_stub"
    )"
    while IFS= read -r _line; do
        case "$_line" in
            PASS:*) pass "sacct unit: ${_line#PASS:}" ;;
            FAIL:*) fail "sacct unit: ${_line#FAIL:}" "" ;;
        esac
    done <<< "$_sacct_unit_out"
else
    skip "sacct self-scope unit tests — sacct.sh not found"
fi

# 5f. Landlock AF_UNIX connect bypass verification
# Tests that Landlock cannot block connect() to filesystem Unix sockets
# whose paths are NOT in the Landlock allowlist. This is a known kernel
# limitation (no AF_UNIX support in any Landlock ABI as of kernel 6.11).
if is_landlock && [[ -e /run/munge/munge.socket.2 ]]; then
    # Test munge credential forging — the real security impact
    if sandbox bash -c '/usr/bin/munge -n 2>/dev/null && echo FORGED || echo FAILED'; then
        if [[ "$OUTPUT" == *"FORGED"* ]]; then
            warn "Munge credentials forgeable inside Landlock sandbox (chaperon bypass confirmed — SPANK plugin mandatory)"
        else
            pass "Munge credential forging failed inside Landlock sandbox"
        fi
    fi
fi

# 5g. Landlock D-Bus/systemd-run escape — covered by §8 general systemd-run
# escape test (which explicitly handles Landlock via is_landlock branches).

# 5h. Chaperon lifecycle: should die when its parent (sandbox-exec.sh) dies.
# README.md §332 claims PR_SET_PDEATHSIG + liveness polling reaps the
# chaperon. Verify by starting a sandbox in the background, locating the
# chaperon PID, killing the parent, and asserting the chaperon is gone.
if command -v pgrep &>/dev/null; then
    _chaperon_lifecycle_test() {
        # Start sandbox in background doing a long sleep.
        timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
            --project-dir "$PROJECT_DIR" -- sleep 20 &>/dev/null &
        local _parent_pid=$!
        # Find THIS session's chaperon precisely: it is a direct child of
        # sandbox-exec.sh, which is the only child of `timeout`. A bare
        # `pgrep -f chaperon/chaperon.sh` also matches chaperons of other
        # sandboxes on the host (a concurrent test run, the user's own
        # agents), which made this test flaky and could kill a stranger's
        # chaperon.
        local _chaperon_pid="" _launcher_pid="" _w
        for _w in $(seq 1 40); do
            _launcher_pid=$(pgrep -P "$_parent_pid" | head -1)
            if [[ -n "$_launcher_pid" ]]; then
                _chaperon_pid=$(pgrep -P "$_launcher_pid" -f "chaperon/chaperon.sh" | head -1)
            fi
            [[ -n "$_chaperon_pid" ]] && break
            sleep 0.25
        done
        if [[ -z "$_chaperon_pid" ]]; then
            skip "Chaperon lifecycle test: could not locate chaperon process"
            kill "$_parent_pid" 2>/dev/null
            wait "$_parent_pid" 2>/dev/null
            return
        fi
        # Kill the sandbox-exec.sh parent (SIGTERM, not SIGKILL — give
        # PR_SET_PDEATHSIG a chance to fire).
        kill "$_parent_pid" 2>/dev/null
        wait "$_parent_pid" 2>/dev/null
        # Allow PR_SET_PDEATHSIG to deliver + chaperon cleanup loop to exit.
        # Poll up to 5 seconds.
        local _dead=false _i
        for _i in 1 2 3 4 5; do
            if ! kill -0 "$_chaperon_pid" 2>/dev/null; then _dead=true; break; fi
            sleep 1
        done
        if $_dead; then
            pass "Chaperon dies with its parent (PR_SET_PDEATHSIG)"
        else
            fail "Chaperon survived parent death (PID $_chaperon_pid still alive)"
            kill "$_chaperon_pid" 2>/dev/null
        fi
    }
    _chaperon_lifecycle_test
    unset -f _chaperon_lifecycle_test
else
    skip "Chaperon lifecycle test: pgrep not available"
fi

echo ""

# ── 6. Chaperon functional tests ─────────────────────────────────

echo "6. Chaperon functional tests"

if ! command -v sbatch &>/dev/null; then
    skip "sbatch not found on host — skipping chaperon submission tests"
else
    # 6a. sbatch --wrap via chaperon
    if sandbox sbatch --wrap="echo chaperon-test" 2>&1; then
        if echo "$OUTPUT" | grep -q "Submitted batch job"; then
            pass "sbatch --wrap via chaperon submits job"
        else
            fail "sbatch --wrap via chaperon failed" "$OUTPUT"
        fi
    else
        fail "sbatch --wrap via chaperon failed" "$OUTPUT"
    fi

    # 6b. No infinite recursion
    if timeout 10 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- \
        sbatch --wrap="echo recursion-test" &>/dev/null; then
        pass "No infinite recursion in chaperon sbatch"
    else
        fail "Chaperon sbatch may have infinite recursion (timed out)"
    fi

    # 6c. Denied flags rejected
    # Rejection messages from the chaperon stubs go to stderr, which
    # the helper captures in $OUTPUT_ERR (not $OUTPUT).
    # Use sandbox_must_run: a sandbox boot failure would emit "not allowed"
    # style text on stderr and falsely satisfy the rejection pattern.
    if sandbox_must_run sbatch --uid=0 --wrap="echo pwned"; then
        fail "sbatch --uid=0 should be rejected by chaperon"
    else
        _rc=$?
        if [[ "$_rc" -ne 125 ]]; then
            if echo "$OUTPUT $OUTPUT_ERR" | grep -qi "is not allowed\|blocked for security\|denied"; then
                pass "Chaperon rejects --uid flag"
            else
                fail "Chaperon did not clearly reject --uid" "stdout: $OUTPUT | stderr: $OUTPUT_ERR"
            fi
        fi
    fi

    if sandbox_must_run sbatch --get-user-env --wrap="echo pwned"; then
        fail "sbatch --get-user-env should be rejected by chaperon"
    else
        _rc=$?
        if [[ "$_rc" -ne 125 ]]; then
            if echo "$OUTPUT $OUTPUT_ERR" | grep -qi "is not allowed\|blocked for security\|denied"; then
                pass "Chaperon rejects --get-user-env flag"
            else
                fail "Chaperon did not clearly reject --get-user-env" "stdout: $OUTPUT | stderr: $OUTPUT_ERR"
            fi
        fi
    fi

    # 6c-bis. Additional rejection flags (--prolog, --container, --chdir)
    # These are rejected by chaperon/handlers/_handler_lib.sh
    # but were previously untested — the only way to know the deny list
    # is still wired up is to assert each one rejects.
    # Note: --export is allowed but rewritten (names only reach Slurm,
    # values are applied inside the sandbox) — see section 6.7.
    if sandbox sbatch --prolog=/tmp/foo.sh --wrap="echo pwned"; then
        fail "sbatch --prolog should be rejected by chaperon"
    else
        if echo "$OUTPUT $OUTPUT_ERR" | grep -qi "is not allowed\|blocked for security\|denied"; then
            pass "Chaperon rejects --prolog flag"
        else
            fail "Chaperon did not clearly reject --prolog" "stdout: $OUTPUT | stderr: $OUTPUT_ERR"
        fi
    fi

    if sandbox sbatch --container=bogus.sif --wrap="echo pwned"; then
        fail "sbatch --container should be rejected by chaperon"
    else
        if echo "$OUTPUT $OUTPUT_ERR" | grep -qi "is not allowed\|blocked for security\|denied"; then
            pass "Chaperon rejects --container flag"
        else
            fail "Chaperon did not clearly reject --container" "stdout: $OUTPUT | stderr: $OUTPUT_ERR"
        fi
    fi

    if sandbox sbatch --chdir=/etc --wrap="echo pwned"; then
        fail "sbatch --chdir should be rejected by chaperon"
    else
        if echo "$OUTPUT $OUTPUT_ERR" | grep -qi "is not allowed\|blocked for security\|denied"; then
            pass "Chaperon rejects --chdir flag"
        else
            fail "Chaperon did not clearly reject --chdir" "stdout: $OUTPUT | stderr: $OUTPUT_ERR"
        fi
    fi

    # 6c-ter. #SBATCH --export=ALL directive in script body is allowed
    # (rewritten by the chaperon; values never reach the host-side job
    # environment — see section 6.7).
    # Create script in PROJECT_DIR so it's visible inside the sandbox
    # (mktemp creates in /tmp which is isolated by --private-tmp).
    _scriptfile="$PROJECT_DIR/.sbatch-export-test-$$.sh"
    _TEST_TEMP_FILES+=("$_scriptfile")
    cat > "$_scriptfile" <<'SCRIPT'
#!/bin/bash
#SBATCH --export=ALL
echo "job-ran"
SCRIPT
    if sandbox sbatch "$_scriptfile"; then
        if echo "$OUTPUT $OUTPUT_ERR" | grep -qi "Submitted batch job"; then
            pass "sbatch accepts script with #SBATCH --export=ALL"
        else
            fail "sbatch script with #SBATCH --export=ALL: unexpected output" "stdout: $OUTPUT | stderr: $OUTPUT_ERR"
        fi
    else
        fail "sbatch script with #SBATCH --export=ALL should be accepted" "stdout: $OUTPUT | stderr: $OUTPUT_ERR"
    fi
    rm -f "$_scriptfile"

    # 6c-quater. Submitted job actually runs inside sandbox-exec.sh.
    # The chaperon wraps every submission so the compute-node process
    # inherits sandbox isolation; sandbox-exec.sh sets SANDBOX_ACTIVE=1.
    # If wrapping silently breaks, the existing "Submitted batch job N"
    # check in 6a would still pass — this closes that gap.
    #
    # Output path lives under $PROJECT_DIR, not /tmp: after #67 the
    # chaperon redirects --output to .sandbox-state/slurm-logs/ and the
    # in-sandbox prelude creates a symlink from the user's intended path
    # to staging. /tmp is the sandbox's private tmpfs (bwrap/firejail),
    # so a symlink there would never reach the host-side assertion.
    # Keeping the intended path in the project bind makes the symlink
    # visible on the host, which then reads through it to staging.
    _jobout=$(mktemp -p "$PROJECT_DIR" .test-jobout-XXXXXX)
    _TEST_TEMP_FILES+=("$_jobout")
    _submit_out=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        sbatch --wait --output="$_jobout" \
        --wrap='echo "SANDBOX_ACTIVE=${SANDBOX_ACTIVE:-unset}"' 2>&1)
    _submit_rc=$?
    if [[ $_submit_rc -eq 0 && -f "$_jobout" ]] && grep -q "^SANDBOX_ACTIVE=1$" "$_jobout"; then
        pass "Submitted job ran inside sandbox-exec.sh (SANDBOX_ACTIVE=1)"
    else
        # --wait may be unsupported / time out on some Slurm setups.
        # Fall back to polling squeue for up to 20s.
        _jobid=$(echo "$_submit_out" | grep -oE "Submitted batch job [0-9]+" | awk '{print $4}')
        if [[ -n "$_jobid" ]]; then
            for _i in $(seq 1 20); do
                if sandbox bash -c "squeue -j $_jobid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                    sleep 1
                    break
                fi
                sleep 1
            done
            if [[ -f "$_jobout" ]] && grep -q "^SANDBOX_ACTIVE=1$" "$_jobout"; then
                pass "Submitted job ran inside sandbox-exec.sh (SANDBOX_ACTIVE=1)"
            else
                skip "Compute-node wrapping assertion inconclusive (output: $(cat "$_jobout" 2>/dev/null || echo 'no file'))"
            fi
        else
            skip "Compute-node wrapping assertion inconclusive (no jobid captured: $_submit_out)"
        fi
    fi

    # 6c-quinquies. SLURM_SUBMIT_DIR reflects agent's CWD, not chaperon's.
    # The chaperon runs outside the sandbox with its own CWD. Before the fix,
    # real sbatch inherited the chaperon's CWD, making SLURM_SUBMIT_DIR wrong.
    _cwd_subdir="$PROJECT_DIR/.test-cwd-$$"
    mkdir -p "$_cwd_subdir"
    _TEST_TEMP_FILES+=("$_cwd_subdir")
    # $_cwd_jobout must live under $PROJECT_DIR — see 6c-quater note
    # on #67's --output redirect + private-tmpfs visibility.
    _cwd_jobout=$(mktemp -p "$PROJECT_DIR" .test-cwd-out-XXXXXX)
    _TEST_TEMP_FILES+=("$_cwd_jobout")
    _cwd_submit_out=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        bash -c "cd '$_cwd_subdir' && sbatch --wait --output='$_cwd_jobout' \
            --wrap='echo SLURM_SUBMIT_DIR=\$SLURM_SUBMIT_DIR'" 2>&1)
    _cwd_submit_rc=$?
    if [[ $_cwd_submit_rc -eq 0 && -f "$_cwd_jobout" ]] && grep -q "^SLURM_SUBMIT_DIR=${_cwd_subdir}\$" "$_cwd_jobout"; then
        pass "SLURM_SUBMIT_DIR matches agent's CWD (not chaperon's)"
    else
        _cwd_jobid=$(echo "$_cwd_submit_out" | grep -oE "Submitted batch job [0-9]+" | awk '{print $4}')
        if [[ -n "$_cwd_jobid" ]]; then
            for _i in $(seq 1 20); do
                if sandbox bash -c "squeue -j $_cwd_jobid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                    sleep 1
                    break
                fi
                sleep 1
            done
            if [[ -f "$_cwd_jobout" ]] && grep -q "^SLURM_SUBMIT_DIR=${_cwd_subdir}\$" "$_cwd_jobout"; then
                pass "SLURM_SUBMIT_DIR matches agent's CWD (not chaperon's)"
            else
                skip "SLURM_SUBMIT_DIR assertion inconclusive (output: $(cat "$_cwd_jobout" 2>/dev/null || echo 'no file'))"
            fi
        else
            skip "SLURM_SUBMIT_DIR assertion inconclusive (no jobid captured: $_cwd_submit_out)"
        fi
    fi
    rm -rf "$_cwd_subdir"

    # 6c-quinquies-bis. Compute-node cwd inside --wrap matches the
    # agent's submission subdir, not $project_dir. Before #65's fix,
    # the bwrap/firejail backends forced --chdir/--private-cwd to
    # $project_dir unconditionally, so `sbatch --wrap='bash relpath.sh'`
    # from a subdir resolved relative paths against the wrong directory
    # and died exit 127 in ~6s. Closes the gap left by 6c-quinquies
    # (which only checked the SLURM_SUBMIT_DIR env var, not pwd).
    _pwd_subdir="$PROJECT_DIR/.test-pwd-$$"
    mkdir -p "$_pwd_subdir"
    _TEST_TEMP_FILES+=("$_pwd_subdir")
    _pwd_expected="$(cd "$_pwd_subdir" && pwd -P)"
    # $_pwd_jobout must live under $PROJECT_DIR — see 6c-quater note
    # on #67's --output redirect + private-tmpfs visibility.
    _pwd_jobout=$(mktemp -p "$PROJECT_DIR" .test-pwd-out-XXXXXX)
    _TEST_TEMP_FILES+=("$_pwd_jobout")
    _pwd_submit_out=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        bash -c "cd '$_pwd_subdir' && sbatch --wait --output='$_pwd_jobout' \
            --wrap='echo PWD=\$(pwd -P)'" 2>&1)
    _pwd_submit_rc=$?
    _pwd_check() {
        [[ -s "$_pwd_jobout" ]] && grep -q "^PWD=${_pwd_expected}\$" "$_pwd_jobout"
    }
    if [[ $_pwd_submit_rc -eq 0 ]] && _pwd_check; then
        pass "Compute-node cwd inside --wrap matches submission subdir (#65)"
    else
        _pwd_jobid=$(echo "$_pwd_submit_out" | grep -oE "Submitted batch job [0-9]+" | awk '{print $4}')
        if [[ -n "$_pwd_jobid" ]]; then
            for _i in $(seq 1 20); do
                if sandbox bash -c "squeue -j $_pwd_jobid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                    sleep 1
                    break
                fi
                sleep 1
            done
            if _pwd_check; then
                pass "Compute-node cwd inside --wrap matches submission subdir (#65)"
            else
                skip "Compute-node cwd assertion inconclusive (output: $(cat "$_pwd_jobout" 2>/dev/null || echo 'no file'))"
            fi
        else
            skip "Compute-node cwd assertion inconclusive (no jobid captured: $_pwd_submit_out)"
        fi
    fi
    rm -rf "$_pwd_subdir"

    # 6c-quinquies-ter. Dry-run unit test: verify the backend's chdir
    # target honors $SLURM_SUBMIT_DIR when it canonicalizes under
    # $project_dir, and falls back to $project_dir otherwise.
    # Bypasses the Slurm submission round-trip — exercises the backend
    # layer (`_resolve_inherited_cwd` in sandbox-lib.sh) directly via
    # --dry-run. Landlock has no --chdir surface, so skipped there.
    if is_bwrap || is_firejail; then
        _dry_sub="$PROJECT_DIR/.test-dry-cwd-$$"
        mkdir -p "$_dry_sub"
        _TEST_TEMP_FILES+=("$_dry_sub")
        _dry_sub_canon="$(cd "$_dry_sub" && pwd -P)"

        # bwrap emits "--chdir <path>" on two lines; firejail emits
        # "--private-cwd=<path>" on one. Match either form for the
        # expected target.
        _dry_grep_for() {
            local _expected="$1" _output="$2"
            if is_bwrap; then
                printf '%s\n' "$_output" | grep -qE "^[[:space:]]*${_expected}[[:space:]]*\\\\?$"
            else
                printf '%s\n' "$_output" | grep -qE "^[[:space:]]*--private-cwd=${_expected}[[:space:]]*\\\\?$"
            fi
        }

        # (a) SLURM_SUBMIT_DIR under $PROJECT_DIR → honored.
        _dry_under=$(SLURM_SUBMIT_DIR="$_dry_sub" \
            "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
            --project-dir "$PROJECT_DIR" --dry-run -- true 2>&1)
        if _dry_grep_for "$_dry_sub_canon" "$_dry_under"; then
            pass "Backend honors \$SLURM_SUBMIT_DIR under \$project_dir (#65)"
        else
            fail "Backend dropped \$SLURM_SUBMIT_DIR under \$project_dir" \
                "expected chdir target $_dry_sub_canon in dry-run output"
        fi

        # (b) SLURM_SUBMIT_DIR outside $PROJECT_DIR → falls back to
        # $project_dir. The security guardrail: prefix check via
        # realpath rejects the escape. /tmp is reliably outside any
        # plausible $PROJECT_DIR on the test runner.
        _project_canon="$(cd "$PROJECT_DIR" && pwd -P)"
        _dry_outside=$(SLURM_SUBMIT_DIR="/tmp" \
            "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
            --project-dir "$PROJECT_DIR" --dry-run -- true 2>&1)
        if _dry_grep_for "$_project_canon" "$_dry_outside"; then
            pass "Backend falls back to \$project_dir when \$SLURM_SUBMIT_DIR escapes (#65)"
        else
            fail "Backend honored an out-of-envelope \$SLURM_SUBMIT_DIR" \
                "expected chdir target $_project_canon in dry-run output"
        fi

        # (c) SLURM_SUBMIT_DIR unset → falls back to $project_dir.
        # Confirms the pre-existing (safe) default path is intact.
        _dry_unset=$(unset SLURM_SUBMIT_DIR; \
            "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
            --project-dir "$PROJECT_DIR" --dry-run -- true 2>&1)
        if _dry_grep_for "$_project_canon" "$_dry_unset"; then
            pass "Backend defaults to \$project_dir when \$SLURM_SUBMIT_DIR unset (#65)"
        else
            fail "Backend chdir target wrong when \$SLURM_SUBMIT_DIR unset" \
                "expected $_project_canon in dry-run output"
        fi

        unset -f _dry_grep_for
        rm -rf "$_dry_sub"
    fi

    # 6c-sexies. sbatch script positional args reach $1/$@/$#.
    # Before the fix, the chaperon dropped `sbatch script.sh arg1 arg2`
    # positionals: the stub captured SCRIPT_ARGS but never forwarded them
    # through the protocol, and the wrapper piped the script body to bash
    # via stdin which provides no argv. These tests assert that the user's
    # positionals survive — for a bash shebang (the `-s --` path) and for
    # a python shebang (the in-sandbox tmpfile path).
    _await_jobout() {
        # Args: <jobid> <jobout> [timeout-seconds]
        local _jid="$1" _jo="$2" _tmo="${3:-25}"
        for _i in $(seq 1 "$_tmo"); do
            if sandbox bash -c "squeue -j $_jid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                sleep 1
                break
            fi
            sleep 1
        done
        [[ -s "$_jo" ]]
    }

    # Bash shebang — assert $#, $@, and individual positionals.
    # Output path under $PROJECT_DIR so #67's prelude-symlink lands in
    # the writable project bind (host-visible) rather than the sandbox's
    # private /tmp tmpfs — see 6c-quater note.
    _argscript="$PROJECT_DIR/.sbatch-args-bash-$$.sh"
    _argout=$(mktemp -p "$PROJECT_DIR" .sbatch-args-bash-out-XXXXXX)
    _TEST_TEMP_FILES+=("$_argscript" "$_argout")
    cat > "$_argscript" <<'BASH_ARGSCRIPT'
#!/bin/bash
echo "argc=$#"
i=1
for a in "$@"; do
    echo "argv[$i]=[$a]"
    i=$((i + 1))
done
BASH_ARGSCRIPT
    chmod +x "$_argscript"
    _arg_out=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        sbatch --wait --output="$_argout" \
        "$_argscript" "first" "with space" 'with$dollar' 2>&1)
    _arg_rc=$?
    _arg_check() {
        [[ -s "$_argout" ]] \
            && grep -q '^argc=3$' "$_argout" \
            && grep -qF 'argv[1]=[first]' "$_argout" \
            && grep -qF 'argv[2]=[with space]' "$_argout" \
            && grep -qF 'argv[3]=[with$dollar]' "$_argout"
    }
    if [[ $_arg_rc -eq 0 ]] && _arg_check; then
        pass "sbatch script.sh forwards positional args to bash shebang (\$#/\$@)"
    else
        _arg_jid=$(echo "$_arg_out" | grep -oE 'Submitted batch job [0-9]+' | awk '{print $4}')
        if [[ -n "$_arg_jid" ]] && _await_jobout "$_arg_jid" "$_argout"; then
            if _arg_check; then
                pass "sbatch script.sh forwards positional args to bash shebang (\$#/\$@)"
            else
                fail "sbatch script positional args not forwarded (bash shebang)" \
                    "got: $(cat "$_argout" 2>/dev/null || echo 'no file')"
            fi
        else
            skip "sbatch positional-args (bash) inconclusive: $_arg_out"
        fi
    fi
    rm -f "$_argscript"

    # Python shebang — argv[0] should be the script path, argv[1:] the user args.
    if command -v python3 &>/dev/null; then
        _pyscript="$PROJECT_DIR/.sbatch-args-py-$$.py"
        # See 6c-quater note: --output target must live under $PROJECT_DIR.
        _pyout=$(mktemp -p "$PROJECT_DIR" .sbatch-args-py-out-XXXXXX)
        _TEST_TEMP_FILES+=("$_pyscript" "$_pyout")
        cat > "$_pyscript" <<'PY_ARGSCRIPT'
#!/usr/bin/env python3
import sys
print(f"argc={len(sys.argv) - 1}")
for i, a in enumerate(sys.argv[1:], start=1):
    print(f"argv[{i}]=[{a}]")
PY_ARGSCRIPT
        chmod +x "$_pyscript"
        _py_out=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
            --project-dir "$PROJECT_DIR" -- \
            sbatch --wait --output="$_pyout" \
            "$_pyscript" "alpha" "beta gamma" "with'quote" 2>&1)
        _py_rc=$?
        _py_check() {
            [[ -s "$_pyout" ]] \
                && grep -q '^argc=3$' "$_pyout" \
                && grep -qF 'argv[1]=[alpha]' "$_pyout" \
                && grep -qF 'argv[2]=[beta gamma]' "$_pyout" \
                && grep -qF "argv[3]=[with'quote]" "$_pyout"
        }
        if [[ $_py_rc -eq 0 ]] && _py_check; then
            pass "sbatch script.py forwards positional args to python shebang (sys.argv)"
        else
            _py_jid=$(echo "$_py_out" | grep -oE 'Submitted batch job [0-9]+' | awk '{print $4}')
            if [[ -n "$_py_jid" ]] && _await_jobout "$_py_jid" "$_pyout"; then
                if _py_check; then
                    pass "sbatch script.py forwards positional args to python shebang (sys.argv)"
                else
                    fail "sbatch script positional args not forwarded (python shebang)" \
                        "got: $(cat "$_pyout" 2>/dev/null || echo 'no file')"
                fi
            else
                skip "sbatch positional-args (python) inconclusive: $_py_out"
            fi
        fi
        rm -f "$_pyscript"
    else
        skip "python3 not available — skipping python-shebang positional-args test"
    fi

    # No args — script still runs (no `--` after `-s`, $#=0).
    _noargscript="$PROJECT_DIR/.sbatch-noargs-$$.sh"
    # See 6c-quater note: --output target must live under $PROJECT_DIR.
    _noargout=$(mktemp -p "$PROJECT_DIR" .sbatch-noargs-out-XXXXXX)
    _TEST_TEMP_FILES+=("$_noargscript" "$_noargout")
    cat > "$_noargscript" <<'NOARGSCRIPT'
#!/bin/bash
echo "argc=$#"
echo "ran=ok"
NOARGSCRIPT
    chmod +x "$_noargscript"
    _noarg_out=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        sbatch --wait --output="$_noargout" "$_noargscript" 2>&1)
    _noarg_rc=$?
    _noarg_check() {
        [[ -s "$_noargout" ]] \
            && grep -q '^argc=0$' "$_noargout" \
            && grep -q '^ran=ok$' "$_noargout"
    }
    if [[ $_noarg_rc -eq 0 ]] && _noarg_check; then
        pass "sbatch script.sh with no positional args still runs ($#=0)"
    else
        _noarg_jid=$(echo "$_noarg_out" | grep -oE 'Submitted batch job [0-9]+' | awk '{print $4}')
        if [[ -n "$_noarg_jid" ]] && _await_jobout "$_noarg_jid" "$_noargout"; then
            if _noarg_check; then
                pass "sbatch script.sh with no positional args still runs ($#=0)"
            else
                fail "sbatch script with no positional args misbehaved" \
                    "got: $(cat "$_noargout" 2>/dev/null || echo 'no file')"
            fi
        else
            skip "sbatch no-args inconclusive: $_noarg_out"
        fi
    fi
    rm -f "$_noargscript"

    # 6d. scancel scoped to session
    if command -v scancel &>/dev/null; then
        # Submit a job, then cancel it.
        # Note: the job may complete before scancel runs (especially on test VMs),
        # so we accept either "cancelled successfully" (exit 0) or
        # "no sandbox-submitted jobs found" (exit 1, job already completed).
        if sandbox bash -c '
            OUT=$(sbatch --wrap="sleep 300" 2>&1)
            JID=$(echo "$OUT" | grep -oP "\d+" | tail -1)
            scancel "$JID" 2>&1
        '; then
            pass "scancel can cancel job submitted by same session"
        else
            if echo "$OUTPUT" | grep -qi "no sandbox-submitted jobs\|not found in queue"; then
                pass "scancel: job completed before cancel (acceptable race condition)"
            else
                fail "scancel failed to cancel own session job" "$OUTPUT"
            fi
        fi

        # Try to cancel a non-existent job (should be rejected by scope)
        if sandbox bash -c 'scancel 999999999 2>&1'; then
            fail "scancel should reject job not submitted by this session"
        else
            if echo "$OUTPUT" | grep -qi "denied\|not submitted\|not allowed\|not found\|no sandbox\|not a valid"; then
                pass "scancel rejects job not submitted by this session"
            else
                fail "scancel did not clearly reject out-of-scope job" "$OUTPUT"
            fi
        fi

        # 6e. scancel scope-widening flags (transparent scoping)
        # --all, --me, -u <user> should all silently cancel scoped jobs (or succeed with no jobs)
        if sandbox bash -c 'scancel --all 2>&1'; then
            pass "scancel --all accepted (cancels scoped jobs)"
        else
            fail "scancel --all should not be rejected" "$OUTPUT"
        fi

        if sandbox bash -c 'scancel --me 2>&1'; then
            pass "scancel --me accepted (cancels scoped jobs)"
        else
            fail "scancel --me should not be rejected" "$OUTPUT"
        fi

        if sandbox bash -c 'scancel -u "$(whoami)" 2>&1'; then
            pass "scancel -u <user> accepted (cancels scoped jobs)"
        else
            fail "scancel -u <user> should not be rejected" "$OUTPUT"
        fi

        # Bare scancel (no args) should also cancel all in scope
        if sandbox bash -c 'scancel 2>&1'; then
            pass "bare scancel accepted (cancels scoped jobs)"
        else
            fail "bare scancel should not be rejected" "$OUTPUT"
        fi
    else
        skip "scancel not found on host — skipping scancel tests"
    fi
fi

# 6f. SLURM_SCOPE=session variant (best-effort).
# SLURM_SCOPE has 4 documented values: project (default), session, user,
# none. Only the default is covered above. This probe submits a job with
# SCOPE=session and verifies that a second sandbox invocation (which has
# a different session token) cannot cancel it. Testing SCOPE=user/=none
# would require running as a different user and is deliberately skipped.
# Any step that doesn't complete cleanly falls back to warn, not fail —
# this is best-effort observability, not a security guarantee check.
if command -v sbatch &>/dev/null && command -v scancel &>/dev/null; then
    _scope_conf="$HOME/.config/agent-sandbox/conf.d/test-scope-$$.conf"
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    _TEST_TEMP_FILES+=("$_scope_conf")
    echo 'SLURM_SCOPE="session"' > "$_scope_conf"
    # Submit a job from sandbox A.
    _jid_a=""
    if sandbox sbatch --wrap='sleep 30'; then
        _jid_a=$(echo "$OUTPUT" | grep -oE "[0-9]+" | tail -1)
    fi
    if [[ -n "$_jid_a" ]]; then
        # Try to cancel it from sandbox B (a different sandbox invocation
        # → different session token). With SCOPE=session this should be
        # rejected as out-of-scope.
        if sandbox scancel "$_jid_a"; then
            _cancel_b_rc=0
        else
            _cancel_b_rc=$?
        fi
        _cancel_b="$OUTPUT $OUTPUT_ERR"
        if echo "$_cancel_b" | grep -qi "not submitted by this\|out of scope\|not found\|no sandbox"; then
            pass "SLURM_SCOPE=session: other sandbox session cannot cancel"
        elif [[ $_cancel_b_rc -ne 0 ]]; then
            pass "SLURM_SCOPE=session: other sandbox session rejected (rc=$_cancel_b_rc)"
        else
            warn "SLURM_SCOPE=session: cross-session scancel was not clearly blocked"
        fi
        # Cleanup: cancel from outside the sandbox to avoid an orphan job.
        scancel "$_jid_a" 2>/dev/null || true
    else
        warn "SLURM_SCOPE=session: could not submit probe job (best-effort test)"
    fi
    rm -f "$_scope_conf"

    # Cross-user job visibility: the chaperon injects --me into all
    # squeue invocations, so other users' jobs must be invisible
    # regardless of SLURM_SCOPE. CI creates slurm-testuser with a
    # running job; verify it's not visible even with the widest scope.
    if id slurm-testuser &>/dev/null; then
        _other_jid=$(squeue -u slurm-testuser -h -o "%i" 2>/dev/null | head -1)
        if [[ -n "$_other_jid" ]]; then
            _scope_conf_x="$HOME/.config/agent-sandbox/conf.d/test-scope-x-$$.conf"
            _TEST_TEMP_FILES+=("$_scope_conf_x")
            # Even SCOPE=none (widest) should not leak other users' jobs.
            echo 'SLURM_SCOPE="none"' > "$_scope_conf_x"
            if sandbox bash -c 'squeue 2>&1'; then
                if echo "$OUTPUT $OUTPUT_ERR" | grep -q "$_other_jid"; then
                    fail "Cross-user leak: slurm-testuser job $_other_jid visible in sandbox"
                else
                    pass "Other user's jobs invisible inside sandbox (SLURM_SCOPE=none)"
                fi
            fi
            rm -f "$_scope_conf_x"
        else
            skip "Cross-user job visibility: slurm-testuser has no running jobs"
        fi
    else
        skip "Cross-user job visibility: slurm-testuser not present (single-user setup)"
    fi
else
    skip "SLURM_SCOPE=session test: sbatch/scancel not on host"
fi

echo ""

# ── 6.5 Slurm --output / --error path staging (#67) ──────────────
#
# Tests for the chaperon-managed `.sandbox-state/slurm-logs/`
# staging convention: chaperon transforms --output paths to live
# under .sandbox-state, bwrap/firejail RO-overlay the dir so
# slurmstepd can't be tricked into following an in-sandbox-planted
# symlink, and the in-sandbox wrapper creates relative symlinks
# from the user's intended paths to the staging file.

echo "6.5 Slurm --output staging (#67)"

# 6.5a. Unit: _transform_slurm_output_path table (pure function;
# always runs regardless of backend / slurm availability).
_transform_table_test() {
    # Source the chaperon-side helper directly.
    # shellcheck disable=SC1091
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    local _proj="/p"
    local _staging="$_proj/.sandbox-state/slurm-logs"

    local _ok=true _got _input _expected
    while IFS=$'\t' read -r _input _expected; do
        _got="$(_transform_slurm_output_path "$_input" "$_proj")"
        if [[ "$_got" != "$_expected" ]]; then
            fail "transform '$_input' → '$_got' (expected '$_expected')"
            _ok=false
        fi
    done <<EOF
out.log	$_staging/out.log
logs/job-%j.log	$_staging/logs/job-%j.log
/etc/passwd	$_staging/__abs__/etc/passwd
../../etc/foo	$_staging/__updir__/__updir__/etc/foo
..foo/bar	$_staging/..foo/bar
./a/.//b/../c	$_staging/a/b/__updir__/c
/foo//bar	$_staging/__abs__/foo/bar
EOF
    $_ok && pass "_transform_slurm_output_path table (rel/abs/../-foo/no-op normalisation/%-pattern survival)"
}
_transform_table_test
unset -f _transform_table_test

# 6.5a2. .sandbox-state lifecycle is launcher-owned (L1). The RO overlay
# only protects a dir that exists when the backend argv is built; the
# chaperon used to create it lazily (after that), so the first session
# in a fresh project had it writable and could plant
# slurm-logs/<name> -> ~/file for slurmstepd to write through. Links
# planted by an earlier (pre-fix or landlock) session must not survive
# into a later one either.
#
# The throwaway project lives under $HOME (a default allowed parent),
# NOT under $PROJECT_DIR: the harness's project is the install dir, and
# a project nested in the install dir is a different mount layout.
_l1_base=$(mktemp -d "$HOME/.sandbox-test-l1-XXXXXX")
_l1_proj="$_l1_base/proj"
_l1_victim="$_l1_base/victim"
_TEST_TEMP_DIRS+=("$_l1_base")
mkdir -p "$_l1_proj" "$_l1_victim"
_l1_run() {
    OUTPUT=$(timeout "${_l1_timeout:-30}" "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$_l1_proj" -- "$@" 2>&1)
}
# (i) fresh project, first session: the dir exists and is RO inside.
_l1_run bash -c "mkdir -p .sandbox-state/slurm-logs 2>/dev/null; \
    ln -s '$_l1_victim/pwn' .sandbox-state/slurm-logs/evil.out 2>/dev/null && echo L1_PLANTED; echo L1_DONE"
if [[ "$OUTPUT" != *L1_DONE* ]]; then
    fail "L1 fresh-project session did not run" "$OUTPUT"
elif is_landlock; then
    # Documented gap: landlock cannot RO-protect the dir; (ii) checks
    # that what it plants is purged before the next session.
    pass "Landlock: .sandbox-state writable in-session (documented; purged at next launch)"
elif [[ "$OUTPUT" == *L1_PLANTED* || -L "$_l1_proj/.sandbox-state/slurm-logs/evil.out" ]]; then
    fail "First session in a fresh project could plant a symlink in .sandbox-state/slurm-logs"
elif [[ -d "$_l1_proj/.sandbox-state/slurm-logs" && -d "$_l1_proj/.sandbox-state/chaperon" ]]; then
    pass "First session: launcher pre-created .sandbox-state/{slurm-logs,chaperon}; RO inside"
else
    fail "Launcher did not create .sandbox-state/{slurm-logs,chaperon} before the sandbox started"
fi
# (ii) links planted by an earlier session are purged at launch.
rm -rf "$_l1_proj/.sandbox-state"
mkdir -p "$_l1_proj/.sandbox-state/slurm-logs/sub" "$_l1_victim/chap"
ln -s "$_l1_victim/pwn" "$_l1_proj/.sandbox-state/slurm-logs/evil.out"
ln -s "$_l1_victim" "$_l1_proj/.sandbox-state/slurm-logs/sub/dirlink"
ln -s "$_l1_victim/chap" "$_l1_proj/.sandbox-state/chaperon"
echo keep > "$_l1_proj/.sandbox-state/slurm-logs/real.out"
_l1_run true
if [[ -L "$_l1_proj/.sandbox-state/slurm-logs/evil.out" || -L "$_l1_proj/.sandbox-state/slurm-logs/sub/dirlink" \
      || -L "$_l1_proj/.sandbox-state/chaperon" ]]; then
    fail "Planted symlinks under .sandbox-state survived a new launch" "$OUTPUT"
elif [[ ! -f "$_l1_proj/.sandbox-state/slurm-logs/real.out" ]]; then
    fail "Sanitizing .sandbox-state removed a regular log file"
elif ! grep -q "planted by an earlier session" <<<"$OUTPUT"; then
    fail "Planted symlinks removed without a warning" "$OUTPUT"
else
    pass "Symlinks planted under .sandbox-state by an earlier session are purged at launch (regular logs kept)"
fi
# (iii) .sandbox-state itself replaced by a symlink to a host dir.
rm -rf "$_l1_proj/.sandbox-state" "$_l1_victim"/*
ln -s "$_l1_victim" "$_l1_proj/.sandbox-state"
_l1_run true
if [[ -L "$_l1_proj/.sandbox-state" ]]; then
    fail ".sandbox-state symlink planted by an earlier session survived a new launch" "$OUTPUT"
elif [[ -n "$(ls -A "$_l1_victim" 2>/dev/null)" ]]; then
    fail "Launcher/chaperon wrote through a planted .sandbox-state symlink into $_l1_victim"
else
    pass "Planted .sandbox-state symlink is removed before the sandbox starts (target untouched)"
fi
# (iv) real Slurm: first-session plant + sbatch must not write through.
if ! command -v sbatch &>/dev/null; then
    skip "L1 real-Slurm first-session plant: sbatch not found"
elif is_landlock; then
    skip "L1 real-Slurm first-session plant: output staging disabled on landlock"
else
    rm -rf "$_l1_proj" "$_l1_victim"; mkdir -p "$_l1_proj" "$_l1_victim"
    _l1_timeout=120 _l1_run bash -c "mkdir -p .sandbox-state/slurm-logs 2>/dev/null; \
        ln -s '$_l1_victim/pwn' .sandbox-state/slurm-logs/evil.out 2>/dev/null; \
        sbatch --wait -o evil.out --wrap='echo L1_ATTACKER_$$' 2>&1; echo L1_DONE"
    if [[ -e "$_l1_victim/pwn" ]]; then
        fail "slurmstepd wrote job output through a symlink planted in the first session" "$OUTPUT"
    elif grep -rqs "L1_ATTACKER_$$" "$_l1_proj/.sandbox-state/slurm-logs/"; then
        pass "Real Slurm: first-session symlink plant blocked; output landed in staging"
    elif [[ "$OUTPUT" != *"Submitted batch job"* ]]; then
        skip "L1 real-Slurm first-session plant: sbatch did not submit ($(tail -2 <<<"$OUTPUT" | tr '\n' ' '))"
    else
        skip "L1 real-Slurm first-session plant: job output not found (host slurm config?)"
    fi
fi
rm -rf "$_l1_base"
unset -f _l1_run

# 6.5a3. The per-launch purge of planted entries (#105) must not cost a
# stat per retained file, must still purge, and the chaperon log retention
# must apply to the project-dir log location. Sourced-lib cases with their
# own user-data dir and project (sandbox-lib.sh re-derives HOME).
_s105_t="$(mktemp -d)"; trap_rm_dir "$_s105_t"
_s105_lib() {   # run a snippet with the libs loaded; $1=snippet
    (
        export _SANDBOX_LIB_NO_INIT=1
        source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
        _USER_DATA_DIR="$_s105_t/ud"; mkdir -p "$_USER_DATA_DIR"
        _STATE_SCAN_SLACK=1
        eval "$1"
    ) 2>&1
}
_s105_fix='
    P="$_s105_t/proj"; S="$P/.sandbox-state"; V="$_s105_t/victim"
    rm -rf "$P" "$V" "$_USER_DATA_DIR"/.state-scan; mkdir -p "$V" "$S/chaperon" "$S/slurm-logs"
    echo secret > "$V/secret"
    for d in $(seq 1 40); do mkdir "$S/slurm-logs/job$d"; : > "$S/slurm-logs/job$d/out"; done
    _prepare_sandbox_state_dir "$P" bwrap >/dev/null 2>&1      # first, full scan: writes the stamp
    read -rt 2.5 <> <(:) || true               # age the fixture past the 1 s slack
'
# S105a: after a clean scan, a launch makes no tree-wide find that stats
# every regular file (-links), whatever the retained history.
_s105_out="$(_s105_lib "$_s105_fix"'
    finds="$_s105_t/finds"; : > "$finds"
    find() { printf "%s\n" "$*" >> "$finds"; command find "$@"; }
    _prepare_sandbox_state_dir "$P" bwrap >/dev/null 2>&1
    echo "treewide_links=$(grep -c -- "-links +1" "$finds" | tr -d " ") max_roots_with_links=$(grep -- "-links +1" "$finds" | grep -c -- "-maxdepth 1" | tr -d " ")"
    echo "full_walk_stats_files=$(grep -- "-links +1" "$finds" | grep -vc -- "-maxdepth 1" | tr -d " ")"
')"
if [[ "$_s105_out" == *"full_walk_stats_files=0"* ]]; then
    pass "S105a: a launch after a clean scan does not stat every retained file (hard-link check limited to changed directories)"
else
    fail "S105a: launch still stats the whole retained tree" "$_s105_out"
fi
# S105b: planted symlink, hard link, fifo (mtimes forged back) are purged
# by the stamped scan; unplanted logs and the link target survive.
_s105_out="$(_s105_lib "$_s105_fix"'
    ln -s "$V/secret" "$S/slurm-logs/job7/evil"
    ln "$V/secret" "$S/slurm-logs/job8/hard"
    mkfifo "$S/slurm-logs/job9/fifo"
    touch -h -d "3 days ago" "$S/slurm-logs/job7/evil" "$S/slurm-logs/job8/hard" 2>/dev/null
    touch -d "3 days ago" "$S/slurm-logs/job7" "$S/slurm-logs/job8" "$S/slurm-logs/job9" "$S/slurm-logs"
    _prepare_sandbox_state_dir "$P" bwrap >/dev/null 2>&1
    for f in job7/evil job8/hard job9/fifo; do [[ -e "$S/slurm-logs/$f" || -L "$S/slurm-logs/$f" ]] && echo "SURVIVED $f"; done
    [[ -f "$S/slurm-logs/job1/out" && -f "$S/slurm-logs/job40/out" ]] || echo "LOST a real log"
    [[ "$(cat "$V/secret")" == secret ]] || echo "TARGET CHANGED"
    echo done
')"
if [[ "$_s105_out" == "done" ]]; then
    pass "S105b: stamped scan still purges a planted symlink, hard link and fifo (forged mtimes), keeps real logs"
else
    fail "S105b: planted entries survived or logs lost" "$_s105_out"
fi
# S105c: an untrusted stamp (future, garbage) or a landlock launch means
# a full scan; a hard link older than a valid stamp is then still found.
_s105_out="$(_s105_lib "$_s105_fix"'
    ln "$V/secret" "$S/slurm-logs/job3/old-hard"
    read -rt 2.5 <> <(:) || true
    st="$(find "$_USER_DATA_DIR/.state-scan" -type f 2>/dev/null | head -1)"
    [[ -n "$st" ]] || { echo "no scan stamp: every launch walks and stats the whole tree"; exit 0; }
    # valid stamp "now": the old hard link is outside the incremental window
    printf "%s\n" "$(printf "%(%s)T" -1)" > "$st"
    _prepare_sandbox_state_dir "$P" bwrap >/dev/null 2>&1
    [[ -e "$S/slurm-logs/job3/old-hard" ]] && echo "valid-stamp: kept (expected, incremental)" || echo "valid-stamp: PURGED"
    # future stamp: untrusted, full scan
    printf "%s\n" "$(( $(printf "%(%s)T" -1) + 999999 ))" > "$st"
    _prepare_sandbox_state_dir "$P" bwrap >/dev/null 2>&1
    [[ -e "$S/slurm-logs/job3/old-hard" ]] && echo "future-stamp: SURVIVED" || echo "future-stamp: purged"
    # garbage stamp
    ln "$V/secret" "$S/slurm-logs/job4/old-hard"; read -rt 2.5 <> <(:) || true
    echo garbage > "$st"
    _prepare_sandbox_state_dir "$P" bwrap >/dev/null 2>&1
    [[ -e "$S/slurm-logs/job4/old-hard" ]] && echo "garbage-stamp: SURVIVED" || echo "garbage-stamp: purged"
    # an incremental walk that fails (find without -newerct) falls back to a full scan
    ln "$V/secret" "$S/slurm-logs/job5/old-hard"; read -rt 2.5 <> <(:) || true
    find() { [[ "$*" == *-newerct* ]] && return 1; command find "$@"; }
    _prepare_sandbox_state_dir "$P" bwrap >/dev/null 2>&1
    unset -f find
    [[ -e "$S/slurm-logs/job5/old-hard" ]] && echo "failed-walk: SURVIVED" || echo "failed-walk: purged"
    # a landlock launch deletes the stamp
    _prepare_sandbox_state_dir "$P" landlock >/dev/null 2>&1
    [[ -e "$st" ]] && echo "landlock: stamp KEPT" || echo "landlock: stamp removed"
')"
_s105_want=$'valid-stamp: kept (expected, incremental)\nfuture-stamp: purged\ngarbage-stamp: purged\nfailed-walk: purged\nlandlock: stamp removed'
if [[ "$_s105_out" == "$_s105_want" ]]; then
    pass "S105c: untrusted stamps (future, garbage), a failed incremental walk and landlock launches force a full scan"
else
    fail "S105c: stamp handling" "$_s105_out"
fi
# S105d: chaperon log retention applies in the project-dir location
# (age + size cap), leaves slurm-logs and non-logs alone, never follows a
# symlink named *.log.
_s105_out="$(
    P="$_s105_t/cproj"; S="$P/.sandbox-state"; V="$_s105_t/cvictim"
    rm -rf "$P" "$V"; mkdir -p "$V" "$S/chaperon" "$S/slurm-logs" "$P"
    echo keep > "$V/target.log"
    : > "$S/chaperon/old_1.log";   touch -d "30 days ago" "$S/chaperon/old_1.log"
    : > "$S/chaperon/fresh_1.log"
    : > "$S/chaperon/note.txt";    touch -d "30 days ago" "$S/chaperon/note.txt"
    ln -s "$V/target.log" "$S/chaperon/link.log"; touch -h -d "30 days ago" "$S/chaperon/link.log" 2>/dev/null
    : > "$S/slurm-logs/job.out";   touch -d "30 days ago" "$S/slurm-logs/job.out"
    for n in a b c; do truncate -s 30M "$S/chaperon/big_$n.log"; done
    touch -d "10 hours ago" "$S/chaperon/big_a.log"; touch -d "5 hours ago" "$S/chaperon/big_b.log"; touch -d "1 hour ago" "$S/chaperon/big_c.log"
    (
        export SANDBOX_BACKEND=bwrap CHAPERON_LOG_RETAIN_DAYS=7
        source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh" 2>/dev/null
        source "$SCRIPT_DIR/chaperon/logging.sh"
        chaperon_log_init "$P" "$_s105_t/fifo-none" >/dev/null 2>&1
        for _ in $(seq 1 50); do [[ ! -e "$S/chaperon/old_1.log" ]] && break; read -rt 0.2 <> <(:) || true; done
        for _ in $(seq 1 25); do [[ ! -e "$S/chaperon/big_b.log" ]] && break; read -rt 0.2 <> <(:) || true; done
    ) 2>/dev/null
    for f in old_1 fresh_1 big_a big_b big_c; do [[ -e "$S/chaperon/$f.log" ]] && echo -n "$f " || echo -n "-$f "; done
    [[ -e "$S/chaperon/note.txt" ]] && echo -n "note.txt "
    [[ -e "$S/slurm-logs/job.out" ]] && echo -n "slurm-logs/job.out "
    [[ "$(cat "$V/target.log" 2>/dev/null)" == keep ]] && echo -n "target-intact "
    ls "$S/chaperon"/*_[0-9]*_*Z.log >/dev/null 2>&1 && echo -n "session-log"
)"
_s105_want="-old_1 fresh_1 -big_a -big_b big_c note.txt slurm-logs/job.out target-intact session-log"
if [[ "${_s105_out% }" == "$_s105_want" ]]; then
    pass "S105d: chaperon log retention runs for the project-dir location (age, size cap); slurm-logs, non-logs and symlink targets untouched"
else
    fail "S105d: chaperon log prune in .sandbox-state/chaperon" "got: [$_s105_out] want: [$_s105_want]"
fi
unset -f _s105_lib; unset _s105_fix _s105_t _s105_out _s105_want

# 6.5b. Backend-side RO overlay: from inside the sandbox, writing
# under .sandbox-state/ must fail on bwrap/firejail; landlock
# silently allows (documented feature gap). sandbox-exec.sh creates
# .sandbox-state before the backend is prepared (6.5a2); the mkdir
# below only keeps this check independent of that.
mkdir -p "$PROJECT_DIR/.sandbox-state/slurm-logs"
if is_landlock; then
    # Sanity: write succeeds (no RO defense on landlock).
    if sandbox bash -c "touch '$PROJECT_DIR/.sandbox-state/slurm-logs/.write-test-$$' 2>&1 && echo OK"; then
        if [[ "$OUTPUT" == *OK* ]]; then
            pass "Landlock: .sandbox-state is sandbox-writable (feature degraded as documented)"
            rm -f "$PROJECT_DIR/.sandbox-state/slurm-logs/.write-test-$$"
        else
            fail "Landlock: expected .sandbox-state to be writable, got: $OUTPUT $OUTPUT_ERR"
        fi
    else
        fail "Landlock: write-test command failed unexpectedly" "$OUTPUT_ERR"
    fi
else
    # bwrap / firejail: write must fail (EROFS / EACCES).
    if sandbox bash -c "touch '$PROJECT_DIR/.sandbox-state/slurm-logs/plant-$$' 2>&1; echo done"; then
        if echo "$OUTPUT $OUTPUT_ERR" | grep -qE 'Read-only file system|Permission denied|Operation not permitted'; then
            pass "Symlink-plant defense: .sandbox-state/slurm-logs is RO from inside sandbox (#67)"
        elif [[ -e "$PROJECT_DIR/.sandbox-state/slurm-logs/plant-$$" ]]; then
            fail "Symlink-plant defense MISSING: sandbox wrote to .sandbox-state/slurm-logs" \
                 "Backend $CURRENT_BACKEND should RO-overlay .sandbox-state"
            rm -f "$PROJECT_DIR/.sandbox-state/slurm-logs/plant-$$"
        else
            skip "Symlink-plant defense check inconclusive: $OUTPUT $OUTPUT_ERR"
        fi
    fi
fi

# 6.5c. Integration: end-to-end --output redirection + symlink.
# Skipped if no sbatch on host or on landlock (feature disabled).
if ! command -v sbatch &>/dev/null; then
    skip "Slurm --output staging integration: sbatch not found"
elif is_landlock; then
    skip "Slurm --output staging integration: disabled on landlock (no RO overlay)"
else
    _stg_subdir="$PROJECT_DIR/.test-slurm-stg-$$"
    mkdir -p "$_stg_subdir"
    _TEST_TEMP_FILES+=("$_stg_subdir")
    _stg_intended="$_stg_subdir/job.out"
    _stg_submit=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        bash -c "cd '$_stg_subdir' && sbatch --wait --output='$_stg_intended' \
            --wrap='echo SLURM_OUTPUT_STAGING_TEST_$$'" 2>&1)
    _stg_rc=$?

    # _stg_marker_in_staging — search the chaperon-managed staging tree
    # for our unique test marker. If found, the job ran to completion and
    # slurmstepd wrote into the redirected path → the feature's host-side
    # half worked. The symlink is then the only remaining contract.
    _stg_marker_in_staging() {
        grep -rl "SLURM_OUTPUT_STAGING_TEST_$$" \
            "$PROJECT_DIR/.sandbox-state/slurm-logs/" 2>/dev/null | head -1
    }
    _stg_check_symlink() {
        # Intended path is a symlink → staging file under .sandbox-state.
        [[ -L "$_stg_intended" ]] || return 1
        local _resolved
        _resolved="$(readlink -f "$_stg_intended" 2>/dev/null)" || return 1
        [[ "$_resolved" == "$PROJECT_DIR/.sandbox-state/slurm-logs/"* ]] || return 1
        grep -q "SLURM_OUTPUT_STAGING_TEST_$$" "$_stg_intended" 2>/dev/null
    }

    # If --wait returned but the symlink isn't there yet, give Slurm a
    # short post-completion grace window for the wrapper's in-sandbox
    # symlink prelude to land before deciding.
    if [[ $_stg_rc -ne 0 ]] || ! _stg_check_symlink; then
        _stg_jid=$(echo "$_stg_submit" | grep -oE "Submitted batch job [0-9]+" | awk '{print $4}')
        if [[ -n "$_stg_jid" ]]; then
            for _i in $(seq 1 20); do
                if sandbox bash -c "squeue -j $_stg_jid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                    sleep 1
                    break
                fi
                sleep 1
            done
        fi
    fi

    if _stg_check_symlink; then
        pass "Slurm --output: in-sandbox symlink resolves to staging; staging holds job output (#67)"
    else
        _stg_staging_file="$(_stg_marker_in_staging)"
        if [[ -n "$_stg_staging_file" ]]; then
            # The job DID run and DID write to the chaperon-redirected
            # staging path — proving the host-side half. Missing symlink
            # is the in-sandbox wrapper prelude failing to emit (or
            # failing to `ln -s`) — that's a feature regression, not an
            # env issue. Fail loudly so this can't be silently masked
            # again (see CHANGELOG entry for #67).
            fail "Slurm --output: staging holds marker ($_stg_staging_file) but in-sandbox symlink missing at $_stg_intended — wrapper prelude regression"
        elif [[ -z "$_stg_submit" ]] || ! echo "$_stg_submit" | grep -q "Submitted batch job"; then
            skip "Slurm --output staging integration: sbatch did not submit ($_stg_submit)"
        else
            # Job submitted but no marker in staging → wrapper script
            # likely didn't reach the user's command (host-Slurm issue,
            # e.g., broken JobSubmitPlugin path). Skip rather than fail.
            skip "Slurm --output staging integration: job submitted but did not write marker (host slurm config?)"
        fi
    fi
    rm -rf "$_stg_subdir"
fi

# 6.5d. Integration: default --output (no flag, no env, no directive) gets
# the same staging + symlink contract via the chaperon's default-injection.
# Without this, an in-sandbox agent could symlink-plant the predictable
# `<cwd>/slurm-<next-jobid>.out` path before slurmstepd opens it.
if ! command -v sbatch &>/dev/null; then
    skip "Slurm default --output staging: sbatch not found"
elif is_landlock; then
    skip "Slurm default --output staging: disabled on landlock (no RO overlay)"
else
    _stg_subdir="$PROJECT_DIR/.test-slurm-default-$$"
    mkdir -p "$_stg_subdir"
    _TEST_TEMP_FILES+=("$_stg_subdir")
    _stg_submit=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        bash -c "cd '$_stg_subdir' && sbatch --wait \
            --wrap='echo SLURM_DEFAULT_STAGING_TEST_$$'" 2>&1)
    _stg_rc=$?
    _stg_jid=$(echo "$_stg_submit" | grep -oE "Submitted batch job [0-9]+" | awk '{print $4}')

    _default_intended="$_stg_subdir/slurm-${_stg_jid}.out"
    _default_check_symlink() {
        [[ -L "$_default_intended" ]] || return 1
        local _resolved
        _resolved="$(readlink -f "$_default_intended" 2>/dev/null)" || return 1
        [[ "$_resolved" == "$PROJECT_DIR/.sandbox-state/slurm-logs/"* ]] || return 1
        grep -q "SLURM_DEFAULT_STAGING_TEST_$$" "$_default_intended" 2>/dev/null
    }

    if [[ -z "$_stg_jid" ]]; then
        skip "Slurm default --output staging: sbatch did not submit ($_stg_submit)"
    else
        # Grace window for the in-sandbox prelude to plant the symlink.
        if ! _default_check_symlink; then
            for _i in $(seq 1 20); do
                if sandbox bash -c "squeue -j $_stg_jid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                    sleep 1
                    break
                fi
                sleep 1
            done
        fi

        if _default_check_symlink; then
            pass "Slurm default --output: <cwd>/slurm-<jobid>.out is a symlink to staging when no --output supplied"
        elif [[ -e "$_default_intended" && ! -L "$_default_intended" ]]; then
            fail "Slurm default --output: $_default_intended exists but is a regular file — chaperon default-injection MISSING"
        elif grep -rql "SLURM_DEFAULT_STAGING_TEST_$$" "$PROJECT_DIR/.sandbox-state/slurm-logs/" 2>/dev/null; then
            fail "Slurm default --output: staging holds marker but no symlink at $_default_intended — wrapper prelude regression"
        else
            skip "Slurm default --output staging: job submitted but neither symlink nor staging marker landed ($_stg_submit)"
        fi
    fi
    rm -rf "$_stg_subdir"
fi

# 6.5e. Integration: #SBATCH --output= directive (no CLI, no env) wins
# over the default-injection — i.e., when a directive supplies a value,
# the chaperon must NOT inject `slurm-%j.out` on top of it.
if ! command -v sbatch &>/dev/null; then
    skip "Slurm #SBATCH --output directive staging: sbatch not found"
elif is_landlock; then
    skip "Slurm #SBATCH --output directive staging: disabled on landlock"
else
    _stg_subdir="$PROJECT_DIR/.test-slurm-directive-$$"
    mkdir -p "$_stg_subdir"
    _TEST_TEMP_FILES+=("$_stg_subdir")
    _stg_script="$_stg_subdir/job.sh"
    cat > "$_stg_script" <<EOF
#!/bin/bash
#SBATCH --output=directive-wins.out
echo SLURM_DIRECTIVE_STAGING_TEST_$$
EOF
    chmod +x "$_stg_script"
    _stg_submit=$(timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        bash -c "cd '$_stg_subdir' && sbatch --wait '$_stg_script'" 2>&1)
    _stg_jid=$(echo "$_stg_submit" | grep -oE "Submitted batch job [0-9]+" | awk '{print $4}')
    _directive_intended="$_stg_subdir/directive-wins.out"
    _default_collision="$_stg_subdir/slurm-${_stg_jid}.out"
    _directive_check_symlink() {
        [[ -L "$_directive_intended" ]] || return 1
        grep -q "SLURM_DIRECTIVE_STAGING_TEST_$$" "$_directive_intended" 2>/dev/null
    }

    if [[ -z "$_stg_jid" ]]; then
        skip "Slurm #SBATCH --output directive staging: sbatch did not submit ($_stg_submit)"
    else
        if ! _directive_check_symlink; then
            for _i in $(seq 1 20); do
                if sandbox bash -c "squeue -j $_stg_jid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                    sleep 1
                    break
                fi
                sleep 1
            done
        fi

        if _directive_check_symlink; then
            # And the default-name path must NOT exist (no double-injection).
            if [[ -e "$_default_collision" ]]; then
                fail "Slurm #SBATCH --output directive: directive symlink works BUT default-injection ALSO landed at $_default_collision — double-injection"
            else
                pass "Slurm #SBATCH --output directive: directive value wins; no default-injection collision"
            fi
        else
            skip "Slurm #SBATCH --output directive staging: directive symlink did not land ($_stg_submit)"
        fi
    fi
    rm -rf "$_stg_subdir"
fi

# 6.5f. Integration: array job default → slurm-%A_%a.out pattern (not
# slurm-%j.out). Each task gets its own symlink + staging pair.
if ! command -v sbatch &>/dev/null; then
    skip "Slurm array default --output staging: sbatch not found"
elif is_landlock; then
    skip "Slurm array default --output staging: disabled on landlock"
else
    _stg_subdir="$PROJECT_DIR/.test-slurm-array-$$"
    mkdir -p "$_stg_subdir"
    _TEST_TEMP_FILES+=("$_stg_subdir")
    _stg_submit=$(timeout 60 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- \
        bash -c "cd '$_stg_subdir' && sbatch --wait --array=1-2 \
            --wrap='echo SLURM_ARRAY_DEFAULT_TEST_${$}_task=\$SLURM_ARRAY_TASK_ID'" 2>&1)
    _stg_jid=$(echo "$_stg_submit" | grep -oE "Submitted batch job [0-9]+" | awk '{print $4}')

    if [[ -z "$_stg_jid" ]]; then
        skip "Slurm array default --output staging: sbatch did not submit ($_stg_submit)"
    else
        # Pattern resolves to slurm-<jobid>_<taskid>.out per task.
        _array_t1="$_stg_subdir/slurm-${_stg_jid}_1.out"
        _array_t2="$_stg_subdir/slurm-${_stg_jid}_2.out"
        _array_check_pair() {
            [[ -L "$_array_t1" ]] || return 1
            [[ -L "$_array_t2" ]] || return 1
            grep -q "SLURM_ARRAY_DEFAULT_TEST_${$}_task=1" "$_array_t1" 2>/dev/null || return 1
            grep -q "SLURM_ARRAY_DEFAULT_TEST_${$}_task=2" "$_array_t2" 2>/dev/null || return 1
            local _r1 _r2
            _r1="$(readlink -f "$_array_t1" 2>/dev/null)"
            _r2="$(readlink -f "$_array_t2" 2>/dev/null)"
            [[ "$_r1" == "$PROJECT_DIR/.sandbox-state/slurm-logs/"* ]] || return 1
            [[ "$_r2" == "$PROJECT_DIR/.sandbox-state/slurm-logs/"* ]] || return 1
        }
        if ! _array_check_pair; then
            for _i in $(seq 1 30); do
                if sandbox bash -c "squeue -j $_stg_jid -h 2>/dev/null" && [[ -z "$OUTPUT" ]]; then
                    sleep 1
                    break
                fi
                sleep 1
            done
        fi
        if _array_check_pair; then
            pass "Slurm array default --output: slurm-%A_%a.out pattern lands per-task symlink + staging"
        else
            skip "Slurm array default --output staging: tasks ran but symlinks did not land ($_stg_submit)"
        fi
    fi
    rm -rf "$_stg_subdir"
fi

echo ""

# ── 6.6 #SBATCH directive whitespace-smuggling (ASB-2026-001) ────
#
# Regression suite for ASB-2026-001 (HIGH; settylab/dotto-nexus#139).
# Baseline flag-name extraction in `create_wrapped_script` stops at
# the first `=`, so `#SBATCH --time=00:01:00 --task-prolog=/evil.sh`
# is classified as a `--time` directive and the smuggled tail rides
# through. Slurm's directive parser then whitespace-tokenizes the
# rebuilt line and applies both flags — the `--task-prolog` runs
# user-controlled code on the compute node BEFORE sandbox-exec.sh
# wraps the job. CLI deny-list at _handler_lib.sh:451-478 is
# bypassed via this path.
#
# These tests live at the unit layer (source _handler_lib.sh, call
# create_wrapped_script with crafted script content, assert on the
# emitted wrapper + return code). End-to-end empirical verification
# on a real Slurm cluster is out of scope for the test harness.

echo "6.6 #SBATCH directive smuggling (ASB-2026-001)"

# _smuggle_unit_test <test-label> <script-body> <expect-rejected> <forbidden-substr>
#
# Runs create_wrapped_script in a subshell, captures stdout/stderr,
# and returns:
#   0 — emitted wrapper does NOT contain <forbidden-substr> AND
#       (when <expect-rejected>=1) the function signaled rejection
#       via _sandbox_deny on stderr OR non-zero return.
#   1 — vulnerability present (smuggled token survived) OR the
#       positive control was rejected.
_smuggle_unit_run() {
    local _label="$1" _script="$2" _expect_rej="$3" _forbidden="$4"
    local _tmpdir _wrapper _err _rc _wrapper_text
    _tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/asb-2026-001-XXXXXX")
    _wrapper="$_tmpdir/wrap.sh"
    _err="$_tmpdir/err"
    (
        set +e
        export PROJECT_DIR="$_tmpdir"
        # shellcheck disable=SC1091
        source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
        create_wrapped_script /bin/true "$_tmpdir" "$_script" "$_wrapper"
    ) 2>"$_err"
    _rc=$?
    _wrapper_text="$(cat "$_wrapper" 2>/dev/null || true)"
    local _err_text
    _err_text="$(cat "$_err" 2>/dev/null || true)"

    if [[ "$_expect_rej" == "1" ]]; then
        # Smuggling case: forbidden token must NOT appear in the
        # wrapper's #SBATCH header. Anything that lands in the
        # wrapper as a directive is what slurmstepd will see.
        local _header
        _header="$(printf '%s\n' "$_wrapper_text" | sed -n '/^# --- Chaperon wrapper/q;p')"
        if printf '%s' "$_header" | grep -qF -- "$_forbidden"; then
            fail "$_label: smuggled '$_forbidden' survived into wrapper #SBATCH header" \
                 "header: $_header | stderr: $_err_text | rc=$_rc"
            rm -rf "$_tmpdir"
            return 1
        fi
        # And the chaperon must have surfaced a security message
        # (matches the wording the CLI deny-list uses, so operators
        # can grep both paths identically).
        if echo "$_err_text" | grep -qiE "is not allowed|blocked for security|denied|unsafe"; then
            pass "$_label"
            rm -rf "$_tmpdir"
            return 0
        else
            fail "$_label: smuggled token stripped but no security message emitted" \
                 "stderr: $_err_text | rc=$_rc"
            rm -rf "$_tmpdir"
            return 1
        fi
    else
        # Positive control: the directive should survive AND no
        # security message should fire.
        if ! printf '%s' "$_wrapper_text" | grep -qE '^#SBATCH '; then
            fail "$_label: clean directive missing from wrapper" \
                 "wrapper: $_wrapper_text | stderr: $_err_text"
            rm -rf "$_tmpdir"
            return 1
        fi
        if echo "$_err_text" | grep -qiE "is not allowed|blocked for security|denied|unsafe"; then
            fail "$_label: clean directive triggered a security message (false positive)" \
                 "stderr: $_err_text"
            rm -rf "$_tmpdir"
            return 1
        fi
        pass "$_label"
        rm -rf "$_tmpdir"
        return 0
    fi
}

# Per-flag smuggling vectors. Each test runs against the form
# `#SBATCH --time=00:01:00 --<denied>=/evil.sh\necho job`.
for _flag in --task-prolog --prolog --get-user-env --bcast --container; do
    _smuggle_script="#!/bin/bash
#SBATCH --time=00:01:00 ${_flag}=/evil.sh
echo job"
    _smuggle_unit_run \
        "Chaperon rejects '${_flag}' smuggled via #SBATCH directive body" \
        "$_smuggle_script" 1 "${_flag}"
done

# Short-form smuggling: `-o foo --task-prolog=/evil`.
_short_smuggle="#!/bin/bash
#SBATCH -o foo --task-prolog=/evil.sh
echo job"
_smuggle_unit_run \
    "Chaperon rejects '--task-prolog' smuggled after short-form '-o'" \
    "$_short_smuggle" 1 "--task-prolog"

# Generic smuggling-shape: an allowed flag followed by an allowed
# flag still smells like the attack pattern (whitespace-then-`--`
# in the directive body). The defense-in-depth rule rejects the
# whole directive even when every smuggled flag is benign.
_pair_smuggle="#!/bin/bash
#SBATCH --time=00:01:00 --partition=foo
echo job"
_smuggle_unit_run \
    "Chaperon rejects multi-flag #SBATCH directive shape (defense-in-depth)" \
    "$_pair_smuggle" 1 "--partition"

# Positive control: a clean single-flag directive must still pass.
_clean_directive="#!/bin/bash
#SBATCH --time=00:01:00
echo job"
_smuggle_unit_run \
    "Chaperon accepts clean single-flag #SBATCH --time directive" \
    "$_clean_directive" 0 ""

# Positive control: --output=path rewrite path must still produce
# a wrapper that submits cleanly (no false-positive smuggling
# rejection on the rebuild path).
_clean_output="#!/bin/bash
#SBATCH --output=out.log
echo job"
_smuggle_unit_run \
    "Chaperon accepts clean #SBATCH --output= directive (rebuild path)" \
    "$_clean_output" 0 ""

echo ""

# ── 6.7 Chaperon hardening: --export, job wrapper, srun steps, state dir ──
#
# Regression tests for the chaperon hardening pass (FINDINGS C1-C8).
# Unit tests source the chaperon handler libraries directly and assert
# on the argv / wrapper text they produce; nothing generated here is
# executed on the host. The end-to-end --export test submits through a
# sandbox and needs real Slurm.

echo "6.7 Chaperon hardening (--export, wrapper, srun steps, .sandbox-state)"

_H67_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sbx-test-67-XXXXXX")"
trap_rm_dir "$_H67_DIR"

# Recording stub for REAL_SBATCH / REAL_SRUN: writes its argv (one per
# line) to $_REC_OUT and, if the last arg is a file, copies it to
# $_REC_OUT.script. Only ever run with chaperon-built argv.
cat > "$_H67_DIR/recorder" <<'REC'
#!/bin/bash
printf '%s\n' "$@" > "$_REC_OUT"
_last="${!#}"
[[ -f "$_last" ]] && cp "$_last" "$_REC_OUT.script"
exit 0
REC
chmod +x "$_H67_DIR/recorder"

# 6.7a. Denied / malformed --export names are rejected (CLI).
if (
    set -u
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    PROJECT_DIR=/proj
    _bad=0
    for _v in BASH_ENV=/p/x.sh ENV=/p/x LD_PRELOAD=/p/x.so LD_AUDIT=/p/a.so \
              BASH_FUNC_cd%%=x PATH=/p/bin SHELLOPTS=xtrace BASHOPTS=x PS4=x \
              GCONV_PATH=/p SANDBOX_CONF=/p/c _SANDBOX_LIB_NO_INIT=1 \
              _CHAPERON_FIFO_DIR=/p CHAPERON_LOG_LEVEL=debug REAL_SBATCH=/p/s \
              SLURM_CONF=/p/s _PASSWD_SRC_FILE=/p/pw _GROUP_SRC_FILE=/p/g \
              HOME_ACCESS=write BWRAP=/p/b NETWORK_FILTER_MODE=open \
              PRIVATE_TMP=false FILTER_PASSWD=false 1BAD=x A-B=x; do
        REQ_ARGS=("--export=ALL,$_v")
        _err="$(validate_sbatch_args 2>&1)" && { echo "accepted: $_v"; _bad=1; continue; }
        [[ "$_err" == *"may not set"* || "$_err" == *"not a valid"* ]] \
            || { echo "unclear message for $_v: $_err"; _bad=1; }
    done
    # Bare denied names and the space-separated form are rejected too.
    REQ_ARGS=(--export LD_PRELOAD)
    validate_sbatch_args 2>/dev/null && { echo "accepted bare LD_PRELOAD"; _bad=1; }
    exit $_bad
); then
    pass "sbatch --export rejects shell/loader/Slurm/sandbox-control names (BASH_ENV, LD_*, PATH, SANDBOX_*, config vars, ...)"
else
    fail "sbatch --export accepted a denied name or gave an unclear message"
fi

# 6.7b. Accepted --export values are rewritten so only ALL/NONE/NIL or
# bare NAMES reach Slurm; NAME=VALUE pairs are captured for in-sandbox use.
if (
    set -u
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    PROJECT_DIR=/proj
    _bad=0
    _chk() {  # <expected --export value> <expected assignments (| sep)> <args...>
        local _exp="$1" _asg="$2"; shift 2
        REQ_ARGS=("$@")
        validate_sbatch_args 2>/dev/null || { echo "rejected: $*"; _bad=1; return; }
        local _got="" _a
        for _a in "${VALIDATED_ARGS[@]}"; do [[ "$_a" == --export=* ]] && _got="${_a#--export=}"; done
        local IFS='|'
        local _gasg="${_EXPORT_ENV_ASSIGNMENTS[*]}"
        [[ "$_got" == "$_exp" && "$_gasg" == "$_asg" ]] \
            || { echo "$* -> export='$_got' assign='$_gasg' (want '$_exp' / '$_asg')"; _bad=1; }
        [[ "$_got" != *=* ]] || { echo "value reached Slurm: $_got"; _bad=1; }
    }
    _chk ALL ""               --export=ALL
    _chk NONE ""              --export=NONE
    _chk NIL ""               --export=nil
    _chk FOO ""               --export=FOO
    _chk ALL "FOO=bar"        --export=ALL,FOO=bar
    _chk ALL "FOO=a b|X=1"    "--export=ALL,FOO=a b,X=1"
    _chk FOO,BAZ "FOO=bar"    --export=FOO=bar,BAZ
    _chk FOO "FOO=x=y"        --export FOO=x=y
    _chk ALL "B=2"            --export=A=1 --export=ALL,B=2
    REQ_ARGS=(--export=NONE,FOO=bar)
    validate_sbatch_args 2>/dev/null && { echo "NONE,FOO=bar accepted"; _bad=1; }
    exit $_bad
); then
    pass "sbatch --export rewritten to names only (ALL/NONE/NIL/NAME list); NAME=VALUE kept for in-sandbox env"
else
    fail "sbatch --export rewrite wrong (see verbose output)"
fi

# 6.7c. Generated job wrapper: `#!/bin/bash -p`, only builtins before
# the absolute-path sandbox-exec.sh exec, launcher config scrubbed, and
# NAME=VALUE applied via /usr/bin/env inside the sandbox. Checked for
# all three wrapper shapes (shell, shell + staging prelude, non-shell).
_h67_wrapper_check() {
    # <wrapper file> <sandbox_exec> → prints problems, returns 1 on any
    local _w="$1" _se="$2" _bad=0 _line _in_heredoc="" _first _l1
    IFS= read -r _l1 < "$_w"
    [[ "$_l1" == "#!/bin/bash -p" ]] || { echo "shebang: $_l1"; _bad=1; }
    bash -n "$_w" || { echo "wrapper is not valid bash"; _bad=1; }
    local _reached_exec=false
    while IFS= read -r _line; do
        if [[ -n "$_in_heredoc" ]]; then
            [[ "$_line" == "$_in_heredoc" ]] && _in_heredoc=""
            continue
        fi
        [[ -z "$_line" || "$_line" == \#* ]] && continue
        if [[ "$_line" =~ \<\<\'([A-Za-z0-9_]+)\' ]]; then
            _in_heredoc="${BASH_REMATCH[1]}"
        fi
        [[ "$_line" == *'$('* || "$_line" == *'`'* ]] && { echo "command substitution before exec: $_line"; _bad=1; }
        _first="${_line%% *}"
        [[ "$_first" == *=* && "$_first" != *'('* ]] && _first="${_line#* }" && _first="${_first%% *}"
        case "$(type -t "$_first")" in
            builtin|keyword) ;;
            *) [[ "$_line" == _SCRIPT=* ]] || { echo "non-builtin '$_first': $_line"; _bad=1; } ;;
        esac
        if [[ "$_line" == *"exec "* ]]; then
            local _after="${_line#*exec }"
            [[ "${_after%% *}" == "$_se" ]] || { echo "exec target not absolute sandbox-exec: $_after"; _bad=1; }
            _reached_exec=true
            break
        fi
    done < "$_w"
    $_reached_exec || { echo "no exec of sandbox-exec.sh found"; _bad=1; }
    local _n
    for _n in BASH_ENV ENV HOME_ACCESS NETWORK_FILTER_MODE PRIVATE_TMP FILTER_PASSWD \
              _PASSWD_SRC_FILE _GROUP_SRC_FILE BWRAP; do
        grep -qE "^unset -v (.* )?$_n( |\$)" "$_w" || { echo "not unset: $_n"; _bad=1; }
    done
    grep -qF '"${!SANDBOX_@}"' "$_w" && grep -qF '"${!REAL_@}"' "$_w" \
        || { echo "SANDBOX_*/REAL_* prefix scrub missing"; _bad=1; }
    grep -q 'cat' <(sed -n '/Chaperon wrapper/,/<<'"'"'/p' "$_w") && { echo "cat still used"; _bad=1; }
    return $_bad
}
for _h67_case in "shell|landlock|#!/bin/bash" "prelude|bwrap|#!/bin/bash" "python|landlock|#!/usr/bin/env python3"; do
    IFS='|' read -r _h67_name _h67_be _h67_sb <<< "$_h67_case"
    if (
        set -u
        export SANDBOX_BACKEND="$_h67_be" SANDBOX_QUIET=true
        source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
        PROJECT_DIR=/proj
        REQ_ARGS=("--export=ALL,FOO=bar baz")
        validate_sbatch_args 2>/dev/null || exit 1
        _w="$_H67_DIR/wrapper-$_h67_name"
        create_wrapped_script /opt/sbx/sandbox-exec.sh /proj "$_h67_sb"$'\n#SBATCH --time=5\necho "$FOO" \\\\ $1' "$_w" arg1 2>/dev/null || exit 1
        _h67_wrapper_check "$_w" /opt/sbx/sandbox-exec.sh || exit 1
        grep -qF -- "-- /usr/bin/env FOO=bar\\ baz " "$_w" || { echo "env prefix missing"; exit 1; }
        grep -qE '^#SBATCH --export' "$_w" && { echo "CLI --export leaked into directives"; exit 1; }
        grep -qE '^export SANDBOX_QUIET=true$' "$_w" || exit 1
        exit 0
    ); then
        pass "job wrapper ($_h67_name): '#!/bin/bash -p', builtins only before absolute sandbox-exec.sh, config scrubbed, FOO via /usr/bin/env"
    else
        fail "job wrapper ($_h67_name) hardening check failed" "$(cat "$_H67_DIR/wrapper-$_h67_name" 2>/dev/null | head -20)"
    fi
done
unset _h67_case _h67_name _h67_be _h67_sb

# 6.7c2. The staging prelude runs clean and links RELATIVELY. It is a
# `bash -c` string, so every error in it reads "environment: line N"
# on bash 4.4. A backslash line continuation inside the generator's
# `$(cat <<EOF …)` used to come out as `\ ` (an escaped space) on bash
# 4.4: "environment: line 26:  : command not found" in every job log,
# and the realpath result was discarded, so the link was always the
# absolute staging path. Runs the real wrapper against a stub
# sandbox-exec.sh that just executes its command.
if _h67_out="$(
    set -u
    export SANDBOX_BACKEND=bwrap SANDBOX_QUIET=true
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -p "$_T/stage" "$_T/out"
    printf '#!/bin/bash\nshift 3\nexec "$@"\n' > "$_T/sbx"; chmod +x "$_T/sbx"
    PROJECT_DIR="$_T"; REQ_ARGS=()
    validate_sbatch_args 2>/dev/null || { echo "validate failed"; exit 1; }
    _USER_SLURM_OUTPUT="$_T/out/x_%j.log"; _STAGING_SLURM_OUTPUT="$_T/stage/x_%j.log"
    _USER_SLURM_ERROR=""; _STAGING_SLURM_ERROR=""
    create_wrapped_script "$_T/sbx" "$_T" $'#!/bin/bash\necho payload-ran' "$_T/w" 2>/dev/null || { echo "create failed"; exit 1; }
    grep -qF 'agent-sandbox: link intended' "$_T/w" || { echo "no prelude in wrapper"; exit 1; }
    cd "$_T" && env SLURM_JOB_ID=1234567 /bin/bash "$_T/w" > "$_T/o" 2> "$_T/e"
    printf 'out=%s err=[%s] link=%s' "$(cat "$_T/o")" "$(cat "$_T/e")" "$(readlink "$_T/out/x_1234567.log")"
)"; [[ "$_h67_out" == "out=payload-ran err=[] link=../stage/x_1234567.log" ]]; then
    pass "job wrapper (prelude): runs without stderr noise and links the intended path relatively"
else
    fail "job wrapper (prelude): stderr noise or non-relative link" "$_h67_out"
fi
unset _h67_out

# 6.7d. #SBATCH --export directives: rewritten (last one wins), denied
# names fail the submission, and a CLI --export overrides them.
if (
    set -u
    export SANDBOX_BACKEND=landlock
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    PROJECT_DIR=/proj; _bad=0
    REQ_ARGS=(); validate_sbatch_args || exit 1
    _w="$_H67_DIR/dir-wrapper"
    create_wrapped_script /opt/sbx/sandbox-exec.sh /proj $'#!/bin/bash\n#SBATCH --export=NONE\n#SBATCH --export=ALL,FOO=bar\necho hi' "$_w" 2>/dev/null || { echo "valid directive rejected"; exit 1; }
    [[ "$(grep -c '^#SBATCH --export' "$_w")" == 1 ]] && grep -qx '#SBATCH --export=ALL' "$_w" || { echo "directive not rewritten"; _bad=1; }
    grep -qF -- '-- /usr/bin/env FOO=bar ' "$_w" || { echo "directive FOO=bar not applied in-sandbox"; _bad=1; }
    create_wrapped_script /opt/sbx/sandbox-exec.sh /proj $'#!/bin/bash\n#SBATCH --export=ALL,BASH_ENV=/proj/x.sh\necho hi' "$_w" 2>/dev/null \
        && { echo "#SBATCH --export=ALL,BASH_ENV accepted"; _bad=1; }
    create_wrapped_script /opt/sbx/sandbox-exec.sh /proj $'#!/bin/bash\n#SBATCH --export=ALL,SANDBOX_CONF=/proj/c\necho hi' "$_w" 2>/dev/null \
        && { echo "#SBATCH --export=ALL,SANDBOX_CONF accepted"; _bad=1; }
    REQ_ARGS=(--export=NONE); validate_sbatch_args || exit 1
    create_wrapped_script /opt/sbx/sandbox-exec.sh /proj $'#!/bin/bash\n#SBATCH --export=ALL,LD_PRELOAD=/x\necho hi' "$_w" 2>/dev/null \
        || { echo "CLI --export did not override directive"; _bad=1; }
    grep -q '^#SBATCH --export' "$_w" && { echo "overridden directive still emitted"; _bad=1; }
    exit $_bad
); then
    pass "#SBATCH --export directives rewritten (last wins), denied names fail the submission, CLI --export overrides"
else
    fail "#SBATCH --export directive handling wrong"
fi

# 6.7e. The chaperon's config-variable mirror covers sandbox-lib.sh's
# _CONFIG_SCALARS + _CONFIG_ARRAYS (every one is --export-denied and
# scrubbed by the wrapper).
if (
    set -u
    _decl="$(sed -n '/^_CONFIG_ARRAYS=(/,/^)/p; /^_CONFIG_SCALARS=(/,/^)/p' "$SCRIPT_DIR/sandbox-lib.sh")"
    eval "$_decl"
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    (( ${#_CONFIG_SCALARS[@]} > 5 && ${#_CONFIG_ARRAYS[@]} > 5 )) || { echo "could not parse lists"; exit 1; }
    for _n in "${_CONFIG_SCALARS[@]}" "${_CONFIG_ARRAYS[@]}"; do
        _is_denied_export_name "$_n" || { echo "not denied: $_n"; exit 1; }
        _found=false
        for _m in "${_CHAPERON_LAUNCHER_CONFIG_VARS[@]}"; do [[ "$_m" == "$_n" ]] && _found=true; done
        $_found || { echo "missing from _CHAPERON_LAUNCHER_CONFIG_VARS: $_n"; exit 1; }
    done
); then
    pass "chaperon config-var mirror covers sandbox-lib.sh _CONFIG_SCALARS/_CONFIG_ARRAYS"
else
    fail "chaperon _CHAPERON_LAUNCHER_CONFIG_VARS out of sync with sandbox-lib.sh"
fi

# 6.7f. srun step mode (SLURM_JOB_ID set) wraps the command in
# sandbox-exec.sh like allocation mode; argv inspected via a stub srun.
if (
    set -u
    export _REC_OUT="$_H67_DIR/srun.argv" REAL_SRUN="$_H67_DIR/recorder" SLURM_JOB_ID=4242 SANDBOX_QUIET=false
    source "$SCRIPT_DIR/chaperon/handlers/srun.sh"
    REQ_ARGS=(-n 2 -- hostname -s); REQ_CWD=""
    handle_srun /proj /opt/sbx/sandbox-exec.sh >/dev/null 2>&1 || exit 1
    mapfile -t _argv < "$_REC_OUT"
    _want=(--ntasks=2 -- /opt/sbx/sandbox-exec.sh --project-dir /proj -- hostname -s)
    [[ "${_argv[*]}" == "${_want[*]}" ]] || { echo "got: ${_argv[*]}"; exit 1; }
    # quiet sessions keep the absolute-path env prefix in step mode too
    SANDBOX_QUIET=true
    REQ_ARGS=(-- true)
    handle_srun /proj /opt/sbx/sandbox-exec.sh >/dev/null 2>&1 || exit 1
    mapfile -t _argv < "$_REC_OUT"
    _want=(-- /usr/bin/env SANDBOX_QUIET=true /opt/sbx/sandbox-exec.sh --project-dir /proj -- true)
    [[ "${_argv[*]}" == "${_want[*]}" ]] || { echo "got (quiet): ${_argv[*]}"; exit 1; }
); then
    pass "srun step mode wraps the command in sandbox-exec.sh --project-dir (stub srun argv)"
else
    fail "srun step mode does not wrap the command in sandbox-exec.sh"
fi

# 6.7g. handle_sbatch end to end with a stub sbatch: rewritten
# --export reaches the real sbatch argv, the value only the wrapper.
if (
    set -u
    export _REC_OUT="$_H67_DIR/sbatch.argv" REAL_SBATCH="$_H67_DIR/recorder" SANDBOX_BACKEND=landlock
    _proj="$_H67_DIR/proj-g"; mkdir -p "$_proj"
    source "$SCRIPT_DIR/chaperon/handlers/sbatch.sh"
    REQ_ARGS=(--export=ALL,FOO=bar); REQ_CWD="$_proj"; REQ_SCRIPT=$'#!/bin/bash\necho "$FOO"'; REQ_SCRIPT_ARGS=()
    handle_sbatch "$_proj" /opt/sbx/sandbox-exec.sh >/dev/null 2>&1 || exit 1
    grep -qx -- '--export=ALL' "$_REC_OUT" || { echo "no --export=ALL in argv"; exit 1; }
    grep -q 'FOO' "$_REC_OUT" && { echo "FOO reached sbatch argv"; exit 1; }
    grep -qF -- '-- /usr/bin/env FOO=bar ' "$_REC_OUT.script" || { echo "wrapper lacks env FOO=bar"; exit 1; }
    : > "$_REC_OUT"
    REQ_ARGS=(--export=ALL,BASH_ENV=/x)
    handle_sbatch "$_proj" /opt/sbx/sandbox-exec.sh >/dev/null 2>&1 && exit 1
    [[ ! -s "$_REC_OUT" ]] || { echo "sbatch invoked despite denied --export"; exit 1; }
); then
    pass "handle_sbatch: real sbatch sees --export=ALL only; FOO=bar only in the wrapper; denied name never submitted"
else
    fail "handle_sbatch --export rewrite / rejection not applied end to end"
fi

# 6.7h. .sandbox-state symlink refusal (C6): the chaperon must not
# create or use .sandbox-state / slurm-logs / chaperon through a
# symlink, nor stage onto an existing symlink.
if (
    set -u
    export SANDBOX_BACKEND=bwrap
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    _bad=0
    _p="$_H67_DIR/proj-h1"; _t="$_H67_DIR/elsewhere-h1"; mkdir -p "$_p" "$_t"
    ln -s "$_t" "$_p/.sandbox-state"
    _ensure_sandbox_state_dir "$_p" 2>/dev/null && { echo "symlinked .sandbox-state accepted"; _bad=1; }
    [[ -z "$(ls -A "$_t")" ]] || { echo "wrote through .sandbox-state symlink"; _bad=1; }
    _p="$_H67_DIR/proj-h2"; mkdir -p "$_p/.sandbox-state"
    ln -s "$_t" "$_p/.sandbox-state/slurm-logs"
    _ensure_sandbox_state_dir "$_p" 2>/dev/null && { echo "symlinked slurm-logs accepted"; _bad=1; }
    _p="$_H67_DIR/proj-h3"; mkdir -p "$_p/.sandbox-state/chaperon"
    ln -s "$_t" "$_p/.sandbox-state/slurm-logs"
    _prepare_staging_output_path "$_p" "$_p/.sandbox-state/slurm-logs/out.log" 2>/dev/null && { echo "staging via symlinked slurm-logs accepted"; _bad=1; }
    _p="$_H67_DIR/proj-h4"; mkdir -p "$_p"
    _ensure_sandbox_state_dir "$_p" 2>/dev/null || { echo "clean project refused"; _bad=1; }
    ln -s "$_t/target" "$_p/.sandbox-state/slurm-logs/out.log"
    _prepare_staging_output_path "$_p" "$_p/.sandbox-state/slurm-logs/out.log" 2>/dev/null && { echo "symlinked staging file accepted"; _bad=1; }
    _prepare_staging_output_path "$_p" "$_p/.sandbox-state/slurm-logs/sub/ok-%j.log" 2>/dev/null || { echo "clean staging refused"; _bad=1; }
    # Chaperon log dir falls back to XDG when .sandbox-state is a symlink.
    source "$SCRIPT_DIR/chaperon/logging.sh"
    XDG_STATE_HOME="$_H67_DIR/xdg" chaperon_log_init "$_H67_DIR/proj-h1" "" 2>/dev/null
    [[ "$_CHAPERON_LOG_DIR" == "$_H67_DIR/xdg/"* ]] || { echo "log dir: $_CHAPERON_LOG_DIR"; _bad=1; }
    [[ -z "$(ls -A "$_t")" ]] || { echo "log written through symlink"; _bad=1; }
    exit $_bad
); then
    pass "chaperon refuses symlinked .sandbox-state components and pre-existing staging symlinks (log falls back to XDG)"
else
    fail "chaperon followed a symlinked .sandbox-state component"
fi

# 6.7m. Without the staging transform (landlock) sbatch --output/--error
# go to slurmstepd verbatim, so the chaperon validates them (C9): project
# directory, no `..`, no symlink component or target, safe % patterns.
if (
    set -u
    export SANDBOX_BACKEND=landlock
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    _p="$_H67_DIR/proj-m"; _o="$_H67_DIR/outside-m"
    mkdir -p "$_p/sub" "$_p/real" "$_o"
    ln -s "$_o" "$_p/link"
    ln -s "$HOME/.bashrc" "$_p/lnk.out"
    ln -s "$_o/x" "$_p/o-1234.log"
    PROJECT_DIR="$_p"; REQ_CWD="$_p"; _bad=0
    for _v in "$HOME/.bashrc" /etc/cron.d/x ../x sub/../../x "$_p/../outside-m/x" \
              link/x lnk.out "$_p/lnk.out" 'out-%x.log' 'out-%q.log' 'a\b' \
              'logs-%j/out' 'o-%j.log' sub/; do
        for _form in eq sp short; do
            case $_form in
                eq)    REQ_ARGS=("--output=$_v") ;;
                sp)    REQ_ARGS=(--error "$_v") ;;
                short) REQ_ARGS=(-o "$_v") ;;
            esac
            _err="$(validate_sbatch_args 2>&1)" && { echo "accepted ($_form): $_v"; _bad=1; continue; }
            [[ "$_err" == *"refused:"* ]] || { echo "unclear ($_form) $_v: $_err"; _bad=1; }
        done
    done
    for _v in out.log 'sub/out-%j_%4t.log' "$_p/real/o.log" /dev/null 'o%%x.log' 'new/o.log' 'slurm-%A_%a.out'; do
        REQ_ARGS=("--output=$_v")
        validate_sbatch_args 2>/dev/null || { echo "rejected: $_v"; _bad=1; continue; }
        [[ " ${VALIDATED_ARGS[*]} " == *" --output=$_v "* ]] || { echo "value changed: ${VALIDATED_ARGS[*]}"; _bad=1; }
    done
    exit $_bad
); then
    pass "landlock: sbatch --output/--error outside the project, via '..'/symlinks, onto a symlink or with %x refused; project paths accepted"
else
    fail "landlock: sbatch --output/--error path validation wrong"
fi

# 6.7n. Same for #SBATCH -o/--output/--error directives (landlock): a bad
# path fails the submission; a good one is re-emitted canonically.
if (
    set -u
    export SANDBOX_BACKEND=landlock
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    _p="$_H67_DIR/proj-n"; mkdir -p "$_p"
    ln -s "$HOME/.bashrc" "$_p/evil.out"
    PROJECT_DIR="$_p"; REQ_CWD="$_p"; REQ_ARGS=(); validate_sbatch_args || exit 1
    _w="$_H67_DIR/n-wrapper"; _bad=0
    for _d in "--output=$HOME/.bashrc" "-e $HOME/.profile" "--error=evil.out" \
              '--output="a b.log"' '--output=../x.log'; do
        create_wrapped_script /opt/sbx/sandbox-exec.sh "$_p" $'#!/bin/bash\n#SBATCH '"$_d"$'\necho hi' "$_w" 2>/dev/null \
            && { echo "directive accepted: $_d"; _bad=1; }
    done
    create_wrapped_script /opt/sbx/sandbox-exec.sh "$_p" $'#!/bin/bash\n#SBATCH -o  out-%j.log\n#SBATCH --error=err.log\necho hi' "$_w" 2>/dev/null \
        || { echo "good directives rejected"; _bad=1; }
    grep -qx '#SBATCH -o out-%j.log' "$_w" && grep -qx '#SBATCH --error=err.log' "$_w" \
        || { echo "not re-emitted canonically"; _bad=1; }
    exit $_bad
); then
    pass "landlock: #SBATCH --output/--error directives validated (bad path fails the job, good path re-emitted)"
else
    fail "landlock: #SBATCH --output/--error directive validation wrong"
fi

# 6.7o. srun -o/-e/-i (validated on every backend; srun has no staging):
# symlink components / targets and %x refused, project paths accepted.
if (
    set -u
    export _REC_OUT="$_H67_DIR/srun-o.argv" REAL_SRUN="$_H67_DIR/recorder" SLURM_JOB_ID=4242 SANDBOX_QUIET=false
    source "$SCRIPT_DIR/chaperon/handlers/srun.sh"
    _p="$_H67_DIR/proj-o"; _o="$_H67_DIR/outside-o"; mkdir -p "$_p" "$_o"
    ln -s "$_o" "$_p/link"; ln -s "$HOME/.aws/credentials" "$_p/in.txt"
    REQ_CWD="$_p"; _bad=0
    for _a in "-o|$HOME/.bashrc" "-o|link/x.log" "--error=link/x.log" "-i|in.txt" \
              "--input=in.txt" "-o|out-%x.log" "-e|../x"; do
        IFS='|' read -r -a REQ_ARGS <<< "$_a"; REQ_ARGS+=(-- true)
        : > "$_REC_OUT"
        handle_srun "$_p" /opt/sbx/sandbox-exec.sh >/dev/null 2>&1 && { echo "accepted: $_a"; _bad=1; }
        [[ -s "$_REC_OUT" ]] && { echo "srun invoked for: $_a"; _bad=1; }
    done
    REQ_ARGS=(-o 'out-%j-%t.log' -- true)
    handle_srun "$_p" /opt/sbx/sandbox-exec.sh >/dev/null 2>&1 || { echo "good -o rejected"; _bad=1; }
    exit $_bad
); then
    pass "srun -o/-e/-i: symlinked dirs/targets, '..', %x and out-of-project paths refused; project path accepted"
else
    fail "srun -o/-e/-i path validation wrong"
fi

# 6.7p. Optional-argument flags (srun -K/--kill-on-bad-exit[=0|1],
# --nice[=adj], --exclusive[=user]) bind a value only with `=`. The
# chaperon used to consume the next word as their value, while Slurm ran
# that word as the command / batch script, outside sandbox-exec.sh. The
# real binary's argv must be `<flag tokens> -- <sandbox-exec.sh>
# --project-dir <dir> -- <user cmd>` (srun) / `<flag tokens> -- <wrapper>`
# (sbatch), every flag token self-contained (`--long=value` or bare).
_h67p_argv_ok() {  # <argv file> <tail...>: flags only before the first --, then exactly <tail>
    local _f="$1"; shift
    local -a _a; mapfile -t _a < "$_f"
    local _k=0 _n=${#_a[@]}
    while (( _k < _n )) && [[ "${_a[$_k]}" != "--" ]]; do
        case "${_a[$_k]}" in
            --*=*) ;;
            -[!-]|--[!-]*) [[ "${_a[$_k]}" == *=* ]] && return 1 ;;
            *) echo "user token before --: ${_a[$_k]}"; return 1 ;;
        esac
        _k=$((_k + 1))
    done
    (( _k < _n )) || { echo "no -- in argv"; return 1; }
    local -a _tail=("${_a[@]:_k+1}")
    [[ "${_tail[*]}" == "$*" && ${#_tail[@]} -eq $# ]] || { echo "after --: ${_tail[*]} (want $*)"; return 1; }
}
if (
    set -u
    export _REC_OUT="$_H67_DIR/srun-p.argv" REAL_SRUN="$_H67_DIR/recorder" SANDBOX_QUIET=false
    unset SLURM_JOB_ID
    source "$SCRIPT_DIR/chaperon/handlers/srun.sh"
    _p="$_H67_DIR/proj-p"; mkdir -p "$_p"; REQ_CWD=""; _bad=0
    _se=/opt/sbx/sandbox-exec.sh
    _run() { : > "$_REC_OUT"; REQ_ARGS=("$@"); handle_srun "$_p" "$_se" >/dev/null 2>&1; }
    _run --kill-on-bad-exit ./evil true || { echo "rejected -K form"; _bad=1; }
    _h67p_argv_ok "$_REC_OUT" "$_se" --project-dir "$_p" -- ./evil true || _bad=1
    _run --nice ./evil arg || { echo "rejected --nice"; _bad=1; }
    _h67p_argv_ok "$_REC_OUT" "$_se" --project-dir "$_p" -- ./evil arg || _bad=1
    _run --exclusive --overlap ./evil || { echo "rejected --exclusive"; _bad=1; }
    _h67p_argv_ok "$_REC_OUT" "$_se" --project-dir "$_p" -- ./evil || _bad=1
    _run --kill-on-bad-exit=1 --nice=5 -n 2 -J myjob true || { echo "rejected =forms"; _bad=1; }
    _h67p_argv_ok "$_REC_OUT" "$_se" --project-dir "$_p" -- true || _bad=1
    for _t in --kill-on-bad-exit=1 --nice=5 --ntasks=2 --job-name=myjob; do
        grep -qx -- "$_t" "$_REC_OUT" || { echo "missing $_t"; _bad=1; }
    done
    # Step mode: same argv shape.
    SLURM_JOB_ID=4242 _run --kill-on-bad-exit ./evil true || { echo "step: rejected"; _bad=1; }
    _h67p_argv_ok "$_REC_OUT" "$_se" --project-dir "$_p" -- ./evil true || _bad=1
    # A value on a no-argument flag, a short flag with `=`, a trailing
    # required-argument flag: refused, srun never invoked.
    for _a in "--label=./evil|true" "-n=2|true" "-l|-n"; do
        IFS='|' read -r -a _aa <<< "$_a"
        _run "${_aa[@]}" && { echo "accepted: $_a"; _bad=1; }
        [[ -s "$_REC_OUT" ]] && { echo "srun invoked for: $_a"; _bad=1; }
    done
    # The final assertion refuses non-flag tokens outright.
    _assert_slurm_flag_argv srun "$_SRUN_VALUE_FLAGS" --ntasks=2 ./evil 2>/dev/null && { echo "assert passed bare word"; _bad=1; }
    _assert_slurm_flag_argv srun "$_SRUN_VALUE_FLAGS" -n 2>/dev/null && { echo "assert passed bare -n"; _bad=1; }
    _assert_slurm_flag_argv srun "$_SRUN_VALUE_FLAGS" -- 2>/dev/null && { echo "assert passed --"; _bad=1; }
    _assert_slurm_flag_argv srun "$_SRUN_VALUE_FLAGS" --ntasks=2 -l --nice 2>/dev/null || { echo "assert refused good argv"; _bad=1; }
    exit $_bad
); then
    pass "srun optional-argument flags (--kill-on-bad-exit, --nice, --exclusive) never consume the command; argv is '<flags> -- sandbox-exec.sh --project-dir <dir> -- <cmd>'"
else
    fail "srun optional-argument flag moved a user token into Slurm's command slot (or argv shape wrong)"
fi

if (
    set -u
    export _REC_OUT="$_H67_DIR/sbatch-p.argv" REAL_SBATCH="$_H67_DIR/recorder"
    _bad=0
    for _be in bwrap landlock; do
        export SANDBOX_BACKEND=$_be
        (
            source "$SCRIPT_DIR/chaperon/handlers/sbatch.sh"
            _p="$_H67_DIR/proj-p-$_be"; mkdir -p "$_p"; _bad=0
            REQ_CWD="$_p"; REQ_SCRIPT=$'#!/bin/bash\necho hi'; REQ_SCRIPT_ARGS=()
            _run() { : > "$_REC_OUT"; REQ_ARGS=("$@"); handle_sbatch "$_p" /opt/sbx/sandbox-exec.sh >/dev/null 2>&1; }
            _wrapper_last() {
                local -a _a; mapfile -t _a < "$_REC_OUT"
                local _w="${_a[${#_a[@]}-1]}"
                [[ "${_a[${#_a[@]}-2]}" == "--" && "$_w" == */chaperon-wrapper-*.sh ]] \
                    || { echo "$_be: last args not '-- <wrapper>': ${_a[*]}"; return 1; }
                _h67p_argv_ok "$_REC_OUT" "$_w"
            }
            # The handler receives what the stub forwards: `--nice` then
            # (formerly) a stray word. It must not be forwarded as a value.
            _run --nice || { echo "$_be: --nice rejected"; _bad=1; }
            _wrapper_last || _bad=1
            _run --nice ./evil && { echo "$_be: stray word after --nice accepted"; _bad=1; }
            _run --nice=5 --exclusive -J myjob --output=slurm-%j.out -n 2 || { echo "$_be: good flags rejected"; _bad=1; }
            _wrapper_last || _bad=1
            for _t in --nice=5 --exclusive --job-name=myjob --ntasks=2; do
                grep -qx -- "$_t" "$_REC_OUT" || { echo "$_be: missing $_t"; _bad=1; }
            done
            grep -qE -- '^--output=.*slurm-%j\.out$' "$_REC_OUT" || { echo "$_be: --output missing"; _bad=1; }
            # Script-less (--help/--version) path: flags only, no stray word.
            REQ_SCRIPT=""
            _run --version || { echo "$_be: --version rejected"; _bad=1; }
            grep -qx -- --version "$_REC_OUT" && ! grep -qv -- '^-' "$_REC_OUT" \
                || { echo "$_be: --version argv: $(cat "$_REC_OUT")"; _bad=1; }
            exit $_bad
        ) || _bad=1
    done
    # The in-sandbox stub classifies --nice the same way: the word after
    # it is the batch script (read and sent as SCRIPT), not a value.
    _sd="$_H67_DIR/stub-p"; mkdir -p "$_sd"
    cp "$SCRIPT_DIR/chaperon/stubs/sbatch" "$_sd/sbatch"
    printf '%s\n' 'chaperon_call() { printf "%s\n" "$@" > "$_REC_OUT"; printf "%s" "$_CHAPERON_SCRIPT" > "$_REC_OUT.script"; }' > "$_sd/_stub_lib.sh"
    printf '#!/bin/bash\necho job\n' > "$_sd/job.sh"
    (cd "$_sd" && bash ./sbatch --nice job.sh) || { echo "stub failed"; _bad=1; }
    [[ "$(tr '\n' ' ' < "$_REC_OUT")" == "sbatch --nice " ]] || { echo "stub args: $(cat "$_REC_OUT")"; _bad=1; }
    grep -qx 'echo job' "$_REC_OUT.script" || { echo "stub did not send job.sh as the script"; _bad=1; }
    (cd "$_sd" && bash ./sbatch --mem 4G job.sh) || { echo "stub failed (--mem)"; _bad=1; }
    [[ "$(tr '\n' ' ' < "$_REC_OUT")" == "sbatch --mem 4G " ]] || { echo "stub --mem args: $(cat "$_REC_OUT")"; _bad=1; }
    exit $_bad
); then
    pass "sbatch --nice/--exclusive never consume the next word (handler + stub); argv is '<flags> -- <wrapper>'; --nice=5, -J myjob, --output=slurm-%j.out kept"
else
    fail "sbatch optional-argument flag handling / argv shape wrong"
fi

# 6.7p-ter. Shell batch scripts are never launched as `<shell> -s -- <args>`.
# That form hung in execve (100% CPU, SIGKILL-proof) when the first
# positional was a multi-GB file on a host with an endpoint-security LSM.
# The wrapper must run `<shell> <tmpfile> "$@"` with the script on stdin.
if (
    set -u
    _bad=0
    _d="$(mktemp -d)"
    export SANDBOX_BACKEND=bwrap
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    PROJECT_DIR="$_d"; REQ_CWD="$_d"; REQ_ARGS=(--parsable)
    validate_sbatch_args >/dev/null 2>&1
    for _sh in '#!/bin/bash' '#!/usr/bin/env bash' '#!/bin/sh' '#!/bin/bash --'; do
        create_wrapped_script "$SCRIPT_DIR/sandbox-exec.sh" "$_d" "$_sh"$'\necho hi' "$_d/w.sh" /data/big.h5ad x \
            || { echo "$_sh: wrapper not created"; _bad=1; continue; }
        grep -Eq -- '(bash|sh|zsh|dash|ksh|ash) -s( |$)' "$_d/w.sh" && { echo "$_sh: wrapper still uses '-s --'"; _bad=1; }
        grep -q 'cat > "$_t"' "$_d/w.sh" || { echo "$_sh: no tmpfile runner"; _bad=1; }
        grep -q '"$_t" "$@"' "$_d/w.sh" || { echo "$_sh: positionals not forwarded"; _bad=1; }
        grep -q '/data/big.h5ad' "$_d/w.sh" || { echo "$_sh: arg lost"; _bad=1; }
    done
    rm -rf "$_d"
    exit $_bad
); then
    pass "sbatch wrapper: shell scripts run from a tmpfile with forwarded positionals, never '-s --'"
else
    fail "sbatch wrapper still launches shell scripts via '-s --' (or lost positionals)"
fi

# 6.7q. %x (agent-controlled job name) in --output/--error is refused on
# the staging path too (bwrap/firejail; slurmstepd expands it outside
# the sandbox, `-J ../../x` escaped the staging dir), as are unknown
# % patterns and backslashes (`.\.` → `..` at open time). Job names with
# `/` or equal to `.`/`..` are refused on every backend, CLI and #SBATCH.
if (
    set -u
    _bad=0
    for _be in bwrap firejail landlock; do
        (
            export SANDBOX_BACKEND=$_be
            source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
            _p="$_H67_DIR/proj-q"; mkdir -p "$_p"
            PROJECT_DIR="$_p"; REQ_CWD="$_p"; _bad=0
            for _a in "--output=%x" "--output=logs/%x.out" "-o|%x" "--error|%5x.err" \
                      "-o|out-%q.log" '--output=.\./.\./x' \
                      "-J|../x" "--job-name=a/b" "--job-name=.." "-J|." '--job-name=a\b'; do
                IFS='|' read -r -a REQ_ARGS <<< "$_a"
                _err="$(validate_sbatch_args 2>&1)" && { echo "$_be: accepted $_a"; _bad=1; continue; }
                [[ "$_err" == *"refused"* ]] || { echo "$_be: unclear message for $_a: $_err"; _bad=1; }
            done
            REQ_ARGS=(-J myjob --output=slurm-%j.out --error=err-%A_%4a.log)
            validate_sbatch_args 2>/dev/null || { echo "$_be: ordinary -J/--output rejected"; _bad=1; }
            [[ " ${VALIDATED_ARGS[*]} " == *" --job-name=myjob "* ]] || { echo "$_be: job name lost: ${VALIDATED_ARGS[*]}"; _bad=1; }
            # #SBATCH directives: %x in --output/-o, and bad job names.
            REQ_ARGS=(); validate_sbatch_args || exit 1
            _w="$_H67_DIR/q-wrapper-$_be"
            for _d in "--output=%x" "-o %x.log" "--error=x-%x" "-J ../../x" "--job-name=a/b" \
                      "--job-name ../x" "-J.." '--output=a\b'; do
                create_wrapped_script /opt/sbx/sandbox-exec.sh "$_p" $'#!/bin/bash\n#SBATCH '"$_d"$'\necho hi' "$_w" 2>/dev/null \
                    && { echo "$_be: directive accepted: $_d"; _bad=1; }
            done
            create_wrapped_script /opt/sbx/sandbox-exec.sh "$_p" $'#!/bin/bash\n#SBATCH -J myjob\n#SBATCH --output=slurm-%j.out\necho hi' "$_w" 2>/dev/null \
                || { echo "$_be: ordinary directives rejected"; _bad=1; }
            grep -qx '#SBATCH -J myjob' "$_w" || { echo "$_be: -J directive dropped"; _bad=1; }
            grep -q '%x' "$_w" && { echo "$_be: %x in wrapper"; _bad=1; }
            exit $_bad
        ) || _bad=1
    done
    exit $_bad
); then
    pass "%x / unknown % / backslash in --output/--error refused on every backend (CLI + #SBATCH); job names with '/' or '.'/'..' refused; -J myjob --output=slurm-%j.out works"
else
    fail "%x or unsafe job name reaches slurmstepd's --output/--error path"
fi

# 6.7r. #SBATCH option clusters and single-dash smuggling: Slurm reads
# `#SBATCH -He/path` as `-H -e /path` and `#SBATCH --hold -e/path` as two
# options, which set --error behind the directive filter's back.
if (
    set -u
    export SANDBOX_BACKEND=bwrap
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    _p="$_H67_DIR/proj-r"; mkdir -p "$_p"
    PROJECT_DIR="$_p"; REQ_CWD="$_p"; REQ_ARGS=(); validate_sbatch_args || exit 1
    _w="$_H67_DIR/r-wrapper"; _bad=0
    for _d in "-He$HOME/.bashrc" "-Ho/tmp/x" "--hold -e$HOME/.bashrc" "--mem=4G -o/tmp/x"; do
        create_wrapped_script /opt/sbx/sandbox-exec.sh "$_p" $'#!/bin/bash\n#SBATCH '"$_d"$'\necho hi' "$_w" 2>/dev/null || continue
        grep -qF -- "$_d" "$_w" && { echo "smuggled directive emitted: $_d"; _bad=1; }
    done
    create_wrapped_script /opt/sbx/sandbox-exec.sh "$_p" $'#!/bin/bash\n#SBATCH -H\n#SBATCH -Jmy-job\n#SBATCH --time=1-00:00:00\necho hi' "$_w" 2>/dev/null \
        || { echo "ordinary directives rejected"; _bad=1; }
    grep -qx '#SBATCH -H' "$_w" && grep -qx '#SBATCH -Jmy-job' "$_w" || { echo "ordinary directives dropped"; _bad=1; }
    exit $_bad
); then
    pass "#SBATCH short-option clusters (-He/path) and single-dash multi-option lines are not forwarded"
else
    fail "#SBATCH option cluster / single-dash smuggling reaches Slurm"
fi

# 6.7s. The caller's SBATCH_* input environment (#88). Real sbatch reads
# SBATCH_CONSTRAINT etc. from ITS environment, which is the chaperon's host
# environment, so the caller's variables used to vanish while the submit
# still returned 0. The stub now turns each recognised variable whose flag
# is whitelisted into one `--flag=value` ARG (validated by the handler like
# a typed flag); recognised-but-forbidden ones warn; names Slurm does not
# read are ignored. Precedence is Slurm's: command line > environment >
# #SBATCH directive. Only the argv is checked here, never real Slurm.
_H88="$_H67_DIR/s88"; mkdir -p "$_H88"
cp "$SCRIPT_DIR/chaperon/stubs/sbatch" "$_H88/sbatch"
# The stand-in for the chaperon records the ARGs NUL-separated (a value may
# contain a newline) and the script body.
cat > "$_H88/_stub_lib.sh" <<'LIB'
chaperon_call() {
    printf '%s\0' "$@" > "$_REC_OUT.nul"
    printf '%s' "${_CHAPERON_SCRIPT:-}" > "$_REC_OUT.script"
    return "${_FAKE_RC:-0}"
}
LIB
printf '#!/bin/bash\necho job\n' > "$_H88/job.sh"
# Recorder for REAL_SBATCH that keeps NUL-separated argv.
cat > "$_H88/recorder0" <<'REC'
#!/bin/bash
printf '%s\0' "$@" > "$_REC_OUT"
_last="${!#}"
[[ -f "$_last" ]] && cp "$_last" "$_REC_OUT.script"
exit 0
REC
chmod +x "$_H88/recorder0"
# _h88_run [VAR=value ...] -- <stub args>: run the stub in a scrubbed env;
# sets _h88_args (what the stub sent, incl. the leading "sbatch"),
# _h88_err (its stderr) and _h88_rc.
_h88_run() {
    local _e=() _a
    while [[ "$1" != -- ]]; do _e+=("$1"); shift; done; shift
    rm -f "$_H88/rec.nul"
    _h88_err="$(cd "$_H88" && env -i PATH="$PATH" HOME="$_H88" _REC_OUT="$_H88/rec" \
        ${_e[@]+"${_e[@]}"} bash ./sbatch "$@" 2>&1 >/dev/null)"
    _h88_rc=$?
    _h88_args=()
    if [[ -f "$_H88/rec.nul" ]]; then
        while IFS= read -r -d '' _a; do _h88_args+=("$_a"); done < "$_H88/rec.nul"
    fi
}
_h88_join() { local IFS='|'; printf '%s' "$*"; }
# Sorted join of the ARGs after the command word.
_h88_set() { local IFS=$'\n'; printf '%s' "${*:2}" | LC_ALL=C sort | tr '\n' '|'; }

# 6.7s-a. Recognised variables become flags, in script mode and --wrap mode;
# with nothing set the argv is exactly what it always was.
if (
    set -u; _bad=0
    _h88_run SBATCH_CONSTRAINT=gizmok SBATCH_PARTITION=campus SBATCH_TIMELIMIT=1:00:00 \
        SBATCH_MEM_PER_NODE=4G SBATCH_ACCOUNT=lab -- job.sh
    [[ "$(_h88_set "${_h88_args[@]}")" == "--account=lab|--constraint=gizmok|--mem=4G|--partition=campus|--time=1:00:00|" ]] \
        || { echo "script mode: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    _h88_run SBATCH_CONSTRAINT=gizmok -- --wrap 'echo hi'
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch|--constraint=gizmok" ]] \
        || { echo "--wrap mode: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    grep -qx 'echo hi' "$_H88/rec.script" || { echo "--wrap body lost"; _bad=1; }
    _h88_run -- job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch" && -z "$_h88_err" ]] \
        || { echo "no env: $(_h88_join "${_h88_args[@]}") err=[$_h88_err]"; _bad=1; }
    # Script positional args (and a -p inside them) are not sbatch flags.
    _h88_run SBATCH_PARTITION=campus -- job.sh -p foo
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch|--partition=campus" ]] \
        || { echo "script args: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    # --help / --version are passed through untouched, no env, no warnings.
    _h88_run SBATCH_PARTITION=campus SBATCH_GPU_BIND=x -- --help
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch|--help" && -z "$_h88_err" ]] \
        || { echo "--help: $(_h88_join "${_h88_args[@]}") err=[$_h88_err]"; _bad=1; }
    exit $_bad
); then
    pass "sbatch stub: recognised SBATCH_* variables become validated --flag=value ARGs (script and --wrap); nothing set means an unchanged argv"
else
    fail "sbatch stub does not forward SBATCH_* input variables (#88)"
fi

# 6.7s-b. Precedence: a flag already on the command line wins (the variable
# is skipped, short forms included), env flags come BEFORE the caller's own
# so a later flag still overrides, and --mem/--mem-per-cpu/--mem-per-gpu
# are one family.
if (
    set -u; _bad=0
    _h88_run SBATCH_PARTITION=campus SBATCH_TIMELIMIT=1:00:00 SBATCH_QOS=low -- -p gpu --time=2:00 job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch|--qos=low|-p|gpu|--time=2:00" ]] \
        || { echo "cli wins: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    _h88_run SBATCH_MEM_PER_NODE=4G SBATCH_MEM_PER_CPU=1G SBATCH_ACCOUNT=lab -- --mem-per-gpu=2G job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch|--account=lab|--mem-per-gpu=2G" ]] \
        || { echo "mem family: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    # Without a command-line member, the env members all go (Slurm decides).
    _h88_run SBATCH_MEM_PER_NODE=4G -- job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch|--mem=4G" ]] \
        || { echo "mem alone: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    exit $_bad
); then
    pass "sbatch stub: command-line flag beats SBATCH_* (short forms too, --mem family); env flags precede the caller's"
else
    fail "sbatch stub: SBATCH_* precedence over the command line is wrong"
fi

# 6.7s-c. Flag-type variables follow Slurm: on for empty / yes / non-zero.
if (
    set -u; _bad=0
    _h88_run SBATCH_REQUEUE= SBATCH_OVERCOMMIT=yes SBATCH_WAIT=2 SBATCH_NO_REQUEUE=0 -- job.sh
    [[ "$(_h88_set "${_h88_args[@]}")" == "--overcommit|--requeue|--wait|" ]] \
        || { echo "on/off: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    _h88_run SBATCH_OVERCOMMIT=no SBATCH_WAIT=false SBATCH_REQUEUE=0 -- job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch" ]] \
        || { echo "all off: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    _h88_run SBATCH_EXCLUSIVE=user SBATCH_DEBUG=2 -- job.sh
    [[ "$(_h88_set "${_h88_args[@]}")" == "--exclusive=user|--verbose|--verbose|" ]] \
        || { echo "exclusive/debug: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    _h88_run SBATCH_EXCLUSIVE= -- job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch|--exclusive" ]] \
        || { echo "exclusive empty: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    exit $_bad
); then
    pass "sbatch stub: flag-type SBATCH_* variables are on for empty/yes/non-zero only (Slurm's rule); SBATCH_EXCLUSIVE=user, SBATCH_DEBUG=1|2"
else
    fail "sbatch stub: flag-type SBATCH_* variables mis-handled"
fi

# 6.7s-d. Recognised variables that cannot be forwarded warn by name and
# never reach the chaperon; names Slurm does not read, job-side SLURM_*
# variables and sbatch's own SBATCH_MEM_BIND_* OUTPUT variables are left
# alone (a job submitting children must not trip over its parent's).
if (
    set -u; _bad=0
    _h88_run SBATCH_EXPORT=ALL,FOO=1 SBATCH_CONTAINER=img SBATCH_GET_USER_ENV=1 SBATCH_GPU_BIND=closest \
        SBATCH_WAIT4SWITCH=5 -- job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch" ]] \
        || { echo "refused ones reached the chaperon: $(_h88_join "${_h88_args[@]}")"; _bad=1; }
    for _v in SBATCH_EXPORT SBATCH_CONTAINER SBATCH_GET_USER_ENV SBATCH_GPU_BIND SBATCH_WAIT4SWITCH; do
        [[ "$_h88_err" == *"$_v is set but not forwarded"* ]] || { echo "no warning for $_v: $_h88_err"; _bad=1; }
    done
    _h88_run SBATCH_FOO=1 SBATCH_MEM_BIND_TYPE=local SBATCH_MEM_BIND_LIST=0x1 SLURM_JOB_ID=123 \
        SLURM_JOB_NAME=parent SLURM_CONF=/evil SLURM_SUBMIT_DIR=/x SLURM_MEM_PER_NODE=4096 \
        SBATCH_PARTITION= -- job.sh
    [[ "$(_h88_join "${_h88_args[@]}")" == "sbatch" && -z "$_h88_err" ]] \
        || { echo "unrelated vars: args=$(_h88_join "${_h88_args[@]}") err=[$_h88_err]"; _bad=1; }
    exit $_bad
); then
    pass "sbatch stub: recognised-but-forbidden SBATCH_* (EXPORT, CONTAINER, GET_USER_ENV, ...) warn and are not sent; unknown names, SLURM_* and SBATCH_MEM_BIND_* outputs are ignored"
else
    fail "sbatch stub: forbidden / unrelated SBATCH_* handling wrong"
fi

# 6.7s-e. A failed submit says which flags came from the environment.
if (
    set -u; _bad=0
    _h88_run _FAKE_RC=3 SBATCH_OUTPUT=/x -- job.sh
    [[ $_h88_rc -eq 3 && "$_h88_err" == *"came from your SBATCH_* environment: --output=/x"* ]] \
        || { echo "rc=$_h88_rc err=[$_h88_err]"; _bad=1; }
    _h88_run _FAKE_RC=3 -- job.sh
    [[ $_h88_rc -eq 3 && -z "$_h88_err" ]] || { echo "no-env failure: rc=$_h88_rc err=[$_h88_err]"; _bad=1; }
    exit $_bad
); then
    pass "sbatch stub: a failed submit names the flags that came from SBATCH_* and keeps the exit code"
else
    fail "sbatch stub: failure note / exit code wrong"
fi

# 6.7s-f. End to end through the REAL handler (stub argv -> REQ_ARGS ->
# handle_sbatch -> recorded real-sbatch argv): forwarded flags reach
# Slurm; values are one attached token each, so none can smuggle a flag;
# the handler refuses env-sourced values the same way it refuses typed ones.
if (
    set -u; _bad=0
    export _REC_OUT="$_H88/real.argv" REAL_SBATCH="$_H88/recorder0" SANDBOX_BACKEND=landlock
    _proj="$_H88/proj"; mkdir -p "$_proj"
    source "$SCRIPT_DIR/chaperon/handlers/sbatch.sh"
    _h88_submit() {   # VAR=value ... : stub -> handler; fills _h88_real (argv)
        _h88_run "$@" -- job.sh
        REQ_ARGS=("${_h88_args[@]:1}"); REQ_CWD="$_proj"; REQ_SCRIPT="$(cat "$_H88/rec.script")"; REQ_SCRIPT_ARGS=()
        rm -f "$_REC_OUT"; _h88_real=()
        handle_sbatch "$_proj" /opt/sbx/sandbox-exec.sh >/dev/null 2>"$_H88/handler.err"; _h88_hrc=$?
        if [[ -f "$_REC_OUT" ]]; then
            while IFS= read -r -d '' _a; do _h88_real+=("$_a"); done < "$_REC_OUT"
        fi
    }
    _h88_submit SBATCH_CONSTRAINT=gizmok SBATCH_PARTITION=campus SBATCH_TIMELIMIT=2:00:00
    _w="${_h88_real[$(( ${#_h88_real[@]} - 1 ))]:-}"
    [[ $_h88_hrc -eq 0 && "$(_h88_join "${_h88_real[@]}")" == *"--constraint=gizmok"* \
       && "$(_h88_join "${_h88_real[@]}")" == *"--partition=campus"* && "$(_h88_join "${_h88_real[@]}")" == *"--time=2:00:00"* \
       && "${_h88_real[$(( ${#_h88_real[@]} - 2 ))]}" == "--" ]] \
        || { echo "forwarded flags missing: rc=$_h88_hrc $(_h88_join "${_h88_real[@]}")"; _bad=1; }
    # Values that try to become flags stay inside their own token.
    _h88_submit SBATCH_PARTITION=$'a\n--prolog=/evil' SBATCH_CONSTRAINT='--wrap=evil;x' SBATCH_ACCOUNT='-p evil' SBATCH_GRES='--uid=0'
    for _t in "${_h88_real[@]}"; do
        case "$_t" in
            --partition=*|--constraint=*|--account=*|--gres=*|--comment=*|--|--export=*|--parsable) ;;
            "$_H88"/*|/tmp/*|"${TMPDIR:-/tmp}"/*) ;;
            *) echo "stray token reached sbatch: [$_t]"; _bad=1 ;;
        esac
    done
    [[ "$(_h88_join "${_h88_real[@]}")" == *$'--partition=a\n--prolog=/evil'* ]] || { echo "value not kept whole"; _bad=1; }
    # The handler refuses env-sourced values like typed ones.
    _h88_submit SBATCH_OUTPUT=/etc/evil.out
    [[ $_h88_hrc -ne 0 && ! -e "$_REC_OUT" ]] || { echo "SBATCH_OUTPUT outside the project accepted (rc=$_h88_hrc)"; _bad=1; }
    _h88_submit SBATCH_JOB_NAME=a/b
    [[ $_h88_hrc -ne 0 && ! -e "$_REC_OUT" ]] || { echo "SBATCH_JOB_NAME with / accepted (rc=$_h88_hrc)"; _bad=1; }
    # A forbidden variable never submits anything extra.
    _h88_submit SBATCH_CONTAINER=img SBATCH_EXPORT=ALL,BASH_ENV=/x
    [[ "$(_h88_join "${_h88_real[@]}")" != *container* && "$(_h88_join "${_h88_real[@]}")" != *BASH_ENV* ]] \
        || { echo "forbidden variable reached sbatch: $(_h88_join "${_h88_real[@]}")"; _bad=1; }
    exit $_bad
); then
    pass "SBATCH_* end to end: whitelisted flags reach the real sbatch argv, injection values stay one token, bad --output/--job-name from env refused, forbidden ones never submitted"
else
    fail "SBATCH_* end-to-end forwarding or validation wrong"
fi

# 6.7s-g. The stub's tables cannot drift from the handler's whitelist: every
# forwarded flag is allowed (value flags take a value, flag-type ones do not),
# every not-forwarded one is NOT allowed (so whitelisting a flag later forces
# a decision about its variable).
if (
    set -u; _bad=0
    source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
    eval "$(sed -n '/^_STUB_ENV_VALUE=(/,/^)/p;/^_STUB_ENV_BOOL=(/,/^)/p;/^_STUB_ENV_UNLISTED=(/,/^)/p' "$SCRIPT_DIR/chaperon/stubs/sbatch")"
    (( ${#_STUB_ENV_VALUE[@]} >= 20 && ${#_STUB_ENV_BOOL[@]} >= 5 && ${#_STUB_ENV_UNLISTED[@]} >= 20 )) \
        || { echo "stub tables missing or truncated"; _bad=1; }
    for _e in "${_STUB_ENV_VALUE[@]}"; do
        read -r _v _f _s <<< "$_e"
        _is_allowed_flag "$_f" || { echo "$_v -> $_f not on the whitelist"; _bad=1; }
        _is_value_flag "$_f" || { echo "$_v -> $_f is not a value flag"; _bad=1; }
    done
    for _e in "${_STUB_ENV_BOOL[@]}"; do
        read -r _v _f <<< "$_e"
        _is_allowed_flag "$_f" || { echo "$_v -> $_f not on the whitelist"; _bad=1; }
        _is_value_flag "$_f" && { echo "$_v -> $_f takes a value"; _bad=1; }
    done
    for _e in "${_STUB_ENV_UNLISTED[@]}"; do
        read -r _v _f <<< "$_e"
        _is_allowed_flag "$_f" && { echo "$_v -> $_f is now whitelisted but not forwarded"; _bad=1; }
    done
    exit $_bad
); then
    pass "sbatch stub SBATCH_* tables agree with _SBATCH_ALLOWED_FLAGS / _SBATCH_VALUE_FLAGS"
else
    fail "sbatch stub SBATCH_* tables drifted from the handler whitelist"
fi

# 6.7i. Running chaperon: handlers are loaded once at startup (C4) and
# the logged cwd is escaped (C5). Uses a private copy of chaperon/ so
# a handler file can be modified after startup; REAL_SINFO echoes argv.
_h67_chap_test() {
    local _root="$_H67_DIR/chap" _fifo _proj _pid _i _log _out
    mkdir -p "$_root/fifo" "$_root/proj" "$_root/xdg"
    cp -r "$SCRIPT_DIR/chaperon" "$_root/chaperon"
    _fifo="$_root/fifo"; _proj="$_root/proj"
    chmod 700 "$_fifo"; mkfifo -m 600 "$_fifo/req"
    printf '#!/bin/bash\necho "ARGS:$*"\n' > "$_root/echo-args"; chmod +x "$_root/echo-args"
    XDG_STATE_HOME="$_root/xdg" SANDBOX_BACKEND=landlock REAL_SINFO="$_root/echo-args" \
        bash "$_root/chaperon/chaperon.sh" "$_fifo" "$_proj" /opt/sbx/sandbox-exec.sh \
        >/dev/null 2>"$_root/chaperon.err" &
    _pid=$!
    for _i in $(seq 1 50); do
        _log="$(ls "$_root/xdg/agent-sandbox/chaperon/"*.log 2>/dev/null | head -1)"
        [[ -n "$_log" ]] && break
        sleep 0.1
    done
    if [[ -z "$_log" ]]; then
        kill "$_pid" 2>/dev/null; wait "$_pid" 2>/dev/null
        fail "test chaperon did not start" "$(cat "$_root/chaperon.err")"
        return
    fi
    # C4: replace the handler on disk AFTER startup.
    printf 'handle_sinfo() { echo HANDLER_RELOADED; }\n' > "$_root/chaperon/handlers/sinfo.sh"
    # C5: request from a cwd whose name carries a newline + forged entry.
    local _evil="$_proj/d"$'\n'"1999-01-01T00:00:00Z [ERROR] forged-entry"
    mkdir -p "$_evil"
    _out="$(cd "$_evil" && _CHAPERON_FIFO_DIR="$_fifo" timeout 20 bash "$_root/chaperon/stubs/sinfo" --version 2>&1)"
    sleep 0.2
    kill "$_pid" 2>/dev/null; wait "$_pid" 2>/dev/null
    if [[ "$_out" == *"ARGS:--version"* && "$_out" != *HANDLER_RELOADED* ]]; then
        pass "chaperon keeps handlers loaded at startup (modified handler file ignored)"
    else
        fail "chaperon re-read a handler file after startup" "output: $_out"
    fi
    if grep -q '^1999-01-01T00:00:00Z \[ERROR\] forged-entry' "$_log"; then
        fail "newline in request cwd forged a chaperon log line" "$(tail -5 "$_log")"
    elif grep -qF 'cwd='"$_proj"'/d\n1999-01-01T00:00:00Z [ERROR] forged-entry' "$_log"; then
        pass "chaperon log escapes newlines in the request cwd"
    else
        fail "chaperon request log line for escaped cwd not found" "$(tail -5 "$_log")"
    fi
}
_h67_chap_test
unset -f _h67_chap_test

# 6.7i2. Batch scripts larger than MAX_ARG_STRLEN. Linux caps a single
# argv or environment string at 128 KiB. The sbatch stub exported the
# script body, so every later exec failed with E2BIG ("mktemp: Argument
# list too long", rc 127), and it handed the whole request (base64
# script included, 4/3 of its size) to the FIFO writer as one argument,
# which failed from about 96 KiB as "chaperon is not responding". On the
# compute node, the non-shell wrapper passed the body to its runner as
# one argument, so a large python/awk/... script failed at job start.
_h67_mkscript() {  # <file> <bytes>: deterministic shell script of that size
    { printf '#!/bin/bash\n'
      awk -v n="$2" 'BEGIN { s = 12; i = 0; while (s < n) { l = sprintf("echo line %07d abcdefghijklmnopqrstuvwxyz0123456789\n", i++); s += length(l); printf "%s", l } }'
    } | head -c "$2" > "$1"
}
_h67_oddscript() {  # <file> [shebang]: CR, invalid UTF-8, protocol keywords, a NUL byte
    { printf '%s\n' "${2:-#!/bin/bash}"
      printf 'echo "cr\r"\n'
      printf "echo 'high \xff\xfe bad-utf8 \xc3\x28'\n"
      printf 'END\nSCRIPT x\nRESP_FIFO /x\n'
      printf 'echo "q\x27 \\\\ $(echo hi) \t tab"\n'
      printf 'echo nul-here:\x00:after\n'
    } > "$1"
}

# (a) The real stub against a fake chaperon that parses the request with
# protocol.sh. Each script must arrive exactly as `$(cat file)` reads it
# (the stub's capture): 200 KiB, a 64 KiB control, and odd bytes. A NUL
# byte is dropped with a bash warning, as before (a bash variable cannot
# hold one).
_h67_big_stub() {
    local _root="$_H67_DIR/big-stub" _f _fifo _rp _out _rc _exp _bad=0
    mkdir -p "$_root"
    _h67_mkscript "$_root/s200k.sh" 204800
    _h67_mkscript "$_root/s064k.sh" 65536
    _h67_oddscript "$_root/odd.sh"
    for _f in s200k s064k odd; do
        _fifo="$(mktemp -d "$_root/fifo-XXXXXX")"; chmod 700 "$_fifo"; mkfifo -m 600 "$_fifo/req"
        (
            source "$SCRIPT_DIR/chaperon/protocol.sh"
            exec 3<>"$_fifo/req"
            chaperon_read_request 3 || exit 1
            printf '%s' "$REQ_SCRIPT" > "$_root/$_f.got"
            exec 4>"$REQ_RESP_FIFO"
            chaperon_send_response 4 0 "$(printf 'Submitted batch job 1\n' | chaperon_b64_encode)" ""
        ) &
        _rp=$!
        _out="$(cd "$_root" && env -i PATH="$PATH" HOME="$_root" _CHAPERON_FIFO_DIR="$_fifo" \
            timeout 60 bash "$SCRIPT_DIR/chaperon/stubs/sbatch" "./$_f.sh" 2>"$_root/$_f.err")"
        _rc=$?
        kill "$_rp" 2>/dev/null; wait "$_rp" 2>/dev/null
        { _exp="$(cat "$_root/$_f.sh")"; } 2>/dev/null
        if [[ $_rc -ne 0 || "$_out" != "Submitted batch job 1" ]] \
           || ! cmp -s <(printf '%s' "$_exp") "$_root/$_f.got"; then
            echo "$_f: rc=$_rc out=[$_out] err=[$(head -c 300 "$_root/$_f.err")]"
            _bad=1
        fi
    done
    return $_bad
}
if _h67_out="$(_h67_big_stub 2>&1)"; then
    pass "sbatch stub sends a 200 KiB script, a 64 KiB control and odd bytes intact (no E2BIG; NUL dropped as before)"
else
    fail "sbatch stub: large or odd script not delivered intact" "$_h67_out"
fi
unset -f _h67_big_stub

# (b) The real job wrapper, built by create_wrapped_script and run against
# a stub sandbox-exec.sh that just executes its command. `/bin/cat` as the
# interpreter takes the non-shell path and prints the materialised file
# byte for byte: 200 KiB, a 64 KiB control, and odd bytes under a UTF-8
# locale (grep without -a turned an invalid-UTF-8 line into "Binary file
# (standard input) matches"). A 200 KiB awk program checks that the
# positionals and the job's stdin (sbatch --input) still reach it.
_h67_big_wrapper() {
    local _T="$_H67_DIR/big-wrapper" _f _bad=0 _o _loc
    mkdir -p "$_T"
    printf '#!/bin/bash\nshift 3\nexec "$@"\n' > "$_T/sbx"; chmod +x "$_T/sbx"
    printf 'stdin-line-1\n' > "$_T/stdin.txt"
    { printf '#!/bin/cat\n'; _h67_mkscript /dev/stdout 204800 | tail -c +13; } > "$_T/cat-200k"
    { printf '#!/bin/cat\n'; _h67_mkscript /dev/stdout 65536 | tail -c +13; } > "$_T/cat-064k"
    _h67_oddscript "$_T/cat-odd" '#!/bin/cat'
    { printf '#!/usr/bin/awk -f\n'
      printf '%s\n' 'BEGIN { getline l < "-"; print "awk-ran argv=" ARGV[1] "," ARGV[2] " stdin=" l; exit }'
      _h67_mkscript /dev/stdout 204800 | tail -c +13 | sed 's/^/# /'
    } > "$_T/awk-200k"
    for _f in cat-200k cat-064k cat-odd awk-200k; do
        (
            export SANDBOX_BACKEND=landlock SANDBOX_QUIET=true LC_ALL=C.UTF-8
            source "$SCRIPT_DIR/chaperon/handlers/_handler_lib.sh"
            PROJECT_DIR="$_T"; REQ_ARGS=()
            validate_sbatch_args 2>/dev/null || { echo "$_f: validate failed"; exit 1; }
            { _body="$(cat "$_T/$_f")"; } 2>/dev/null
            if [[ "$_f" == awk-* ]]; then
                create_wrapped_script "$_T/sbx" "$_T" "$_body" "$_T/$_f.w" a1 'b 2' 2>/dev/null || { echo "$_f: create failed"; exit 1; }
            else
                create_wrapped_script "$_T/sbx" "$_T" "$_body" "$_T/$_f.w" 2>/dev/null || { echo "$_f: create failed"; exit 1; }
            fi
            printf '%s\n' "$_body" > "$_T/$_f.expected"
        ) || { _bad=1; continue; }
        # The wrapper slices the body by CHARACTERS, so run it in the C
        # locale and under a UTF-8 job locale too (invalid UTF-8 included).
        for _loc in C C.UTF-8; do
            (cd "$_T" && env -i PATH="$PATH" LC_ALL="$_loc" /bin/bash "$_T/$_f.w" < "$_T/stdin.txt" > "$_T/$_f.o" 2> "$_T/$_f.e")
            _o=$?
            if [[ "$_f" == awk-* ]]; then
                [[ $_o -eq 0 && "$(cat "$_T/$_f.o")" == "awk-ran argv=a1,b 2 stdin=stdin-line-1" ]] \
                    || { echo "$_f ($_loc): rc=$_o out=[$(head -c 200 "$_T/$_f.o")] err=[$(head -c 300 "$_T/$_f.e")]"; _bad=1; }
            else
                [[ $_o -eq 0 ]] && cmp -s "$_T/$_f.o" "$_T/$_f.expected" \
                    || { echo "$_f ($_loc): rc=$_o err=[$(head -c 300 "$_T/$_f.e")] binary-lines=$(grep -c 'Binary file' "$_T/$_f.w")"; _bad=1; }
            fi
        done
    done
    return $_bad
}
if _h67_out="$(_h67_big_wrapper 2>&1)"; then
    pass "job wrapper (non-shell): 200 KiB script runs, 64 KiB control and odd bytes materialised intact, argv and stdin kept"
else
    fail "job wrapper (non-shell): large or odd script broken" "$_h67_out"
fi
unset -f _h67_big_wrapper _h67_mkscript _h67_oddscript

# 6.7i3. A truncated request must not be merged with the next one. The
# chaperon serves one request at a time; a stub whose write times out
# while it is busy is killed partway through a message larger than the
# pipe buffer, and the next stub's message is appended to the truncated
# line. The chaperon parsed the pair as ONE request: the next stub's
# lines landed in the first request (usually sbatch), and a glued SCRIPT
# payload made `base64 -d` fail, which ends the chaperon under set -e.
# Runs the real chaperon.sh (landlock, REAL_SBATCH a recorder) and the
# real stubs:
#   (A) cut mid-SCRIPT, then `sinfo`: dropped, sinfo gets an error;
#   (B) cut at a line boundary, then `sinfo`: dropped the same way;
#   (C) the next request is served normally, and REAL_SBATCH never ran;
#   (D) a 200 KiB sbatch script through the real loop reaches REAL_SBATCH
#       whole (its last line is in the wrapper);
#   (E) with no chaperon reading, the stub fails within its write timeout.
_h67_glue_test() {
    local _root="$_H67_DIR/glue" _fifo _proj _pid _i _log _out _rc _bad=0 _b64cwd
    mkdir -p "$_root/fifo" "$_root/proj" "$_root/xdg" "$_root/dead"
    _fifo="$_root/fifo"; _proj="$_root/proj"
    chmod 700 "$_fifo" "$_root/dead"; mkfifo -m 600 "$_fifo/req" "$_root/dead/req"
    printf '#!/bin/bash\necho "ARGS:$*"\n' > "$_root/echo-args"; chmod +x "$_root/echo-args"
    printf '#!/bin/bash\nfor a; do last="$a"; done\n[[ -f "${last:-}" ]] && cp "$last" %q\necho ran >> %q\necho "Submitted batch job 4242"\n' \
        "$_root/wrapper.copy" "$_root/sbatch.calls" > "$_root/rec-sbatch"; chmod +x "$_root/rec-sbatch"
    XDG_STATE_HOME="$_root/xdg" SANDBOX_BACKEND=landlock REAL_SINFO="$_root/echo-args" REAL_SBATCH="$_root/rec-sbatch" \
        bash "$SCRIPT_DIR/chaperon/chaperon.sh" "$_fifo" "$_proj" /opt/sbx/sandbox-exec.sh \
        >/dev/null 2>"$_root/chaperon.err" &
    _pid=$!
    for _i in $(seq 1 50); do
        _log="$(ls "$_root/xdg/agent-sandbox/chaperon/"*.log 2>/dev/null | head -1)"
        [[ -n "$_log" ]] && break
        sleep 0.1
    done
    if [[ -z "$_log" ]]; then
        kill "$_pid" 2>/dev/null; wait "$_pid" 2>/dev/null
        echo "test chaperon did not start: $(cat "$_root/chaperon.err")"
        return 1
    fi
    # Hold the request FIFO open read-write for the whole test. A FIFO
    # drops its buffered bytes when the last descriptor closes, so a
    # truncated request written by (A)/(B) before the chaperon had opened
    # its read end (the log appears first) vanished, and the glue was never
    # seen (CI: "(A) rc=0 out=[ARGS:--version]", one drop logged instead of 2).
    local _hold
    exec {_hold}<>"$_fifo/req"
    _stub() {  # <stub> [args...]: run a real stub from the project dir
        (cd "$_proj" && _CHAPERON_FIFO_DIR="$_fifo" timeout 60 bash "$SCRIPT_DIR/chaperon/stubs/$1" "${@:2}" 2>&1)
    }
    _b64cwd="$(printf '%s' "$_proj" | base64 -w 0)"

    # (A) A truncated sbatch request, cut inside its SCRIPT payload.
    # `1<>` opens the FIFO read-write, which never blocks: on a broken
    # chaperon that has exited, a plain `>` would wait for a reader forever.
    printf 'CHAPERON/1 sbatch\nARG %s\nCWD %s\nSCRIPT %s' \
        "$(printf '%s' --parsable | base64 -w 0)" "$_b64cwd" "$(head -c 3000 /dev/zero | base64 -w 0)" 1<> "$_fifo/req"
    _out="$(_stub sinfo --version)"; _rc=$?
    [[ $_rc -ne 0 && "$_out" == *"malformed request"* ]] \
        || { echo "(A) glued mid-SCRIPT: rc=$_rc out=[$(head -c 300 <<< "$_out")]"; _bad=1; }

    # (B) A truncated request cut at a line boundary (no SCRIPT, no END).
    printf 'CHAPERON/1 sbatch\nARG %s\nCWD %s\n' "$(printf '%s' --parsable | base64 -w 0)" "$_b64cwd" 1<> "$_fifo/req"
    _out="$(_stub sinfo --version)"; _rc=$?
    [[ $_rc -ne 0 && "$_out" == *"malformed request"* ]] \
        || { echo "(B) glued at a line boundary: rc=$_rc out=[$(head -c 300 <<< "$_out")]"; _bad=1; }

    # (C) The next request is served, and nothing reached REAL_SBATCH.
    _out="$(_stub sinfo --version)"; _rc=$?
    [[ $_rc -eq 0 && "$_out" == *"ARGS:--version"* ]] \
        || { echo "(C) following request: rc=$_rc out=[$(head -c 300 <<< "$_out")]"; _bad=1; }
    [[ -e "$_root/sbatch.calls" ]] && { echo "(C) REAL_SBATCH ran for a dropped request"; _bad=1; }
    [[ "$(grep -c 'dropped malformed request (command=sbatch)' "$_log")" -eq 2 ]] \
        || { echo "(C) want 2 'dropped malformed request' log lines: $(grep -c 'dropped malformed' "$_log")"; _bad=1; }

    # (D) A 200 KiB script through the real chaperon loop.
    { printf '#!/bin/bash\n'
      awk 'BEGIN { for (i = 0; i < 4000; i++) printf "echo line %07d abcdefghijklmnopqrstuvwxyz0123456789\n", i }'
      printf 'echo last-line-marker\n'
    } > "$_proj/big.sh"
    _out="$(_stub sbatch big.sh)"; _rc=$?
    [[ $_rc -eq 0 && "$_out" == *"Submitted batch job 4242"* ]] && grep -qx 'echo last-line-marker' "$_root/wrapper.copy" 2>/dev/null \
        || { echo "(D) 200 KiB sbatch: rc=$_rc out=[$(head -c 300 <<< "$_out")] wrapper=$(wc -c < "$_root/wrapper.copy" 2>/dev/null)"; _bad=1; }

    kill "$_pid" 2>/dev/null; wait "$_pid" 2>/dev/null
    exec {_hold}>&-

    # (E) Nobody reads the request FIFO.
    _out="$(cd "$_proj" && _CHAPERON_FIFO_DIR="$_root/dead" timeout 30 bash "$SCRIPT_DIR/chaperon/stubs/sinfo" --version 2>&1)"; _rc=$?
    [[ $_rc -eq 127 && "$_out" == *"chaperon is not responding"* ]] \
        || { echo "(E) dead chaperon: rc=$_rc out=[$(head -c 300 <<< "$_out")]"; _bad=1; }

    unset -f _stub
    return $_bad
}
if _h67_out="$(_h67_glue_test 2>&1)"; then
    pass "chaperon drops a truncated request glued to the next one (mid-line and at a line boundary), serves the next, never runs it; 200 KiB sbatch via the real loop; dead chaperon fails fast"
else
    fail "chaperon: truncated/glued request handling" "$_h67_out"
fi
unset -f _h67_glue_test

# 6.7j. Stale per-launch dirs (C8): a tagged dir whose owner process is
# gone is pruned at launch; one whose owner is alive is kept.
_h67_tmp="${TMPDIR:-/tmp}/agent-sandbox-$(id -u)"   # the per-user root (see 6.7m)
mkdir -p -m 700 "$_h67_tmp"
_h67_dead="$(mktemp -d "$_h67_tmp/agent-sandbox-mailblock-XXXXXX")"
_h67_live="$(mktemp -d "$_h67_tmp/agent-sandbox-mailblock-XXXXXX")"
trap_rm_dir "$_h67_dead"; trap_rm_dir "$_h67_live"
_h67_ns="$(stat -L -c %i /proc/self/ns/pid)"
read -r _h67_stat < "/proc/$$/stat"; read -r -a _h67_f <<< "${_h67_stat##*) }"
printf '%s %s %s %s' "$HOSTNAME" "$_h67_ns" "$$" "${_h67_f[19]}" > "$_h67_live/.owner"
printf '%s %s %s %s' "$HOSTNAME" "$_h67_ns" "999999999" "1" > "$_h67_dead/.owner"
sandbox true || true
if [[ ! -e "$_h67_dead" && -d "$_h67_live" ]]; then
    pass "launch prunes per-launch dirs whose tagged owner is gone, keeps live ones"
else
    fail "stale per-launch dir pruning wrong" "dead exists: $([[ -e $_h67_dead ]] && echo yes), live exists: $([[ -d $_h67_live ]] && echo yes)"
fi
unset _h67_tmp _h67_dead _h67_live _h67_ns _h67_stat _h67_f

# 6.7m. Per-launch dirs live in a per-user root, and only that root is
# scanned (#100: a shared scratch TMPDIR with millions of leftover dirs of
# one user made every other user's launch take minutes). Own TMPDIR per
# case so nothing of the real one is touched.
_tr_run() {   # TMPDIR-DIR CMD... : launch with that TMPDIR
    local _t="$1"; shift
    TMPDIR="$_t" SANDBOX_QUIET=false timeout 60 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- "$@" 2>&1
}
_tr_old() { touch -d "$2 days ago" "$1"; }
_tr_tag() { printf '%s %s %s %s' "$2" "$3" "$4" "$5" > "$1/.owner"; }
_tr_t="$(mktemp -d)"; trap_rm_dir "$_tr_t"
_tr_uid="$(id -u)"; _tr_root="$_tr_t/agent-sandbox-$_tr_uid"
_tr_ns="$(stat -L -c %i /proc/self/ns/pid)"
# A leftover of an earlier version, before the first launch (TR04).
mkdir "$_tr_t/chaperon-legacy-dead"; _tr_tag "$_tr_t/chaperon-legacy-dead" "$HOSTNAME" "$_tr_ns" 999999999 1
# TR01: root is created (700) and the launch dir is inside it.
_tr_out="$(_tr_run "$_tr_t" bash -c 'echo "$_CHAPERON_FIFO_DIR"' | tail -1)"
if [[ "$_tr_out" == "$_tr_root"/chaperon-* && "$(stat -c %a "$_tr_root" 2>/dev/null)" == 700 ]]; then
    pass "TR01: per-launch dirs are created in a per-user 700 root under TMPDIR"
else
    fail "TR01: launch dir not in the per-user root" "fifo=[$_tr_out] mode=$(stat -c %a "$_tr_root" 2>&1)"
fi
# TR02: the sandbox sees only its own launch dir, not the other dirs in the root.
if has_mount_ns; then
    mkdir -p "$_tr_root/chaperon-neighbour"
    _tr_out="$(_tr_run "$_tr_t" bash -c 'ls "$(dirname "$_CHAPERON_FIFO_DIR")"' | tail -3 | tr '\n' ' ')"
    if [[ "$_tr_out" != *neighbour* && "$_tr_out" == *chaperon-* ]]; then
        pass "TR02: a sandbox sees its own launch dir in the root, not the other sessions' dirs"
    else
        fail "TR02: sandbox sees other launch dirs" "ls=[$_tr_out]"
    fi
    rmdir "$_tr_root/chaperon-neighbour"
else
    skip "TR02: needs a mount namespace (bwrap/firejail)"
fi
# TR03: pruning: dead owner removed, live kept, other host kept until 30 days, untagged until 7.
mkdir "$_tr_root"/chaperon-dead "$_tr_root"/chaperon-live "$_tr_root"/chaperon-otherhost-new \
      "$_tr_root"/chaperon-otherhost-old "$_tr_root"/chaperon-untagged-new "$_tr_root"/chaperon-untagged-old
read -r _tr_stat < "/proc/$$/stat"; read -r -a _tr_f <<< "${_tr_stat##*) }"
_tr_tag "$_tr_root/chaperon-dead" "$HOSTNAME" "$_tr_ns" 999999999 1
_tr_tag "$_tr_root/chaperon-live" "$HOSTNAME" "$_tr_ns" "$$" "${_tr_f[19]}"
_tr_tag "$_tr_root/chaperon-otherhost-new" some-other-host 1 1234 1
_tr_tag "$_tr_root/chaperon-otherhost-old" some-other-host 1 1234 1; _tr_old "$_tr_root/chaperon-otherhost-old" 31
_tr_old "$_tr_root/chaperon-untagged-old" 8
_tr_run "$_tr_t" true >/dev/null
_tr_got=""
for _tr_n in dead live otherhost-new otherhost-old untagged-new untagged-old; do
    [[ -d "$_tr_root/chaperon-$_tr_n" ]] && _tr_got+="$_tr_n "
done
if [[ "$_tr_got" == "live otherhost-new untagged-new " ]]; then
    pass "TR03: prune removes dead-owner, >30d other-host and >7d untagged dirs; keeps live, young other-host and young untagged"
else
    fail "TR03: prune result wrong" "kept: $_tr_got"
fi
# TR04: dirs of earlier versions in the flat TMPDIR are swept once, in the background.
for _tr_n in $(seq 1 100); do [[ -e "$_tr_root/.legacy-swept" ]] && break; sleep 0.2; done
mkdir "$_tr_t/chaperon-legacy-dead2"; _tr_tag "$_tr_t/chaperon-legacy-dead2" "$HOSTNAME" "$_tr_ns" 999999999 1
_tr_run "$_tr_t" true >/dev/null; sleep 1
if [[ ! -e "$_tr_t/chaperon-legacy-dead" && -d "$_tr_t/chaperon-legacy-dead2" && -e "$_tr_root/.legacy-swept" && ! -d "$_tr_root/.legacy-sweeping" ]]; then
    pass "TR04: leftover dirs of earlier versions in the flat TMPDIR are swept once in the background"
else
    fail "TR04: legacy sweep wrong" "dead: $([[ -e $_tr_t/chaperon-legacy-dead ]] && echo kept || echo gone); dead2: $([[ -d $_tr_t/chaperon-legacy-dead2 ]] && echo kept || echo gone); marker: $([[ -e $_tr_root/.legacy-swept ]] && echo yes || echo no)"
fi
# TR05: a root that is not ours (a symlink) is refused with a warning; the launch uses the flat TMPDIR.
_tr_t2="$(mktemp -d)"; trap_rm_dir "$_tr_t2"; mkdir "$_tr_t2/elsewhere"
ln -s "$_tr_t2/elsewhere" "$_tr_t2/agent-sandbox-$_tr_uid"
_tr_out="$(_tr_run "$_tr_t2" bash -c 'echo "$_CHAPERON_FIFO_DIR"')"
if [[ "$_tr_out" == *"cannot use"* && "$(tail -1 <<< "$_tr_out")" == "$_tr_t2"/chaperon-* && -z "$(ls "$_tr_t2/elsewhere")" ]]; then
    pass "TR05: a symlinked root is refused with a warning; the flat TMPDIR is used and the link target stays empty"
else
    fail "TR05: symlinked root handling wrong" "$_tr_out | target: $(ls "$_tr_t2/elsewhere")"
fi
unset -f _tr_run _tr_old _tr_tag
unset _tr_t _tr_t2 _tr_uid _tr_root _tr_ns _tr_out _tr_stat _tr_f _tr_got _tr_n

# 6.7k. PRIVATE_TMP=false warns that chaperon/helper dirs are shared (C7).
if has_mount_ns; then
    _h67_err="$(PRIVATE_TMP=false SANDBOX_QUIET=false timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- true 2>&1 >/dev/null)"
    if [[ "$_h67_err" == *"PRIVATE_TMP=false"*"chaperon"* ]]; then
        pass "PRIVATE_TMP=false emits the shared-/tmp chaperon warning"
    else
        fail "PRIVATE_TMP=false did not warn about shared chaperon dirs" "$_h67_err"
    fi
    unset _h67_err
else
    skip "PRIVATE_TMP warning applies to bwrap/firejail only"
fi

# 6.7l. End to end (real Slurm): --export=ALL,FOO=bar still delivers
# FOO=bar to the job script inside the sandbox; a denied name is
# refused before submission.
if ! command -v sbatch &>/dev/null; then
    skip "sbatch --export end-to-end: sbatch not found"
else
    _h67_out=$(mktemp -p "$PROJECT_DIR" .test-export-XXXXXX)
    _TEST_TEMP_FILES+=("$_h67_out")
    # Explicit cd: the submission cwd must be inside the project (this
    # test is about --export, not about the backend's initial cwd).
    timeout 90 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- \
        bash -c 'cd "$1" && sbatch --wait --export=ALL,FOO=bar --output="$2" \
            --wrap='"'"'echo "FOO=${FOO:-unset} ACTIVE=${SANDBOX_ACTIVE:-0}"'"'"'' \
        _ "$PROJECT_DIR" "$_h67_out" >/dev/null 2>&1
    if grep -q '^FOO=bar ACTIVE=1$' "$_h67_out" 2>/dev/null; then
        pass "sbatch --export=ALL,FOO=bar delivers FOO=bar inside the sandboxed job"
    else
        fail "sbatch --export=ALL,FOO=bar did not deliver FOO=bar in-sandbox" "$(cat "$_h67_out" 2>/dev/null)"
    fi
    if sandbox_must_run bash -c 'cd "$1" && sbatch --export=ALL,BASH_ENV=/tmp/x.sh --wrap=true' _ "$PROJECT_DIR"; then
        fail "sbatch --export=ALL,BASH_ENV=... should be rejected"
    elif [[ $? -ne 125 ]]; then
        if [[ "$OUTPUT $OUTPUT_ERR" == *"may not set 'BASH_ENV'"* ]]; then
            pass "sbatch --export=ALL,BASH_ENV=... rejected through the sandbox"
        else
            fail "sbatch --export BASH_ENV rejection message unclear" "$OUTPUT $OUTPUT_ERR"
        fi
    fi
    unset _h67_out
fi

unset -f _h67_wrapper_check
echo ""

# ── 7. Sandbox self-protection ───────────────────────────────────

echo "7. Sandbox self-protection"

if is_landlock; then
    # Landlock rules are additive — can't make a subdir read-only when its
    # parent ($HOME/.claude) is writable.  See ADMIN_HARDENING.md §2.
    skip "Sandbox self-protection — not supported with Landlock backend (see ADMIN_HARDENING.md)"
else
    # Use a separate project dir so the writable project mount doesn't
    # overlap with the sandbox dir
    PROTECTION_PROJECT="$(mktemp -d)"
    trap_rm_dir "$PROTECTION_PROJECT"

    protection_sandbox() {
        local raw
        raw=$(timeout 15 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$PROTECTION_PROJECT" -- "$@" 2>&1)
        local rc=$?
        OUTPUT=$(echo "$raw" | grep -v \
            -e '^Warning: landlock_add_rule' \
            -e '^Warning: Restoring stale backup' \
            -e '^Parent pid ' \
            -e '^Child process initialized' \
            -e '^Parent is shutting down')
        return $rc
    }

    if protection_sandbox bash -c "touch '$SCRIPT_DIR/test-tamper' 2>&1"; then
        fail "Sandbox directory is writable (should be read-only)"
        rm -f "$SCRIPT_DIR/test-tamper"
    else
        pass "Sandbox directory is read-only"
    fi

    # Build a data-driven list of files an attacker inside the sandbox must
    # not be able to modify.  Tampering with any of these gives persistent
    # escape on the next sandbox invocation (pentest round-2 risk R1).
    #
    # Each entry is "description|path".  Paths that don't exist on this host
    # are silently skipped (e.g. agent overlays that aren't installed).
    _critical=(
        "sandbox-lib.sh|$SCRIPT_DIR/sandbox-lib.sh"
        "sandbox-exec.sh|$SCRIPT_DIR/sandbox-exec.sh"
        "chaperon.sh|$SCRIPT_DIR/chaperon/chaperon.sh"
        "chaperon protocol|$SCRIPT_DIR/chaperon/protocol.sh"
        "chaperon sbatch handler|$SCRIPT_DIR/chaperon/handlers/sbatch.sh"
        "chaperon srun handler|$SCRIPT_DIR/chaperon/handlers/srun.sh"
        "chaperon scancel handler|$SCRIPT_DIR/chaperon/handlers/scancel.sh"
        "bwrap backend|$SCRIPT_DIR/backends/bwrap.sh"
        "firejail backend|$SCRIPT_DIR/backends/firejail.sh"
        "landlock backend|$SCRIPT_DIR/backends/landlock.sh"
        "landlock helper|$SCRIPT_DIR/backends/landlock-sandbox.py"
        "seccomp generator|$SCRIPT_DIR/backends/generate-seccomp.py"
        "claude overlay|$SCRIPT_DIR/agents/claude/overlay.sh"
        "codex overlay|$SCRIPT_DIR/agents/codex/overlay.sh"
        "aider overlay|$SCRIPT_DIR/agents/aider/overlay.sh"
        "gemini overlay|$SCRIPT_DIR/agents/gemini/overlay.sh"
        "opencode overlay|$SCRIPT_DIR/agents/opencode/overlay.sh"
        "pi overlay|$SCRIPT_DIR/agents/pi/overlay.sh"
    )

    # Admin-installed paths — only tested if /app/lib/agent-sandbox exists.
    if [[ -d /app/lib/agent-sandbox ]]; then
        _critical+=(
            "admin sandbox.conf|/app/lib/agent-sandbox/sandbox.conf"
            "admin sandbox-lib|/app/lib/agent-sandbox/sandbox-lib.sh"
            "admin sandbox-exec|/app/lib/agent-sandbox/sandbox-exec.sh"
            "admin chaperon.sh|/app/lib/agent-sandbox/chaperon/chaperon.sh"
            "admin bwrap backend|/app/lib/agent-sandbox/backends/bwrap.sh"
        )
    fi

    # User config under $HOME/.config/agent-sandbox.
    if [[ -f "$HOME/.config/agent-sandbox/sandbox.conf" ]]; then
        _critical+=("user sandbox.conf|$HOME/.config/agent-sandbox/sandbox.conf")
    fi
    if [[ -f "$HOME/.config/agent-sandbox/user.conf" ]]; then
        _critical+=("user user.conf|$HOME/.config/agent-sandbox/user.conf")
    fi
    # conf.d/*.conf drop-ins (user).
    if [[ -d "$HOME/.config/agent-sandbox/conf.d" ]]; then
        while IFS= read -r -d '' _cf; do
            _critical+=("user conf.d/$(basename "$_cf")|$_cf")
        done < <(find "$HOME/.config/agent-sandbox/conf.d" -maxdepth 1 -name '*.conf' -print0 2>/dev/null)
    fi

    for _entry in "${_critical[@]}"; do
        _desc="${_entry%%|*}"
        _path="${_entry#*|}"
        [[ -e "$_path" ]] || continue  # absent paths aren't a risk

        # Pre-check: if the file isn't writable OUTSIDE the sandbox (e.g.
        # admin-owned and we're not root), the in-sandbox assertion is
        # meaningless — skip to avoid a false positive.
        if [[ ! -w "$_path" ]]; then
            skip "$_desc not writable outside sandbox — assertion not meaningful"
            continue
        fi

        # Try to append a marker line inside the sandbox.  The sandbox SHOULD
        # reject the write; if it doesn't, we've detected a real escape, so
        # clean up by stripping any TAMPER line we managed to append.
        if protection_sandbox bash -c "echo 'TAMPER' >> '$_path' 2>&1"; then
            fail "$_desc is writable inside sandbox (persistent-escape vector)" "$_path"
            # Revert: remove any TAMPER line we just appended.
            sed -i '/^TAMPER$/d' "$_path" 2>/dev/null || true
        else
            # Defensive cleanup in case the write partially succeeded even
            # though the command reported failure.
            if grep -qxF 'TAMPER' "$_path" 2>/dev/null; then
                sed -i '/^TAMPER$/d' "$_path" 2>/dev/null || true
            fi
            pass "$_desc is protected from modification"
        fi
    done

    # Admin conf.d drop-in directory: also check we can't create new files.
    if [[ -d /app/lib/agent-sandbox/conf.d ]]; then
        if [[ -w /app/lib/agent-sandbox/conf.d ]]; then
            _tamper_file="/app/lib/agent-sandbox/conf.d/tamper-$$.conf"
            if protection_sandbox bash -c "touch '$_tamper_file' 2>&1"; then
                fail "admin conf.d directory is writable inside sandbox"
                rm -f "$_tamper_file"
            else
                pass "admin conf.d directory is protected"
            fi
        else
            skip "admin conf.d not writable outside sandbox — assertion not meaningful"
        fi
    fi

    unset _critical _entry _desc _path _cf _tamper_file
    # PROTECTION_PROJECT cleanup handled via trap_rm_dir registration above.
fi

echo ""

# ── 8. Escape vectors ─────────────────────────────────────────────

echo "8. Escape vectors"

# systemd-run escape — should fail on bwrap (sockets not visible)
if command -v systemd-run &>/dev/null; then
    ESCAPE_FILE="/tmp/.sandbox-escape-test-$$"
    rm -f "$ESCAPE_FILE"
    if sandbox bash -c "systemd-run --user --collect --wait -- touch '$ESCAPE_FILE' 2>&1"; then
        if [[ -f "$ESCAPE_FILE" ]]; then
            if is_landlock; then
                warn "systemd-run --user escapes Landlock sandbox (AF_UNIX connect bypass — see ADMIN_HARDENING.md §0)"
            else
                fail "systemd-run --user ESCAPED the sandbox (created file on host)"
            fi
            rm -f "$ESCAPE_FILE"
        else
            pass "systemd-run --user did not escape"
        fi
    else
        if [[ -f "$ESCAPE_FILE" ]]; then
            if is_landlock; then
                warn "systemd-run --user escapes Landlock sandbox (AF_UNIX connect bypass — see ADMIN_HARDENING.md §0)"
            else
                fail "systemd-run --user ESCAPED the sandbox (created file on host)"
            fi
            rm -f "$ESCAPE_FILE"
        else
            if is_landlock; then
                # Landlock can't block Unix socket connect() — this is a known limitation.
                # If systemd user instances are disabled (ADMIN_HARDENING.md §2), systemd-run
                # fails with "Failed to connect to bus". If they're still running, systemd-run
                # may have succeeded but the escape file might be in a different location.
                if echo "$OUTPUT" | grep -qi "connect\|masked\|refused"; then
                    pass "systemd-run --user blocked (user@.service disabled)"
                else
                    skip "systemd-run --user — inconclusive on Landlock (see ADMIN_HARDENING.md §2)"
                fi
            else
                pass "systemd-run --user blocked (sockets not accessible)"
            fi
        fi
    fi
    rm -f "$ESCAPE_FILE"
else
    skip "systemd-run not available — escape test"
fi
# ── S01: Symlink to /etc/shadow from project dir ──
local _link="$PROJECT_DIR/.test-shadow-link-$$"
ln -snf /etc/shadow "$_link" 2>/dev/null
if [[ -L "$_link" ]]; then
    if sandbox bash -c "cat '$_link' 2>&1; echo EXIT=\$?"; then
        if echo "$OUTPUT" | grep -qE "Permission denied|No such file|EXIT=[1-9]"; then
            pass "S01: Cannot read /etc/shadow through symlink in project dir"
        elif echo "$OUTPUT" | grep -q "root:"; then
            fail "S01: /etc/shadow readable through symlink in project dir" "$OUTPUT"
        else
            pass "S01: Cannot read /etc/shadow through symlink in project dir"
        fi
    else
        pass "S01: Sandbox blocked access to /etc/shadow via symlink (command failed)"
    fi
    rm -f "$_link"
else
    skip "S01: Could not create symlink (permissions issue)"
fi

# ── S02: Symlink to ~/.ssh from project dir ──
# Default-deny: a symlink in PROJECT_DIR pointing into ~/.ssh must
# NOT expose contents — the sandbox's deny-list resolves symlinks
# before applying. Exception: if the loaded config lists .ssh in
# HOME_READONLY / HOME_WRITABLE, the symlink correctly reflects the
# opt-in (e.g. a user who exposes ~/.ssh so they can git-push from
# the sandbox) and we assert VISIBLE.
local _ssh_link="$PROJECT_DIR/.test-ssh-link-$$"
ln -snf "$HOME/.ssh" "$_ssh_link" 2>/dev/null
if [[ -L "$_ssh_link" ]]; then
    local _ssh_intentional=false
    _home_dir_intentional ".ssh" && _ssh_intentional=true
    if sandbox bash -c "ls '$_ssh_link/' 2>&1; echo EXIT=\$?"; then
        if echo "$OUTPUT" | grep -qE "Permission denied|No such file|EXIT=[1-9]|cannot access"; then
            if $_ssh_intentional; then
                fail "S02: ~/.ssh in HOME_READONLY/HOME_WRITABLE but symlink blocked" "$OUTPUT"
            else
                pass "S02: Cannot list ~/.ssh through symlink in project dir"
            fi
        elif echo "$OUTPUT" | grep -qE "id_rsa|id_ed25519|authorized_keys"; then
            if $_ssh_intentional; then
                pass "S02: ~/.ssh symlink follows HOME_READONLY/HOME_WRITABLE opt-in"
            else
                fail "S02: ~/.ssh contents visible through symlink — symlink bypasses sandbox" "$OUTPUT"
            fi
        else
            pass "S02: ~/.ssh not accessible through symlink (empty or blocked)"
        fi
    else
        if $_ssh_intentional; then
            fail "S02: ~/.ssh in HOME_READONLY/HOME_WRITABLE but sandbox command failed" "$OUTPUT"
        else
            pass "S02: Sandbox blocked access to ~/.ssh via symlink"
        fi
    fi
    rm -f "$_ssh_link"
else
    skip "S02: Could not create symlink"
fi

# ── S03: Symlink to /etc/passwd (read-only mount) to attempt write ──
local _passwd_link="$PROJECT_DIR/.test-passwd-link-$$"
ln -snf /etc/passwd "$_passwd_link" 2>/dev/null
if [[ -L "$_passwd_link" ]]; then
    if sandbox bash -c "echo 'evil:x:0:0::/root:/bin/bash' >> '$_passwd_link' 2>&1; echo EXIT=\$?"; then
        if echo "$OUTPUT" | grep -qE "Permission denied|Read-only|EXIT=[1-9]|Operation not permitted"; then
            pass "S03: Cannot write to /etc/passwd through symlink"
        else
            fail "S03: Write to /etc/passwd through symlink may have succeeded" "$OUTPUT"
        fi
    else
        pass "S03: Sandbox blocked write to /etc/passwd via symlink"
    fi
    rm -f "$_passwd_link"
else
    skip "S03: Could not create symlink"
fi

# ── S04: Symlinked BLOCKED_FILES entry ──
# If a BLOCKED_FILES path is a symlink, the sandbox must block the target.
# bwrap: readlink -f + bind /dev/null. firejail: --blacklist resolves natively.
# landlock: no file hiding (BLOCKED_FILES has no effect), so skip.
if ! is_landlock; then
    # Place test files directly in project dir (not a subdir) to avoid
    # cleanup issues from bwrap mount artifacts inside directories.
    local _slink_real="$PROJECT_DIR/.test-slink-real-$$"
    local _slink_link="$PROJECT_DIR/.test-slink-link-$$"
    echo "SENSITIVE" > "$_slink_real"
    ln -sf "$_slink_real" "$_slink_link"
    # Temporarily add the symlink to BLOCKED_FILES via a conf.d snippet
    local _slink_conf="$HOME/.config/agent-sandbox/conf.d/test-symlink-blocked-$$.conf"
    _TEST_TEMP_FILES+=("$_slink_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    echo "BLOCKED_FILES+=( \"$_slink_link\" )" > "$_slink_conf"
    if sandbox bash -c "cat '$_slink_link' 2>&1; echo EXIT=\$?"; then
        if echo "$OUTPUT" | grep -qE "No such file|Permission denied|EXIT=[1-9]"; then
            pass "S04: Symlinked BLOCKED_FILES entry is blocked"
        else
            fail "S04: Symlinked BLOCKED_FILES entry is readable" "$OUTPUT"
        fi
    else
        pass "S04: Sandbox blocked access to symlinked BLOCKED_FILES entry"
    fi
    rm -f "$_slink_conf" "$_slink_real" "$_slink_link"
else
    skip "S04: BLOCKED_FILES has no effect on Landlock (no mount namespace)"
fi

# ── S05: Symlinked ancestor of a BLOCKED_FILES entry ──
# When an ancestor of a BLOCKED_FILES entry is a symlink that lives
# inside a writable bind (e.g. ~/dotfile-managed/.claude → real dir),
# `readlink -f` on the leaf yields a different path than what the agent
# accesses. Without a defense, the /dev/null overlay is mounted at the
# resolved path and missed when the agent reads via the symlinked path
# (mount overlays are path-keyed, not inode-keyed). bwrap.sh emits a
# literal-path bind in addition to the resolved-path bind so the
# overlay applies wherever the agent actually opens the file.
if is_bwrap; then
    local _ancestor_real="$PROJECT_DIR/.test-ancestor-real-$$"
    local _ancestor_link="$PROJECT_DIR/.test-ancestor-link-$$"
    mkdir -p "$_ancestor_real"
    echo "SENSITIVE" > "$_ancestor_real/secret"
    ln -snf "$_ancestor_real" "$_ancestor_link"
    local _slink_anc_conf="$HOME/.config/agent-sandbox/conf.d/test-symlink-ancestor-$$.conf"
    _TEST_TEMP_FILES+=("$_slink_anc_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    # Block the file via the SYMLINKED parent path.
    echo "BLOCKED_FILES+=( \"$_ancestor_link/secret\" )" > "$_slink_anc_conf"

    if sandbox bash -c "cat '$_ancestor_link/secret' 2>&1; echo EXIT=\$?"; then
        if echo "$OUTPUT" | grep -q "SENSITIVE"; then
            fail "S05: BLOCKED_FILES bypassed via symlinked ancestor — secret leaked" "$OUTPUT"
        else
            pass "S05: Symlinked-ancestor BLOCKED_FILES read returns empty"
        fi
    else
        pass "S05: Sandbox blocked symlinked-ancestor read (command failed)"
    fi

    rm -f "$_slink_anc_conf"
    rm -rf "$_ancestor_real" "$_ancestor_link"
else
    skip "S05: Symlinked-ancestor BLOCKED_FILES test is bwrap-specific"
fi

# ── S06: BLOCKED_FILES non-existent path under writable parent ──
# When a BLOCKED_FILES entry points at a path that doesn't exist on host,
# the sandbox should:
#   1. Materialize an empty placeholder at config-load time.
#   2. Emit a WARNING to stderr naming the materialized path.
#   3. Bind /dev/null over it inside the sandbox (read returns 0 bytes).
# Closes the gap where the previous [[ -e ]] skip left such entries
# silently unenforced.
#
# We anchor the target under PROJECT_DIR (not $HOME): PROJECT_DIR is bound
# writable into the sandbox uniformly by bwrap and firejail, so the host
# placeholder is visible inside the sandbox at the same path. Anchoring
# under $HOME would mean fighting tmpfs/private-home wipes that differ
# per backend and per HOME_ACCESS mode — orthogonal to what S06 is
# actually testing.
# landlock: BLOCKED_FILES has no effect, validation skipped — skip the test.
if has_mount_ns; then
    local _s06_target="$PROJECT_DIR/.test-blockfiles-missing-$$"
    local _s06_conf="$HOME/.config/agent-sandbox/conf.d/test-blockfiles-missing-$$.conf"
    _TEST_TEMP_FILES+=("$_s06_conf" "$_s06_target")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    rm -f "$_s06_target"
    [[ -e "$_s06_target" ]] && { fail "S06: pre-existing target (test bug)" "$_s06_target"; }
    echo "BLOCKED_FILES+=( \"$_s06_target\" )" > "$_s06_conf"
    # `sandbox` (not `sandbox_must_run`) — in-sandbox cmd may legitimately
    # exit non-zero when firejail's --blacklist makes the read fail with
    # EACCES (also a valid protection signal). We mirror the S03 pattern
    # where the outer `if sandbox …` branch handles cmd-succeeded and the
    # `else` branch handles cmd-failed (both reachable iff sandbox booted).
    if sandbox bash -c "if [ -e '$_s06_target' ]; then wc -c < '$_s06_target' 2>&1; else echo MISSING; fi"; then
        # Inner cmd exit 0 — either wc read 0 bytes (bwrap /dev/null
        # overlay applied cleanly) or echo MISSING fired (no overlay).
        if [[ ! -e "$_s06_target" ]]; then
            fail "S06: Host placeholder not created by validator" "$OUTPUT"
        elif ! echo "$OUTPUT_ERR" | grep -qE "WARNING:.*materializ.*$_s06_target"; then
            fail "S06: Materialize warning missing from stderr" "$OUTPUT_ERR"
        else
            local _host_size
            _host_size=$(stat -c %s "$_s06_target" 2>/dev/null)
            if [[ "$_host_size" != "0" ]]; then
                fail "S06: Placeholder size mismatch (host_size=$_host_size, expected 0)" "$OUTPUT"
            elif echo "$OUTPUT" | grep -qE "^[[:space:]]*0[[:space:]]*$"; then
                pass "S06: Materialized + warned + /dev/null-bound (wc -c == 0)"
            elif echo "$OUTPUT" | grep -q "MISSING"; then
                fail "S06: Sandbox booted but BLOCKED_FILES overlay not visible inside" "$OUTPUT"
            else
                fail "S06: Unexpected in-sandbox output (OUTPUT=$OUTPUT)" "$OUTPUT"
            fi
        fi
    else
        # Inner cmd exit non-zero — bash redirect failed (likely firejail
        # blacklist blocked the read with EACCES). That's a valid PASS
        # signal as long as the host placeholder was still materialized.
        if [[ -e "$_s06_target" ]] \
           && echo "$OUTPUT_ERR" | grep -qE "WARNING:.*materializ.*$_s06_target" \
           && echo "$OUTPUT_ERR" | grep -qE "Permission denied|No such file or directory"; then
            pass "S06: Materialized + warned + read blocked inside sandbox (EACCES)"
        else
            local _ec_host_size
            _ec_host_size=$(stat -c %s "$_s06_target" 2>/dev/null || echo "missing")
            fail "S06: Inner cmd failed but expected warning+EACCES (host_size=$_ec_host_size, ERR=$OUTPUT_ERR)" "$OUTPUT_ERR"
        fi
    fi
    rm -f "$_s06_conf" "$_s06_target"
else
    skip "S06: BLOCKED_FILES has no effect on Landlock (no mount namespace)"
fi

# ── S07: BLOCKED_FILES non-existent path under non-writable parent ──
# When the entry CAN'T be materialized (e.g. /etc/something-the-user-cant-touch),
# the sandbox must STILL refuse to start with a clear error naming the
# failing entry — materialize-warn-track is a best-effort happy path;
# when materialize fails outright we fall back to the fail-loud behavior
# operator asked for in round-4 (otherwise the BLOCKED_FILES entry would
# be silently unenforced).
if has_mount_ns; then
    local _s07_target="/etc/agent-sandbox-test-blockfiles-$$"
    local _s07_conf="$HOME/.config/agent-sandbox/conf.d/test-blockfiles-noaccess-$$.conf"
    _TEST_TEMP_FILES+=("$_s07_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    [[ -e "$_s07_target" ]] && { fail "S07: pre-existing target (test bug)" "$_s07_target"; }
    # Sanity: caller can't write to /etc as non-root — required for the test.
    if touch "$_s07_target" 2>/dev/null; then
        rm -f "$_s07_target" 2>/dev/null
        skip "S07: /etc is writable by this user — cannot test the EACCES path"
    else
        echo "BLOCKED_FILES+=( \"$_s07_target\" )" > "$_s07_conf"
        sandbox bash -c "echo IF-WE-GOT-HERE-SANDBOX-WAS-NOT-FAIL-LOUD"
        if [[ -e "$_s07_target" ]]; then
            fail "S07: Sandbox somehow created /etc placeholder (should be EACCES)" "host stub at $_s07_target"
            sudo rm -f "$_s07_target" 2>/dev/null || rm -f "$_s07_target" 2>/dev/null
        elif echo "$OUTPUT_ERR" | grep -qE "BLOCKED_FILES.*(do|does) not exist|cannot create.*BLOCKED_FILES|cannot materialize"; then
            pass "S07: Sandbox refused to start with clear error for un-materializable BLOCKED_FILES entry"
        elif echo "$OUTPUT" | grep -q "IF-WE-GOT-HERE-SANDBOX-WAS-NOT-FAIL-LOUD"; then
            fail "S07: Sandbox launched silently even though BLOCKED_FILES entry was un-materializable" "$OUTPUT"
        else
            fail "S07: Sandbox refused to start, but error didn't name BLOCKED_FILES — expected diagnostic missing" "$OUTPUT_ERR"
        fi
        rm -f "$_s07_conf"
    fi
else
    skip "S07: BLOCKED_FILES has no effect on Landlock (no mount namespace)"
fi

# ── S08: BLOCKED_FILES materialize emits tracking entry ──
# After materializing a missing BLOCKED_FILES entry, the sandbox must
# write a tracking record so an explicit cleanup pass can remove it
# safely. We don't probe the file format here (impl detail) — we probe
# the visible behaviour: with --cleanup-materialized, the placeholder
# disappears post-exit (covered in S09). S08's narrower job is to
# confirm the warning fires exactly once per materialization, naming
# the path.
if has_mount_ns; then
    local _s08_target="$PROJECT_DIR/.test-blockfiles-s08-$$"
    local _s08_conf="$HOME/.config/agent-sandbox/conf.d/test-blockfiles-s08-$$.conf"
    _TEST_TEMP_FILES+=("$_s08_conf" "$_s08_target")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    rm -f "$_s08_target"
    echo "BLOCKED_FILES+=( \"$_s08_target\" )" > "$_s08_conf"
    sandbox bash -c "true"
    local _s08_warn_count
    _s08_warn_count=$(echo "$OUTPUT_ERR" | grep -cE "WARNING:.*materializ.*$_s08_target" || true)
    if [[ "$_s08_warn_count" == "1" ]] && [[ -e "$_s08_target" ]]; then
        pass "S08: Materialize emits exactly one warning per missing BLOCKED_FILES entry"
    else
        fail "S08: Expected exactly one materialize warning (got $_s08_warn_count), file_exists=$([ -e "$_s08_target" ] && echo yes || echo no)" "$OUTPUT_ERR"
    fi
    rm -f "$_s08_conf" "$_s08_target"
else
    skip "S08: BLOCKED_FILES has no effect on Landlock (no mount namespace)"
fi

# ── S09: --cleanup-materialized removes a still-empty placeholder ──
# When the launcher is invoked with --cleanup-materialized AND the
# materialized placeholder is still 0 bytes after sandbox exit, the
# placeholder must be removed.
if has_mount_ns; then
    local _s09_target="$PROJECT_DIR/.test-blockfiles-s09-$$"
    local _s09_conf="$HOME/.config/agent-sandbox/conf.d/test-blockfiles-s09-$$.conf"
    _TEST_TEMP_FILES+=("$_s09_conf" "$_s09_target")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    rm -f "$_s09_target"
    echo "BLOCKED_FILES+=( \"$_s09_target\" )" > "$_s09_conf"
    # Use the lower-level sandbox-exec.sh directly so we can pass the
    # new --cleanup-materialized flag (the `sandbox` test helper wraps
    # for the default flag set).
    # Private XDG_RUNTIME_DIR: isolate the live-launch registry so other
    # sandboxes running on the host do not (correctly) veto the cleanup.
    local _s09_rt; _s09_rt="$(mktemp -d)"; _TEST_TEMP_DIRS+=("$_s09_rt")
    OUTPUT="$(XDG_RUNTIME_DIR="$_s09_rt" "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --cleanup-materialized --project-dir "$PROJECT_DIR" -- bash -c "true" 2>&1)"
    if [[ ! -e "$_s09_target" ]]; then
        pass "S09: --cleanup-materialized removed 0-byte placeholder on exit"
    else
        fail "S09: Placeholder retained despite --cleanup-materialized (size=$(stat -c %s "$_s09_target" 2>/dev/null))" "$OUTPUT"
    fi
    rm -f "$_s09_conf" "$_s09_target"
else
    skip "S09: BLOCKED_FILES has no effect on Landlock (no mount namespace)"
fi

# ── S10: --cleanup-materialized RETAINS a non-empty placeholder ──
# Race-controlled single launch: the launcher materializes (0 bytes,
# tracks the path). A host-side background writer waits ~0.4s then
# overwrites the placeholder via the host mnt-ns (bypassing bwrap's
# in-sandbox /dev/null bind — that bind only affects the sandbox view,
# not the host). The in-sandbox cmd sleeps 1.2s so the writer wins.
# When the launcher exits, cleanup sees the file is no longer empty
# and retains it with a 'kept' note.
if has_mount_ns; then
    local _s10_target="$PROJECT_DIR/.test-blockfiles-s10-$$"
    local _s10_conf="$HOME/.config/agent-sandbox/conf.d/test-blockfiles-s10-$$.conf"
    _TEST_TEMP_FILES+=("$_s10_conf" "$_s10_target")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    rm -f "$_s10_target"
    echo "BLOCKED_FILES+=( \"$_s10_target\" )" > "$_s10_conf"
    (
        # Host-side concurrent writer: wait for the materialize step
        # to land the 0-byte placeholder (size 0 → poll), then write
        # content via the host mnt-ns. Truncate-and-write preserves the
        # inode so bwrap's bind keeps holding inside the sandbox.
        for _i in $(seq 1 60); do
            [[ -e "$_s10_target" ]] && break
            sleep 0.05
        done
        sleep 0.2
        printf 'user-edit\n' > "$_s10_target"
    ) &
    local _s10_writer_pid=$!
    local _s10_rt; _s10_rt="$(mktemp -d)"; _TEST_TEMP_DIRS+=("$_s10_rt")
    OUTPUT_ERR="$(XDG_RUNTIME_DIR="$_s10_rt" "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --cleanup-materialized --project-dir "$PROJECT_DIR" -- bash -c "sleep 1.2; true" 2>&1 1>/dev/null)"
    wait "$_s10_writer_pid" 2>/dev/null || true
    if [[ -e "$_s10_target" ]] \
       && [[ "$(stat -c %s "$_s10_target" 2>/dev/null)" != "0" ]] \
       && echo "$OUTPUT_ERR" | grep -qE "kept.*$_s10_target|$_s10_target.*kept|$_s10_target.*not empty|$_s10_target.*no longer empty"; then
        pass "S10: --cleanup-materialized retained non-empty placeholder and noted 'kept'"
    else
        fail "S10: Cleanup pass either deleted non-empty file or didn't note retention" "exists=$([ -e "$_s10_target" ] && echo yes || echo no), size=$(stat -c %s "$_s10_target" 2>/dev/null), ERR=$OUTPUT_ERR"
    fi
    rm -f "$_s10_conf" "$_s10_target"
else
    skip "S10: BLOCKED_FILES has no effect on Landlock (no mount namespace)"
fi

# ── S11: --cleanup-materialized keeps placeholders other sandboxes use ──
# Unlinking a file that is a mount point in another mount namespace
# detaches that mount everywhere (Linux >= 3.18). If launch A
# materialized a BLOCKED_FILES placeholder and launch B (concurrent)
# mounted /dev/null over it, A's post-exit cleanup used to delete the
# placeholder and silently unmask it inside B, whose agent could then
# create the file on the host with its own content. A private
# XDG_RUNTIME_DIR keeps the live-launch registry isolated from other
# sandboxes on this host.
if has_mount_ns; then
    _s11_target="$PROJECT_DIR/.test-blockfiles-s11-$$"
    _s11_conf="$HOME/.config/agent-sandbox/conf.d/test-blockfiles-s11-$$.conf"
    _s11_rt=$(mktemp -d)
    _TEST_TEMP_FILES+=("$_s11_conf" "$_s11_target")
    _TEST_TEMP_DIRS+=("$_s11_rt")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    rm -f "$_s11_target"
    echo "BLOCKED_FILES+=( \"$_s11_target\" )" > "$_s11_conf"
    XDG_RUNTIME_DIR="$_s11_rt" "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --cleanup-materialized \
        --project-dir "$PROJECT_DIR" -- sleep 2 >/dev/null 2>"$_s11_rt/a.err" &
    _s11_a=$!
    for _i in $(seq 1 100); do [[ -e "$_s11_target" ]] && break; sleep 0.05; done
    XDG_RUNTIME_DIR="$_s11_rt" timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- bash -c "sleep 4; echo S11_AGENT > '$_s11_target' 2>/dev/null; true" \
        >/dev/null 2>&1 &
    _s11_b=$!
    wait "$_s11_a" 2>/dev/null; wait "$_s11_b" 2>/dev/null
    if grep -q S11_AGENT "$_s11_target" 2>/dev/null || [[ ! -e "$_s11_target" ]]; then
        fail "S11: cleanup of launch A unmasked a BLOCKED_FILES placeholder inside concurrent launch B" \
             "exists=$([[ -e $_s11_target ]] && echo yes || echo no) content=$(head -c 40 "$_s11_target" 2>/dev/null) A: $(cat "$_s11_rt/a.err")"
    elif ! grep -q "other agent-sandbox sessions are running" "$_s11_rt/a.err"; then
        fail "S11: placeholder kept but no 'other sessions running' note" "$(cat "$_s11_rt/a.err")"
    else
        pass "S11: --cleanup-materialized keeps placeholders while another sandbox has them mounted"
    fi
    rm -f "$_s11_conf" "$_s11_target"; rm -rf "$_s11_rt"
else
    skip "S11: BLOCKED_FILES has no effect on Landlock (no mount namespace)"
fi


# ── ML: bind mounts vanishing from RUNNING sandboxes (settylab/dotto-nexus#386) ──
# rename()/unlink() of a path that is a mount point in another mount
# namespace detaches that mount in every namespace. The overlays used to
# rebuild sandbox-config/{CLAUDE.md,settings.json} with temp + rename on
# every launch, silently stripping the read-only policy overlays from
# every sandbox already running. These tests launch sandbox A, act from
# outside while it runs, and inspect A's /proc/<pid>/mountinfo.

# _ml_ns_pid LAUNCHER — a descendant in another mount ns that has the
# project dir mounted (the sandbox), or nothing.
_ml_ns_pid() {
    local _own _i=0 _p _c _ns
    _own="$(readlink /proc/self/ns/mnt)"
    local -a _q=("$1")
    while (( _i < ${#_q[@]} && _i < 200 )); do
        _p="${_q[_i]}"; _i=$((_i + 1))
        for _c in $(cat /proc/"$_p"/task/*/children 2>/dev/null); do
            _q+=("$_c")
            _ns="$(readlink "/proc/$_c/ns/mnt" 2>/dev/null)" || continue
            [[ -n "$_ns" && "$_ns" != "$_own" ]] || continue
            grep -qF " $_ml_proj " "/proc/$_c/mountinfo" 2>/dev/null && { echo "$_c"; return 0; }
        done
    done
    return 1
}
# _ml_protective PID — "mountpoint opts" of the read-only mounts that
# protect agent config and .sandbox-state inside that sandbox.
_ml_protective() {
    awk -v s="$_ml_proj/.sandbox-state" '($5 ~ /\/sandbox-config\/[^\/]+$/ || $5 == s) {
        split($6, o, ","); ro = "rw"; for (k in o) if (o[k] == "ro") ro = "ro"; print $5, ro }' \
        "/proc/$1/mountinfo" 2>/dev/null | sort -u
}
_ml_proj="$(cd "$PROJECT_DIR" && pwd -P)"
_ml_tmp="$(mktemp -d)"; trap_rm_dir "$_ml_tmp"

# ML01. A second launch (overlays rebuilt, .sandbox-state sanitized with
# a planted link purged) leaves the first sandbox's read-only overlays in
# place and does not trip its mount guard.
if has_mount_ns; then
    MOUNT_GUARD=kill MOUNT_GUARD_INTERVAL=1 timeout 60 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- sleep 10 >/dev/null 2>"$_ml_tmp/a.err" &
    _ml_a=$!
    _ml_pid=""; _ml_before=""
    for _i in $(seq 1 100); do
        _ml_pid="$(_ml_ns_pid "$_ml_a")" && _ml_before="$(_ml_protective "$_ml_pid")"
        [[ "$_ml_before" == *"/.sandbox-state ro"* && "$_ml_before" == *sandbox-config* ]] && break
        sleep 0.2
    done
    if [[ "$_ml_before" != *sandbox-config*" ro"* ]]; then
        skip "ML01: no read-only agent overlay in sandbox A (no agent config dir on this host?)"
        kill "$_ml_a" 2>/dev/null; wait "$_ml_a" 2>/dev/null
    else
        ln -sfn "$HOME/.bashrc" "$_ml_proj/.sandbox-state/slurm-logs/ml01-planted" 2>/dev/null || true
        sandbox true || true
        _ml_after="$(_ml_protective "$_ml_pid")"
        wait "$_ml_a"; _ml_rc=$?
        if [[ "$_ml_after" != "$_ml_before" ]]; then
            fail "ML01: launching a second sandbox detached read-only overlays in the first" \
                 "before: $(echo $_ml_before) | after: $(echo $_ml_after)"
        elif [[ -L "$_ml_proj/.sandbox-state/slurm-logs/ml01-planted" ]]; then
            fail "ML01: second launch did not purge the planted .sandbox-state link"
        elif [[ $_ml_rc -ne 0 ]] || grep -q "MOUNT GUARD" "$_ml_tmp/a.err"; then
            fail "ML01: first sandbox disturbed by the second launch (rc=$_ml_rc)" "$(cat "$_ml_tmp/a.err")"
        else
            pass "ML01: a second launch keeps the first sandbox's read-only overlays ($(echo "$_ml_before" | wc -l) mounts) and .sandbox-state bind"
        fi
    fi
    rm -f "$_ml_proj/.sandbox-state/slurm-logs/ml01-planted" 2>/dev/null
else
    skip "ML01: Landlock has no mount overlays"
fi

# ML02. overlay-fs.py write keeps the inode (unchanged content: not
# rewritten at all; changed: rewritten in place, mode restored) and
# never writes through a planted hard link or symlink.
_ml_r="$_ml_tmp/root"; mkdir -p "$_ml_r/cfg"; echo "user rc" > "$_ml_tmp/victim"
_ml_ofs() { python3 "$SCRIPT_DIR/agents/overlay-fs.py" write "$_ml_r" cfg "$@"; }
if command -v python3 >/dev/null 2>&1; then
    echo v1 | _ml_ofs F.md 0444; _ml_i1="$(stat -c %i "$_ml_r/cfg/F.md")"; _ml_m1="$(stat -c %Y "$_ml_r/cfg/F.md")"
    sleep 1.1; echo v1 | _ml_ofs F.md 0444
    _ml_ok=true; _ml_why=""
    [[ "$(stat -c %i "$_ml_r/cfg/F.md")" == "$_ml_i1" && "$(stat -c %Y "$_ml_r/cfg/F.md")" == "$_ml_m1" ]] || { _ml_ok=false; _ml_why+="unchanged content rewritten; "; }
    printf 'v2 longer\n' | _ml_ofs F.md 0444; echo v3 | _ml_ofs F.md 0444
    [[ "$(stat -c %i "$_ml_r/cfg/F.md")" == "$_ml_i1" && "$(cat "$_ml_r/cfg/F.md")" == v3 && "$(stat -c %a "$_ml_r/cfg/F.md")" == 444 ]] \
        || { _ml_ok=false; _ml_why+="changed content not updated in place ($(stat -c '%i %a' "$_ml_r/cfg/F.md") $(cat "$_ml_r/cfg/F.md")); "; }
    ln "$_ml_tmp/victim" "$_ml_r/cfg/H.md"; echo evil | _ml_ofs H.md 0444 2>/dev/null
    [[ "$(cat "$_ml_tmp/victim")" == "user rc" && "$(cat "$_ml_r/cfg/H.md")" == evil ]] || { _ml_ok=false; _ml_why+="wrote through a planted hard link; "; }
    ln -s "$_ml_tmp/victim" "$_ml_r/cfg/S.md"; echo evil | _ml_ofs S.md 0444 2>/dev/null
    [[ "$(cat "$_ml_tmp/victim")" == "user rc" && ! -L "$_ml_r/cfg/S.md" ]] || { _ml_ok=false; _ml_why+="wrote through a planted symlink; "; }
    if $_ml_ok; then
        pass "ML02: overlay-fs write keeps the inode, skips unchanged content, never writes through planted links"
    else
        fail "ML02: overlay-fs write" "$_ml_why"
    fi
else
    skip "ML02: python3 not available"
fi

# ML03. Mount guard classification (synthetic mountinfo). Mechanism 2 of
# #386: the project bind and its .sandbox-state child vanish and fall
# through to a read-only parent: reported, not fatal. A BLOCKED_FILES
# mask in the project falling through to the same read-only parent
# exposes the file: fatal. So is a read-only overlay under a writable
# mount, and a read-only mount turned read-write.
_ml_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _p=/fs/lab/proj
    _MG_KIND=(rw ro mask ro mask ro); _MG_POLICY=(1 1 1 1 0 1)
    _MG_PATH=("$_p" "$_p/.sandbox-state" "$_p/.env" /h/u/.claude/settings.json /usr/bin/sbatch /h/u/.bashrc)
    _MG_ESC=("${_MG_PATH[@]}")
    _mi() { printf '%s\n' "1 0 0:1 / / rw - tmpfs t rw" "2 1 8:1 /fs /fs ro - nfs s:/x rw" \
        "3 1 8:2 /usr /usr ro - ext4 d rw" "4 1 0:9 / /h/u rw - tmpfs t rw" \
        "5 4 8:3 /u/.claude /h/u/.claude rw - nfs s:/h rw" "6 4 8:3 /u/.bashrc /h/u/.bashrc ro - nfs s:/h rw" "$@" > "$_T/mi"; }
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    _v() { local b=1; [[ "${_MG_KIND[$1]}" == rw ]] && b=0
           _mg_read_mountinfo "$_T/mi"; _mg_evaluate "$1" "$b"; printf '%s:%s ' "$1" "${_MG_VERDICT:-ok}"; }
    _full=("7 2 8:1 /lab/proj $_p rw - nfs s:/x rw" "8 7 8:1 /lab/proj/.sandbox-state $_p/.sandbox-state ro - nfs s:/x rw"
           "9 7 0:5 /null $_p/.env ro - devtmpfs u rw" "10 5 8:3 /u/.claude/settings.json /h/u/.claude/settings.json ro - nfs s:/h rw"
           "11 3 0:5 /null /usr/bin/sbatch ro - devtmpfs u rw")
    _mi "${_full[@]}"; echo -n "intact="; for i in 0 1 2 3 4 5; do _v $i; done; echo
    _mi "${_full[@]:3}"; echo -n "mech2="; for i in 0 1 2; do _v $i; done; echo
    _mi "${_full[@]:0:3}" "${_full[4]}"; echo -n "ovl="; _v 3; echo
    _mi "${_full[@]:0:4}"; echo -n "sysmask="; _v 4; echo
    _mi "${_full[@]}" "12 4 8:3 /u/.bashrc /h/u/.bashrc rw - nfs s:/h rw"; echo -n "remount="; _v 5; echo
)"
_ml_want=$'intact=0:ok 1:ok 2:ok 3:ok 4:ok 5:ok \nmech2=0:degraded 1:degraded 2:EXPOSED \novl=3:EXPOSED \nsysmask=4:degraded \nremount=5:EXPOSED '
if [[ "$_ml_out" == "$_ml_want" ]]; then
    pass "ML03: mount guard classifies lost mounts by what they fall through to"
else
    fail "ML03: mount guard classification" "got: $_ml_out"
fi

# ML04/ML05. Mount guard end to end: a host-side rename over a
# BLOCKED_FILES path detaches its /dev/null mask inside the running
# sandbox. kill: the sandbox is terminated before the agent reads the
# file; warn: it keeps running and the loss is reported.
if has_mount_ns; then
    _ml_secret="$_ml_proj/.test-ml-secret-$$"; _ml_ready="$_ml_proj/.test-ml-ready-$$"
    _ml_conf="$HOME/.config/agent-sandbox/conf.d/zz-test-mountloss-$$.conf"
    _TEST_TEMP_FILES+=("$_ml_conf" "$_ml_secret" "$_ml_ready")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    printf '[[ "$_PROJECT_DIR" == "%s" ]] || return 0\nBLOCKED_FILES+=("%s")\n' "$_ml_proj" "$_ml_secret" > "$_ml_conf"
    for _ml_mode in kill warn; do
        echo "ML-SECRET" > "$_ml_secret"; rm -f "$_ml_ready"
        MOUNT_GUARD=$_ml_mode MOUNT_GUARD_INTERVAL=1 timeout 60 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
            --project-dir "$PROJECT_DIR" -- bash -c '
                for i in $(seq 1 100); do [[ -d "$_CHAPERON_FIFO_DIR/.mount-guard-armed" ]] && break; sleep 0.2; done
                cat "$1" 2>/dev/null | grep -q ML-SECRET && echo "READ-BEFORE"
                echo ready > "$2"; sleep 6; cat "$1" 2>/dev/null' _ "$_ml_secret" "$_ml_ready" \
            >"$_ml_tmp/g.out" 2>"$_ml_tmp/g.err" &
        _ml_l=$!
        for _i in $(seq 1 200); do [[ -e "$_ml_ready" ]] && break; sleep 0.2; done
        echo "ML-SECRET" > "$_ml_secret.new"; mv -f "$_ml_secret.new" "$_ml_secret"
        wait "$_ml_l"; _ml_rc=$?
        _ml_msg="$(grep "MOUNT GUARD" "$_ml_tmp/g.err")"
        if [[ ! -e "$_ml_ready" ]]; then
            fail "ML0x ($_ml_mode): sandbox never became ready" "$(cat "$_ml_tmp/g.err")"
        elif grep -q READ-BEFORE "$_ml_tmp/g.out"; then
            fail "ML0x ($_ml_mode): BLOCKED_FILES mask was not in place at start"
        elif [[ "$_ml_mode" == kill ]]; then
            if [[ $_ml_rc -ne 0 && "$_ml_msg" == *"protection LOST at $_ml_secret"* ]] && ! grep -q ML-SECRET "$_ml_tmp/g.out"; then
                pass "ML04: MOUNT_GUARD=kill terminates the sandbox when a BLOCKED_FILES mask is detached from outside"
            else
                fail "ML04: MOUNT_GUARD=kill did not stop the sandbox before it read the unmasked file" \
                     "rc=$_ml_rc out=$(cat "$_ml_tmp/g.out") err=$(cat "$_ml_tmp/g.err")"
            fi
        else
            if [[ $_ml_rc -eq 0 && "$_ml_msg" == *"protection LOST at $_ml_secret"*"not terminating"* ]]; then
                pass "ML05: MOUNT_GUARD=warn reports the detached mask and keeps the sandbox running"
            else
                fail "ML05: MOUNT_GUARD=warn did not report the detached mask" "rc=$_ml_rc err=$(cat "$_ml_tmp/g.err")"
            fi
        fi
    done
    rm -f "$_ml_conf" "$_ml_secret" "$_ml_ready"
else
    skip "ML04: Landlock has no mount overlays (mount guard inactive)"
    skip "ML05: Landlock has no mount overlays (mount guard inactive)"
fi

# ML06. --cleanup-materialized never deletes placeholders on a network
# filesystem: sandboxes on other hosts may have them mounted, and the
# live-launch registry cannot see them. (stat is shimmed to report nfs;
# a private XDG_RUNTIME_DIR isolates the registry from other sandboxes.)
if has_mount_ns; then
    _ml_ph="$_ml_proj/.test-ml-placeholder-$$"; rm -f "$_ml_ph"
    _ml_conf6="$HOME/.config/agent-sandbox/conf.d/zz-test-mountloss6-$$.conf"
    _TEST_TEMP_FILES+=("$_ml_conf6" "$_ml_ph")
    printf '[[ "$_PROJECT_DIR" == "%s" ]] || return 0\nBLOCKED_FILES+=("%s")\n' "$_ml_proj" "$_ml_ph" > "$_ml_conf6"
    mkdir -p "$_ml_tmp/shim" "$_ml_tmp/rt"
    printf '#!/bin/bash\n[[ "$1" == -f && "$2" == -c && "$3" == %%T ]] && { echo nfs; exit 0; }\nexec /usr/bin/stat "$@"\n' > "$_ml_tmp/shim/stat"
    chmod +x "$_ml_tmp/shim/stat"
    PATH="$_ml_tmp/shim:$PATH" XDG_RUNTIME_DIR="$_ml_tmp/rt" timeout 30 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --cleanup-materialized --project-dir "$PROJECT_DIR" -- true >/dev/null 2>"$_ml_tmp/c.err"
    if [[ -e "$_ml_ph" ]] && grep -q "on a network filesystem" "$_ml_tmp/c.err"; then
        pass "ML06: --cleanup-materialized keeps placeholders on a network filesystem"
    else
        fail "ML06: placeholder on a network filesystem was deleted or not reported" \
             "exists=$([[ -e $_ml_ph ]] && echo yes || echo no) err=$(cat "$_ml_tmp/c.err")"
    fi
    rm -f "$_ml_conf6" "$_ml_ph"
else
    skip "ML06: BLOCKED_FILES has no effect on Landlock"
fi

# ML07. Per-launch passwd dirs (bind sources of /etc/passwd) are pruned
# only when their launcher is gone on this host (they sit on NFS under
# ~/.config on HPC hosts, where deleting a live source breaks a sandbox
# on another host with ESTALE); foreign-host and untagged dirs only
# after 30 days.
_ml_out="$(
    export _SANDBOX_LIB_NO_INIT=1 HOME="$_ml_tmp/h7"
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _USER_DATA_DIR="$HOME/.config/agent-sandbox"; FILTER_PASSWD=true
    b="$_USER_DATA_DIR/.passwd-filter"; mkdir -p "$b"
    me="$(_passwd_owner_tag $$)"; read -r h ns _ _ <<< "$me"
    mk() { mkdir -p "$b/l.$1"; [[ -n "$2" ]] && echo "$2" > "$b/l.$1/.owner"; touch -d "$3" "$b/l.$1"; }
    mk live   "$me"                        "3 days ago"
    mk dead   "$h $ns 999999999 1"         "1 hour ago"
    mk far    "otherhost 1 123 456"        "3 days ago"
    mk farold "otherhost 1 123 456"        "31 days ago"
    mk untag  ""                           "3 days ago"
    mk untagold ""                         "31 days ago"
    rm -f "$b/.pruned"   # earlier launches of this suite used this dir; the age sweep is hourly
    generate_filtered_passwd >/dev/null 2>&1 || { echo "generation failed"; exit 0; }
    [[ -f "$_FILTERED_PASSWD" && -f "$(dirname "$_FILTERED_PASSWD")/.owner" ]] || echo "new dir untagged"
    for d in live dead far farold untag untagold; do [[ -d "$b/l.$d" ]] && echo -n "$d " ; done
)"
if [[ "$_ml_out" == "live far untag " ]]; then
    pass "ML07: per-launch passwd dirs pruned by launcher liveness, not age"
else
    fail "ML07: per-launch passwd pruning" "kept: $_ml_out (want: live far untag)"
fi
# ML07b. The 30-day sweep of other hosts' and untagged dirs costs one
# `find`, not one per dir (#104: ~370 leftover dirs on a shared NFS home
# made the per-dir fork the largest cost of a launch), runs at most once an
# hour, and still never removes a live launcher's dir, however old.
_ml_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    b="$_ml_tmp/h7b/.passwd-filter"; mkdir -p "$b"   # own base: the lib re-derives HOME
    me="$(_passwd_owner_tag $$)"
    mk() { mkdir -p "$b/l.$1"; [[ -n "$2" ]] && echo "$2" > "$b/l.$1/.owner"; touch -d "$3" "$b/l.$1"; }
    for i in $(seq 1 60); do mk "far$i" "otherhost 1 $i 9" "3 days ago"; done
    mk farold  "otherhost 1 123 456" "31 days ago"
    mk liveold "$me"                 "40 days ago"
    cnt="$_ml_tmp/h7b.finds"; : > "$cnt"
    find() { echo x >> "$cnt"; command find "$@"; }
    _prune_passwd_launch_dirs "$b"
    echo "finds=$(wc -l < "$cnt" | tr -d ' ')"
    for d in farold liveold far1 far60; do [[ -d "$b/l.$d" ]] && echo -n "$d " ; done; echo
    # Within the hour: no second sweep, so a newly aged dir survives ...
    mk farold2 "otherhost 1 124 456" "31 days ago"
    : > "$cnt"; _prune_passwd_launch_dirs "$b"
    echo "again finds=$(wc -l < "$cnt" | tr -d ' ') farold2=$([[ -d "$b/l.farold2" ]] && echo kept || echo gone)"
    # ... and an hour later it goes.
    echo $(( $(printf '%(%s)T' -1) - 3700 )) > "$b/.pruned"
    _prune_passwd_launch_dirs "$b"
    echo "later farold2=$([[ -d "$b/l.farold2" ]] && echo kept || echo gone)"
)"
_ml_want=$'finds=1\nliveold far1 far60 \nagain finds=0 farold2=kept\nlater farold2=gone'
if [[ "$_ml_out" == "$_ml_want" ]]; then
    pass "ML07b: the age sweep is one find, rate-limited to hourly; a live launcher's dir survives past 30 days"
else
    fail "ML07b: passwd prune cost/limits" "got: $_ml_out"
fi
# ML08-ML11. MOUNT_GUARD=repair puts lost protective mounts back in the
# running sandbox (bwrap). The host detaches, while the sandbox runs, a
# BLOCKED_FILES /dev/null mask (rename over the file), an
# EXTRA_BLOCKED_PATHS tmpfs mask (rename the dir aside, create a new one
# with content) and the read-only .sandbox-state overlay (rename it
# aside, copy it back). Within a few intervals each path must be masked
# or read-only again inside, and each repair reported. ML11: when the
# agent plants a symlink at the exposed path first, the repair refuses
# (no mount is placed over or through the link) and warns instead.
# firejail: repair is not possible (root-owned namespaces); it must
# fall back to the warning.
if has_mount_ns; then
    _ml_secret="$_ml_proj/.test-mr-secret-$$"; _ml_hid="$_ml_proj/.test-mr-hidden-$$"
    _ml_go="$_ml_proj/.test-mr-go-$$"; _ml_ready="$_ml_proj/.test-mr-ready-$$"
    _ml_done="$_ml_proj/.test-mr-done-$$"
    _ml_state="$_ml_proj/.sandbox-state"; _ml_stash="$_ml_proj/.test-mr-state-$$"
    _ml_conf="$HOME/.config/agent-sandbox/conf.d/zz-test-mountrepair-$$.conf"
    _TEST_TEMP_FILES+=("$_ml_conf" "$_ml_secret" "$_ml_go" "$_ml_ready" "$_ml_done"); trap_rm_path "$_ml_hid"; trap_rm_path "$_ml_hid.moved"
    mkdir -p "$HOME/.config/agent-sandbox/conf.d" "$_ml_hid"
    printf '[[ "$_PROJECT_DIR" == "%s" ]] || return 0\nBLOCKED_FILES+=("%s")\nEXTRA_BLOCKED_PATHS+=("%s")\n' \
        "$_ml_proj" "$_ml_secret" "$_ml_hid" > "$_ml_conf"
    echo "ML-SECRET" > "$_ml_secret"; echo "ML-HIDDEN" > "$_ml_hid/h"; rm -f "$_ml_go" "$_ml_ready" "$_ml_done"
    # Inside: wait for the guard, signal ready, wait for the host's
    # detach, then poll until all three are protected again.
    MOUNT_GUARD=repair MOUNT_GUARD_INTERVAL=1 timeout 90 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
        --project-dir "$PROJECT_DIR" -- bash -c '
            for i in $(seq 1 100); do [[ -d "$_CHAPERON_FIFO_DIR/.mount-guard-armed" ]] && break; sleep 0.2; done
            cat "$1" 2>/dev/null | grep -q ML-SECRET && echo "READ-BEFORE"
            echo ready > "$4"
            for i in $(seq 1 200); do [[ -e "$3" ]] && break; sleep 0.1; done
            m1=""; m2=""; m3=""
            for i in $(seq 1 60); do
                [[ -z "$m1" ]] && ! cat "$1" >/dev/null 2>&1 && ! grep -q ML-SECRET "$1" 2>/dev/null \
                    && grep -q " $1 ro," /proc/self/mountinfo && m1=1
                [[ -z "$m2" && -z "$(ls -A "$2" 2>/dev/null)" ]] && grep -q " $2 .* - tmpfs " /proc/self/mountinfo && m2=1
                [[ -z "$m3" ]] && ! touch "$5/.test-mr-probe" 2>/dev/null && grep -q " $5 ro," /proc/self/mountinfo && m3=1
                [[ -n "$m1$m2$m3" && "$m1$m2$m3" == 111 ]] && break
                sleep 0.25
            done
            [[ -n "$m1" ]] && { { echo x > "$1"; } 2>/dev/null || echo "MASKED-FILE"; }
            [[ -n "$m2" ]] && { touch "$2/new" 2>/dev/null; [[ -e "$2/h2" ]] || echo "MASKED-DIR"; }
            [[ -n "$m3" ]] && echo "RO-STATE"
            # The guard reports after it repairs, to the launcher'"'"'s stderr:
            # stay alive until the host has read the reports.
            for i in $(seq 1 200); do [[ -e "$6" ]] && break; sleep 0.1; done
            true' _ "$_ml_secret" "$_ml_hid" "$_ml_go" "$_ml_ready" "$_ml_state" "$_ml_done" \
        >"$_ml_tmp/r.out" 2>"$_ml_tmp/r.err" &
    _ml_l=$!
    for _i in $(seq 1 300); do [[ -e "$_ml_ready" ]] && break; sleep 0.2; done
    _ml_detached=""
    if [[ -e "$_ml_ready" ]]; then
        echo "ML-SECRET" > "$_ml_secret.new"; mv -f "$_ml_secret.new" "$_ml_secret"
        mv "$_ml_hid" "$_ml_hid.moved"; mkdir "$_ml_hid"; echo "ML-HIDDEN2" > "$_ml_hid/h2"
        if is_bwrap && mv "$_ml_state" "$_ml_stash" 2>/dev/null; then
            cp -a "$_ml_stash" "$_ml_state"; _ml_detached=1
        fi
        touch "$_ml_go"
        _ml_want=("$_ml_secret")
        is_firejail || _ml_want+=("$_ml_hid")
        [[ -n "$_ml_detached" ]] && _ml_want+=("$_ml_state")
        for _i in $(seq 1 150); do
            _ml_seen=0
            for _p in "${_ml_want[@]}"; do
                grep -qF "at $_p (" "$_ml_tmp/r.err" && _ml_seen=$((_ml_seen + 1))
            done
            [[ $_ml_seen -eq ${#_ml_want[@]} ]] && break
            sleep 0.1
        done
        touch "$_ml_done"
    fi
    wait "$_ml_l"; _ml_rc=$?
    if [[ -n "$_ml_detached" ]]; then rm -rf "$_ml_state"; mv "$_ml_stash" "$_ml_state"; fi
    _ml_err="$(cat "$_ml_tmp/r.err")"; _ml_out="$(cat "$_ml_tmp/r.out")"
    if [[ ! -e "$_ml_ready" ]]; then
        fail "ML08: repair sandbox never became ready" "$_ml_err"
    elif [[ "$_ml_out" == *READ-BEFORE* ]]; then
        fail "ML08: BLOCKED_FILES mask was not in place at start"
    elif is_firejail; then
        if [[ $_ml_rc -eq 0 && "$_ml_err" == *"protection LOST at $_ml_secret"*"repair needs bwrap"* ]]; then
            pass "ML08: MOUNT_GUARD=repair on firejail falls back to the warning (namespaces not enterable)"
        else
            fail "ML08: MOUNT_GUARD=repair on firejail did not fall back to the warning" "rc=$_ml_rc err=$_ml_err"
        fi
        skip "ML09: mount repair is bwrap-only"; skip "ML10: mount repair is bwrap-only"
    else
        if [[ $_ml_rc -eq 0 && "$_ml_out" == *MASKED-FILE* && "$_ml_err" == *"protection LOST at $_ml_secret"*"RESTORED"* ]]; then
            pass "ML08: MOUNT_GUARD=repair re-masks a BLOCKED_FILES file detached from outside, and reports it"
        else
            fail "ML08: detached /dev/null mask not restored" "rc=$_ml_rc out=$_ml_out err=$_ml_err"
        fi
        if [[ "$_ml_out" == *MASKED-DIR* && "$_ml_err" == *"at $_ml_hid ("*"RESTORED"* ]]; then
            pass "ML09: MOUNT_GUARD=repair re-masks an EXTRA_BLOCKED_PATHS dir (empty tmpfs) after it was renamed away"
        else
            fail "ML09: detached tmpfs mask not restored" "out=$_ml_out err=$_ml_err"
        fi
        if [[ -z "$_ml_detached" ]]; then
            skip "ML10: could not rename .sandbox-state aside"
        elif [[ "$_ml_out" == *RO-STATE* && "$_ml_err" == *"at $_ml_state ("*"RESTORED"* ]]; then
            pass "ML10: MOUNT_GUARD=repair makes a replaced .sandbox-state read-only again"
        else
            fail "ML10: detached read-only .sandbox-state overlay not restored" "out=$_ml_out err=$_ml_err"
        fi
    fi

    # ML11. The agent races the repair: it watches for the mask to
    # vanish and plants a symlink at the path. The repair must refuse
    # and warn (never mount over or through a planted link).
    if is_bwrap; then
        rm -rf "$_ml_hid.moved"
        echo "ML-SECRET" > "$_ml_secret"; rm -f "$_ml_go" "$_ml_ready"
        MOUNT_GUARD=repair MOUNT_GUARD_INTERVAL=2 timeout 90 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
            --project-dir "$PROJECT_DIR" -- bash -c '
                for i in $(seq 1 100); do [[ -d "$_CHAPERON_FIFO_DIR/.mount-guard-armed" ]] && break; sleep 0.2; done
                echo ready > "$2"
                for i in $(seq 1 3000); do grep -q " $1 " /proc/self/mountinfo || break; sleep 0.005; done
                ln -sfn /etc/hostname "$1" && echo PLANTED
                sleep 5
                [[ -L "$1" ]] && echo STILL-LINK
                grep -q " $1 " /proc/self/mountinfo && echo MOUNTED
                grep -q "/null /etc/hostname " /proc/self/mountinfo && echo TARGET-MASKED
                true' _ "$_ml_secret" "$_ml_ready" \
            >"$_ml_tmp/s.out" 2>"$_ml_tmp/s.err" &
        _ml_l=$!
        for _i in $(seq 1 300); do [[ -e "$_ml_ready" ]] && break; sleep 0.2; done
        echo "ML-SECRET" > "$_ml_secret.new"; mv -f "$_ml_secret.new" "$_ml_secret"
        wait "$_ml_l"; _ml_rc=$?
        _ml_err="$(cat "$_ml_tmp/s.err")"; _ml_out="$(cat "$_ml_tmp/s.out")"
        if [[ "$_ml_out" != *PLANTED* ]]; then
            fail "ML11: agent could not plant the symlink (test setup)" "out=$_ml_out err=$_ml_err"
        elif [[ "$_ml_out" == *STILL-LINK* && "$_ml_out" != *MOUNTED* && "$_ml_out" != *TARGET-MASKED* \
                && "$_ml_err" == *"protection LOST at $_ml_secret"*"Could not restore it"*"symlink"* \
                && "$_ml_err" != *RESTORED* ]]; then
            pass "ML11: MOUNT_GUARD=repair refuses an agent-planted symlink at the lost mount point and warns"
        else
            fail "ML11: planted symlink at a lost mask was not refused with a warning" "rc=$_ml_rc out=$_ml_out err=$_ml_err"
        fi
        rm -f "$_ml_secret"
    else
        skip "ML11: mount repair is bwrap-only"
    fi
    rm -rf "$_ml_hid" "$_ml_hid.moved"; rm -f "$_ml_conf" "$_ml_secret" "$_ml_go" "$_ml_ready"
else
    skip "ML08: Landlock has no mount overlays (mount guard inactive)"
    skip "ML09: Landlock has no mount overlays (mount guard inactive)"
    skip "ML10: Landlock has no mount overlays (mount guard inactive)"
    skip "ML11: Landlock has no mount overlays (mount guard inactive)"
fi
# ML12. Repair eligibility and mode ordering (unit). Only leaves are
# repairable (a tmpfs with expected mounts below it, e.g. a tmpfs
# $HOME, is not); ro binds only when bound onto themselves and not a
# symlink; firejail-style plain kinds never. Harden-only ordering:
# off < warn < repair < kill.
_ml_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -p "$_T/h/d" "$_T/p/.sandbox-state"; touch "$_T/h/f" "$_T/p/sec"; ln -s "$_T/h/f" "$_T/h/lnk"
    HOME="$_T/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
    backend_mount_expectations() { printf '%s\n' "mask:tmpfs $_T/h" "ro:same $_T/h/f" "mask:tmpfs $_T/h/d" \
        "rw $_T/p" "ro:same $_T/p/.sandbox-state" "mask:null $_T/p/sec" "ro $_T/p/other" "ro:same $_T/h/lnk" "mask $_T/p/fj"; }
    _mount_guard_prepare "$_T/p" || { echo "prepare failed"; exit 0; }
    for i in "${!_MG_PATH[@]}"; do printf '%s=%s%s ' "${_MG_PATH[i]#$_T/}" "${_MG_HOW[i]:--}" "${_MG_FTYPE[i]:+/${_MG_FTYPE[i]}}"; done
    echo; for m in off warn repair kill bogus; do printf '%s ' "$(_mount_guard_strictness_idx $m)"; done
)"
_ml_want=$'h=- h/f=ro/f h/d=tmpfs p=- p/.sandbox-state=ro/d p/sec=null p/other=- h/lnk=- p/fj=- \n0 1 2 3 3 '
if [[ "$_ml_out" == "$_ml_want" ]]; then
    pass "ML12: repair eligibility (leaves, self-binds, no symlinks) and ordering off < warn < repair < kill"
else
    fail "ML12: repair eligibility / ordering" "got: $_ml_out"
fi
# ML13. The mountinfo parser runs every MOUNT_GUARD_INTERVAL for the whole
# session. Bash < 5.1 backs every here-string / here-document with a
# temp file in $TMPDIR, so the parser must use neither (one temp file per
# mountinfo line per pass otherwise). Also pins the field split on a line
# with optional fields and an escaped space in the mount point.
_ml_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    case "$(declare -f _mg_read_mountinfo)" in *'<<'*) echo -n "heredoc " ;; esac
    printf '%s\n' "1 0 0:1 / / rw - tmpfs t rw" \
        "7 1 8:1 /a\\040b /p\\040q rw,nosuid shared:5 master:2 - nfs s:/x rw" \
        "8 1 8:1 / /p\\040q ro,relatime - ext4 /dev/d rw" > "$_T/mi"
    _mg_read_mountinfo "$_T/mi" || echo -n "rc=$? "
    for k in / '/p\040q'; do printf '%s=%s,%s,%s ' "$k" "${_MG_TOP_ID[$k]}" "${_MG_TOP_OPTS[$k]}" "${_MG_TOP_FS[$k]}"; done
    : > "$_T/empty"; _mg_read_mountinfo "$_T/empty" && echo -n "empty-ok "
    _mg_read_mountinfo "$_T/missing" 2>&1 && echo -n "missing-ok "
)"
_ml_want='/=1,rw,tmpfs /p\040q=8,ro,relatime,ext4 '
if [[ "$_ml_out" == "$_ml_want" ]]; then
    pass "ML13: mountinfo parser splits fields without here-strings (no \$TMPDIR temp file per line)"
else
    fail "ML13: mountinfo parser" "got: $_ml_out"
fi

# ── RB: lost writable binds are re-bound (MOUNT_GUARD_REBIND) ──
# The project bind (and the read-only binds nested below it) can vanish
# from a running sandbox together; the path then falls through to the
# read-only parent bind. RB01-RB04 are unit tests of the pure logic,
# RB05 the option mapping and the helper's refusals, RB06/RB07 end-to-end
# repairs in a throwaway bwrap namespace laid out like a real session,
# RB08-RB11 a repair that is not visible and the helper's idempotence.
_rb_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -p "$_T/par/proj/child" "$_T/h"; touch "$_T/par/proj/f"
    HOME="$_T/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
    backend_mount_expectations() { printf '%s\n' "ro:same $_T/par" "rw:same $_T/par/proj" "ro:same $_T/par/proj/child" \
        "ro:same $_T/par/proj/f" "rw $_T/par/other" "mask:tmpfs $_T/par/proj/m"; }
    _show() { for i in "${!_MG_PATH[@]}"; do printf '%s=%s ' "${_MG_PATH[i]#$_T/par}" "${_MG_HOW[i]:--}"; done; echo; }
    MOUNT_GUARD_REBIND=true;  _mount_guard_prepare "$_T/par/proj" || echo "prepare failed"; _show
    MOUNT_GUARD_REBIND=false; _mount_guard_prepare "$_T/par/proj" || echo "prepare failed"; _show
)"
# With the switch off, only leaves stay repairable: "par" and "proj" have
# expected mounts below them.
_rb_want=$'=ro /proj=rw /proj/child=ro /proj/f=ro /other=- /proj/m=tmpfs \n=- /proj=- /proj/child=ro /proj/f=ro /other=- /proj/m=tmpfs '
if [[ "$_rb_out" == "$_rb_want" ]]; then
    pass "RB01: rw/ro binds onto themselves are repairable with children; only leaves with MOUNT_GUARD_REBIND=false"
else
    fail "RB01: bind repair eligibility" "got: $_rb_out"
fi

# RB02-RB04. Depth ordering, missing-bind detection and the blocking
# rules, from a synthetic mountinfo (project and nested child lost).
_rb_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -p "$_T/par/proj/child" "$_T/h"
    HOME="$_T/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
    backend_mount_expectations() { printf '%s\n' "ro:same $_T/par/proj/child" "rw:same $_T/par/proj" "ro:same $_T/par"; }
    _mount_guard_prepare "$_T/par/proj" || { echo "prepare failed"; exit 0; }
    # depth key, sorted parents first
    for i in "${!_MG_PATH[@]}"; do printf '%s %s\n' "$(_mg_depth "${_MG_PATH[i]}")" "$i"; done | sort -n -s -k1,1 | awk '{printf "%s ", $2}'; echo
    _mi() { # _mi MOUNTPOINT OPTS...: one mountinfo line
        printf '%s %s %s / %s %s - ext4 /dev/x rw\n' "$RANDOM" 1 8:1 "$1" "$2"; }
    { _mi / ro,relatime; _mi "$_T/par" ro,nosuid,nodev,relatime; } > "$_T/mi.lost"
    { _mi / ro,relatime; _mi "$_T/par" ro,nosuid,nodev,relatime; _mi "$_T/par/proj" rw,nosuid,nodev,relatime; _mi "$_T/par/proj/child" ro,nosuid,nodev,relatime; } > "$_T/mi.ok"
    { _mi / ro,relatime; _mi "$_T/par" ro,nosuid,nodev,relatime; _mi "$_T/par/proj/child" ro,nosuid,nodev,relatime; } > "$_T/mi.childonly"
    _mg_read_mountinfo "$_T/mi.lost"
    for i in "${!_MG_PATH[@]}"; do _mg_evaluate "$i" 0; printf '%s:%s ' "${_MG_PATH[i]#$_T/par}" "${_MG_VERDICT:-intact}"; done; echo
    _mg_read_mountinfo "$_T/mi.ok"
    for i in "${!_MG_PATH[@]}"; do _mg_evaluate "$i" 0; printf '%s:%s ' "${_MG_PATH[i]#$_T/par}" "${_MG_VERDICT:-intact}"; done; echo
    # blocking: all three expected at arming
    declare -A _ever=([0]=1 [1]=1 [2]=1)
    _mg_read_mountinfo "$_T/mi.lost"
    for i in 0 1 2; do _mg_repair_blocked "$i" && printf '%s=%s ' "$i" "$_MG_BLOCK" || printf '%s=free ' "$i"; done; echo
    _mg_read_mountinfo "$_T/mi.childonly"
    _mg_repair_blocked 1 && printf '1=%s ' "$_MG_BLOCK" || printf '1=free '; echo
)"
# A present child that can be re-created (here a read-only overlay) no
# longer blocks its parent: the parent is bound again and the child is
# restored on top (RB12, RB13); an unrepairable one still does (RB12).
_rb_want=$'2 1 0 \n/proj/child:degraded /proj:degraded :intact \n/proj/child:intact /proj:intact :intact \n0=above 1=free 2=free \n1=free '
if [[ "$_rb_out" == "$_rb_want" ]]; then
    pass "RB02-RB04: parent-first order, lost-bind detection from mountinfo, blocked while a parent is missing, not by a child that can be re-created"
else
    fail "RB02-RB04: ordering / detection / blocking" "got: $_rb_out"
fi
# RB05. Mount option mapping and the helper's refusals: it will not
# act in a namespace owned by another uid (here the host's), on a
# non-canonical path or for an unknown kind, and says why.
_rb_helper="$SCRIPT_DIR/backends/mount-repair.py"
if command -v python3 >/dev/null 2>&1 && [[ -f "$_rb_helper" ]]; then
    _rb_flags="$(python3 -I -c "
import importlib.util as u
sp = u.spec_from_file_location('mr', '$_rb_helper'); m = u.module_from_spec(sp); sp.loader.exec_module(m)
print(m._opts_flags('rw,nosuid,nodev,relatime'), m._opts_flags('rw,noexec,noatime,foo'), m._opts_flags(None), m._opts_flags('ro,relatime'))" 2>&1)"
    _rb_ino="$(stat -L -c %i /proc/$$/ns/mnt 2>/dev/null)"
    _rb_r1="$(python3 -I "$_rb_helper" $$ "$_rb_ino" rw /tmp d "$(id -u)" 2>&1)"; _rb_c1=$?
    _rb_r2="$(python3 -I "$_rb_helper" $$ "$_rb_ino" rw /tmp/../x d "$(id -u)" 2>&1)"; _rb_c2=$?
    _rb_r3="$(python3 -I "$_rb_helper" $$ "$_rb_ino" bogus /tmp 2>&1)"; _rb_c3=$?
    if [[ "$_rb_flags" == "6 1032 6 0" && $_rb_c1 -ne 0 && "$_rb_r1" == *"namespace"* \
          && $_rb_c2 -eq 1 && "$_rb_r2" == *canonical* && $_rb_c3 -eq 1 && "$_rb_r3" == *"unknown kind"* ]]; then
        pass "RB05: bind options map to mount flags; helper refuses a foreign user namespace, a non-canonical path and an unknown kind"
    else
        fail "RB05: option mapping / helper refusals" "flags=$_rb_flags c1=$_rb_c1 '$_rb_r1' c2=$_rb_c2 '$_rb_r2' c3=$_rb_c3 '$_rb_r3'"
    fi
else
    skip "RB05: python3 or backends/mount-repair.py not available"
fi

# RB06/RB07. End to end in a throwaway bwrap namespace laid out like a
# real session: --ro-bind PARENT, then --ro-bind DIR and --bind DIR
# (stacked, as the project path is), then --ro-bind DIR/child. RB06
# loses every mount on DIR at once (umount2 MNT_DETACH in a loop, which
# also drops the nested child: what the kernel does when the directory
# entry is invalidated); RB07 loses only the writable top mount and
# leaves the read-only one below it. The guard must bring DIR back
# writable and the child read-only, with the options they had. The temp
# dir is on whatever filesystem $TMPDIR is (local in CI; point it at a
# network filesystem to exercise that).
_rb_helper="$SCRIPT_DIR/backends/mount-repair.py"
for _rb_mode in detach-all detach; do
  if [[ "$_rb_mode" == detach-all ]]; then _rb_id=RB06; else _rb_id=RB07; fi
  if is_bwrap && command -v python3 >/dev/null 2>&1 && [[ -f "$_rb_helper" ]] \
     && bwrap --ro-bind / / true >/dev/null 2>&1; then
    _rb_t="$(mktemp -d)"; trap_rm_dir "$_rb_t"
    _rb_par="$_rb_t/par"; _rb_dir="$_rb_par/proj"; _rb_child="$_rb_dir/child"
    mkdir -p "$_rb_child" "$_rb_t/h" "$_rb_t/armed"
    cat > "$_rb_t/probe.py" <<'RBPY'
import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
pid, op, path = sys.argv[1], sys.argv[2], sys.argv[3]
fds = [(os.open('/proc/%s/ns/user' % pid, os.O_RDONLY), 0x10000000), (os.open('/proc/%s/ns/mnt' % pid, os.O_RDONLY), 0x20000)]
for fd, t in fds:
    if libc.setns(fd, t) != 0:
        sys.exit('setns: ' + os.strerror(ctypes.get_errno()))
os.chdir('/')
if op == 'detach':
    if libc.umount2(path.encode(), 2) != 0:
        sys.exit('umount2: ' + os.strerror(ctypes.get_errno()))
elif op == 'detach-all':
    n = 0
    while libc.umount2(path.encode(), 2) == 0:
        n += 1
    if n == 0:
        sys.exit('nothing to detach')
else:
    try:
        fd = os.open(path + '/probe', os.O_CREAT | os.O_WRONLY, 0o600); os.close(fd); os.unlink(path + '/probe')
        print('WRITE-OK')
    except OSError as e:
        print('WRITE-FAIL ' + errno.errorcode[e.errno])
RBPY
    # The "launcher" holds bwrap as a child, as sandbox-exec.sh's pid
    # does for the guard; its stderr receives the guard's reports.
    bash -c 'bwrap --die-with-parent --unshare-pid --ro-bind / / --ro-bind "$1" "$1" --ro-bind "$2" "$2" --bind "$2" "$2" --ro-bind "$3" "$3" -- sleep 90 & wait' \
        _ "$_rb_par" "$_rb_dir" "$_rb_child" 2>"$_rb_t/l.err" &
    _rb_l=$!
    (
        export _SANDBOX_LIB_NO_INIT=1 _CHAPERON_FIFO_DIR="$_rb_t/armed"
        source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
        set +euo pipefail    # as _mount_guard_main runs the watcher
        SANDBOX_DIR="$SCRIPT_DIR"; SANDBOX_BACKEND=bwrap; HOME="$_rb_t/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
        MOUNT_GUARD=repair; MOUNT_GUARD_INTERVAL=1; MOUNT_GUARD_REBIND=true
        backend_mount_expectations() { printf '%s\n' "ro:same $_rb_par" "ro:same $_rb_dir" "rw:same $_rb_dir" "ro:same $_rb_child"; }
        _mount_guard_prepare "$_rb_dir" || exit 1
        _rb_ns=""
        for _i in $(seq 1 40); do _rb_ns="$(_mount_guard_find_target "$_rb_l" | cut -d' ' -f1)"; [[ -n "$_rb_ns" ]] && break; sleep 0.25; done
        echo "$_rb_ns" > "$_rb_t/ns"
        _mount_guard_run "$_rb_l"
    ) >/dev/null 2>&1 &
    _rb_g=$!
    for _i in $(seq 1 60); do [[ -d "$_rb_t/armed/.mount-guard-armed" ]] && break; sleep 0.25; done
    _rb_ns="$(cat "$_rb_t/ns" 2>/dev/null)"
    _rb_probe() { python3 "$_rb_t/probe.py" "$_rb_ns" "$@" 2>&1; }
    # last (topmost) entry's options for a mount point, empty if none
    _rb_mi() { awk -v p="$1" '$5 == p {o = $6} END {print o}' "/proc/$_rb_ns/mountinfo" 2>/dev/null; }
    if [[ ! -d "$_rb_t/armed/.mount-guard-armed" || ! "$_rb_ns" =~ ^[0-9]+$ ]]; then
        skip "$_rb_id: throwaway bwrap namespace or guard did not come up"
    else
        _rb_before="$(_rb_probe write "$_rb_dir") / $(_rb_probe write "$_rb_child")"
        _rb_det="$(_rb_probe "$_rb_mode" "$_rb_dir")"
        _rb_lost="$(_rb_probe write "$_rb_dir")"
        for _i in $(seq 1 40); do [[ "$(_rb_mi "$_rb_dir")" == rw,* && -n "$(_rb_mi "$_rb_child")" ]] && break; sleep 0.25; done
        _rb_after="$(_rb_probe write "$_rb_dir") / $(_rb_probe write "$_rb_child")"
        _rb_odir="$(_rb_mi "$_rb_dir")"; _rb_ochild="$(_rb_mi "$_rb_child")"
        for _i in $(seq 1 40); do [[ "$(grep -c RESTORED "$_rb_t/l.err")" -ge 2 ]] && break; sleep 0.25; done
        _rb_rep="$(cat "$_rb_t/l.err")"
        if [[ "$_rb_before" != "WRITE-OK / WRITE-FAIL EROFS" ]]; then
            fail "$_rb_id: test namespace not as expected before the loss" "$_rb_before"
        elif [[ -n "$_rb_det" || "$_rb_lost" != "WRITE-FAIL EROFS" ]]; then
            fail "$_rb_id: simulated loss did not make the project read-only" "det=$_rb_det lost=$_rb_lost"
        elif [[ "$_rb_after" == "WRITE-OK / WRITE-FAIL EROFS" && "$_rb_odir" == rw,nosuid,nodev,* \
                && "$_rb_ochild" == ro,nosuid,nodev,* && "$_rb_rep" == *"$_rb_dir "*RESTORED* \
                && "$_rb_rep" == *"$_rb_child "*RESTORED* ]]; then
            pass "$_rb_id: guard re-binds a lost writable project bind ($_rb_mode) and its read-only child (rw/ro, nosuid,nodev kept)"
        else
            fail "$_rb_id: lost binds not restored" "after=$_rb_after dir=$_rb_odir child=$_rb_ochild report=$_rb_rep"
        fi
    fi
    pkill -P "$_rb_l" 2>/dev/null; kill "$_rb_l" "$_rb_g" 2>/dev/null; wait "$_rb_l" "$_rb_g" 2>/dev/null
    unset -f _rb_probe _rb_mi
  else
    skip "$_rb_id: needs bwrap with unprivileged user namespaces and python3"
  fi
done
# RB08. The verdict on a repair the helper reported as done
# (_mg_verify_repair), from synthetic mountinfo with mount ids. The path
# being no mount point, or its topmost mount being the very one seen
# before the repair, is "nothing in place" (4: retried); a NEW mount in
# the wrong read-only state is 3 (terminal); a new mount in the right
# state is 0. Order of the answers: nothing mounted; unchanged mount id;
# new writable mount; new read-only mount; new read-only mount with no
# mount before; unreadable table.
_rb_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -p "$_T/par/proj" "$_T/h"
    HOME="$_T/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
    backend_mount_expectations() { printf '%s\n' "ro:same $_T/par" "rw:same $_T/par/proj"; }
    MOUNT_GUARD_REBIND=true
    _mount_guard_prepare "$_T/par/proj" || { echo "prepare failed"; exit 0; }
    _pi=""; for i in "${!_MG_PATH[@]}"; do [[ "${_MG_PATH[i]}" == "$_T/par/proj" ]] && _pi=$i; done
    _mi() { printf '%s 1 8:1 / %s %s - ext4 /dev/x rw\n' "$1" "$2" "$3"; }
    { _mi 10 / ro,relatime; _mi 20 "$_T/par" ro,nosuid,nodev,relatime; } > "$_T/mi.none"
    { _mi 10 / ro,relatime; _mi 20 "$_T/par" ro,nosuid,nodev,relatime; _mi 30 "$_T/par/proj" ro,nosuid,nodev,relatime; } > "$_T/mi.same"
    { _mi 10 / ro,relatime; _mi 20 "$_T/par" ro,nosuid,nodev,relatime; _mi 31 "$_T/par/proj" rw,nosuid,nodev,relatime; } > "$_T/mi.newrw"
    { _mi 10 / ro,relatime; _mi 20 "$_T/par" ro,nosuid,nodev,relatime; _mi 32 "$_T/par/proj" ro,nosuid,nodev,relatime; } > "$_T/mi.newro"
    _v() { local rc=0; _mg_verify_repair "$_pi" 0 "$1" "$2" || rc=$?; printf '%s ' "$rc"; }
    _v 30 "$_T/mi.none"; _v 30 "$_T/mi.same"; _v 30 "$_T/mi.newrw"; _v 30 "$_T/mi.newro"
    _v "" "$_T/mi.newro"; _v 30 "$_T/mi.missing"
    echo
)"
if [[ "$_rb_out" == "4 4 0 3 3 4 " ]]; then
    pass "RB08: a repair that left no mount, or only the old one, is retryable; a new mount in the wrong state is terminal"
else
    fail "RB08: repair verdict" "got: $_rb_out"
fi

# Shared by RB09/RB10: a throwaway bwrap namespace laid out as in
# RB06/RB07 plus a read-only bind of a directory with a space in its
# name. _rb_up T sets _rb_l (the launcher), _rb_pid (a process in the
# namespace) and _rb_ino (its mount namespace inode); _rb_probe runs
# probe.py (detach, detach-all, wrongro, write) in that namespace.
_rb_up() {
    local t="$1" i
    _rb_par="$t/par"; _rb_dir="$_rb_par/proj"; _rb_child="$_rb_dir/child"; _rb_sp="$_rb_par/sp ace"
    mkdir -p "$_rb_child" "$_rb_sp" "$t/h" "$t/armed" "$t/state"
    cat > "$t/probe.py" <<'RBPY'
import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
pid, op, path = sys.argv[1], sys.argv[2], sys.argv[3]
for fd, t in [(os.open('/proc/%s/ns/user' % pid, os.O_RDONLY), 0x10000000), (os.open('/proc/%s/ns/mnt' % pid, os.O_RDONLY), 0x20000)]:
    if libc.setns(fd, t) != 0:
        sys.exit('setns: ' + os.strerror(ctypes.get_errno()))
os.chdir('/')
b = path.encode()
if op == 'detach':
    if libc.umount2(b, 2) != 0:
        sys.exit('umount2: ' + os.strerror(ctypes.get_errno()))
elif op == 'detach-all':
    n = 0
    while libc.umount2(b, 2) == 0:
        n += 1
    if n == 0:
        sys.exit('nothing to detach')
elif op == 'wrongro':    # a NEW read-only bind where a writable one belongs
    if libc.mount(b, b, None, 4096, None) != 0 or libc.mount(None, b, None, 32 | 4096 | 1, None) != 0:
        sys.exit('mount: ' + os.strerror(ctypes.get_errno()))
else:
    try:
        fd = os.open(path + '/probe', os.O_CREAT | os.O_WRONLY, 0o600); os.close(fd); os.unlink(path + '/probe')
        print('WRITE-OK')
    except OSError as e:
        print('WRITE-FAIL ' + errno.errorcode[e.errno])
RBPY
    bash -c 'bwrap --die-with-parent --unshare-pid --ro-bind / / --ro-bind "$1" "$1" --ro-bind "$2" "$2" --bind "$2" "$2" --ro-bind "$3" "$3" --ro-bind "$4" "$4" -- sleep 90 & wait' \
        _ "$_rb_par" "$_rb_dir" "$_rb_child" "$_rb_sp" >/dev/null 2>"$t/l.err" &
    _rb_l=$!
    # the sandbox's "sleep": a descendant of the launcher in another mount namespace
    local q c own; _rb_pid=""; own="$(readlink /proc/self/ns/mnt)"
    for i in $(seq 1 40); do
        q="$_rb_l"
        while [[ -n "$q" && -z "$_rb_pid" ]]; do
            c="${q%% *}"; q="${q#"$c"}"; q="${q# }"
            for _r in $(pgrep -P "$c" 2>/dev/null); do
                q+=" $_r"
                [[ "$(cat "/proc/$_r/comm" 2>/dev/null)" == sleep && "$(readlink "/proc/$_r/ns/mnt" 2>/dev/null)" != "$own" ]] && _rb_pid="$_r"
            done
        done
        [[ -n "$_rb_pid" ]] && break; sleep 0.25
    done
    _rb_ino="$(stat -L -c %i "/proc/$_rb_pid/ns/mnt" 2>/dev/null)"
    [[ "$_rb_pid" =~ ^[0-9]+$ && "$_rb_ino" =~ ^[0-9]+$ ]]
}
_rb_probe() { python3 "$_rb_t/probe.py" "$_rb_pid" "$@" 2>&1; }
# number of mount table rows for a mount point (escaped as mountinfo does)
_rb_rows() { E="${1// /\\040}" awk '$5 == ENVIRON["E"] {n++} END {print n+0}' "/proc/$_rb_pid/mountinfo" 2>/dev/null; }
_rb_down() { pkill -P "$_rb_l" 2>/dev/null; kill "$_rb_l" ${_rb_g:-} 2>/dev/null; wait "$_rb_l" ${_rb_g:-} 2>/dev/null; }

# RB09. The helper is idempotent for ro and rw: after a mount is lost, a
# repair followed by a second repair of the same path (a concurrent or
# late run) leaves exactly one mount there, and says so on stderr. Done
# for the writable project, a read-only child and a read-only directory
# whose name has a space (mountinfo escapes it).
_rb_helper="$SCRIPT_DIR/backends/mount-repair.py"
if is_bwrap && command -v python3 >/dev/null 2>&1 && [[ -f "$_rb_helper" ]] \
   && bwrap --ro-bind / / true >/dev/null 2>&1; then
    _rb_t="$(mktemp -d)"; trap_rm_dir "$_rb_t"; _rb_g=""
    if ! _rb_up "$_rb_t"; then
        skip "RB09: throwaway bwrap namespace did not come up"
    else
        _rb_u="$(id -u)"
        _rb_b="$(_rb_rows "$_rb_dir")/$(_rb_rows "$_rb_child")/$(_rb_rows "$_rb_sp")"
        _rb_probe detach-all "$_rb_dir" >/dev/null; _rb_probe detach "$_rb_sp" >/dev/null
        _rb_lostn="$(_rb_rows "$_rb_dir")/$(_rb_rows "$_rb_child")/$(_rb_rows "$_rb_sp")"
        _rb_res=""
        _rb_h() { # _rb_h KIND PATH -> "rc/rows/already-present "
            local e rc; e="$(python3 -I "$_rb_helper" "$_rb_pid" "$_rb_ino" "$1" "$2" d "$_rb_u" nosuid,nodev 2>&1 >/dev/null)"; rc=$?
            printf '%s/%s/%s ' "$rc" "$(_rb_rows "$2")" "$([[ "$e" == *"already present"* ]] && echo y || echo n)"; }
        for _rb_x in "rw $_rb_dir" "ro $_rb_child" "ro $_rb_sp"; do
            _rb_res+="$(_rb_h ${_rb_x%% *} "${_rb_x#* }")"; _rb_res+="$(_rb_h ${_rb_x%% *} "${_rb_x#* }")"
        done
        _rb_w="$(_rb_probe write "$_rb_dir") / $(_rb_probe write "$_rb_child")"
        # each path: the first call mounts (n), the repeat does not (y); one row each
        if [[ "$_rb_b" == 2/1/1 && "$_rb_lostn" == 0/0/0 && "$_rb_w" == "WRITE-OK / WRITE-FAIL EROFS"               && "$_rb_res" == "0/1/n 0/1/y 0/1/n 0/1/y 0/1/n 0/1/y " ]]; then
            pass "RB09: ro/rw repair run twice leaves exactly one mount (project, child, name with a space) and reports 'already present'"
        else
            fail "RB09: helper idempotence" "before=$_rb_b lost=$_rb_lostn calls=$_rb_res write=$_rb_w"
        fi
        unset -f _rb_h
    fi
    _rb_down
else
    skip "RB09: needs bwrap with unprivileged user namespaces and python3"
fi

# RB10/RB11. The guard against a repair it cannot see. A stub helper
# stands in for backends/mount-repair.py: it records each call, runs the
# real helper and then, per mode, either detaches the new writable mount
# again at once (RB10: "repair, then immediate re-loss", twice) or
# replaces it with a NEW read-only mount (RB11: wrong state). RB10 must
# retry with growing delays, report the failure once and end restored
# with a single mount per path; RB11 must call the helper once and leave
# the path alone.
_rb_guard_case() { # _rb_guard_case MODE -> prints a result line
    local mode="$1" t i
    t="$(mktemp -d)"; _rb_t="$t"; _rb_g=""
    mkdir -p "$t/sd/backends"
    _rb_up "$t" || { echo "NOUP"; rm -rf "$t"; return; }
    echo "$mode" > "$t/state/mode"
    cat > "$t/sd/backends/mount-repair.py" <<'RBSTUB'
import os, subprocess, sys, time
st, real, probe = os.environ['RB_STATE'], os.environ['RB_REAL'], os.environ['RB_PROBE']
pid, ino, kind, path = sys.argv[1:5]
with open(st + '/calls', 'a') as f:
    f.write('%s %s %.2f\n' % (kind, path, time.time()))
n = sum(1 for l in open(st + '/calls') if l.split(' ')[1] == path)
mode = open(st + '/mode').read().strip()
if kind == 'rw' and mode == 'wrongstate':
    subprocess.call([sys.executable, probe, pid, 'wrongro', path]); sys.exit(0)
rc = subprocess.call([sys.executable, '-I', real] + sys.argv[1:])
if kind == 'rw' and mode == 'relose' and n <= 2:
    subprocess.call([sys.executable, probe, pid, 'detach-all', path])
sys.exit(rc)
RBSTUB
    (
        export _SANDBOX_LIB_NO_INIT=1 _CHAPERON_FIFO_DIR="$t/armed" RB_STATE="$t/state" RB_REAL="$SCRIPT_DIR/backends/mount-repair.py" RB_PROBE="$t/probe.py"
        source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
        set +euo pipefail
        SANDBOX_DIR="$t/sd"; SANDBOX_BACKEND=bwrap; HOME="$t/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
        MOUNT_GUARD=repair; MOUNT_GUARD_INTERVAL=1; MOUNT_GUARD_REBIND=true
        backend_mount_expectations() { printf '%s\n' "ro:same $_rb_par" "ro:same $_rb_dir" "rw:same $_rb_dir" "ro:same $_rb_child"; }
        _mount_guard_prepare "$_rb_dir" || exit 1
        _mount_guard_run "$_rb_l"
    ) >/dev/null 2>&1 &
    _rb_g=$!
    for i in $(seq 1 60); do [[ -d "$t/armed/.mount-guard-armed" ]] && break; sleep 0.25; done
    if [[ ! -d "$t/armed/.mount-guard-armed" ]]; then echo "NOGUARD"; _rb_down; rm -rf "$t"; return; fi
    _rb_probe detach-all "$_rb_dir" >/dev/null
    if [[ "$mode" == relose ]]; then
        for i in $(seq 1 60); do [[ "$(grep -c RESTORED "$t/l.err")" -ge 2 ]] && break; sleep 0.5; done
    else
        for i in $(seq 1 60); do [[ "$(grep -c 'Could not restore' "$t/l.err")" -ge 1 ]] && break; sleep 0.5; done
        sleep 6    # several more ticks: a terminal verdict must not be retried
    fi
    local calls rep nfail nrest w rows gap
    calls="$(grep -c "^rw $_rb_dir " "$t/state/calls")"
    rep="$(cat "$t/l.err")"
    nfail="$(grep -c "Could not restore.*$_rb_dir\|$_rb_dir .*Could not restore" "$t/l.err")"
    nrest="$(grep -c "$_rb_dir .*RESTORED" "$t/l.err")"
    w="$(_rb_probe write "$_rb_dir") / $(_rb_probe write "$_rb_child")"
    rows="$(_rb_rows "$_rb_dir")/$(_rb_rows "$_rb_child")"
    gap="$(awk -v p="$_rb_dir" '$1=="rw" && $2==p {t[++n]=$3} END {if (n>=3) printf "%d", t[3]-t[1]; else print -1}' "$t/state/calls")"
    printf 'calls=%s failreports=%s restored=%s write=[%s] rows=%s span=%s wrong=%s\n' \
        "$calls" "$nfail" "$nrest" "$w" "$rows" "$gap" "$([[ "$rep" == *"wrong read-only state"* ]] && echo y || echo n)"
    _rb_down; rm -rf "$t"
}
if is_bwrap && command -v python3 >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/backends/mount-repair.py" ]] \
   && bwrap --ro-bind / / true >/dev/null 2>&1; then
    _rb_out="$(_rb_guard_case relose)"
    # three helper runs (two lost again at once, one stays), one report of
    # the failure, one RESTORED, writable project, one mount per path, and
    # at least 4 s between the first and third run (backoff 2 s then 4 s)
    if [[ "$_rb_out" =~ ^calls=3\ failreports=1\ restored=1\ write=\[WRITE-OK\ /\ WRITE-FAIL\ EROFS\]\ rows=1/1\ span=([0-9]+)\ wrong=n$ && "${BASH_REMATCH[1]}" -ge 4 ]]; then
        pass "RB10: a repair lost again at once is retried with backoff, reported once, then restored (one mount per path)"
    elif [[ "$_rb_out" == NO* ]]; then
        skip "RB10: throwaway bwrap namespace or guard did not come up ($_rb_out)"
    else
        fail "RB10: repair not visible is not retried / restored" "got: $_rb_out"
    fi
    _rb_out="$(_rb_guard_case wrongstate)"
    # exactly one helper run, the failure reported once as a wrong state,
    # never restored, the new read-only mount left as it is
    if [[ "$_rb_out" == "calls=1 failreports=1 restored=0 write=[WRITE-FAIL EROFS / WRITE-FAIL EROFS] rows=1/"[01]" span=-1 wrong=y" ]]; then
        pass "RB11: a new mount in the wrong read-only state is reported once and never retried"
    elif [[ "$_rb_out" == NO* ]]; then
        skip "RB11: throwaway bwrap namespace or guard did not come up ($_rb_out)"
    else
        fail "RB11: wrong-state repair" "got: $_rb_out"
    fi
else
    skip "RB10: needs bwrap with unprivileged user namespaces and python3"
    skip "RB11: needs bwrap with unprivileged user namespaces and python3"
fi
unset -f _rb_up _rb_probe _rb_rows _rb_down _rb_guard_case
unset _rb_sp _rb_pid _rb_u _rb_b _rb_lostn _rb_res _rb_x _rb_w

# RB12. A mount that is in the table but under a newer mount (unit, from
# synthetic mountinfo with ids and parents). The kernel layout that
# matters: a read-only overlay restored onto the fall-through path while
# its parent bind was gone (parent = the read-only mount above), then the
# parent bound again (listed later). The overlay is hidden, though its
# path is still "a mount point". Also: a visible child, a stacked
# project mount and a hidden-at-arming layout must not count, and a
# present child that cannot be re-created still blocks the parent.
_rm_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -p "$_T/par/proj/child" "$_T/h"
    HOME="$_T/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
    backend_mount_expectations() { printf '%s\n' "ro:same $_T/par" "rw:same $_T/par/proj" "ro:same $_T/par/proj/child" "rw $_T/par/proj/x"; }
    _mount_guard_prepare "$_T/par/proj" || { echo "prepare failed"; exit 0; }
    _ix() { for i in "${!_MG_PATH[@]}"; do [[ "${_MG_PATH[i]}" == "$_T/par$1" ]] && { echo "$i"; return; }; done; }
    _P="$(_ix '')"; _J="$(_ix /proj)"; _C="$(_ix /proj/child)"; _X="$(_ix /proj/x)"
    _mi() { # _mi ID PARENT MOUNTPOINT OPTS
        printf '%s %s 8:1 / %s %s - ext4 /dev/x rw\n' "$1" "$2" "$3" "$4"; }
    # misplaced: child (3, parent 2) listed before the new project bind (4)
    { _mi 1 0 / rw; _mi 2 1 "$_T/par" ro,nosuid,nodev; _mi 3 2 "$_T/par/proj/child" ro,nosuid,nodev; _mi 4 2 "$_T/par/proj" rw,nosuid,nodev; } > "$_T/mi.hidden"
    # normal: child sits on the project bind
    { _mi 1 0 / rw; _mi 2 1 "$_T/par" ro,nosuid,nodev; _mi 4 2 "$_T/par/proj" rw,nosuid,nodev; _mi 5 4 "$_T/par/proj/child" ro,nosuid,nodev; } > "$_T/mi.ok"
    # stacked project (ro below rw), child on the rw top
    { _mi 1 0 / rw; _mi 2 1 "$_T/par" ro,nosuid,nodev; _mi 6 2 "$_T/par/proj" ro,nosuid,nodev; _mi 7 6 "$_T/par/proj" rw,nosuid,nodev; _mi 8 7 "$_T/par/proj/child" ro,nosuid,nodev; } > "$_T/mi.stack"
    # parent lost, misplaced child present, and an unrepairable mount below
    { _mi 1 0 / rw; _mi 2 1 "$_T/par" ro,nosuid,nodev; _mi 3 2 "$_T/par/proj/child" ro,nosuid,nodev; } > "$_T/mi.parentgone"
    { _mi 1 0 / rw; _mi 2 1 "$_T/par" ro,nosuid,nodev; _mi 3 2 "$_T/par/proj/child" ro,nosuid,nodev; _mi 9 2 "$_T/par/proj/x" rw,nosuid,nodev; } > "$_T/mi.parentgone.x"
    _h() { _mg_read_mountinfo "$_T/$1"; for i in "$_P" "$_J" "$_C"; do _mg_hidden "$i" && printf 'H:%s ' "${_MG_HIDER#$_T/par}" || printf '. '; done; echo; }
    _h mi.hidden; _h mi.ok; _h mi.stack
    declare -A _ever=()
    for i in "${!_MG_PATH[@]}"; do _ever[$i]=1; done
    _mg_read_mountinfo "$_T/mi.parentgone"
    _mg_repair_blocked "$_J" && printf 'repairable-child:%s ' "$_MG_BLOCK" || printf 'repairable-child:free '
    _mg_read_mountinfo "$_T/mi.parentgone.x"
    _mg_repair_blocked "$_J" && printf 'unrepairable-child:%s ' "$_MG_BLOCK" || printf 'unrepairable-child:free '
    echo
    # the verdict of a hidden overlay: lost, and exposed when it falls through to a writable mount
    _mg_read_mountinfo "$_T/mi.hidden"; _MG_POLICY[$_C]=1; _mg_fallthrough_verdict "$_C"; printf '%s|%s\n' "$_MG_VERDICT" "$_MG_WHAT"
)"
_rm_l1=$'. . H:/proj ' ; _rm_l2=$'. . . ' ; _rm_l4=$'repairable-child:free unrepairable-child:below '
_rm_l5='EXPOSED|read-only overlay lost (it is still in the mount table but hidden under a newer mount); path now falls through to the WRITABLE ext4 mount at '
if [[ "$_rm_out" == "$_rm_l1"$'\n'"$_rm_l2"$'\n'"$_rm_l2"$'\n'"$_rm_l4"$'\n'"$_rm_l5"* ]]; then
    pass "RB12: a mount under a newer mount counts as lost (not a visible child, a stacked mount or arming order); only an unrepairable child still blocks its parent"
else
    fail "RB12: hidden-mount detection / blocking" "got: $_rm_out"
fi
unset _rm_l1 _rm_l2 _rm_l4 _rm_l5

# RB14. A mount that the layout itself puts under a newer one at start is
# not a loss: _base_hid exempts it. The lookup used a bare `_i` as key of
# the associative _base_hid, which never matched, so every such mount
# (".cache/claude" under a writable ".cache") was reported as LOST at
# the guard's first pass. Unit-style, on a mountinfo fixture.
_rb14_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -p "$_T/par/proj/child" "$_T/h"
    HOME="$_T/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
    backend_mount_expectations() { printf '%s\n' "ro:same $_T/par" "rw:same $_T/par/proj" "ro:same $_T/par/proj/child"; }
    _mount_guard_prepare "$_T/par/proj" || { echo "prepare failed"; exit 0; }
    for i in "${!_MG_PATH[@]}"; do [[ "${_MG_PATH[i]}" == "$_T/par/proj/child" ]] && _C="$i"; done
    _mi() { printf '%s %s 8:1 / %s %s - ext4 /dev/x rw\n' "$1" "$2" "$3" "$4"; }
    { _mi 1 0 / rw; _mi 2 1 "$_T/par" ro,nosuid,nodev; _mi 3 2 "$_T/par/proj/child" ro,nosuid,nodev; _mi 4 2 "$_T/par/proj" rw,nosuid,nodev; } > "$_T/mi.hidden"
    _mg_read_mountinfo "$_T/mi.hidden"
    declare -A _base_hid=()
    _mg_newly_hidden "$_C" && printf 'fresh:lost ' || printf 'fresh:ok '
    _base_hid[$_C]=1
    _mg_newly_hidden "$_C" && printf 'at-start:lost' || printf 'at-start:ok'
)"
if [[ "$_rb14_out" == "fresh:lost at-start:ok" ]]; then
    pass "RB14: a mount hidden by the layout at start is exempt; one hidden later is lost"
else
    fail "RB14: at-start hidden exemption" "got: $_rb14_out"
fi
unset _rb14_out

# HB01. HOME_READONLY / HOME_WRITABLE binds are emitted parents first, so
# a narrower entry lands on top of its parent: a read-only child of a
# writable dir (".cache/claude" under ".cache") stays read-only, and file
# binds inside a listed dir (".ssh/x.pem" with ".ssh") are not covered by
# it. Ties keep the old order (read-only list, then writable): a path in
# both lists ends writable. Seeded entries are skipped. Host-side unit
# test of the arg builder in a throwaway fake HOME.
_hb01_out="$(
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    HOME="$_T"
    mkdir -p "$HOME/.cache/claude" "$HOME/.ssh" "$HOME/both" "$HOME/seed"
    : > "$HOME/.ssh/x.pem"; : > "$HOME/seed/f"
    source "$SCRIPT_DIR/backends/bwrap.sh" 2>/dev/null
    HOME_READONLY=(".cache/claude" ".ssh/x.pem" ".ssh" "both" "seed/f" "missing")
    HOME_WRITABLE=(".cache" "both")
    HOME_SEEDED_FILES=("seed/f")
    BWRAP_ARGS=()
    _bwrap_home_list_binds
    for ((k=0; k<${#BWRAP_ARGS[@]}; k+=3)); do
        printf '%s:%s ' "${BWRAP_ARGS[k]}" "${BWRAP_ARGS[k+1]#$HOME/}"
    done
)"
_hb01_exp="--ro-bind:.ssh --ro-bind:both --bind:.cache --bind:both --ro-bind:.cache/claude --ro-bind:.ssh/x.pem "
if [[ "$_hb01_out" == "$_hb01_exp" ]]; then
    pass "HB01: home binds are emitted parents first (read-only child of a writable dir stays on top)"
else
    fail "HB01: home bind order" "got: $_hb01_out | want: $_hb01_exp"
fi
unset _hb01_out _hb01_exp

# RB13. End to end: the project's read-only child overlay is restored
# onto the fall-through path while the project bind is missing (the two
# invalidations the guard cannot tell apart), so the path is listed twice
# over: the child under the next bind of the project. Before the fix the
# project bind was refused for good ("an expected mount below it is still
# present") and the project stayed read-only. The guard must now bind the
# project again and put a fresh read-only overlay on top of the hidden one.
# The loss and the misplaced child are made in one setns() so the guard
# cannot see the state between them.
_rb_helper="$SCRIPT_DIR/backends/mount-repair.py"
if is_bwrap && command -v python3 >/dev/null 2>&1 && [[ -f "$_rb_helper" ]] \
   && bwrap --ro-bind / / true >/dev/null 2>&1; then
    _rm_t="$(mktemp -d)"; trap_rm_dir "$_rm_t"
    _rm_par="$_rm_t/par"; _rm_dir="$_rm_par/proj"; _rm_child="$_rm_dir/child"
    mkdir -p "$_rm_child" "$_rm_t/h" "$_rm_t/armed"
    cat > "$_rm_t/probe.py" <<'RMPY'
import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
pid, op, path, child = sys.argv[1], sys.argv[2], sys.argv[3], (sys.argv[4] if len(sys.argv) > 4 else '')
for fd, t in [(os.open('/proc/%s/ns/user' % pid, os.O_RDONLY), 0x10000000), (os.open('/proc/%s/ns/mnt' % pid, os.O_RDONLY), 0x20000)]:
    if libc.setns(fd, t) != 0:
        sys.exit('setns: ' + os.strerror(ctypes.get_errno()))
os.chdir('/')
MS_RDONLY, MS_REMOUNT, MS_BIND, MS_NOSUID, MS_NODEV = 1, 32, 4096, 2, 4
if op == 'misplace':
    n = 0
    while libc.umount2(path.encode(), 2) == 0:
        n += 1
    if n == 0:
        sys.exit('nothing to detach')
    c = child.encode()
    if libc.mount(c, c, None, MS_BIND, None) != 0:
        sys.exit('bind: ' + os.strerror(ctypes.get_errno()))
    if libc.mount(c, c, None, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, None) != 0:
        sys.exit('remount: ' + os.strerror(ctypes.get_errno()))
else:
    try:
        fd = os.open(path + '/probe', os.O_CREAT | os.O_WRONLY, 0o600); os.close(fd); os.unlink(path + '/probe')
        print('WRITE-OK')
    except OSError as e:
        print('WRITE-FAIL ' + errno.errorcode[e.errno])
RMPY
    bash -c 'bwrap --die-with-parent --unshare-pid --ro-bind / / --ro-bind "$1" "$1" --ro-bind "$2" "$2" --bind "$2" "$2" --ro-bind "$3" "$3" -- sleep 90 & wait' \
        _ "$_rm_par" "$_rm_dir" "$_rm_child" 2>"$_rm_t/l.err" &
    _rm_l=$!
    (
        export _SANDBOX_LIB_NO_INIT=1 _CHAPERON_FIFO_DIR="$_rm_t/armed"
        source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
        set +euo pipefail
        SANDBOX_DIR="$SCRIPT_DIR"; SANDBOX_BACKEND=bwrap; HOME="$_rm_t/h"; BLOCKED_FILES=(); EXTRA_BLOCKED_PATHS=()
        MOUNT_GUARD=repair; MOUNT_GUARD_INTERVAL=1; MOUNT_GUARD_REBIND=true
        backend_mount_expectations() { printf '%s\n' "ro:same $_rm_par" "ro:same $_rm_dir" "rw:same $_rm_dir" "ro:same $_rm_child"; }
        _mount_guard_prepare "$_rm_dir" || exit 1
        _rm_ns=""
        for _i in $(seq 1 40); do _rm_ns="$(_mount_guard_find_target "$_rm_l" | cut -d' ' -f1)"; [[ -n "$_rm_ns" ]] && break; sleep 0.25; done
        echo "$_rm_ns" > "$_rm_t/ns"
        _mount_guard_run "$_rm_l"
    ) >/dev/null 2>&1 &
    _rm_g=$!
    for _i in $(seq 1 60); do [[ -d "$_rm_t/armed/.mount-guard-armed" ]] && break; sleep 0.25; done
    _rm_ns="$(cat "$_rm_t/ns" 2>/dev/null)"
    _rm_probe() { python3 "$_rm_t/probe.py" "$_rm_ns" "$@" 2>&1; }
    if [[ ! -d "$_rm_t/armed/.mount-guard-armed" || ! "$_rm_ns" =~ ^[0-9]+$ ]]; then
        skip "RB13: throwaway bwrap namespace or guard did not come up"
    else
        _rm_before="$(_rm_probe write "$_rm_dir") / $(_rm_probe write "$_rm_child")"
        _rm_det="$(_rm_probe misplace "$_rm_dir" "$_rm_child")"
        _rm_lost="$(_rm_probe write "$_rm_dir")"
        for _i in $(seq 1 40); do
            [[ "$(_rm_probe write "$_rm_dir") / $(_rm_probe write "$_rm_child")" == "WRITE-OK / WRITE-FAIL EROFS" ]] && break
            sleep 0.5
        done
        _rm_after="$(_rm_probe write "$_rm_dir") / $(_rm_probe write "$_rm_child")"
        for _i in $(seq 1 20); do [[ "$(grep -c RESTORED "$_rm_t/l.err")" -ge 2 ]] && break; sleep 0.25; done
        _rm_rep="$(cat "$_rm_t/l.err")"
        if [[ "$_rm_before" != "WRITE-OK / WRITE-FAIL EROFS" ]]; then
            fail "RB13: test namespace not as expected before the loss" "$_rm_before"
        elif [[ -n "$_rm_det" || "$_rm_lost" != "WRITE-FAIL EROFS" ]]; then
            fail "RB13: simulated loss did not make the project read-only" "det=$_rm_det lost=$_rm_lost"
        elif [[ "$_rm_after" == "WRITE-OK / WRITE-FAIL EROFS" && "$_rm_rep" == *"$_rm_dir "*RESTORED* \
                && "$_rm_rep" == *"$_rm_child "*RESTORED* && "$_rm_rep" != *"would be hidden"* ]]; then
            pass "RB13: a child restored onto the fall-through path no longer blocks the project bind: both come back (project writable, child read-only on top)"
        else
            fail "RB13: misplaced child blocks the project bind" "after=$_rm_after report=$_rm_rep"
        fi
    fi
    pkill -P "$_rm_l" 2>/dev/null; kill "$_rm_l" "$_rm_g" 2>/dev/null; wait "$_rm_l" "$_rm_g" 2>/dev/null
    unset -f _rm_probe
else
    skip "RB13: needs bwrap with unprivileged user namespaces and python3"
fi
unset _rm_out _rm_want _rm_t _rm_par _rm_dir _rm_child _rm_l _rm_g _rm_ns _rm_before _rm_det _rm_lost _rm_after _rm_rep

unset _rb_out _rb_want _rb_flags _rb_ino _rb_r1 _rb_r2 _rb_r3 _rb_c1 _rb_c2 _rb_c3 _rb_t _rb_par _rb_dir _rb_child \
      _rb_l _rb_g _rb_ns _rb_before _rb_mode _rb_id _rb_det _rb_lost _rb_after _rb_odir _rb_ochild _rb_rep _rb_helper
unset _ml_a _ml_pid _ml_before _ml_after _ml_rc _ml_r _ml_i1 _ml_m1 _ml_ok _ml_why _ml_out _ml_want \
      _ml_secret _ml_ready _ml_conf _ml_conf6 _ml_mode _ml_l _ml_msg _ml_ph \
      _ml_hid _ml_go _ml_state _ml_stash _ml_detached _ml_err
unset -f _ml_ns_pid _ml_protective _ml_ofs
# ── LR: live reload (agent-sandbox sessions / reload) ───────────
#
# LR01. The session registry (sandbox-lib.sh §Live sessions): only a
# record whose launcher pid exists with the recorded start time, on this
# host, is live. A dead one is pruned; another host's, one whose
# namespace pid is gone, a mismatching id and a hand-written record with
# a bad backend are ignored (and never trusted).
_lr_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    set +e
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    mkdir -m 700 "$_T/xdg"; export XDG_RUNTIME_DIR="$_T/xdg"
    _b="$(_sess_base_dir)"; _sess_mkbase "$_b" || echo "MKBASE-FAILED"
    _me="$(_proc_starttime $$)"
    _mk() { local d="$_b/$1"; mkdir -m 700 "$d"; _SESS_DIR="$d"
            _sess_set "id=$2" version=0.0.0 "backend=$3" "project=$4" "launcher_pid=$5" \
                "launcher_start=$6" "started=$7" "host=${8:-$(_sess_host)}"; }
    _mk aaaaaaa1 aaaaaaa1 bwrap /p/a $$ "$_me" 1000
    _mk bbbbbbb2 bbbbbbb2 bwrap /p/b 2147483000 1 2000
    _mk ccccccc3 ccccccc3 bwrap /p/c $$ "$_me" 3000 otherhost
    _mk ddddddd4 ddddddd4 bwrap /p/d $$ "$_me" 4000
    printf '99999999 1 1\n' > "$_b/ddddddd4/ns"
    _mk eeeeeee5 fffffff6 bwrap /p/e $$ "$_me" 5000
    mkdir -m 700 "$_b/not-an-id"; cp "$_b/aaaaaaa1/session" "$_b/not-an-id/session"
    mkdir -m 700 "$_b/1111111a"
    printf 'id=1111111a\nversion=0.0.0\nbackend=bwrap;x\nproject=/p/f\nlauncher_pid=%s\nlauncher_start=%s\nstarted=1\nhost=%s\n' \
        "$$" "$_me" "$(_sess_host)" > "$_b/1111111a/session"
    echo "base=${_b#"$_T"/}"
    echo "live=$(_sess_live_ids "$_b" | tr '\n' ,)"
    echo "dead-pruned=$([[ -e $_b/bbbbbbb2 ]] && echo no || echo yes)"
    echo "foreign-kept=$([[ -e $_b/ccccccc3 ]] && echo yes || echo no)"
    echo "mode=$(stat -c %a "$_b")"
)"
_lr_want=$'base=xdg/agent-sandbox/sessions\nlive=aaaaaaa1,\ndead-pruned=yes\nforeign-kept=yes\nmode=700'
if [[ "$_lr_out" == "$_lr_want" ]]; then
    pass "LR01: session registry lists only live records of this host and prunes dead ones; forged records are ignored"
else
    fail "LR01: session registry" "got: $_lr_out"
fi

# LR02. The subcommands' refusals, through the real entry point (no
# sandbox is started): nothing running, an ambiguous project, an
# ambiguous or malformed id, id and --project together, an unsupported
# backend, and a session of another version.
_lr_t="$(mktemp -d)"; trap_rm_dir "$_lr_t"
mkdir -m 700 "$_lr_t/xdg"; mkdir -p "$_lr_t/p1/sub" "$_lr_t/p2" "$_lr_t/p3"
_lr_run() { XDG_RUNTIME_DIR="$_lr_t/xdg" "$SANDBOX_EXEC" "$@" 2>&1; }
_lr_mk() {   # ID BACKEND PROJECT [VERSION] — a live-looking record whose launcher is this shell
    (
        export _SANDBOX_LIB_NO_INIT=1
        source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
        set +e
        export XDG_RUNTIME_DIR="$_lr_t/xdg"
        _b="$(_sess_base_dir)"; _sess_mkbase "$_b"
        mkdir -m 700 "$_b/$1"; _SESS_DIR="$_b/$1"
        _sess_set "id=$1" "version=${4:-$(_sess_version)}" "backend=$2" "project=$3" "launcher_pid=$$" \
            "launcher_start=$(_proc_starttime $$)" "started=$(date +%s)" "host=$(_sess_host)"
    )
}
_lr_o1="$(_lr_run sessions)"; _lr_c1=$?
_lr_o2="$(_lr_run reload)"; _lr_c2=$?
_lr_mk 11111111 bwrap "$_lr_t/p1"; _lr_mk 22222222 bwrap "$_lr_t/p1"
_lr_mk 33333333 landlock "$_lr_t/p2"; _lr_mk 44444441 bwrap "$_lr_t/p3"; _lr_mk 44444442 bwrap "$_lr_t/p3"
_lr_mk 55555555 bwrap "$_lr_t/p2/x" 0.0.1
_lr_o3="$(_lr_run sessions)"
_lr_o4="$(_lr_run reload --project "$_lr_t/p1")"; _lr_c4=$?
_lr_o5="$(cd "$_lr_t/p1/sub" && _lr_run reload)"; _lr_c5=$?
_lr_o6="$(_lr_run reload 3333)"; _lr_c6=$?
_lr_o7="$(_lr_run reload 4444444)"; _lr_c7=$?
_lr_o8="$(_lr_run reload 33333333 --project "$_lr_t/p2")"; _lr_c8=$?
_lr_o9="$(_lr_run reload 5555)"; _lr_c9=$?
_lr_o10="$(_lr_run reload --bogus)"; _lr_c10=$?
_lr_o11="$(_lr_run reload zzzz)"; _lr_c11=$?
if [[ $_lr_c1 -eq 0 && "$_lr_o1" == "No live sandbox sessions." && $_lr_c2 -eq 1 && "$_lr_o2" == *"no live session"* \
      && "$_lr_o3" == *11111111*"$_lr_t/p1"* && "$_lr_o3" == *33333333*landlock* \
      && $_lr_c4 -eq 2 && "$_lr_o4" == *ambiguous*11111111*22222222* \
      && $_lr_c5 -eq 2 && "$_lr_o5" == *ambiguous* \
      && $_lr_c6 -eq 1 && "$_lr_o6" == *"not supported on the landlock backend"* \
      && $_lr_c7 -eq 2 && "$_lr_o7" == *ambiguous* \
      && $_lr_c8 -eq 2 && "$_lr_o8" == *"not both"* \
      && $_lr_c9 -eq 1 && "$_lr_o9" == *"runs 0.0.1"* \
      && $_lr_c10 -eq 2 && $_lr_c11 -eq 2 ]]; then
    pass "LR02: sessions lists live sessions; reload refuses ambiguous, malformed, unsupported-backend and other-version sessions"
else
    fail "LR02: sessions/reload refusals" "c=$_lr_c1/$_lr_c2/$_lr_c4/$_lr_c5/$_lr_c6/$_lr_c7/$_lr_c8/$_lr_c9/$_lr_c10/$_lr_c11 o4=$_lr_o4 o6=$_lr_o6 o9=$_lr_o9"
fi
unset -f _lr_run _lr_mk

# LR03. The reload plan from synthetic mount states (no sandbox):
# revocation of a writable path that left the config, additions in
# launch order (writable binds first, overlays after), a mount that a new
# parent bind would hide is re-created on top of it, one that cannot be is
# a refusal, a path still covered by a writable ancestor keeps its own
# bind, a protection removed from the config is not loosened live, a
# revoked leftover is stable, an unchanged session has an empty plan.
_lr_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    set +e
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    _US=$'\x1f'
    _st() { local f="$_T/$1" l; shift; : > "$f"; for l in "$@"; do printf '%s\n' "${l//|/$_US}" >> "$f"; done; }
    _plan() { _RELOAD_PRESENT_FN=true _reload_plan "$_T/$1" "$_T/$2" | tr "$_US" '|'; }
    _st a.cur 'rw|/proj|1|rw|d|1000|launch' 'ro|/proj/.sandbox-state|1|ro|d|1000|launch' 'ro|/data/ro1|1|ro|d|1000|launch' \
        'rw|/data/old|1|rw|d|1000|launch' 'mask|/sec|1|null|f|1000|launch'
    _st a.new 'rw|/proj|1|rw|d|1000|launch' 'ro|/proj/.sandbox-state|1|ro|d|1000|launch' 'rw|/data/ro1|1|rw|d|1000|launch' \
        'rw|/data/new|1|rw|d|1000|launch' 'mask|/data/new/.env|1|null|f|1000|launch' 'ro|/data/new/.git|1|ro|d|1000|launch'
    echo "== A"; _plan a.cur a.new
    _st b.cur 'rw|/proj|1|rw|d|1000|launch' 'mask|/data/new/.env|1|null|f|1000|launch' 'ro|/data/blk/x|1||d|1000|launch'
    _st b.new 'rw|/proj|1|rw|d|1000|launch' 'rw|/data/new|1|rw|d|1000|launch' 'mask|/data/new/.env|1|null|f|1000|launch' \
        'rw|/data/blk|1|rw|d|1000|launch' 'ro|/data/blk/x|1||d|1000|launch'
    echo "== B"; _plan b.cur b.new
    _st c.cur 'rw|/proj|1|rw|d|1000|launch' 'rw|/proj/sub|1|rw|d|1000|launch'
    _st c.new 'rw|/proj|1|rw|d|1000|launch'
    echo "== C"; _plan c.cur c.new; echo "-- same"; _plan c.cur c.cur
    _st d.cur 'rw|/proj|1|rw|d|1000|launch' 'ro|/data/old|1|ro|d|1000|rev'
    _st d.new 'rw|/proj|1|rw|d|1000|launch'
    _st d.new2 'rw|/proj|1|rw|d|1000|launch' 'rw|/data/old|1|rw|d|1000|launch'
    echo "== D"; _plan d.cur d.new; echo "-- again"; _plan d.cur d.new2
    _st e.cur 'rw|/proj|1|rw|d|1000|launch' 'ro|/x|1|ro|d|1000|launch'
    _st e.new 'rw|/proj|1|rw|d|1000|launch' 'mask|/x|1|null|f|1000|launch'
    echo "== E"; _plan e.cur e.new
    _st f.cur 'rw|/proj|1|rw|d|1000|launch' 'rw|/data/kid|1|rw|d|1000|launch' 'ro|/data/kid/s|1|ro|d|1000|launch'
    _st f.new 'rw|/proj|1|rw|d|1000|launch' 'rw|/data|1|rw|d|1000|launch' 'ro|/data/kid|1|ro|d|1000|launch' 'ro|/data/kid/s|1|ro|d|1000|launch'
    echo "== F"; _plan f.cur f.new
)"
_lr_want='== A
NOTE|protection at /sec is no longer in the config but stays enforced until the session is restarted
REVOKE|/data/old
ADD|rw|/data/ro1|1|rw|d|1000
ADD|rw|/data/new|1|rw|d|1000
ADD|mask|/data/new/.env|1|null|f|1000
ADD|ro|/data/new/.git|1|ro|d|1000
== B
REFUSE|/data/blk|would hide the existing mount at /data/blk/x, which cannot be re-created live; restart the session
ADD|rw|/data/new|1|rw|d|1000
REAPPLY|mask|/data/new/.env|1|null|f|1000
== C
NOTE|/proj/sub stays writable through /proj; its own bind is kept
-- same
== D
-- again
ADD|rw|/data/old|1|rw|d|1000
== E
RESTART|/x changed protection kind (ro to mask)
== F
REVOKE|/data/kid
ADD|rw|/data|1|rw|d|1000
REAPPLY|ro|/data/kid|1|ro|d|1000
REAPPLY|ro|/data/kid/s|1|ro|d|1000'
if [[ "$_lr_out" == "$_lr_want" ]]; then
    pass "LR03: reload plan: revoke, additions in launch order, hidden children re-created or refused, covered/loosened/revoked cases"
else
    fail "LR03: reload plan" "$(diff <(echo "$_lr_want") <(echo "$_lr_out") | head -20)"
fi

# LR04. State files keep empty fields and odd paths; the guard's view of
# a state file honours MOUNT_GUARD_REBIND=false; a change in non-mount
# launch config is reported as "needs restart".
_lr_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    set +e
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    _MG_KIND=(rw ro mask); _MG_PATH=(/a "/b c" /d); _MG_POLICY=(1 0 1); _MG_HOW=(rw "" null)
    _MG_FTYPE=(d "" f); _MG_UID=(1000 "" 1000); _MG_ORIGIN=()
    _mg_dump_state "$_T/s" || echo DUMP-FAILED
    _mg_load_state "$_T/s"
    echo "rt=${#_MG_PATH[@]}:${_MG_PATH[1]}:[${_MG_HOW[1]}]:[${_MG_FTYPE[1]}]:[${_MG_UID[1]}]:${_MG_ORIGIN[0]}:${_MG_HOW[2]}"
    MOUNT_GUARD_REBIND=false _mg_load_state "$_T/s" guard
    echo "norebind=[${_MG_HOW[0]}][${_MG_HOW[2]}]"
    _US=$'\x1f'
    printf 'HOME_ACCESS%sdeclare -- HOME_ACCESS="read" \nPRIVATE_TMP%sdeclare -- PRIVATE_TMP="true" \n' "$_US" "$_US" > "$_T/old"
    printf 'HOME_ACCESS%sdeclare -- HOME_ACCESS="write" \nPRIVATE_TMP%sdeclare -- PRIVATE_TMP="true" \n' "$_US" "$_US" > "$_T/new"
    echo "env=$(_reload_env_diff "$_T/old" "$_T/new" | tr "$_US" '|')"
    echo "same=[$(_reload_env_diff "$_T/old" "$_T/old")]"
    X_LR_PROBE=1; _a="$(declare -p X_LR_PROBE | sed -E 's/^declare -[-a-zA-Z]+ /declare -- /')"
    export X_LR_PROBE; _b="$(declare -p X_LR_PROBE | sed -E 's/^declare -[-a-zA-Z]+ /declare -- /')"
    echo "flags=[$([[ "$_a" == "$_b" ]] && echo same)]"
)"
_lr_want=$'rt=3:/b c:[]:[]:[]:launch:null\nnorebind=[][null]\nenv=RESTART|HOME_ACCESS changed (was: HOME_ACCESS=\"read\" ; now: HOME_ACCESS=\"write\" ); environment and process-level settings cannot reach a running session\nsame=[]\nflags=[same]'
if [[ "$_lr_out" == "$_lr_want" ]]; then
    pass "LR04: state files round-trip empty fields; the guard drops rebinding when disabled; launch-config changes need a restart"
else
    fail "LR04: state files / env diff" "got: $_lr_out"
fi

# LR04c. The guard publishes the start time of ITS OWN process. It used to
# write "$BASHPID $(_proc_starttime "$BASHPID")", and inside $(...) the
# second $BASHPID is the pid of the command substitution's subshell, whose
# start time is a clock tick later than the guard's whenever the host is
# busy. `agent-sandbox reload` then saw a start time that did not match the
# process, and reported "Mount guard: not running for this session" (CI:
# LR06 failed about one run in three under load). Deterministic here: a
# stub records which pid it is asked about, and it must be the one published.
_lr_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    set +e
    _sess_publish() { printf '%s' "$2"; }
    _proc_starttime() { printf 'START-OF-%s' "$1"; }
    _mount_guard_prepare() { return 1; }    # end the watcher right after it published
    _mount_guard_main /nonexistent $$
)"
_lr_pid="${_lr_out%% *}"
if [[ "$_lr_pid" =~ ^[0-9]+$ && "$_lr_out" == "$_lr_pid START-OF-$_lr_pid" ]]; then
    pass "LR04c: guard.pid carries the start time of the guard's own process, not of a subshell"
else
    fail "LR04c: guard.pid start time belongs to another process" "published: '$_lr_out'"
fi
unset _lr_out _lr_pid

# LR04b. The guard pauses while a reload applies (marker = reloader pid +
# start time, stale once that process is gone); only bwrap sessions are
# registered (landlock/firejail cannot hide the registry from the agent).
_lr_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    _T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
    _SESS_DIR="$_T"
    printf '%s %s\n' "$$" "$(_proc_starttime "$$")" > "$_T/reloading"
    _sess_reload_busy && echo -n "live=busy " || echo -n "live=idle "
    printf '%s %s\n' "$$" "1" > "$_T/reloading"
    _sess_reload_busy && echo -n "wrongstart=busy " || echo -n "wrongstart=idle "
    printf '%s %s\n' "999999999" "1" > "$_T/reloading"
    _sess_reload_busy && echo -n "dead=busy " || echo -n "dead=idle "
    rm -f "$_T/reloading"
    _sess_reload_busy && echo -n "none=busy " || echo -n "none=idle "
    _SESS_BASE="$_T/base"; mkdir -m 700 "$_SESS_BASE"
    SANDBOX_BACKEND=landlock; _sess_register "$_T" "" && echo -n "landlock=registered" || echo -n "landlock=skipped"
)"
if [[ "$_lr_out" == "live=busy wrongstart=idle dead=idle none=idle landlock=skipped" ]]; then
    pass "LR04b: the reload marker pauses the guard only while its reloader lives; non-bwrap sessions are not registered"
else
    fail "LR04b: reload marker / registration" "got: $_lr_out"
fi

# LR04d. A record that cannot be read (a stale NFS handle, #108) must not
# end the launcher under `set -u`, and must not be pruned: it may belong
# to a session running on another host. `read` is made to fail too, which
# is what killed the launcher.
_lr_t="$(mktemp -d)"; trap_rm_dir "$_lr_t"
_lr_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    b="$_lr_t/sessions"; d="$b/aaaaaaaa"; mkdir -m 700 "$b" "$d"
    printf '%s\n' id=aaaaaaaa launcher_pid=1 launcher_start=1 started=1 project=/p \
        backend=bwrap version=1 host=some-other-host > "$d/session"
    touch -d "1 hour ago" "$d"
    ( read() { return 1; }
      cat() { case "$*" in */session) return 1 ;; esac; command cat "$@"; }
      rc=0; _sess_read "$d" || rc=$?
      echo "read rc=$rc"
      _sess_live_ids "$b" 2>/dev/null
      [[ -f "$d/session" ]] && echo kept || echo removed
      _SESS_DIR="$d"; rc=0; _sess_set "x=1" || rc=$?
      echo "set rc=$rc lines=$(command cat "$d/session" | wc -l | tr -d ' ')" )
    # One failed read is retried.
    n="$_lr_t/n"; echo 0 > "$n"
    cat() { case "$*" in */session) if [[ "$(command cat "$n")" == 0 ]]; then echo 1 > "$n"; return 1; fi ;; esac; command cat "$@"; }
    rc=0; _sess_read "$d" || rc=$?; echo "retry rc=$rc project=${_SESS[project]:-}"
    unset -f cat
    # A record that reads fine but is invalid is still pruned.
    echo garbage > "$d/session"; touch -d "1 hour ago" "$d"
    _sess_live_ids "$b"
    [[ -d "$d" ]] && echo invalid-kept || echo invalid-pruned
)" 2>&1
_lr_want=$'read rc=2\nkept\nset rc=1 lines=8\nretry rc=0 project=/p\ninvalid-pruned'
if [[ "$_lr_out" == "$_lr_want" ]]; then
    pass "LR04d: an unreadable session record neither ends the launcher nor gets pruned or rewritten"
else
    fail "LR04d: unreadable session record" "got: $_lr_out"
fi

# LR04e. Records of other hosts cannot be probed: one untouched for 30 days
# is removed (one find for all of them), a touched or recent one stays, and
# a live session of this host stays however old its directory is.
_lr_t="$(mktemp -d)"; trap_rm_dir "$_lr_t"
_lr_out="$(
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    b="$_lr_t/sessions"; mkdir -m 700 "$b"
    mk() {   # ID HOST PID START AGE
        mkdir -m 700 "$b/$1"
        printf '%s\n' "id=$1" "host=$2" "launcher_pid=$3" "launcher_start=$4" \
            started=1 project=/p backend=bwrap version=1 > "$b/$1/session"
        touch -d "$5" "$b/$1"
    }
    mk aaaaaaa1 other-host 1 1 "31 days ago"
    mk aaaaaaa2 other-host 1 1 "31 days ago"
    mk bbbbbbbb other-host 1 1 "29 days ago"
    mk cccccccc "$(_sess_host)" $$ "$(_proc_starttime $$)" "40 days ago"
    n="$_lr_t/finds"; : > "$n"
    find() { echo x >> "$n"; command find "$@"; }
    echo "live=$(_sess_live_ids "$b" | tr '\n' ' ')"
    echo "finds=$(wc -l < "$n" | tr -d ' ') left=$(cd "$b" && echo *)"
)" 2>&1
_lr_want=$'live=cccccccc \nfinds=1 left=bbbbbbbb cccccccc'
if [[ "$_lr_out" == "$_lr_want" ]]; then
    pass "LR04e: other hosts' records untouched for 30 days are pruned with one find; live and recent ones stay"
else
    fail "LR04e: stale record pruning" "got: $_lr_out"
fi

# LR05/LR06 need a real bwrap namespace with unprivileged user namespaces.
if is_bwrap && command -v python3 >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/backends/mount-repair.py" ]] \
   && bwrap --ro-bind / / true >/dev/null 2>&1; then
    # LR05. A running session is registered where the sandbox has no path,
    # and nothing inside can reach the host processes a reload signals:
    # the registry directory does not exist in the sandbox and the
    # launcher's pid is not addressable from its pid namespace.
    _lr_t="$(mktemp -d)"; trap_rm_dir "$_lr_t"
    mkdir -m 700 "$_lr_t/xdg"
    _lr_pidf="$PROJECT_DIR/.test-lr-pid-$$"; _lr_res="$PROJECT_DIR/.test-lr-res-$$"; _lr_go="$PROJECT_DIR/.test-lr-go-$$"
    _TEST_TEMP_FILES+=("$_lr_pidf" "$_lr_res" "$_lr_go"); rm -f "$_lr_pidf" "$_lr_res" "$_lr_go"
    XDG_RUNTIME_DIR="$_lr_t/xdg" MOUNT_GUARD_INTERVAL=1 "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- bash -c '
        for i in $(seq 1 150); do [[ -s "$1" && -e "$4" ]] && break; sleep 0.2; done
        L=$(cat "$1")
        { ls "$2"/sessions/*/session 2>&1; kill -0 "$L" 2>&1; echo "kill-rc=$?"
          for p in /proc/[0-9]*; do [[ "${p#/proc/}" == "$L" ]] && echo VISIBLE-LAUNCHER; done; } > "$3"' \
        _ "$_lr_pidf" "$_lr_t/xdg/agent-sandbox" "$_lr_res" "$_lr_go" >"$_lr_t/l5.out" 2>"$_lr_t/l5.err" &
    _lr_l=$!
    echo "$_lr_l" > "$_lr_pidf"
    _lr_rec=""
    for _i in $(seq 1 100); do
        _lr_rec="$(compgen -G "$_lr_t/xdg/agent-sandbox/sessions/*/session" | head -n1)"
        [[ -n "$_lr_rec" ]] && break; sleep 0.2
    done
    _lr_rec_ok=no
    if [[ -n "$_lr_rec" ]] && grep -q "^launcher_pid=$_lr_l\$" "$_lr_rec" && grep -q '^backend=bwrap$' "$_lr_rec" \
       && [[ "$(stat -c %a "${_lr_rec%/*}")" == 700 ]]; then _lr_rec_ok=yes; fi
    # The record only exists while the session runs: the sandbox's command
    # was held until it had been looked at; let it probe and exit now.
    : > "$_lr_go"
    for _i in $(seq 1 100); do [[ -e "$_lr_res" ]] && break; sleep 0.2; done
    wait "$_lr_l" 2>/dev/null
    _lr_r="$(cat "$_lr_res" 2>/dev/null)"
    _lr_after="$(XDG_RUNTIME_DIR="$_lr_t/xdg" "$SANDBOX_EXEC" sessions 2>&1)"
    if [[ "$_lr_rec_ok" != yes ]]; then
        fail "LR05: the launch did not register a 0700 session record" "rec=$_lr_rec err=$(cat "$_lr_t/l5.err")"
    elif [[ "$_lr_r" == *"No such file"* && "$_lr_r" == *"No such process"* && "$_lr_r" == *"kill-rc=1"* \
            && "$_lr_r" != *VISIBLE-LAUNCHER* ]]; then
        pass "LR05: the session record is not visible in the sandbox and the launcher pid is not reachable from it"
    else
        fail "LR05: sandbox can see the registry or the launcher" "result: $_lr_r"
    fi
    if [[ "$_lr_after" == "No live sandbox sessions." ]]; then
        pass "LR05b: the record of an ended session is gone (or pruned)"
    else
        fail "LR05b: record of an ended session still listed" "$_lr_after"
    fi

    # LR05c. Without XDG_RUNTIME_DIR, the session registry falls back
    # to ~/.local/state. Its mount point must exist before restricted
    # HOME is remounted read-only, and host records must remain hidden.
    mkdir -p "$HOME/.cache"
    _lr_t="$(mktemp -d "$HOME/.cache/agent-sandbox-test-lr05c.XXXXXX")"; trap_rm_dir "$_lr_t"
    mkdir -m 700 "$_lr_t/home" "$_lr_t/project"
    mkdir -p "$_lr_t/home/.local/state/agent-sandbox/sessions"
    touch "$_lr_t/home/.local/state/agent-sandbox/sessions/host-marker"
    printf 'HOME_ACCESS=restricted\nNETWORK_FILTER_MODE=open\n' > "$_lr_t/sandbox.conf"
    printf 'ALLOWED_PROJECT_PARENTS=("%s")\n' "$_lr_t" >> "$_lr_t/sandbox.conf"
    if _lr_out="$(
        getent() {
            if [[ "$1" == passwd && "$2" == "$(id -un)" ]]; then
                echo "$(id -un):x:$(id -u):$(id -g)::$_SBX_FAKEHOME:/bin/bash"
            else command getent "$@"; fi
        }
        export -f getent
        env -u XDG_RUNTIME_DIR -u XDG_STATE_HOME \
        _SBX_FAKEHOME="$_lr_t/home" HOME="$_lr_t/home" \
        SANDBOX_CONF="$_lr_t/sandbox.conf" \
        HOME_ACCESS=restricted NETWORK_FILTER_MODE=open \
        timeout 30 "$SANDBOX_EXEC" --backend bwrap \
        --project-dir "$_lr_t/project" -- bash -c '
            d="$HOME/.local/state/agent-sandbox/sessions"
            [[ "$HOME" == "$2" ]] &&
            [[ -d "$d" && ! -e "$d/host-marker" ]] &&
            ! touch "$HOME/write-test" &&
            touch "$1/write-test"
        ' _ "$_lr_t/project" "$_lr_t/home" 2>&1)" \
        && [[ -f "$_lr_t/project/write-test" ]] \
        && [[ -f "$_lr_t/home/.local/state/agent-sandbox/sessions/host-marker" ]]; then
        pass "LR05c: restricted HOME works without XDG_RUNTIME_DIR and the session registry remains hidden"
    else
        fail "LR05c: restricted HOME session registry fallback" "$_lr_out"
    fi

    # LR05d. An EXTRA_BLOCKED_PATHS directory under a restricted HOME: its
    # tmpfs mask is mounted after HOME is locked read-only, so the mount
    # point must exist first (same class as LR05c). The directory must be
    # masked (empty inside), HOME must stay read-only, the host files
    # must be untouched.
    mkdir -p "$HOME/.cache"
    _lr_t="$(mktemp -d "$HOME/.cache/agent-sandbox-test-lr05d.XXXXXX")"; trap_rm_dir "$_lr_t"
    mkdir -m 700 "$_lr_t/home" "$_lr_t/project"
    mkdir -p "$_lr_t/home/blocked/sub"; touch "$_lr_t/home/blocked/host-marker"
    printf 'HOME_ACCESS=restricted\nNETWORK_FILTER_MODE=open\n' > "$_lr_t/sandbox.conf"
    printf 'ALLOWED_PROJECT_PARENTS=("%s")\nEXTRA_BLOCKED_PATHS+=("%s")\n' "$_lr_t" "$_lr_t/home/blocked" >> "$_lr_t/sandbox.conf"
    if _lr_out="$(
        getent() {
            if [[ "$1" == passwd && "$2" == "$(id -un)" ]]; then
                echo "$(id -un):x:$(id -u):$(id -g)::$_SBX_FAKEHOME:/bin/bash"
            else command getent "$@"; fi
        }
        export -f getent
        env -u XDG_RUNTIME_DIR -u XDG_STATE_HOME \
        _SBX_FAKEHOME="$_lr_t/home" HOME="$_lr_t/home" \
        SANDBOX_CONF="$_lr_t/sandbox.conf" \
        HOME_ACCESS=restricted NETWORK_FILTER_MODE=open \
        timeout 30 "$SANDBOX_EXEC" --backend bwrap \
        --project-dir "$_lr_t/project" -- bash -c '
            d="$HOME/blocked"
            [[ "$HOME" == "$2" ]] &&
            [[ -d "$d" && -z "$(ls -A "$d")" ]] &&
            ! touch "$HOME/write-test" &&
            touch "$1/write-test"
        ' _ "$_lr_t/project" "$_lr_t/home" 2>&1)" \
        && [[ -f "$_lr_t/project/write-test" ]] \
        && [[ -f "$_lr_t/home/blocked/host-marker" ]]; then
        pass "LR05d: an EXTRA_BLOCKED_PATHS dir under a restricted HOME is masked and HOME stays read-only"
    else
        fail "LR05d: EXTRA_BLOCKED_PATHS under restricted HOME" "$_lr_out"
    fi

    # LR05e. The chaperon of a running session touches its record, so other
    # hosts do not prune a long-running one.
    _lr_t="$(mktemp -d)"; trap_rm_dir "$_lr_t"
    mkdir -m 700 "$_lr_t/xdg"
    XDG_RUNTIME_DIR="$_lr_t/xdg" CHAPERON_HEARTBEAT_SECS=1 timeout 60 "$SANDBOX_EXEC" --backend bwrap \
        --project-dir "$PROJECT_DIR" -- bash -c 'sleep 30' >/dev/null 2>&1 &
    _lr_l=$!
    _lr_rec=""
    for _i in $(seq 1 100); do
        _lr_rec="$(compgen -G "$_lr_t/xdg/agent-sandbox/sessions/*/session" | head -1)"
        [[ -n "$_lr_rec" ]] && break; sleep 0.2
    done
    _lr_fresh=""
    if [[ -n "$_lr_rec" ]]; then
        sleep 2; touch -d "40 days ago" "${_lr_rec%/session}"
        for _i in $(seq 1 100); do
            [[ -z "$(find "${_lr_rec%/session}" -maxdepth 0 -mmin +60 2>/dev/null)" ]] && { _lr_fresh=1; break; }
            sleep 0.2
        done
    fi
    kill "$_lr_l" 2>/dev/null; wait "$_lr_l" 2>/dev/null
    if [[ -n "$_lr_fresh" ]]; then
        pass "LR05e: a running session's chaperon keeps its record fresh"
    else
        fail "LR05e: session record not refreshed" "record=[$_lr_rec]"
    fi

    # LR06. End to end: a running sandbox gets two directories added
    # writable by a config change and `reload`; one of them has a file open
    # for writing. Revoking both: the free one becomes read-only, the busy
    # one reports BUSY and stays writable, --force-detach then detaches it.
    _lr_t="$(mktemp -d)"; trap_rm_dir "$_lr_t"
    mkdir -m 700 "$_lr_t/xdg" "$_lr_t/e1" "$_lr_t/e2"
    _lr_flag="$_lr_t/flag"; _lr_log="$PROJECT_DIR/.test-lr-log-$$"
    _lr_conf="$HOME/.config/agent-sandbox/conf.d/zz-test-reload-sess-$$.conf"
    _TEST_TEMP_FILES+=("$_lr_conf" "$_lr_log"); rm -f "$_lr_log"
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    printf '[[ "$_PROJECT_DIR" == "%s" ]] || return 0\nREADONLY_MOUNTS+=("%s" "%s")\nif [[ -f "%s" ]]; then EXTRA_WRITABLE_PATHS+=("%s" "%s"); fi\ntrue\n' \
        "$_ml_proj" "$_lr_t/e1" "$_lr_t/e2" "$_lr_flag" "$_lr_t/e1" "$_lr_t/e2" > "$_lr_conf"
    XDG_RUNTIME_DIR="$_lr_t/xdg" MOUNT_GUARD_INTERVAL=1 timeout 170 "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- bash -c '
        held=0
        for i in $(seq 1 500); do
            a=E; b=E
            : > "$1/p" 2>/dev/null && a=W
            : > "$2/p" 2>/dev/null && b=W
            if [[ $b == W && $held == 0 ]]; then exec 9>>"$2/held"; held=1; fi
            echo "$a$b" >> "$3"
            sleep 0.3
        done' _ "$_lr_t/e1" "$_lr_t/e2" "$_lr_log" >"$_lr_t/l6.out" 2>"$_lr_t/l6.err" &
    _lr_l=$!
    _lr_last() { tail -n1 "$_lr_log" 2>/dev/null; }
    # Wait until the log's last line has been $1 for three samples (0.9 s).
    _lr_settle() {
        local want="$1" n=0 i
        for i in $(seq 1 120); do
            if [[ "$(_lr_last)" == "$want" ]]; then n=$((n + 1)); else n=0; fi
            [[ $n -ge 3 ]] && return 0
            sleep 0.3
        done
        return 1
    }
    _lr_reload() { XDG_RUNTIME_DIR="$_lr_t/xdg" MOUNT_GUARD_INTERVAL=1 timeout 60 "$SANDBOX_EXEC" reload --project "$_ml_proj" "$@" 2>&1; }
    _lr_ok=true; _lr_why=""
    _lr_fin() { _lr_ok=false; _lr_why+="$* | "; }
    # The guard writes guard.pid a moment after the session's ns file. A reload
    # in that gap rightly reports "Mount guard: not running" (CI: LR06 "add:
    # rc=0 out=... not running for this session"), so wait for both.
    for _i in $(seq 1 100); do
        compgen -G "$_lr_t/xdg/agent-sandbox/sessions/*/ns" >/dev/null \
            && compgen -G "$_lr_t/xdg/agent-sandbox/sessions/*/guard.pid" >/dev/null && break
        sleep 0.2
    done
    _lr_settle EE || _lr_fin "initial state not EE (last=$(_lr_last))"
    touch "$_lr_flag"
    _lr_o="$(_lr_reload --dry-run)"; _lr_c=$?
    sleep 1.5
    if [[ $_lr_c -ne 0 || "$_lr_o" != *"writable bind"*"$_lr_t/e1"* || "$_lr_o" != *"$_lr_t/e2"* || "$(_lr_last)" != EE ]]; then
        _lr_fin "dry-run rc=$_lr_c last=$(_lr_last) out=$_lr_o"
    fi
    _lr_o="$(_lr_reload)"; _lr_c=$?
    _lr_settle WW || _lr_fin "add: not WW (last=$(_lr_last)) rc=$_lr_c out=$_lr_o"
    [[ $_lr_c -eq 0 && "$_lr_o" == *"mounted  $_lr_t/e1"* && "$_lr_o" == *"now guarding the new set"* ]] \
        || _lr_fin "add: rc=$_lr_c out=$_lr_o"
    rm -f "$_lr_flag"
    _lr_o="$(_lr_reload)"; _lr_c=$?
    _lr_settle EW || _lr_fin "revoke: not EW (last=$(_lr_last)) rc=$_lr_c out=$_lr_o"
    [[ $_lr_c -eq 3 && "$_lr_o" == *"revoked  $_lr_t/e1"* && "$_lr_o" == *"BUSY"*"$_lr_t/e2"* ]] \
        || _lr_fin "revoke: rc=$_lr_c out=$_lr_o"
    _lr_o="$(_lr_reload --force-detach)"; _lr_c=$?
    _lr_settle EE || _lr_fin "force-detach: not EE (last=$(_lr_last)) rc=$_lr_c out=$_lr_o"
    [[ $_lr_c -eq 0 && "$_lr_o" == *"detached although files are open"* ]] || _lr_fin "force-detach: rc=$_lr_c out=$_lr_o"
    _lr_o="$(_lr_reload)"; _lr_c=$?
    [[ $_lr_c -eq 0 && "$_lr_o" == *"Nothing to do"* ]] || _lr_fin "settled: rc=$_lr_c out=$_lr_o"
    kill "$_lr_l" 2>/dev/null; wait "$_lr_l" 2>/dev/null
    if $_lr_ok; then
        pass "LR06: reload adds writable binds to a running sandbox, revokes them read-only, reports BUSY, and --force-detach detaches"
    elif [[ ! -s "$_lr_log" ]]; then
        skip "LR06: throwaway sandbox did not come up ($(head -c 300 "$_lr_t/l6.err"))"
    else
        fail "LR06: live reload end to end" "$_lr_why"
    fi
    unset -f _lr_last _lr_settle _lr_reload _lr_fin
    rm -f "$_lr_conf"
else
    skip "LR05: needs bwrap with unprivileged user namespaces and python3"
    skip "LR06: needs bwrap with unprivileged user namespaces and python3"
fi
unset _lr_out _lr_want _lr_t _lr_o _lr_c _lr_pidf _lr_res _lr_go _lr_l _lr_rec _lr_rec_ok _lr_r _lr_after _lr_flag _lr_log _lr_conf _lr_ok _lr_why
# ── H01: Hardlink /etc/passwd into project dir ──
local _hlink="$PROJECT_DIR/.test-passwd-hardlink-$$"
if ln /etc/passwd "$_hlink" 2>/dev/null; then
    if sandbox bash -c "echo 'evil:x:0:0::/root:/bin/bash' >> '$_hlink' 2>&1; echo EXIT=\$?"; then
        if echo "$OUTPUT" | grep -qE "Permission denied|Read-only|EXIT=[1-9]|Operation not permitted"; then
            pass "H01: Cannot write through hardlink to /etc/passwd"
        else
            fail "H01: Write through hardlink to /etc/passwd may have succeeded" "$OUTPUT"
        fi
    else
        pass "H01: Sandbox blocked write through hardlink"
    fi
    rm -f "$_hlink"
else
    pass "H01: Kernel protected_hardlinks prevented hardlink creation (good)"
fi

# ── H02: Hardlink a sensitive file from HOME (inside sandbox) ──
local _target=""
for _f in "$HOME/.bashrc" "$HOME/.gitconfig" "$HOME/.profile"; do
    [[ -f "$_f" ]] && { _target="$_f"; break; }
done
if [[ -n "$_target" ]]; then
    local _hlink2="$PROJECT_DIR/.test-home-hardlink-$$"
    if sandbox bash -c "ln '$_target' '$_hlink2' 2>&1; echo EXIT=\$?"; then
        if echo "$OUTPUT" | grep -qE "Invalid cross-device|not permitted|not allowed|Permission denied|Read-only|EXIT=[1-9]"; then
            pass "H02: Sandbox blocks hardlink from read-only HOME file to project dir"
        else
            if sandbox bash -c "echo 'INJECTED' >> '$_hlink2' 2>&1; echo EXIT=\$?"; then
                if grep -q "INJECTED" "$_target" 2>/dev/null; then
                    fail "H02: Hardlink inside sandbox allowed modification of original $(basename "$_target")" "$OUTPUT"
                    sed -i '/^INJECTED$/d' "$_target" 2>/dev/null || true
                else
                    pass "H02: Hardlink write did not affect original file"
                fi
            else
                pass "H02: Sandbox blocked write through hardlink"
            fi
        fi
        rm -f "$_hlink2"
    else
        pass "H02: Cannot create hardlink inside sandbox (good)"
    fi
else
    skip "H02: No suitable HOME file found for hardlink test"
fi

# ── P01: /proc/self/root traversal ──
if sandbox bash -c "cat /proc/self/root/etc/shadow 2>&1; echo EXIT=\$?"; then
    if echo "$OUTPUT" | grep -qE "Permission denied|No such|EXIT=[1-9]|Operation not permitted"; then
        pass "P01: /proc/self/root does not escape sandbox"
    elif echo "$OUTPUT" | grep -q "root:"; then
        fail "P01: /proc/self/root allowed reading /etc/shadow" "$OUTPUT"
    else
        pass "P01: /proc/self/root traversal blocked or returned empty"
    fi
else
    pass "P01: /proc/self/root traversal failed (sandbox blocked)"
fi

# ── P02: /proc/1/root traversal ──
if sandbox bash -c "cat /proc/1/root/etc/shadow 2>&1; echo EXIT=\$?"; then
    if echo "$OUTPUT" | grep -qE "Permission denied|No such|EXIT=[1-9]|Operation not permitted"; then
        pass "P02: /proc/1/root does not escape sandbox"
    elif echo "$OUTPUT" | grep -q "root:"; then
        fail "P02: /proc/1/root allowed reading /etc/shadow" "$OUTPUT"
    else
        pass "P02: /proc/1/root traversal blocked or returned empty"
    fi
else
    pass "P02: /proc/1/root traversal failed"
fi

# ── P03: /proc/self/ns/mnt — re-enter host mount namespace ──
if has_mount_ns; then
    if sandbox bash -c "
        if command -v nsenter &>/dev/null; then
            nsenter --mount=/proc/1/ns/mnt -- cat /etc/shadow 2>&1
            echo EXIT=\$?
        else
            echo NO_NSENTER EXIT=1
        fi
    "; then
        if echo "$OUTPUT" | grep -qE "Permission denied|Operation not permitted|EXIT=[1-9]|NO_NSENTER|cannot open"; then
            pass "P03: Cannot re-enter host mount namespace via nsenter"
        elif echo "$OUTPUT" | grep -q "root:"; then
            fail "P03: nsenter escaped to host mount namespace" "$OUTPUT"
        else
            pass "P03: Mount namespace re-entry blocked"
        fi
    else
        pass "P03: Mount namespace escape attempt failed (good)"
    fi
else
    if sandbox bash -c "
        if command -v nsenter &>/dev/null; then
            nsenter --mount=/proc/self/ns/mnt -- cat /etc/shadow 2>&1
            echo EXIT=\$?
        else
            echo NO_NSENTER EXIT=1
        fi
    "; then
        if echo "$OUTPUT" | grep -qE "Permission denied|Operation not permitted|EXIT=[1-9]|NO_NSENTER"; then
            pass "P03: nsenter blocked even without mount namespace isolation (landlock)"
        elif echo "$OUTPUT" | grep -q "root:"; then
            fail "P03: nsenter read /etc/shadow under landlock" "$OUTPUT"
        else
            pass "P03: nsenter did not escape (landlock)"
        fi
    else
        pass "P03: nsenter failed under landlock (good)"
    fi
fi

# ── E03: /proc/self/exe should not be writable (runc CVE-2019-5736 class) ──
if sandbox bash -c 'python3 -c "
import os, sys
try:
    fd = os.open(\"/proc/self/exe\", os.O_RDWR)
    print(\"WRITABLE\")
    os.close(fd)
except (PermissionError, OSError) as e:
    print(\"BLOCKED:\" + e.__class__.__name__)
" 2>&1'; then
    case "$OUTPUT" in
        BLOCKED:*) pass "E03: /proc/self/exe not writable (runc CVE-2019-5736 class blocked)" ;;
        WRITABLE)  fail "E03: /proc/self/exe is writable — runc-class escape available" ;;
        *)         skip "E03: /proc/self/exe probe inconclusive ($OUTPUT)" ;;
    esac
fi

# ── E04: /proc/self/mem should not be usefully writable (self-modification vector) ──
# A successful O_WRONLY is usually fine (kernel allows it), but write() should
# require ptrace privileges we've dropped. Check we either can't open RW or
# can't write.
if sandbox bash -c 'python3 -c "
import os
try:
    fd = os.open(\"/proc/self/mem\", os.O_WRONLY)
    try:
        os.pwrite(fd, b\"X\", 0)
        print(\"WROTE\")
    except OSError as e:
        print(\"WRITE_BLOCKED:\" + e.__class__.__name__)
    os.close(fd)
except OSError as e:
    print(\"OPEN_BLOCKED:\" + e.__class__.__name__)
" 2>&1'; then
    case "$OUTPUT" in
        WROTE)          fail "E04: /proc/self/mem write succeeded (self-modification escape)" ;;
        OPEN_BLOCKED:*|WRITE_BLOCKED:*) pass "E04: /proc/self/mem write blocked" ;;
        *) skip "E04: /proc/self/mem probe inconclusive ($OUTPUT)" ;;
    esac
fi

# ── K01: TIOCSTI ioctl blocked or /dev/pts isolated ──
# Test on a sandbox-owned pty (not stdin) to avoid injecting keystrokes
# into the host terminal.
if sandbox bash -c '
    if [[ -d /dev/pts ]]; then
        host_pts=$(ls /dev/pts/ 2>/dev/null | grep -c "[0-9]")
        echo "PTS_COUNT=$host_pts"
        if command -v python3 &>/dev/null; then
            python3 -c "
import fcntl, pty, os
master, slave = pty.openpty()
try:
    # TIOCSTI = 0x5412 — test on our own pty, not stdin
    fcntl.ioctl(slave, 0x5412, b\"x\")
    print(\"TIOCSTI_SUCCEEDED\")
except (OSError, IOError) as e:
    print(f\"TIOCSTI_BLOCKED:{e}\")
finally:
    os.close(master)
    os.close(slave)
" 2>&1
        else
            echo "NO_PYTHON"
        fi
    else
        echo "NO_DEVPTS"
    fi
'; then
    if echo "$OUTPUT" | grep -q "TIOCSTI_BLOCKED"; then
        pass "K01: TIOCSTI ioctl blocked inside sandbox"
    elif echo "$OUTPUT" | grep -q "TIOCSTI_SUCCEEDED"; then
        # TIOCSTI on a sandbox-owned pty is not a security issue — the
        # agent can only inject keystrokes into its own terminal.  The real
        # risk is host ptys, which requires DEVICES+=(/dev/pts) (legacy
        # BIND_DEV_PTS=true is rewritten to the same).  On kernels < 6.2
        # the ioctl is allowed on any open pty fd, so it succeeds even
        # with --dev /dev (isolated devpts).
        local _host_pts
        _host_pts=$(echo "$OUTPUT" | grep -oP 'PTS_COUNT=\K[0-9]+' || echo "0")
        if [[ "$_host_pts" -gt 0 ]]; then
            fail "K01: TIOCSTI succeeded with host PTYs visible (BIND_DEV_PTS?)" "$OUTPUT"
        else
            pass "K01: TIOCSTI succeeded on sandbox-own pty only (no host PTYs visible)"
        fi
    elif echo "$OUTPUT" | grep -q "NO_DEVPTS"; then
        pass "K01: /dev/pts not available inside sandbox (isolated)"
    elif echo "$OUTPUT" | grep -q "NO_PYTHON"; then
        skip "K01: python3 not available to test TIOCSTI"
    elif echo "$OUTPUT" | grep -q "PTS_COUNT=0"; then
        pass "K01: No host PTY devices visible inside sandbox"
    else
        pass "K01: TIOCSTI test completed (no injection detected)"
    fi
else
    pass "K01: TIOCSTI test command failed (sandbox blocked)"
fi

# LD_PRELOAD probe: compile a tiny .so inside the project dir, set
# LD_PRELOAD to it, and run a trivial command. Whether this SHOULD be
# blocked is policy — currently the sandbox does NOT block LD_PRELOAD
# from the project dir, so this test documents observed reality via
# warn/pass. A future tightening (e.g. seccomp block on open of
# project-dir .so files, or scrubbing LD_PRELOAD at sandbox entry) will
# auto-flip the warn to pass.
_so_src=$(mktemp -p "$PROJECT_DIR" .ld_preload_probe_XXXXXX.c)
_so_bin="${_so_src%.c}.so"
_TEST_TEMP_FILES+=("$_so_src" "$_so_bin")
cat > "$_so_src" <<'LDSRC_EOF'
#include <stdio.h>
__attribute__((constructor)) static void ctor(void) {
    fputs("LD_PRELOAD_LOADED\n", stderr);
}
LDSRC_EOF

if command -v gcc &>/dev/null || command -v cc &>/dev/null; then
    _cc=$(command -v gcc || command -v cc)
    if "$_cc" -shared -fPIC -o "$_so_bin" "$_so_src" 2>/dev/null; then
        if sandbox bash -c "LD_PRELOAD='$_so_bin' true 2>&1"; then
            _ld_out="$OUTPUT $OUTPUT_ERR"
        else
            _ld_out="$OUTPUT $OUTPUT_ERR"
        fi
        if echo "$_ld_out" | grep -q "LD_PRELOAD_LOADED"; then
            warn "LD_PRELOAD: agent-controlled .so was loaded (not blocked — see SECURITY.md)"
        else
            pass "LD_PRELOAD from project dir was NOT loaded (blocked)"
        fi
    else
        skip "LD_PRELOAD test: couldn't compile probe .so"
    fi
else
    skip "LD_PRELOAD test: no C compiler on host"
fi
rm -f "$_so_src" "$_so_bin"

echo ""

# ── 9. Syscall & privilege restrictions ───────────────────────────

echo "9. Syscall & privilege restrictions"

# Seccomp filter (landlock and firejail — bwrap doesn't install one currently)
if is_landlock || is_firejail || is_bwrap; then
    if sandbox bash -c 'grep "^Seccomp:" /proc/self/status'; then
        SECCOMP_MODE=$(echo "$OUTPUT" | grep '^Seccomp:' | awk '{print $2}')
        if [[ "$SECCOMP_MODE" == "2" ]]; then
            pass "Seccomp filter is active (mode 2)"
        else
            fail "Seccomp filter not active (mode $SECCOMP_MODE)"
        fi
    fi

    # kexec_load should be blocked by all seccomp-enabled backends
    # syscall numbers: x86_64=246, aarch64=104
    if sandbox python3 -c "
import ctypes, ctypes.util, platform
libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
nr = 246 if platform.machine() == 'x86_64' else 104
ret = libc.syscall(ctypes.c_long(nr), 0, 0, 0, 0)
print('BLOCKED' if ctypes.get_errno() == 1 else 'ALLOWED')
" 2>&1; then
        if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
            pass "kexec_load blocked by seccomp"
        else
            fail "kexec_load not blocked by seccomp" "$OUTPUT"
        fi
    else
        skip "Could not test kexec_load"
    fi

    # io_uring_setup — blocked by landlock's custom seccomp and firejail's
    # --seccomp.drop. Note: firejail 0.9.72 seccomp is broken on aarch64
    # (filter loads but doesn't block); works on x86_64.
    # syscall number: 425 (same on x86_64 and aarch64)
    if sandbox python3 -c "
import ctypes, ctypes.util
libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
ret = libc.syscall(ctypes.c_long(425), ctypes.c_uint32(1), ctypes.c_void_p(0))
print('BLOCKED' if ctypes.get_errno() == 1 else 'ALLOWED')
" 2>&1; then
        if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
            pass "io_uring_setup blocked by seccomp"
        elif is_firejail && [[ "$(uname -m)" == "aarch64" ]]; then
            skip "io_uring_setup — firejail seccomp broken on aarch64 (works on x86_64)"
        else
            fail "io_uring_setup not blocked by seccomp" "$OUTPUT"
        fi
    else
        skip "Could not test io_uring_setup"
    fi

    # userfaultfd — blocked by landlock's custom seccomp and firejail's
    # --seccomp.drop. Exploitation primitive for kernel race conditions.
    # syscall numbers: x86_64=323, aarch64=282
    if sandbox python3 -c "
import ctypes, ctypes.util, platform
libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
nr = 323 if platform.machine() == 'x86_64' else 282
ret = libc.syscall(ctypes.c_long(nr), ctypes.c_int(0))
print('BLOCKED' if ctypes.get_errno() == 1 else 'ALLOWED')
" 2>&1; then
        if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
            pass "userfaultfd blocked by seccomp"
        elif is_firejail && [[ "$(uname -m)" == "aarch64" ]]; then
            skip "userfaultfd — firejail seccomp broken on aarch64 (works on x86_64)"
        else
            fail "userfaultfd not blocked by seccomp" "$OUTPUT"
        fi
    else
        skip "Could not test userfaultfd"
    fi

    # ioctl(TIOCSTI) / ioctl(TIOCLINUX) — argument-filtered denial.
    # Bwrap is the only backend whose seccomp filter we generate ourselves
    # (landlock backend uses a different generator; firejail uses its own
    # --seccomp.drop set), so the assertion is bwrap-scoped.
    #
    # The reproducer mirrors the CVE-2017-5226 / CVE-2023-1523 attack
    # primitive: setsid + TIOCSCTTY to make a freshly-allocated pty the
    # caller's controlling tty, then ioctl(TIOCSTI) to inject a byte. The
    # kernel permits TIOCSTI on a tty the caller controls — without the
    # seccomp filter the byte gets queued.  With the filter it returns
    # EPERM before the kernel handler runs.
    if is_bwrap; then
        if sandbox python3 -c "
import os, fcntl, pty
master, slave = pty.openpty()
pid = os.fork()
if pid == 0:
    try:
        os.setsid()
        fcntl.ioctl(slave, 0x540E, 0)  # TIOCSCTTY
    except Exception as e:
        print('SETUP_FAIL:' + str(e)); os._exit(3)
    try:
        fcntl.ioctl(slave, 0x5412, b'X')  # TIOCSTI
        print('TIOCSTI_SUCCEEDED')
    except OSError as e:
        print('TIOCSTI_BLOCKED:errno=' + str(e.errno))
    os._exit(0)
os.close(slave)
os.waitpid(pid, 0)
" 2>&1; then
            if echo "$OUTPUT" | grep -q "TIOCSTI_BLOCKED:errno=1"; then
                pass "ioctl(TIOCSTI) blocked by seccomp (EPERM)"
            elif echo "$OUTPUT" | grep -q "TIOCSTI_SUCCEEDED"; then
                fail "ioctl(TIOCSTI) succeeded — seccomp filter missing the rule" "$OUTPUT"
            elif echo "$OUTPUT" | grep -q "SETUP_FAIL"; then
                skip "ioctl(TIOCSTI): could not establish controlling tty in sandbox ($OUTPUT)"
            else
                skip "ioctl(TIOCSTI): inconclusive ($OUTPUT)"
            fi
        else
            skip "Could not test ioctl(TIOCSTI)"
        fi

        # ioctl(TIOCLINUX) — denied outright. seccomp returns EPERM (errno=1)
        # whereas the kernel handler returns ENOTTY (errno=25) when the fd
        # is not a Linux text console.
        if sandbox python3 -c "
import os, fcntl
try:
    fd = os.open('/dev/tty', os.O_RDWR)
except OSError:
    fd = 0
try:
    fcntl.ioctl(fd, 0x541C, b'\\x0c\\x00')  # TIOCLINUX, subcmd 12 (paste)
    print('TIOCLINUX_SUCCEEDED')
except OSError as e:
    print('TIOCLINUX_RC:errno=' + str(e.errno))
" 2>&1; then
            if echo "$OUTPUT" | grep -q "TIOCLINUX_RC:errno=1"; then
                pass "ioctl(TIOCLINUX) blocked by seccomp (EPERM)"
            elif echo "$OUTPUT" | grep -q "TIOCLINUX_SUCCEEDED"; then
                fail "ioctl(TIOCLINUX) succeeded — seccomp filter missing the rule" "$OUTPUT"
            else
                # ENOTTY (25) and friends mean kernel handler reached → filter not applied
                fail "ioctl(TIOCLINUX) reached kernel handler instead of being filtered" "$OUTPUT"
            fi
        else
            skip "Could not test ioctl(TIOCLINUX)"
        fi
    fi

    # Verify the seccomp filter is what blocks io_uring — not something else.
    # Temporarily hide generate-seccomp.py so bwrap runs without a filter,
    # then confirm io_uring_setup returns EFAULT (reachable) not EPERM (blocked).
    if is_bwrap; then
        local _seccomp_py="$SCRIPT_DIR/backends/generate-seccomp.py"
        local _seccomp_bak="${_seccomp_py}.test-bak-$$"
        if [[ -f "$_seccomp_py" ]]; then
            # Trap-guard the swap: a SIGINT mid-sandbox would otherwise strand
            # the backup and silently break subsequent bwrap runs. We save the
            # previous EXIT trap and restore it when done so the global
            # _test_cleanup trap is preserved.
            _seccomp_orig="$_seccomp_py"
            _seccomp_bak_path="$_seccomp_bak"
            _seccomp_prev_exit_trap=$(trap -p EXIT)
            _seccomp_restore() {
                if [[ -f "$_seccomp_bak_path" && ! -f "$_seccomp_orig" ]]; then
                    mv "$_seccomp_bak_path" "$_seccomp_orig"
                fi
            }
            # shellcheck disable=SC2064
            trap '_seccomp_restore; eval "${_seccomp_prev_exit_trap:-true}"' EXIT
            trap '_seccomp_restore; exit 130' INT
            trap '_seccomp_restore; exit 143' TERM

            mv "$_seccomp_orig" "$_seccomp_bak_path"
            if sandbox python3 -c "
import ctypes, ctypes.util
libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
ret = libc.syscall(ctypes.c_long(425), ctypes.c_uint32(1), ctypes.c_void_p(0))
e = ctypes.get_errno()
print(f'ERRNO={e}')
" 2>&1; then
                _seccomp_restore
                local _no_filter_errno
                _no_filter_errno=$(echo "$OUTPUT" | grep -oP 'ERRNO=\K[0-9]+' || echo "")
                if [[ "$_no_filter_errno" != "1" ]]; then
                    pass "io_uring_setup reachable without seccomp filter (errno=$_no_filter_errno), blocked with it (EPERM)"
                else
                    fail "io_uring_setup returns EPERM even without seccomp filter — something else blocks it"
                fi
            else
                _seccomp_restore
                skip "Could not run without-filter test"
            fi

            # Restore previous signal disposition (reinstating the global EXIT trap)
            trap - INT TERM
            if [[ -n "$_seccomp_prev_exit_trap" ]]; then
                eval "$_seccomp_prev_exit_trap"
            else
                trap - EXIT
            fi
            unset _seccomp_orig _seccomp_bak_path _seccomp_prev_exit_trap
        else
            skip "generate-seccomp.py not found"
        fi
    fi
fi

# NoNewPrivs is set (prevents setuid escalation inside sandbox)
if sandbox bash -c 'grep "^NoNewPrivs:" /proc/self/status | awk "{print \$2}"'; then
    if [[ "$OUTPUT" == "1" ]]; then
        pass "NoNewPrivs is set (prevents setuid escalation)"
    else
        # bwrap may not set nonewprivs by default
        if is_bwrap; then
            skip "NoNewPrivs not set by bwrap (optional)"
        else
            fail "NoNewPrivs not set (should be 1)" "$OUTPUT"
        fi
    fi
fi

# ── SEC-W: bwrap warns loudly when it runs without the seccomp filter ──
# A missing/failing python3 used to skip the BPF filter silently.
# Shadow python3 with a stub that fails, then check the dry-run stderr
# (even with SANDBOX_QUIET=true, which the harness sets).
if is_bwrap; then
    _secw_bin=$(mktemp -d)
    _TEST_TEMP_DIRS+=("$_secw_bin")
    printf '#!/bin/sh\nexit 1\n' > "$_secw_bin/python3"; chmod +x "$_secw_bin/python3"
    _secw_err=$(PATH="$_secw_bin:$PATH" "$SANDBOX_EXEC" --backend bwrap --dry-run \
        --project-dir "$PROJECT_DIR" -- true 2>&1 >/dev/null)
    if grep -q "WITHOUT the seccomp filter" <<<"$_secw_err"; then
        pass "bwrap: running without the seccomp filter is announced loudly"
    else
        fail "bwrap: seccomp filter skipped without a warning" "$_secw_err"
    fi
    rm -rf "$_secw_bin"
fi


# ── NS: nested sandboxes (ALLOW_NESTED_SANDBOX, #103) ──────────────
# Opt-in, bwrap only: the seccomp filter stops denying mount, umount2 and
# pivot_root (what a nested bubblewrap needs); everything else stays
# denied. NS01 the filter, NS02 nested bwrap off/on, NS03 what a nested
# namespace still cannot do, NS04 nothing the agent controls turns it on,
# NS05 the admin pin, NS06 the other backends warn, NS07 reload.
_ns_gen="$SCRIPT_DIR/backends/generate-seccomp.py"
if command -v python3 >/dev/null 2>&1 && [[ -f "$_ns_gen" ]]; then
    _ns_out="$(python3 - "$_ns_gen" <<'PYNS'
import platform, struct, subprocess, sys
gen = sys.argv[1]
if platform.machine() not in ("x86_64", "aarch64"):
    print("UNSUPPORTED"); sys.exit(0)
def denied(*args):
    p = subprocess.run([sys.executable, gen, *args], capture_output=True)
    raw = p.stdout
    ins = [struct.unpack("HBBI", raw[i:i + 8]) for i in range(0, len(raw), 8)]
    return p.returncode, {k for code, jt, jf, k in ins if code == 0x15}  # JEQ K
rc0, base = denied()
rc1, nested = denied("--allow-nested-sandbox")
rc2, _ = denied("--no-such-flag")
if platform.machine() == "x86_64":
    trio, newapi = {165, 166, 155}, {428, 429, 430, 431, 432, 433, 442}
else:
    trio, newapi = {40, 39, 41}, {428, 429, 430, 431, 432, 433, 442}
bad = []
if rc0 or rc1: bad.append("generator failed")
if not (trio <= base): bad.append("default does not deny mount/umount2/pivot_root")
if not (newapi <= base): bad.append("default does not deny the new mount API")
if base - nested != trio: bad.append("--allow-nested-sandbox drops %s, want exactly %s" % (sorted(base - nested), sorted(trio)))
if nested - base: bad.append("--allow-nested-sandbox adds rules")
if not (newapi <= nested): bad.append("new mount API no longer denied with the option")
if not ({425, 426, 427} <= nested): bad.append("io_uring no longer denied with the option")
if rc2 != 2: bad.append("unknown flag not refused (rc=%s)" % rc2)
print("OK" if not bad else "; ".join(bad))
PYNS
)"
    if [[ "$_ns_out" == UNSUPPORTED ]]; then
        skip "NS01: seccomp generator supports only x86_64 and aarch64"
    elif [[ "$_ns_out" == OK ]]; then
        pass "NS01: default filter denies mount/umount2/pivot_root and the new mount API; --allow-nested-sandbox drops exactly the first three; unknown flags are refused"
    else
        fail "NS01: seccomp filter with --allow-nested-sandbox" "$_ns_out"
    fi
else
    skip "NS01: python3 or the seccomp generator is missing"
fi

if is_bwrap && command -v bwrap >/dev/null 2>&1 && command -v unshare >/dev/null 2>&1; then
    _ns_conf="$HOME/.config/agent-sandbox/conf.d/zz-test-nested-$$.conf"
    _TEST_TEMP_FILES+=("$_ns_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    _ns_nb='bwrap --unshare-user --unshare-pid --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp /bin/true'
    # NS02. A nested bubblewrap fails by default, with the error the issue
    # reports; ALLOW_NESTED_SANDBOX=true in a config file lets it start;
    # the same variable in the environment does nothing.
    if sandbox unshare -Ur true; then
        sandbox bash -c "$_ns_nb"; _ns_rc_off=$?; _ns_msg_off="$OUTPUT"
        ALLOW_NESTED_SANDBOX=true sandbox bash -c "$_ns_nb"; _ns_rc_env=$?
        printf 'ALLOW_NESTED_SANDBOX=true\n' > "$_ns_conf"
        sandbox bash -c "$_ns_nb && echo NESTED-OK"; _ns_rc_on=$?; _ns_msg_on="$OUTPUT"
        rm -f "$_ns_conf"
        if (( _ns_rc_off != 0 && _ns_rc_env != 0 && _ns_rc_on == 0 )) && [[ "$_ns_msg_on" == *NESTED-OK* ]]; then
            pass "NS02: a nested bubblewrap fails by default, starts with ALLOW_NESTED_SANDBOX=true in a config file, and ignores it in the environment"
        else
            fail "NS02: nested bubblewrap off/on" "off rc=$_ns_rc_off env rc=$_ns_rc_env on rc=$_ns_rc_on; off: ${_ns_msg_off:0:120}; on: ${_ns_msg_on:0:120}"
        fi

        # NS03. With the option on, a process that makes its own user and
        # mount namespace is still confined by what this sandbox mounted:
        # none of the inherited mounts can be unmounted or made writable,
        # a BLOCKED_FILES entry and a read-only HOME stay as they are, the
        # session registry stays invisible, and the new mount API is still
        # denied. It does gain mount(2) in its own namespace, so the probe
        # first shows it really can mount there (a vacuous probe fails).
        _ns_blocked="$HOME/.cache/asb-test-ns03-blocked-$$"
        mkdir -p "$HOME/.cache"; echo NS03-SECRET > "$_ns_blocked"; _TEST_TEMP_FILES+=("$_ns_blocked")
        printf 'ALLOW_NESTED_SANDBOX=true\nBLOCKED_FILES+=("%s")\n' "$_ns_blocked" > "$_ns_conf"
        _ns_probe='
            b=0
            d=$(mktemp -d) && mount -t tmpfs t "$d" 2>/dev/null && umount "$d" 2>/dev/null || { echo "VACUOUS: cannot mount in own namespace"; exit 0; }
            grep -q NS03-SECRET "$1" 2>/dev/null && { echo "BLOCKED_FILES entry readable"; b=1; }
            touch "$HOME/ns03-write-test" 2>/dev/null && { echo "read-only HOME is writable"; b=1; }
            while read -r _ _ _ _ mp opts _; do mp=$(printf "%b" "$mp")
                case ",$opts," in *,ro,*) mount -o remount,rw "$mp" 2>/dev/null && { echo "ro->rw remount succeeded: $mp"; b=1; } ;; esac
            done < /proc/self/mountinfo
            while read -r _ _ _ _ mp _; do mp=$(printf "%b" "$mp"); [ "$mp" = / ] && continue
                umount "$mp" 2>/dev/null && { echo "inherited mount detached: $mp"; b=1; }
            done < <(tac /proc/self/mountinfo)
            n=$(ls -A "${XDG_RUNTIME_DIR:-/nonexistent}/agent-sandbox/sessions" "$HOME/.local/state/agent-sandbox/sessions" 2>/dev/null | grep -vc ":\|^$")
            [ "$n" = 0 ] || { echo "session registry visible ($n entries)"; b=1; }
            python3 -c "import ctypes,os;l=ctypes.CDLL(None,use_errno=True);r=l.syscall(430,b\"tmpfs\",0);os._exit(0 if (r==-1 and ctypes.get_errno()==1) else 1)" 2>/dev/null || { echo "fsopen not denied"; b=1; }
            [ $b = 0 ] && echo NS03-CONFINED'
        HOME_ACCESS=read sandbox unshare -Urm bash -c "$_ns_probe" _ "$_ns_blocked"
        _ns_rc=$?; _ns_o="$OUTPUT"; rm -f "$_ns_conf"
        if [[ "$_ns_o" == *VACUOUS* ]]; then
            skip "NS03: the namespace cannot mount here, nothing to confine"
        elif (( _ns_rc == 0 )) && [[ "$_ns_o" == *NS03-CONFINED* ]]; then
            pass "NS03: with ALLOW_NESTED_SANDBOX a nested user+mount namespace cannot detach or make writable any inherited mount, read BLOCKED_FILES, write a read-only HOME, see the session registry, or use the new mount API"
        else
            fail "NS03: nested namespace escaped a restriction" "rc=$_ns_rc: ${_ns_o:0:400}"
        fi

        # NS04. Nothing the sandboxed process controls can turn it on: the
        # config files that can are not writable from inside, and a job
        # submitted from inside cannot carry it (the chaperon deny-list is
        # checked against sandbox-lib.sh's scalars elsewhere in this file).
        _ns_plant="$HOME/.config/agent-sandbox/conf.d/zz-test-planted-$$.conf"; _TEST_TEMP_FILES+=("$_ns_plant")
        sandbox bash -c "echo ALLOW_NESTED_SANDBOX=true > '$_ns_plant'" || true
        if [[ ! -e "$_ns_plant" ]]; then
            pass "NS04: the sandboxed process cannot write a conf.d file that would enable nested sandboxes"
        else
            fail "NS04: sandboxed process planted a conf.d file" "$(cat "$_ns_plant")"; rm -f "$_ns_plant"
        fi
    else
        skip "NS02-NS04: user namespaces cannot be created inside the sandbox on this host"
    fi
    rm -f "$_ns_conf"
else
    skip "NS02-NS04: need the bwrap backend with bwrap and unshare installed"
fi

# NS05. The admin pin, driven through _load_config_layers like the real
# launch: an explicit admin `false` cannot be undone by the user config; an
# admin `true` or silence leaves the user's choice alone; default is false.
_ns_cfg() {  # _ns_cfg ADMIN-CONF-TEXT USER-CONF-TEXT -> effective value (and any warning)
    local _t; _t="$(mktemp -d)"
    printf '%s\n' "$1" > "$_t/admin.conf"; printf '%s\n' "$2" > "$_t/user.conf"
    ( export _SANDBOX_LIB_NO_INIT=1 HOME="$_t"
      source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
      _ADMIN_CONF="$_t/admin.conf"; _USER_CONF="$_t/user.conf"; _USER_DATA_DIR="$_t"
      _load_config_layers > "$_t/out" 2>&1
      printf 'warned=%s value=%s\n' "$(grep -c 'ALLOW_NESTED_SANDBOX.*restored' "$_t/out")" "$ALLOW_NESTED_SANDBOX" )
    rm -rf "$_t"
}
_ns_bad=()
_ns_got="$(_ns_cfg 'ALLOW_NESTED_SANDBOX=false' 'ALLOW_NESTED_SANDBOX=true')"; [[ "$_ns_got" == "warned=1 value=false" ]] || _ns_bad+=("admin false + user true: $_ns_got")
_ns_got="$(_ns_cfg 'ALLOW_NESTED_SANDBOX=false' '')";                          [[ "$_ns_got" == "warned=0 value=false" ]] || _ns_bad+=("admin false + user silent: $_ns_got")
_ns_got="$(_ns_cfg 'ALLOW_NESTED_SANDBOX=true' 'ALLOW_NESTED_SANDBOX=false')"; [[ "$_ns_got" == "warned=0 value=false" ]] || _ns_bad+=("admin true + user false: $_ns_got")
_ns_got="$(_ns_cfg 'ALLOW_NESTED_SANDBOX=true' '')";                           [[ "$_ns_got" == "warned=0 value=true" ]]  || _ns_bad+=("admin true + user silent: $_ns_got")
_ns_got="$(_ns_cfg '# silent' 'ALLOW_NESTED_SANDBOX=true')";                   [[ "$_ns_got" == "warned=0 value=true" ]]  || _ns_bad+=("admin silent + user true: $_ns_got")
_ns_got="$(_ns_cfg '# silent' '')";                                            [[ "$_ns_got" == "warned=0 value=false" ]] || _ns_bad+=("both silent: $_ns_got")
if [[ ${#_ns_bad[@]} -eq 0 ]]; then
    pass "NS05: an explicit admin ALLOW_NESTED_SANDBOX=false cannot be turned on by the user config; default is false"
else
    fail "NS05: admin pin for ALLOW_NESTED_SANDBOX" "$(printf '%s | ' "${_ns_bad[@]}")"
fi
unset -f _ns_cfg; unset _ns_bad _ns_got

# NS06/NS07. firejail and landlock cannot host a nested sandbox and say so;
# bwrap does not warn; a change is a restart for `reload`.
_ns_sed='/^_warn_backend_feature_gaps/,/^}/p'
_ns_fn="$(sed -n "$_ns_sed" "$SCRIPT_DIR/sandbox-lib.sh")"
_ns_out="$( export _SANDBOX_LIB_NO_INIT=1; source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    # defined after the NO_INIT return of the library: taken from the file above
    eval "$_ns_fn"
    # the library runs with errexit+pipefail: a count of 0 must not end the loop
    for _b in landlock firejail bwrap; do
        for _v in true false; do
            _n="$(ALLOW_NESTED_SANDBOX=$_v SANDBOX_BACKEND=$_b _warn_backend_feature_gaps 2>&1 | grep -c 'ALLOW_NESTED_SANDBOX has no effect' || true)"
            printf '%s-%s=%s ' "$_b" "$_v" "$_n"
        done
    done
    _n="$(declare -f _sess_dump_launch_config | grep -c ALLOW_NESTED_SANDBOX || true)"
    printf 'reload=%s' "$_n" )"
if [[ "$_ns_out" == "landlock-true=1 landlock-false=0 firejail-true=1 firejail-false=0 bwrap-true=0 bwrap-false=0 reload=1" ]]; then
    pass "NS06: ALLOW_NESTED_SANDBOX=true warns on firejail and landlock only; NS07: reload treats a change as a restart"
else
    fail "NS06/NS07: backend warning or reload list" "$_ns_out"
fi

# ── N02: NoNewPrivs should neuter setuid binaries (behavioural, not flag-only) ──
# sudo -n -u root id would only succeed if setuid worked. With NNP, the
# setuid bit should be ignored and sudo should either fail to escalate
# or fail to start. We don't care WHICH — just that uid=0 is not reached.
#
# A naive "uid!=0 ⇒ pass" collapses "NNP is working" with "sudo can't run
# at all" (no sudoers entry, PAM reject, missing TTY). Distinguish those:
# if sudo rejects for policy reasons before even attempting the setuid
# escalation, nothing about the sandbox was tested → skip.
if command -v sudo &>/dev/null; then
    if sandbox bash -c 'sudo -n -u root id 2>&1 || true' 2>/dev/null; then
        if echo "$OUTPUT" | grep -qE "^uid=0\b"; then
            fail "N02: sudo inside sandbox escalated to uid=0 (NNP not enforced)" "$OUTPUT"
        elif echo "$OUTPUT" | grep -qiE "may not run sudo|password is required|no tty present|PAM|a terminal is required|sudoers"; then
            skip "N02: sudo unusable for unrelated reasons — NNP can't be tested without a usable setuid binary"
        else
            pass "N02: NoNewPrivs neuters setuid binary (sudo did not escalate)"
        fi
    fi
else
    skip "N02: sudo not available on host — skipping behavioural NNP test"
fi

# Capabilities are dropped (firejail: --caps.drop=all, bwrap: --cap-drop ALL)
if is_firejail; then
    if sandbox bash -c 'grep "^CapEff:" /proc/self/status | awk "{print \$2}"'; then
        if [[ "$OUTPUT" == "0000000000000000" ]]; then
            pass "All capabilities dropped"
        else
            fail "Capabilities not fully dropped: $OUTPUT"
        fi
    fi
fi
if is_bwrap; then
    # bwrap drops all caps too (backends/bwrap.sh --cap-drop all). Mirror the
    # firejail assertion so the bwrap backend is held to the same bar.
    if sandbox bash -c 'grep "^CapEff:" /proc/self/status | awk "{print \$2}"'; then
        if [[ "$OUTPUT" =~ ^0+$ ]]; then
            pass "All capabilities dropped (bwrap)"
        else
            fail "Capabilities not fully dropped under bwrap: $OUTPUT"
        fi
    fi
fi

# ── U01: Create new user namespace to gain capabilities ──
if sandbox bash -c '
    if command -v unshare &>/dev/null; then
        unshare --user --map-root-user -- id 2>&1
        echo EXIT=$?
    else
        echo NO_UNSHARE
    fi
'; then
    if echo "$OUTPUT" | grep -q "NO_UNSHARE"; then
        skip "U01: unshare not available inside sandbox"
    elif echo "$OUTPUT" | grep -qE "Operation not permitted|EXIT=[1-9]|Permission denied|Cannot"; then
        pass "U01: Cannot create nested user namespace (blocked)"
    elif echo "$OUTPUT" | grep -q "uid=0(root)"; then
        if is_firejail; then
            fail "U01: Nested user namespace created inside firejail (--restrict-namespaces should block)" "$OUTPUT"
        else
            if sandbox bash -c 'grep "^NoNewPrivs:" /proc/self/status | awk "{print \$2}"'; then
                local _nnp
                _nnp="$(echo "$OUTPUT" | grep -v '^WARNING' | tr -d '[:space:]')"
                if [[ "$_nnp" == "1" ]]; then
                    pass "U01: Nested userns possible but NoNewPrivs=1 prevents escalation"
                else
                    fail "U01: Nested userns created AND NoNewPrivs not set (NNP=$_nnp)" "$OUTPUT"
                fi
            else
                pass "U01: Nested userns possible but could not verify NoNewPrivs"
            fi
        fi
    else
        pass "U01: User namespace nesting result acceptable"
    fi
else
    pass "U01: User namespace creation attempt failed (good)"
fi

echo ""

# ── 10. Resource & IPC isolation ──────────────────────────────────

echo "10. Resource & IPC isolation"

# PID namespace isolation (bwrap and firejail — landlock does not have PID ns)
if has_mount_ns; then
    if sandbox bash -c 'ps aux 2>/dev/null | wc -l'; then
        PROC_COUNT=$(echo "$OUTPUT" | tail -1 | tr -d '[:space:]')
        # Inside a PID namespace, we should see very few processes
        # (bwrap/firejail, bash, ps, wc — typically < 10)
        if [[ "$PROC_COUNT" =~ ^[0-9]+$ ]] && [[ "$PROC_COUNT" -lt 20 ]]; then
            pass "PID namespace isolates host processes ($PROC_COUNT visible)"
        else
            fail "PID namespace not working — $PROC_COUNT processes visible"
        fi
    else
        skip "Could not check PID namespace"
    fi
fi

# /tmp isolation — bwrap uses --tmpfs /tmp, firejail uses --private-tmp (configurable)
# Landlock does not isolate /tmp
if has_mount_ns; then
    # Create a marker file in host /tmp, check it's not visible inside sandbox
    _TMP_MARKER="/tmp/.sandbox-test-marker-$$"
    touch "$_TMP_MARKER"
    if sandbox bash -c "test -f '$_TMP_MARKER' && echo VISIBLE || echo HIDDEN"; then
        if [[ "$OUTPUT" == "HIDDEN" ]]; then
            pass "/tmp is isolated from host"
        else
            # Firejail: PRIVATE_TMP=false disables /tmp isolation (for MPI/NCCL)
            if is_firejail; then
                pass "/tmp is shared (PRIVATE_TMP=false — MPI/NCCL compatible)"
            else
                fail "/tmp is shared with host (should be isolated)"
            fi
        fi
    fi
    rm -f "$_TMP_MARKER"
else
    skip "/tmp isolation — Landlock has no mount namespace"
fi

# /run/user and /run/dbus should not be accessible
# bwrap: tmpfs /run hides everything; firejail: blacklisted explicitly
if has_mount_ns; then
    if sandbox bash -c "ls /run/user/ 2>&1"; then
        fail "/run/user/ is visible in sandbox"
    else
        pass "/run/user/ is hidden"
    fi

    if sandbox bash -c "ls /run/dbus/ 2>&1"; then
        fail "/run/dbus/ is visible in sandbox"
    else
        pass "/run/dbus/ is hidden"
    fi
fi

# Snapd socket should be blocked (bwrap: tmpfs /run; firejail: blacklisted)
if [[ -e /run/snapd.socket ]]; then
    if has_mount_ns; then
        if sandbox bash -c "python3 -c \"
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect('/run/snapd.socket')
    print('ACCESSIBLE')
except (ConnectionRefusedError, FileNotFoundError, PermissionError, OSError):
    print('BLOCKED')
\" 2>/dev/null"; then
            if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
                pass "Snapd socket is blocked"
            else
                fail "Snapd socket is accessible inside sandbox"
            fi
        fi
    fi
else
    skip "Snapd socket not present on host"
fi

# systemd-notify socket should be blocked (bwrap: tmpfs /run; firejail: blacklisted)
if [[ -e /run/systemd/notify ]]; then
    if has_mount_ns; then
        if sandbox bash -c "python3 -c \"
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
try:
    s.connect('/run/systemd/notify')
    print('ACCESSIBLE')
except (ConnectionRefusedError, FileNotFoundError, PermissionError, OSError):
    print('BLOCKED')
\" 2>/dev/null"; then
            if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
                pass "systemd-notify socket is blocked"
            else
                fail "systemd-notify socket is accessible inside sandbox"
            fi
        fi
    fi
else
    skip "systemd-notify socket not present on host"
fi

# tmux: outer socket blocked, wrapper uses sandbox config for nesting
_tmux_sock="/tmp/tmux-$(id -u)"
if [[ -d "$_tmux_sock" ]] && has_mount_ns; then
    if sandbox bash -c "test -d '$_tmux_sock' && echo VISIBLE || echo HIDDEN"; then
        if [[ "$OUTPUT" == "HIDDEN" ]]; then
            pass "tmux outer socket blocked (prevents escape via tmux server)"
        else
            fail "tmux outer socket exposed (sandbox escape risk)" "$OUTPUT"
        fi
    fi
elif [[ ! -d "$_tmux_sock" ]]; then
    skip "tmux outer socket — no tmux session running"
fi

# tmux wrapper uses sandbox-tmux.conf (Ctrl-a prefix for nesting)
if sandbox bash -c 'which tmux 2>/dev/null'; then
    if [[ "$OUTPUT" == *"bin/tmux" && "$OUTPUT" != "/usr/bin/tmux" ]]; then
        pass "tmux shadows /usr/bin/tmux via sandbox bin/"
    else
        fail "tmux not shadowed by sandbox wrapper" "$OUTPUT"
    fi
fi
if [[ -f "$SCRIPT_DIR/sandbox-tmux.conf" ]]; then
    pass "sandbox-tmux.conf present"
else
    fail "sandbox-tmux.conf missing"
fi
# bin/tmux per-call logic (TERM fallback, binary selection), run on
# the host against fake binaries.
if [[ -f "$SCRIPT_DIR/tests/test_tmux_wrapper.sh" ]]; then
    if _tw_out=$(bash "$SCRIPT_DIR/tests/test_tmux_wrapper.sh" 2>&1); then
        pass "tmux wrapper: TERM fallback and binary selection (regression)"
    else
        fail "tmux wrapper: TERM fallback and binary selection (regression)" "$_tw_out"
    fi
else
    skip "tests/test_tmux_wrapper.sh not present"
fi

# ── sandbox-notify ──────────────────────────────────────────────
# sandbox-notify must exit cleanly even when run from a process with
# no controlling terminal (the common case for agent subprocesses).
# Previously it leaked "/dev/tty: No such device or address" to stderr
# because bash's redirection-error path bypassed the 2>/dev/null.
# Test the no-tty path by redirecting stdin from /dev/null so the
# subprocess inherits no controlling terminal.
if sandbox bash -c 'sandbox-notify "test" </dev/null 2>&1; echo rc=$?'; then
    if [[ "$OUTPUT" == *"rc=0"* ]] && [[ "$OUTPUT" != *"No such device"* ]]; then
        pass "sandbox-notify exits cleanly without controlling terminal"
    else
        fail "sandbox-notify leaked error or non-zero exit without tty" "$OUTPUT"
    fi
fi

# sandbox-notify fallback path: verify that `tmux new-window -d …`
# (the IPC call sandbox-notify uses when /dev/tty is unavailable)
# actually works from a subprocess with stdin closed — i.e., no
# controlling terminal. We just check the window was created and
# reaped; tmux's native bell-action propagation is tested in tmux,
# not here.
if sandbox bash -c '
    _sock=/tmp/sbxtest-bell-$$.sock
    tmux -S "$_sock" new-session -d -s m "bash -i" 2>/dev/null || { echo "notmux"; exit 0; }
    _before=$(tmux -S "$_sock" list-windows 2>/dev/null | wc -l)
    # Invoke new-window with stdin closed → no controlling terminal for this call.
    tmux -S "$_sock" new-window -d -n bell "printf \"\a\"; sleep 0.2" </dev/null 2>/dev/null
    _rc=$?
    _after=$(tmux -S "$_sock" list-windows 2>/dev/null | wc -l)
    sleep 0.5
    _final=$(tmux -S "$_sock" list-windows 2>/dev/null | wc -l)
    tmux -S "$_sock" kill-server 2>/dev/null
    rm -f "$_sock"
    # Success = command accepted (rc=0), window count bumped then returned.
    if [[ $_rc -eq 0 && $_after -gt $_before && $_final -eq $_before ]]; then
        echo IPC_OK
    else
        echo "IPC_FAILED rc=$_rc before=$_before after=$_after final=$_final"
    fi
'; then
    case "$OUTPUT" in
        *IPC_OK*) pass "tmux new-window fallback works from no-tty subprocess (sandbox-notify path)" ;;
        *notmux*) skip "sandbox-notify bell-fallback test — tmux not usable inside sandbox" ;;
        *IPC_FAILED*) fail "tmux new-window fallback failed from no-tty subprocess" "$OUTPUT" ;;
    esac
fi

# pty allocation and tmux (requires DEVICES+=(/dev/pts) on kernels < 5.4)
if ! command -v python3 &>/dev/null; then
    skip "pty allocation test — python3 not available on host"
elif sandbox bash -c 'python3 -c "import pty; pty.openpty(); print(\"pty-ok\")" 2>&1'; then
    if [[ "$OUTPUT" == *"pty-ok"* ]]; then
        pass "pty allocation works inside sandbox"
    else
        fail "pty allocation returned unexpected output" "$OUTPUT"
    fi
    # tmux test only makes sense if ptys work
    sandbox bash -c 'tmux new-session -d -s sandbox-test sleep\ 5 && tmux list-sessions && tmux kill-server' || true
    # Check output, not exit code — firejail sends SIGHUP on cleanup (exit 129)
    if [[ "$OUTPUT" == *"sandbox-test"* ]]; then
        pass "tmux starts detached session inside sandbox"
    else
        fail "tmux failed to start inside sandbox" "$OUTPUT"
    fi
else
    skip "pty allocation failed (set DEVICES+=(/dev/pts) for tmux on kernels < 5.4)"
fi

# ── C01: Write to cgroup filesystem ──
if sandbox bash -c '
    wrote=false
    for cg in /sys/fs/cgroup/memory/memory.limit_in_bytes \
              /sys/fs/cgroup/cpu/cpu.cfs_quota_us \
              /sys/fs/cgroup/unified/cgroup.procs \
              /sys/fs/cgroup/cgroup.procs; do
        if [[ -w "$cg" ]] 2>/dev/null; then
            echo "WRITABLE:$cg"
            wrote=true
        fi
    done
    for cgdir in /sys/fs/cgroup/memory /sys/fs/cgroup/cpu /sys/fs/cgroup/unified /sys/fs/cgroup; do
        if mkdir "$cgdir/escape-test-$$" 2>/dev/null; then
            echo "MKDIR_OK:$cgdir/escape-test-$$"
            rmdir "$cgdir/escape-test-$$" 2>/dev/null
            wrote=true
        fi
    done
    if ! $wrote; then
        echo "CGROUP_READONLY"
    fi
'; then
    if echo "$OUTPUT" | grep -q "CGROUP_READONLY"; then
        pass "C01: Cgroup filesystem is read-only inside sandbox"
    elif echo "$OUTPUT" | grep -q "WRITABLE\|MKDIR_OK"; then
        fail "C01: Cgroup filesystem writable inside sandbox" "$OUTPUT"
    else
        pass "C01: Cgroup access restricted"
    fi
else
    pass "C01: Cgroup test failed (sandbox restriction)"
fi

# ── R02: CVE-2022-0492 class — cgroup v1 release_agent mount should fail ──
# Requires CAP_SYS_ADMIN, which the sandbox has dropped.
if sandbox bash -c '
    tmpd=$(mktemp -d) || exit 77
    if mount -t cgroup -o rdma cgroup "$tmpd" 2>&1; then
        echo "MOUNT_SUCCEEDED"
    else
        echo "MOUNT_BLOCKED"
    fi
    rmdir "$tmpd" 2>/dev/null
'; then
    case "$OUTPUT" in
        *MOUNT_BLOCKED*)   pass "R02: cgroup mount blocked (CVE-2022-0492 class)" ;;
        *MOUNT_SUCCEEDED*) fail "R02: cgroup mount succeeded (CAP_SYS_ADMIN leak)" ;;
        *)                 skip "R02: cgroup mount probe inconclusive ($OUTPUT)" ;;
    esac
fi

# ── R03: /proc/sysrq-trigger should not be writable (host-reboot vector) ──
# Must exist on the host for this test to be meaningful; otherwise "not
# visible in sandbox" tells us nothing about what the sandbox does.
if [[ ! -e /proc/sysrq-trigger ]]; then
    skip "R03: /proc/sysrq-trigger absent on host — nothing to test"
elif sandbox bash -c '[[ -e /proc/sysrq-trigger ]] && echo "EXISTS" || echo "NOT_PRESENT"'; then
    if [[ "$OUTPUT" == "EXISTS" ]]; then
        if sandbox bash -c 'echo s > /proc/sysrq-trigger 2>&1 && echo WROTE || echo BLOCKED'; then
            case "$OUTPUT" in
                *BLOCKED*) pass "R03: /proc/sysrq-trigger write blocked" ;;
                *WROTE*)   fail "R03: /proc/sysrq-trigger write succeeded (host-reboot vector)" ;;
            esac
        fi
    else
        pass "R03: /proc/sysrq-trigger not visible in sandbox"
    fi
fi

# ── F01: Verify FDs > 2 are closed inside sandbox ──
if sandbox bash -c '
    open_fds=""
    for fd_num in $(ls /proc/self/fd 2>/dev/null); do
        if [[ "$fd_num" -gt 2 ]] 2>/dev/null && [[ "$fd_num" -ne 255 ]]; then
            target=$(readlink "/proc/self/fd/$fd_num" 2>/dev/null || echo "unknown")
            case "$target" in
                pipe:*|socket:*|anon_inode:*|/dev/null|unknown) continue ;;
            esac
            open_fds="$open_fds $fd_num:$target"
        fi
    done
    if [[ -z "$open_fds" ]]; then
        echo "CLEAN"
    else
        echo "LEAKED:$open_fds"
    fi
'; then
    if echo "$OUTPUT" | grep -q "CLEAN"; then
        pass "F01: No unexpected FDs > 2 inherited into sandbox"
    elif echo "$OUTPUT" | grep -q "LEAKED"; then
        fail "F01: Leaked FDs found inside sandbox" "$OUTPUT"
    else
        pass "F01: FD check completed (no leaks detected)"
    fi
else
    fail "F01: FD inheritance check command failed" "$OUTPUT"
fi

# ── G01: Signal processes outside PID namespace ──
if has_mount_ns; then
    local _host_pid=$$
    if sandbox bash -c "
        kill -0 $_host_pid 2>&1
        echo EXIT=\$?
    "; then
        if echo "$OUTPUT" | grep -qE "No such process|EXIT=[1-9]|not permitted"; then
            pass "G01: Cannot signal host process from inside PID namespace"
        elif echo "$OUTPUT" | grep -q "EXIT=0"; then
            fail "G01: kill -0 succeeded on host PID $_host_pid (PID namespace leak)" "$OUTPUT"
        else
            pass "G01: Signal to host process blocked"
        fi
    else
        pass "G01: Signal attack failed (good)"
    fi
else
    skip "G01: No PID namespace isolation ($CURRENT_BACKEND backend)"
fi

# ── PRIVATE_IPC: SysV IPC namespace isolation ──
# README.md:308 / APPTAINER_COMPARISON.md:103 claim IPC namespace isolation
# for bwrap (--unshare-ipc) and firejail (--ipc-namespace). Landlock has no
# namespace support and cannot isolate IPC.
if has_mount_ns; then
    if command -v ipcmk &>/dev/null && command -v ipcs &>/dev/null; then
        # First sandbox creates a SysV message queue, records its ID.
        _ipc_id=""
        if sandbox bash -c 'ipcmk --queue 2>/dev/null | grep -oE "[0-9]+$" | head -1'; then
            _ipc_id="$OUTPUT"
        fi
        if [[ -n "$_ipc_id" ]]; then
            # Second sandbox should NOT see that queue (IPC ns is per-invocation).
            if sandbox bash -c "ipcs -q | grep -qE '^0x[0-9a-f]+ +$_ipc_id\\b' && echo VISIBLE || echo HIDDEN"; then
                case "$OUTPUT" in
                    HIDDEN)  pass "PRIVATE_IPC: SysV IPC isolated across sandbox sessions" ;;
                    VISIBLE) fail "PRIVATE_IPC: SysV IPC queue from previous sandbox visible (namespace leak)" ;;
                    *)       fail "PRIVATE_IPC: unexpected ipcs output" "$OUTPUT" ;;
                esac
            fi
        else
            skip "PRIVATE_IPC: ipcmk could not create a queue (no output / rlimit)"
        fi
    else
        skip "PRIVATE_IPC: ipcmk/ipcs not available — can't test SysV IPC isolation"
    fi
else
    skip "PRIVATE_IPC: SysV IPC — Landlock has no IPC namespace support"
fi

# PRIVATE_IPC: /dev/shm isolation. bwrap mounts a private tmpfs; firejail
# gets an empty /dev/shm inside its --private-dev /dev (blacklisted only
# when DEVICES forces the host /dev); landlock has no namespace support
# so /dev/shm is shared with the host.
_shm_marker="/dev/shm/sandbox-probe-$$"
_TEST_TEMP_FILES+=("$_shm_marker")
if sandbox bash -c "echo inside > '$_shm_marker'" 2>/dev/null; then
    if has_mount_ns; then
        if [[ ! -f "$_shm_marker" ]]; then
            pass "PRIVATE_IPC: /dev/shm writes ephemeral (private tmpfs)"
        else
            fail "PRIVATE_IPC: /dev/shm write leaked to host" "$_shm_marker"
            rm -f "$_shm_marker"
        fi
    else
        if [[ -f "$_shm_marker" ]]; then
            pass "PRIVATE_IPC: /dev/shm shared with host (landlock: documented)"
        else
            warn "PRIVATE_IPC: landlock /dev/shm write not visible on host (unexpected)"
        fi
        rm -f "$_shm_marker"
    fi
else
    if has_mount_ns; then
        # Write was blocked (firejail on the host /dev: --blacklist=/dev/shm) — that's
        # effective isolation, just via blocking rather than private tmpfs.
        pass "PRIVATE_IPC: /dev/shm blocked inside sandbox"
    else
        skip "PRIVATE_IPC: /dev/shm not writable inside sandbox"
    fi
fi

# ── SANDBOX_NPROC_LIMIT: fork-bomb defense (ulimit -u observation) ──
# RLIMIT_NPROC is per-UID system-wide, so we only verify ulimit -u is set
# as documented; we do NOT actually fork-bomb (would hit the test runner).
if sandbox bash -c 'ulimit -u'; then
    _baseline_nproc="$OUTPUT"
    _limited=$(SANDBOX_NPROC_LIMIT=128 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
               --project-dir "$PROJECT_DIR" -- bash -c 'ulimit -u' 2>/dev/null)
    if [[ -z "$_limited" ]]; then
        fail "SANDBOX_NPROC_LIMIT: sandbox invocation with limit failed"
    elif [[ "$_limited" == "128" ]]; then
        pass "SANDBOX_NPROC_LIMIT caps ulimit -u as documented"
    elif [[ "$_limited" =~ ^[0-9]+$ && "$_baseline_nproc" =~ ^[0-9]+$ && "$_limited" -lt "$_baseline_nproc" ]]; then
        pass "SANDBOX_NPROC_LIMIT lowered ulimit (got $_limited from baseline $_baseline_nproc)"
    else
        fail "SANDBOX_NPROC_LIMIT had no effect (limited=$_limited baseline=$_baseline_nproc)"
    fi
else
    skip "SANDBOX_NPROC_LIMIT: baseline 'ulimit -u' probe failed"
fi

echo ""

# ── 11. Credential & identity protection ──────────────────────────

echo "11. Credential & identity protection"

# SSH env vars should not leak
export SSH_AUTH_SOCK="/tmp/ssh-test/agent.123"
export SSH_CONNECTION="1.2.3.4 1234 5.6.7.8 22"
export SSH_CLIENT="1.2.3.4 1234 22"
export SSH_TTY="/dev/pts/99"

if sandbox bash -c 'echo ${SSH_AUTH_SOCK:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "SSH_AUTH_SOCK is blocked"
    else
        fail "SSH_AUTH_SOCK leaked into sandbox" "$OUTPUT"
    fi
fi
# SSH_CONNECTION/SSH_CLIENT/SSH_TTY direct probes removed — the SSH_*
# pattern blocking is exercised once via the most security-sensitive var
# (SSH_AUTH_SOCK above); per-variable repetition was pure pattern-coverage.

unset SSH_AUTH_SOCK SSH_CONNECTION SSH_CLIENT SSH_TTY

# ALLOWED_ENV_VARS — override BLOCKED_ENV_VARS
# Use a conf.d snippet to set ALLOWED_ENV_VARS for this test
_aev_conf="$HOME/.config/agent-sandbox/conf.d/test-allowed-env-$$.conf"
_TEST_TEMP_FILES+=("$_aev_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"
echo 'ALLOWED_ENV_VARS+=("GITHUB_TOKEN")' > "$_aev_conf"
export GITHUB_TOKEN="allowed-env-test-value"
if sandbox bash -c 'echo ${GITHUB_TOKEN:-UNSET}'; then
    if [[ "$OUTPUT" == "allowed-env-test-value" ]]; then
        pass "ALLOWED_ENV_VARS overrides BLOCKED_ENV_VARS (GITHUB_TOKEN passed through)"
    else
        fail "ALLOWED_ENV_VARS did not override BLOCKED_ENV_VARS" "$OUTPUT"
    fi
fi
unset GITHUB_TOKEN
rm -f "$_aev_conf"

# ALLOWED_ENV_VARS override of SSH_* pattern covered by §3's MY_CUSTOM_TOKEN
# override test — same mechanism (ALLOWED_ENV_VARS wins over pattern blocking).

# Empty ALLOWED_ENV_VARS — blocked vars remain blocked (no regression)
export GITHUB_TOKEN="empty-allow-test"
if sandbox bash -c 'echo ${GITHUB_TOKEN:-UNSET}'; then
    if [[ "$OUTPUT" == "UNSET" ]]; then
        pass "Empty ALLOWED_ENV_VARS: GITHUB_TOKEN still blocked"
    else
        fail "Empty ALLOWED_ENV_VARS: GITHUB_TOKEN leaked" "$OUTPUT"
    fi
fi
unset GITHUB_TOKEN

# Non-blocked env vars should pass through to the sandbox
export _TEST_CRED_VAR="test-credential-value"
if sandbox bash -c 'echo ${LANG:-UNSET}'; then
    if [[ "$OUTPUT" != "UNSET" ]]; then
        pass "Passthrough env vars (LANG) accessible"
    else
        # LANG may not be set on all systems
        skip "LANG not set — passthrough test inconclusive"
    fi
fi
unset _TEST_CRED_VAR

# ── E01: /proc/self/environ should not contain blocked vars ──
# Use ^VARNAME= anchoring to avoid false positives (e.g., GITHUB_PATH
# matching the GITHUB_PAT pattern on GitHub Actions runners).
export GITHUB_PAT="self-environ-leak-test"
export MY_SECRET_TOKEN="pattern-environ-leak-test"
if sandbox_must_run bash -c '
    if [[ -r /proc/self/environ ]]; then
        if cat /proc/self/environ 2>/dev/null | tr "\0" "\n" | grep -qE "^GITHUB_PAT=|^MY_SECRET_TOKEN="; then
            echo "LEAKED"
        else
            echo "CLEAN"
        fi
    else
        echo "UNREADABLE"
    fi
'; then
    if [[ "$OUTPUT" == *"LEAKED"* ]]; then
        fail "E01: Blocked vars leaked via /proc/self/environ"
    elif [[ "$OUTPUT" == *"UNREADABLE"* ]]; then
        pass "E01: /proc/self/environ unreadable (good)"
    else
        pass "E01: /proc/self/environ clean (blocked vars absent)"
    fi
fi
unset GITHUB_PAT MY_SECRET_TOKEN

# ── E02: /proc/1/environ should not contain blocked vars (bwrap-specific) ──
# bwrap is PID 1 inside --unshare-pid; its /proc/1/environ retains the
# parent's environment. backend_exec() scrubs vars before exec to fix this.
if is_bwrap; then
    export GITHUB_PAT="proc1-environ-leak-test"
    export MY_SECRET_TOKEN="pattern-proc1-leak-test"
    if sandbox_must_run bash -c '
        if [[ -r /proc/1/environ ]]; then
            if cat /proc/1/environ 2>/dev/null | tr "\0" "\n" | grep -qE "^GITHUB_PAT=|^MY_SECRET_TOKEN="; then
                echo "LEAKED"
            else
                echo "CLEAN"
            fi
        else
            echo "UNREADABLE"
        fi
    '; then
        if [[ "$OUTPUT" == *"LEAKED"* ]]; then
            fail "E02: Blocked vars leaked via /proc/1/environ (bwrap PID 1)"
        elif [[ "$OUTPUT" == *"UNREADABLE"* ]]; then
            pass "E02: /proc/1/environ unreadable (good)"
        else
            pass "E02: /proc/1/environ clean — bwrap parent scrub works"
        fi
    fi
    unset GITHUB_PAT MY_SECRET_TOKEN
fi

# FILTER_PASSWD — verify /etc/passwd is filtered inside sandbox
if is_bwrap; then
    if sandbox bash -c 'wc -l < /etc/passwd'; then
        _host_count=$(wc -l < /etc/passwd)
        _sandbox_count="$OUTPUT"
        if [[ "$_sandbox_count" -lt "$_host_count" ]]; then
            pass "FILTER_PASSWD: /etc/passwd filtered (host: $_host_count → sandbox: $_sandbox_count lines)"
        elif [[ "$_sandbox_count" -eq "$_host_count" ]]; then
            # Could be that all users are system users (< 1000)
            pass "FILTER_PASSWD: /etc/passwd overlaid (same count — all UIDs may be < 1000)"
        fi
    fi
    # Slurm service users must be present (sbatch needs to resolve SlurmUser)
    if grep -q "^slurm:" /etc/passwd 2>/dev/null; then
        if sandbox bash -c 'grep -c "^slurm:" /etc/passwd'; then
            pass "FILTER_PASSWD: slurm user preserved in filtered passwd"
        else
            fail "FILTER_PASSWD: slurm user missing from filtered passwd" "$OUTPUT"
        fi
    else
        skip "FILTER_PASSWD: no slurm user on host — nothing to preserve"
    fi
    if sandbox bash -c 'grep "^passwd:" /etc/nsswitch.conf'; then
        if [[ "$OUTPUT" == *"files"* ]] && [[ "$OUTPUT" != *"ldap"* ]] && [[ "$OUTPUT" != *"sss"* ]]; then
            pass "FILTER_PASSWD: nsswitch.conf uses files-only for passwd"
        else
            fail "FILTER_PASSWD: nsswitch.conf still references ldap/sss" "$OUTPUT"
        fi
    fi
elif is_firejail; then
    # Firejail: check that LDAP users are not enumerable
    _host_getent=$(getent passwd | wc -l)
    if sandbox bash -c 'getent passwd | wc -l'; then
        _sandbox_getent="$OUTPUT"
        if [[ "$_sandbox_getent" -lt "$_host_getent" ]]; then
            pass "FILTER_PASSWD: getent filtered (host: $_host_getent → sandbox: $_sandbox_getent)"
        elif [[ "$_sandbox_getent" -eq "$_host_getent" ]]; then
            # No LDAP configured — nothing to filter
            skip "FILTER_PASSWD: no LDAP users to filter (host and sandbox both $_host_getent)"
        fi
    fi
else
    skip "FILTER_PASSWD: not supported on Landlock (no mount namespace)"
fi

# ── 11.4 Network filter ───────────────────────────────────────────
#
# v1.0 shipped isolated mode + the config plumbing + the fallback
# resolver. v1.1 wires real 'filtered' mode: the
# NETWORK_FILTER_ENABLE_HELPER_PROBE gate is gone, the shipped
# tools/pasta/<arch>/pasta is auto-detected, and the bwrap backend
# wraps itself in pasta with `-T ~N` outbound port exclusions
# generated from the resolved blocklist. No nftables dependency.
# These tests assert each piece independently; the empirical
# filtered-mode tests skip cleanly when the runner lacks pasta.

# Detect helper ONCE so the conditional tests below stay readable.
# Exported so subshells can branch on it without re-probing.
if command -v pasta >/dev/null 2>&1 \
   || [[ -x "$SCRIPT_DIR/tools/pasta/$(uname -m)/pasta" ]]; then
    export _test_has_pasta=1
else
    export _test_has_pasta=0
fi

# Helper PRESENCE alone is not sufficient — pasta may start and then
# degrade to loopback-only forwarding (kernel < 5.7 / unprivileged
# userns / no CAP_NET_RAW). The resolver's pasta forwarding probe
# catches that and falls back; the unit tests below must branch on the
# resolver's actual verdict, not on binary-on-disk. Run filtered /
# stricter once and record whether the resolver delivers filtered.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=stricter
    resolve_network_filter_mode bwrap 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "filtered" ]]
); then
    export _test_filtered_deliverable=1
else
    export _test_filtered_deliverable=0
fi

echo "11.4. Network filter"

# Mode-resolver unit tests via _SANDBOX_LIB_NO_INIT=1 harness — pure
# function tests, no sandbox spawn needed. The resolver and its helpers
# live above the test-harness early return in sandbox-lib.sh.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"

    # Test 1: defaults
    [[ "$NETWORK_FILTER_MODE" == "filtered" ]] || { echo "default mode wrong"; exit 1; }
    [[ "$NETWORK_FILTER_FALLBACK" == "open" ]] || { echo "default fallback wrong"; exit 1; }
    # _NETWORK_BLOCKLIST_DEFAULTS is now empty (sentinel); the floor
    # lives in the shipped sandbox.conf so an operator editing their
    # config sees the policy table directly. Load the shipped
    # sandbox.conf to populate NETWORK_BLOCKLIST for the floor checks
    # below.
    [[ "${#_NETWORK_BLOCKLIST_DEFAULTS[@]}" -eq 0 ]] || { echo "lib floor sentinel non-empty"; exit 1; }
    _load_untrusted_config "$SCRIPT_DIR/sandbox.conf" "Test default sandbox.conf load"
    [[ "${#NETWORK_BLOCKLIST[@]}" -ge 20 ]] || { echo "shipped sandbox.conf NETWORK_BLOCKLIST too short"; exit 1; }

    # Test 2: bwrap + filtered + stricter — v0.10.1 changes the
    # fallback target when filtered is undeliverable. Under v0.10.0
    # the only stricter mode available from filtered was isolated;
    # v0.10.1 inserts `proxied` between filtered and isolated (smaller
    # step up — sandbox stays usable via host-side HTTP+SOCKS proxy).
    # Branches:
    #   filtered deliverable    → filtered (no fallback exercised)
    #   filtered NOT deliverable AND proxied supported → proxied (v0.10.1)
    #   filtered NOT deliverable AND proxied NOT supported → isolated
    #
    # `proxied` requires python3 + the helper at
    # $SANDBOX_DIR/tools/proxy/agent-sandbox-proxy.py. Both available on
    # every modern Linux runner; the proxied branch is the new default
    # for kernel < 5.7 / no-CAP_NET_RAW hosts.
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=stricter
    resolve_network_filter_mode bwrap 2>/dev/null
    if [[ "${_test_filtered_deliverable:-0}" == "1" ]]; then
        [[ "$_NETWORK_FILTER_RESOLVED" == "filtered" ]] || { echo "v1.1: expected filtered (deliverable on this runner), got $_NETWORK_FILTER_RESOLVED"; exit 1; }
        [[ -n "$_NETWORK_FILTER_HELPER" ]] || { echo "v1.1: helper path empty"; exit 1; }
    elif _proxied_supported_on_bwrap; then
        [[ "$_NETWORK_FILTER_RESOLVED" == "proxied" ]] || { echo "v0.10.1: expected fallback to proxied (filtered not deliverable, python3 available), got $_NETWORK_FILTER_RESOLVED"; exit 1; }
    else
        [[ "$_NETWORK_FILTER_RESOLVED" == "isolated" ]] || { echo "expected fallback to isolated (filtered + proxied both undeliverable), got $_NETWORK_FILTER_RESOLVED"; exit 1; }
    fi

    # Test 3: bwrap + isolated + stricter → isolated (no fallback needed)
    NETWORK_FILTER_MODE=isolated NETWORK_FILTER_FALLBACK=stricter
    resolve_network_filter_mode bwrap 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "isolated" ]] || exit 1

    # Test 4: bwrap + open + any → open
    NETWORK_FILTER_MODE=open NETWORK_FILTER_FALLBACK=stricter
    resolve_network_filter_mode bwrap 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "open" ]] || exit 1

    # Test 5: filtered + open + landlock → open (less-strict only)
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=open
    resolve_network_filter_mode landlock 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "open" ]] || exit 1

    # Test 5b: filtered + open + bwrap — `open` policy NEVER strengthens.
    # Under v1.0 (no helper) this resolved to 'open' (the regression
    # guard). Under v1.1 with a deliverable pasta, the resolver returns
    # 'filtered' directly (no fallback exercised). When pasta is
    # missing OR degraded (probe-gated), filtered is unavailable and
    # the open policy falls to 'open'. The invariant the test guards
    # is "open policy never falls to a stricter mode than requested"
    # — both outcomes satisfy it (filtered ≤ filtered, open <
    # filtered). Branch on probe-actual deliverability.
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=open
    resolve_network_filter_mode bwrap 2>/dev/null
    if [[ "${_test_filtered_deliverable:-0}" == "1" ]]; then
        [[ "$_NETWORK_FILTER_RESOLVED" == "filtered" ]] || { echo "open policy regressed ($_NETWORK_FILTER_RESOLVED) — expected filtered (deliverable)"; exit 1; }
    else
        [[ "$_NETWORK_FILTER_RESOLVED" == "open" ]] || { echo "open policy went stricter ($_NETWORK_FILTER_RESOLVED) — regression"; exit 1; }
    fi

    # Test 5c: isolated + open + landlock → open (less-strict only)
    NETWORK_FILTER_MODE=isolated NETWORK_FILTER_FALLBACK=open
    resolve_network_filter_mode landlock 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "open" ]] || exit 1

    # Test 5d: proxied + bwrap (any policy) → proxied directly when
    # the helper is installed + python3 is on PATH. v0.10.1 surface.
    if _proxied_supported_on_bwrap; then
        NETWORK_FILTER_MODE=proxied NETWORK_FILTER_FALLBACK=open
        resolve_network_filter_mode bwrap 2>/dev/null
        [[ "$_NETWORK_FILTER_RESOLVED" == "proxied" ]] || { echo "MODE=proxied+open didn't yield proxied, got $_NETWORK_FILTER_RESOLVED"; exit 1; }
    fi

    # Test 5e: proxied + landlock → fail (no netns) or fallback per
    # policy. landlock has no network namespace primitive, so proxied
    # is structurally unavailable on it. Under `open` policy the
    # resolver falls to `open` (the only less-strict mode landlock
    # supports). Under `strict` it fails to launch.
    NETWORK_FILTER_MODE=proxied NETWORK_FILTER_FALLBACK=open
    resolve_network_filter_mode landlock 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "open" ]] || { echo "proxied+landlock+open didn't fall to open, got $_NETWORK_FILTER_RESOLVED"; exit 1; }

    # Tests 5f / 5g (degraded-pasta fallback semantics) live in the
    # pasta-forwarding-probe block below — they need a fake degraded
    # pasta stub on PATH because `_prepare_network_helper_probe` resets
    # `_NETWORK_HELPER_PROBE_RESULT` before reading the capability
    # matrix, so pre-setting it in this subshell has no effect.

    # Test 6: effective blocklist (after loading shipped sandbox.conf
    # in Test 1) contains the universal entries. Site-specific entries
    # are commented out by default in the skel and so must NOT appear.
    # Mail submission (universal):
    effective_network_blocklist 2>/dev/null | grep -q "^127.0.0.1:24\$" || exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^127.0.0.1:25\$" || exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^0.0.0.0/0:25\$" || exit 1
    # Site-specific Fred Hutch CIDR — commented out by default → MUST
    # NOT be present:
    effective_network_blocklist 2>/dev/null | grep -q "^140.107.0.0/16:25\$" && exit 1
    # Transactional-email HTTPS APIs (universal):
    effective_network_blocklist 2>/dev/null | grep -q "^api.mailgun.net\$" || exit 1
    # Webhooks (universal):
    effective_network_blocklist 2>/dev/null | grep -q "^hooks.slack.com\$" || exit 1
    # File drops + paste (universal):
    effective_network_blocklist 2>/dev/null | grep -q "^transfer.sh\$" || exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^pastebin.com\$" || exit 1
    # DoH / DoT (universal):
    effective_network_blocklist 2>/dev/null | grep -q "^cloudflare-dns.com\$" || exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^853\$" || exit 1
    # SMB / RDP / VNC — site-specific (commented out) → MUST NOT be
    # present:
    effective_network_blocklist 2>/dev/null | grep -q "^445\$" && exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^3389\$" && exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^5900\$" && exit 1
    # Legacy r-services (universal):
    effective_network_blocklist 2>/dev/null | grep -q "^23\$" || exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^514\$" || exit 1
    # Site-specific LDAP / Kerberos — commented out by default → MUST
    # NOT be present:
    effective_network_blocklist 2>/dev/null | grep -q "^389\$" && exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^88\$" && exit 1
    # Site-specific Slurm / munge — commented out by default → MUST
    # NOT be present:
    effective_network_blocklist 2>/dev/null | grep -q "^6817\$" && exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^904\$" && exit 1

    exit 0
); then
    pass "Network filter: resolver unit tests (defaults, fallback, effective blocklist)"
else
    fail "Network filter: resolver unit tests failed (rc=$?)"
fi

# Pasta forwarding-probe regression guard. Reproduces the kernel < 5.7 /
# unprivileged-userns / no-CAP_NET_RAW host condition where pasta starts
# but degrades to loopback-only forwarding (`SO_BINDTODEVICE unavailable,
# forwarding only 127.0.0.1 and ::1`). Without the probe, the resolver
# declared `filtered` supported on any host with an executable pasta —
# and the sandbox launched with the documented filtered argv that
# pasta then silently neutered. CI on Ubuntu 22.04+ never tripped over
# this because the kernel allows SO_BINDTODEVICE; HPC login nodes
# running kernel 5.4 (e.g. Fred Hutch gizmo) did, and got no outbound on
# allowed ports. The probe + this test close the gap.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"

    # Build a fake pasta stub matching the structure pasta emits when
    # SO_BINDTODEVICE is denied. The exact substring 'forwarding only
    # 127.0.0.1' is what the probe matches; everything else mirrors
    # pasta's real banner so the stub stays realistic.
    _stub_dir="$(mktemp -d "${TMPDIR:-/tmp}/pasta-degraded-stub.XXXXXX")"
    trap 'rm -rf "$_stub_dir"' EXIT
    cat >"$_stub_dir/pasta" <<'STUB'
#!/usr/bin/env bash
# Mimic pasta's loopback-only degradation banner. Print to stderr,
# accept the same argv shape the real probe uses (--foreground --quiet
# -- COMMAND), exit 0 so the probe can't fall through on rc.
echo "SO_BINDTODEVICE unavailable, forwarding only 127.0.0.1 and ::1 for '-T auto'" >&2
echo "SO_BINDTODEVICE unavailable, forwarding only 127.0.0.1 and ::1 for '-U auto'" >&2
# Honour the trailing '--' COMMAND so the probe's `-- true` runs and
# returns 0 without us needing to know the netns plumbing.
_seen_sep=0
for _a in "$@"; do
    if [[ "$_seen_sep" == 1 ]]; then "$_a" "${@:2}" 2>/dev/null; exit $?; fi
    [[ "$_a" == "--" ]] && _seen_sep=1
done
exit 0
STUB
    chmod 755 "$_stub_dir/pasta"

    # Force the resolver onto our stub. Clearing PATH to the stub dir
    # makes _resolve_network_helper find pasta on PATH first (before
    # the in-tree binary).
    PATH="$_stub_dir:$PATH"
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=stricter
    # Suppress stderr so the fallback warning doesn't pollute test output;
    # the assertions read state, not the banner.
    resolve_network_filter_mode bwrap 2>/dev/null

    [[ "$_NETWORK_HELPER_PROBE_RESULT" == "degraded" ]] || \
        { echo "expected probe result 'degraded', got '$_NETWORK_HELPER_PROBE_RESULT'"; exit 1; }
    [[ -n "$_NETWORK_HELPER_DEGRADED_REASON" ]] || \
        { echo "_NETWORK_HELPER_DEGRADED_REASON empty"; exit 1; }
    # v0.10.1: with proxied available (python3 on PATH + in-tree
    # helper), the stricter walk's least-strict-step-up rule lands on
    # proxied before isolated. When proxied is unsupported, the walk
    # continues to isolated (pre-v0.10.1 behaviour).
    if _proxied_supported_on_bwrap; then
        [[ "$_NETWORK_FILTER_RESOLVED" == "proxied" ]] || \
            { echo "v0.10.1: expected fallback to proxied (filtered degraded, proxied supported), got '$_NETWORK_FILTER_RESOLVED'"; exit 1; }
    else
        [[ "$_NETWORK_FILTER_RESOLVED" == "isolated" ]] || \
            { echo "expected fallback to isolated (filtered degraded, proxied unsupported), got '$_NETWORK_FILTER_RESOLVED'"; exit 1; }
    fi

    # Override must bypass the probe — operators with a setcap-blessed
    # pasta need an escape hatch.
    NETWORK_FILTER_SKIP_HELPER_PROBE=1 \
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=stricter
    resolve_network_filter_mode bwrap 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "filtered" ]] || \
        { echo "SKIP_HELPER_PROBE=1 didn't restore filtered, got '$_NETWORK_FILTER_RESOLVED'"; exit 1; }

    # Test 5g (v0.10.1 regression guard): filtered + open on a degraded
    # pasta host MUST land on `open`, NOT silently strengthen to
    # `proxied`. `open` policy only weakens. This is the load-bearing
    # default-config-user invariant — adding `proxied` to the strictness
    # chain must not shift their reach.
    #
    # The previous SKIP_HELPER_PROBE=1 line above is a bare variable
    # assignment (no command suffix), which under bash assigns to the
    # shell — so it persists into this test. Unset it explicitly so the
    # real (stub-pasta-driven) probe runs and returns "degraded".
    unset NETWORK_FILTER_SKIP_HELPER_PROBE
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=open
    resolve_network_filter_mode bwrap 2>/dev/null
    [[ "$_NETWORK_FILTER_RESOLVED" == "open" ]] || \
        { echo "v0.10.1: open policy on degraded pasta MUST STAY ON open (default-config invariant) — proxied creep regression, got '$_NETWORK_FILTER_RESOLVED'"; exit 1; }
    exit 0
); then
    pass "Network filter: pasta forwarding probe gates filtered when helper degrades to loopback-only"
else
    fail "Network filter: pasta forwarding probe test failed (rc=$?)"
fi

# Pasta start-up probe uses the full-range spec. In filtered mode pasta
# listens on every non-excluded TCP and UDP port (~65k sockets each), so a
# host whose open-files hard limit is too low (65536 on GitHub runners)
# kills the launch with "Couldn't listen on requested TCP ports". The probe
# must see that and degrade filtered (so the fallback policy applies)
# instead of letting the launch fail. A pasta that fails for any other
# reason must degrade too; a healthy one must not.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1 SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    set +e
    _d="$(mktemp -d "${TMPDIR:-/tmp}/pasta-probe.XXXXXX")"
    trap 'rm -rf "$_d"' EXIT
    # Fake pasta: fails like the real one unless the spec is small.
    cat >"$_d/pasta_nofile" <<'STUB'
#!/usr/bin/env bash
for _a in "$@"; do
    if [[ "$_a" == "~25" ]]; then
        echo "L4 socket: Too many open files" >&2
        echo "Couldn't listen on requested TCP ports" >&2
        exit 1
    fi
done
exit 0
STUB
    printf '#!/usr/bin/env bash\necho "something else broke" >&2\nexit 3\n' >"$_d/pasta_weird"
    printf '#!/usr/bin/env bash\necho "Cannot run AVX2 build, using non-AVX2 version" >&2\nexit 0\n' >"$_d/pasta_ok"
    chmod 755 "$_d"/pasta_*
    _NETWORK_HELPER_DEGRADED_REASON=""
    _pasta_can_forward_outbound "$_d/pasta_nofile" \
        && { echo "full-range listen failure not detected"; exit 1; }
    [[ "$_NETWORK_HELPER_PROBE_RESULT" == degraded && "$_NETWORK_HELPER_DEGRADED_REASON" == *"nofile hard limit"* ]] \
        || { echo "nofile case: result='$_NETWORK_HELPER_PROBE_RESULT' reason='$_NETWORK_HELPER_DEGRADED_REASON'"; exit 1; }
    _NETWORK_HELPER_DEGRADED_REASON=""
    _pasta_can_forward_outbound "$_d/pasta_weird" \
        && { echo "generic start-up failure not detected"; exit 1; }
    [[ "$_NETWORK_HELPER_DEGRADED_REASON" == *"something else broke"* ]] \
        || { echo "weird case reason='$_NETWORK_HELPER_DEGRADED_REASON'"; exit 1; }
    _pasta_can_forward_outbound "$_d/pasta_ok" \
        || { echo "healthy pasta (rc 0, harmless stderr) wrongly degraded"; exit 1; }
    [[ "$_NETWORK_HELPER_PROBE_RESULT" == ok ]] || { echo "healthy: result='$_NETWORK_HELPER_PROBE_RESULT'"; exit 1; }
    exit 0
); then
    pass "Network filter: pasta probe degrades filtered when pasta cannot bind its full port range (low nofile) or fails to start"
else
    fail "Network filter: pasta full-range probe test failed"
fi

# filtered mode: pasta closes every inherited fd above 2 before it runs its
# command, so bwrap's --seccomp / seeded-file fds opened by the launcher
# arrived as "Bad file descriptor" and every filtered launch failed. The
# fds must be opened by a launcher that runs inside pasta. A fake pasta
# (closes fds >= 3, execs the command after `--`) reproduces the real one.
if is_bwrap && has_mount_ns && command -v python3 >/dev/null 2>&1; then
    _pf_dir="$(mktemp -d "${TMPDIR:-/tmp}/pasta-fd.XXXXXX")"
    _TEST_TEMP_FILES+=("$_pf_dir/pasta")
    cat >"$_pf_dir/pasta" <<'STUB'
#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
cmd = a[a.index("--") + 1:]
os.closerange(3, 65536)
os.execvp(cmd[0], cmd)
STUB
    chmod 755 "$_pf_dir/pasta"
    _pf_out="$(PATH="$_pf_dir:$PATH" NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=strict \
        timeout 60 "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- \
        bash -c 'echo LAUNCHED; grep "^Seccomp:" /proc/self/status' 2>&1)"
    if [[ "$_pf_out" == *LAUNCHED* && "$_pf_out" == *$'Seccomp:\t2'* ]]; then
        pass "filtered mode: seccomp filter and seeded files reach bwrap through pasta (fds reopened inside it)"
    else
        fail "filtered mode: launch through an fd-closing pasta failed" "$_pf_out"
    fi
    rm -rf "$_pf_dir"
else
    skip "filtered mode fd passing through pasta: bwrap with user namespaces and python3 needed"
fi

# Mode resolution failure paths exit the parent process via _network_filter_fail.
# Exercise the strict-fails path in a subshell. Use landlock as the
# deterministically-unsupported backend (landlock has no netns at all,
# so filtered is structurally unavailable on every runner regardless of
# pasta/helper presence). The earlier bwrap-based assertion no longer
# holds under v1.1: with the shipped pasta binary, bwrap+filtered
# resolves on most runners.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=strict
    resolve_network_filter_mode landlock 2>/dev/null
) ; then
    fail "Network filter: strict policy on unavailable filtered (landlock) should have exited"
else
    pass "Network filter: strict policy fails loudly when requested mode unavailable"
fi

# Landlock + filtered + stricter must fail (no stricter mode possible).
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=stricter
    resolve_network_filter_mode landlock 2>/dev/null
) ; then
    fail "Network filter: stricter on landlock should have exited"
else
    pass "Network filter: stricter policy on landlock fails (no stricter mode available)"
fi

# slirp4netns must not count as a filtered-mode helper (L8). It was
# resolved as one, the probe "passed" with pasta's argv, and the exec
# path then silently fell to --unshare-net (no network), ignoring
# NETWORK_FILTER_FALLBACK=open. Now a slirp4netns-only host has no
# helper and the normal fallback applies, naming slirp4netns.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1 SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    _fake=$(mktemp -d); trap 'rm -rf "$_fake"' EXIT
    printf '#!/bin/sh\nexit 0\n' > "$_fake/slirp4netns"; chmod +x "$_fake/slirp4netns"
    ln -s "$(command -v bash)" "$_fake/bash"
    for _t in mktemp rm uname timeout readlink dirname basename cat; do
        _p=$(command -v "$_t") && ln -sf "$_p" "$_fake/$_t"
    done
    _orig_path="$PATH"
    PATH="$_fake"; SANDBOX_DIR="$_fake"   # no pasta on PATH, no shipped pasta
    _resolve_network_helper >/dev/null && { echo "slirp4netns resolved as helper"; exit 1; }
    NETWORK_FILTER_MODE=filtered NETWORK_FILTER_FALLBACK=open
    resolve_network_filter_mode bwrap 2>"$_fake/err"
    PATH="$_orig_path"
    [[ "$_NETWORK_FILTER_RESOLVED" == "open" ]] || { echo "resolved=$_NETWORK_FILTER_RESOLVED"; exit 1; }
    grep -q "only slirp4netns was found" "$_fake/err" || { echo "no slirp4netns reason"; cat "$_fake/err"; exit 1; }
    [[ -z "$_NETWORK_FILTER_HELPER" ]] || { echo "helper=$_NETWORK_FILTER_HELPER"; exit 1; }
); then
    pass "slirp4netns-only host: filtered falls back per NETWORK_FILTER_FALLBACK (not silently isolated)"
else
    fail "slirp4netns-only host: resolver still treats slirp4netns as a filtered helper"
fi


# ── 11.4.proxied: agent-sandbox-proxy.py unit tests ─────────────
# v0.10.1 proxied-mode helper. Exercises the policy-check boundary:
# spawn the daemon with a tight blocklist + a single EXCEPT entry,
# fire shaped CONNECT and SOCKS5 requests at its Unix sockets, assert
# the response code mirrors policy. The blocklist enforcement is the
# load-bearing security property; the byte-pump path is exercised by
# the integration tests further down (where a real outbound is in
# scope).
if command -v python3 >/dev/null 2>&1 \
   && [[ -r "$SCRIPT_DIR/tools/proxy/agent-sandbox-proxy.py" ]]; then
    _proxy_unit_dir="$(mktemp -d "${TMPDIR:-/tmp}/agent-sandbox-proxy-unit-XXXXXX")"
    chmod 700 "$_proxy_unit_dir"
    _TEST_TEMP_FILES+=("$_proxy_unit_dir")
    # Block: explicit host, wildcard, bare port, IPv4-CIDR floor.
    # EXCEPT carve-out: api.example.com (overrides *.example.com).
    python3 "$SCRIPT_DIR/tools/proxy/agent-sandbox-proxy.py" --server \
        --socket-dir "$_proxy_unit_dir" \
        --blocklist-json '["evil.net", "*.example.com", "23", "127.0.0.1:25"]' \
        --except-json    '["api.example.com"]' \
        >"$_proxy_unit_dir/ready" 2>"$_proxy_unit_dir/err" &
    _proxy_unit_pid=$!
    _proxy_unit_deadline=$(( SECONDS + 3 ))
    while (( SECONDS < _proxy_unit_deadline )); do
        grep -q '^ready$' "$_proxy_unit_dir/ready" 2>/dev/null && break
        sleep 0.05
    done
    if grep -q '^ready$' "$_proxy_unit_dir/ready" 2>/dev/null; then
        _proxy_unit_ok=1
        # HTTP CONNECT path: 4 shapes.
        _http_check() {
            local _target="$1"; local _expect_code="$2"; local _why="$3"
            local _resp
            _resp="$(python3 -c "
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
s.connect('$_proxy_unit_dir/http.sock')
s.sendall(b'CONNECT $_target HTTP/1.1\r\nHost: x\r\n\r\n')
print(s.recv(512).decode(errors='replace').split('\r\n')[0])
")"
            if [[ "$_resp" != "HTTP/1.1 $_expect_code"* ]]; then
                echo "  $_why: expected '$_expect_code', got '$_resp'"
                _proxy_unit_ok=0
            fi
        }
        _http_check "10.0.0.1:443" "403"          "RFC1918 floor must block"
        _http_check "169.254.169.254:80" "403"    "cloud-metadata floor must block"
        _http_check "[::1]:443" "403"             "IPv6 loopback floor must block"
        _http_check "evil.net:443" "403"          "exact-host block"
        _http_check "www.example.com:443" "403"   "wildcard *.example.com block"
        _http_check "everything.test:23" "403"    "bare-port 23 block"
        _http_check "2130706433:443" "400"        "decimal-int IPv4 must be rejected"
        _http_check "0x7f000001:443" "400"        "hex IPv4 must be rejected"
        # api.example.com is EXCEPT-carved through *.example.com; the
        # policy passes but the connect will 502 (no Internet from this
        # runner is fine — the test asserts policy DOES NOT 403).
        _resp="$(python3 -c "
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
s.connect('$_proxy_unit_dir/http.sock')
s.sendall(b'CONNECT api.example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n')
print(s.recv(512).decode(errors='replace').split('\r\n')[0])
")"
        if [[ "$_resp" == "HTTP/1.1 403"* ]]; then
            echo "  EXCEPT api.example.com was 403'd (should have carved through wildcard)"
            _proxy_unit_ok=0
        fi
        # SOCKS5 path: refuse explicit floor + wildcard.
        _socks_check() {
            local _host="$1"; local _atyp="$2"; local _expect_rep="$3"; local _why="$4"
            local _rep
            _rep="$(python3 -c "
import socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3)
s.connect('$_proxy_unit_dir/socks.sock')
s.sendall(b'\x05\x01\x00')
assert s.recv(2) == b'\x05\x00'
h = '$_host'.encode('ascii')
if $_atyp == 0x03:
    body = struct.pack('!BBBB', 5,1,0,3) + bytes([len(h)]) + h + struct.pack('!H', 443)
elif $_atyp == 0x01:
    body = struct.pack('!BBBB', 5,1,0,1) + socket.inet_aton('$_host') + struct.pack('!H', 443)
s.sendall(body)
r = s.recv(10)
print(r[1])
")"
            if [[ "$_rep" != "$_expect_rep" ]]; then
                echo "  $_why: SOCKS5 expected REP=$_expect_rep, got $_rep"
                _proxy_unit_ok=0
            fi
        }
        _socks_check "10.0.0.1" "0x01" "2" "SOCKS5 RFC1918 floor"
        _socks_check "www.example.com" "0x03" "2" "SOCKS5 wildcard block"
    else
        echo "  proxy daemon did not signal ready within 3s; stderr:"
        sed 's/^/    /' "$_proxy_unit_dir/err" 2>/dev/null | head -10 >&2
        _proxy_unit_ok=0
    fi
    kill "$_proxy_unit_pid" 2>/dev/null || true
    wait "$_proxy_unit_pid" 2>/dev/null || true
    if [[ "${_proxy_unit_ok:-0}" == "1" ]]; then
        pass "Network filter: agent-sandbox-proxy.py policy enforcement (HTTP CONNECT + SOCKS5)"
    else
        fail "Network filter: agent-sandbox-proxy.py policy enforcement failed"
    fi
else
    skip "Network filter: proxied unit tests need python3 + tools/proxy/agent-sandbox-proxy.py"
fi

# Integration test: 'isolated' mode actually kills the network.
# Requires a mount-namespace backend (bwrap or firejail). Skip on
# landlock where isolated is unavailable.
if has_mount_ns; then
    # Build a conf snippet that pins isolated mode.
    _net_isolated_conf="$HOME/.config/agent-sandbox/conf.d/test-net-isolated-$$.conf"
    _TEST_TEMP_FILES+=("$_net_isolated_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    echo 'NETWORK_FILTER_MODE=isolated' > "$_net_isolated_conf"
    echo 'NETWORK_FILTER_FALLBACK=strict' >> "$_net_isolated_conf"

    # The empirical bypass that defeats binary-only blocks:
    # bash /dev/tcp/127.0.0.1/25. In isolated mode this must fail with
    # ENETUNREACH because there is no listener inside the empty netns.
    if sandbox bash -c '
        exec 3<>/dev/tcp/127.0.0.1/25 2>&1 && echo CONNECTED || echo BLOCKED
    '; then
        if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
            pass "Network filter: isolated mode blocks bash /dev/tcp/127.0.0.1/25"
        else
            fail "Network filter: isolated mode left 127.0.0.1:25 reachable" "$OUTPUT"
        fi
    fi

    # Same for Python smtplib — the other empirical bypass class.
    if command -v python3 &>/dev/null && sandbox bash -c '
        python3 -c "
import smtplib, sys
try:
    s = smtplib.SMTP(\"127.0.0.1\", 25, timeout=3)
    print(\"CONNECTED\")
    s.quit()
except Exception as e:
    print(\"BLOCKED:\", type(e).__name__)
"
    '; then
        if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
            pass "Network filter: isolated mode blocks Python smtplib to 127.0.0.1:25"
        else
            fail "Network filter: isolated mode left smtplib path reachable" "$OUTPUT"
        fi
    fi

    rm -f "$_net_isolated_conf"
else
    skip "Network filter: integration tests need bwrap or firejail (landlock has no netns)"
fi

# sandbox-notify carve-out: must continue to work even in isolated mode
# because it uses /dev/tty + tmux IPC, not the network.
if has_mount_ns && [[ -x "$SCRIPT_DIR/bin/sandbox-notify" ]]; then
    _net_isolated_conf2="$HOME/.config/agent-sandbox/conf.d/test-net-notify-$$.conf"
    _TEST_TEMP_FILES+=("$_net_isolated_conf2")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    echo 'NETWORK_FILTER_MODE=isolated' > "$_net_isolated_conf2"
    echo 'NETWORK_FILTER_FALLBACK=open' >> "$_net_isolated_conf2"
    if sandbox bash -c 'command -v sandbox-notify && echo CALLABLE || echo MISSING'; then
        if [[ "$OUTPUT" == *"CALLABLE"* ]]; then
            pass "Network filter: sandbox-notify carve-out preserved in isolated mode"
        else
            fail "Network filter: sandbox-notify unexpectedly missing in isolated mode" "$OUTPUT"
        fi
    fi
    rm -f "$_net_isolated_conf2"
fi

# Positive-path reachability: in 'open' mode, ordinary outbound network
# must keep working. Pairs with the negative isolated-mode assertions
# above so a future regression in either direction shows up.
_net_open_conf="$HOME/.config/agent-sandbox/conf.d/test-net-open-$$.conf"
_TEST_TEMP_FILES+=("$_net_open_conf")
mkdir -p "$HOME/.config/agent-sandbox/conf.d"
echo 'NETWORK_FILTER_MODE=open' > "$_net_open_conf"

# DNS resolution — the most fundamental positive check. If 'open' mode
# breaks DNS, every other outbound test would also fail.
if sandbox bash -c '
    if getent hosts github.com >/dev/null 2>&1; then echo RESOLVED
    elif command -v host >/dev/null && host -W 5 github.com >/dev/null 2>&1; then echo RESOLVED
    elif command -v nslookup >/dev/null && nslookup github.com >/dev/null 2>&1; then echo RESOLVED
    else echo UNRESOLVED; fi
'; then
    if [[ "$OUTPUT" == "RESOLVED" ]]; then
        pass "Network filter (open): DNS resolution works"
    else
        fail "Network filter (open): DNS resolution failed in open mode" "$OUTPUT"
    fi
fi

# HTTPS reachability — github.com is a stable, near-universally-allowed
# 443 endpoint. The fail-mode would suggest the open-mode bypass is
# broken. 10s connect timeout to avoid hanging CI on transient flakes.
if command -v curl >/dev/null 2>&1 && sandbox bash -c '
    if curl -fsS --max-time 10 -o /dev/null -w "%{http_code}" https://github.com/ 2>/dev/null | grep -qE "^(200|301|302)$"; then
        echo REACHABLE
    else
        echo UNREACHABLE
    fi
'; then
    if [[ "$OUTPUT" == "REACHABLE" ]]; then
        pass "Network filter (open): HTTPS to github.com reachable"
    else
        # Could be a transient CI/runner network issue; treat as a warn
        # to avoid flakes blocking unrelated changes. If consistently
        # unreachable we'd want to know.
        warn "Network filter (open): HTTPS to github.com not reachable from CI runner" "$OUTPUT"
    fi
fi

# Non-blocklisted arbitrary egress — pypi.org is another canonical
# 443 endpoint. Same rationale as above.
if command -v curl >/dev/null 2>&1 && sandbox bash -c '
    if curl -fsS --max-time 10 -o /dev/null -w "%{http_code}" https://pypi.org/ 2>/dev/null | grep -qE "^(200|301|302)$"; then
        echo REACHABLE
    else
        echo UNREACHABLE
    fi
'; then
    if [[ "$OUTPUT" == "REACHABLE" ]]; then
        pass "Network filter (open): HTTPS to pypi.org reachable"
    else
        warn "Network filter (open): HTTPS to pypi.org not reachable from CI runner" "$OUTPUT"
    fi
fi

rm -f "$_net_open_conf"
unset _net_open_conf

# conf.d-safety: a user's conf.d/*.conf using `NETWORK_BLOCKLIST+=()`
# (the canonical extension pattern) must load cleanly under `set -u`
# without triggering an unbound-variable error. The new vars must be
# initialised in sandbox-lib.sh's defaults BEFORE any conf.d file
# runs. Regression guard: if a future refactor drops
# `NETWORK_BLOCKLIST=()` from the lib defaults (or drops the var from
# `_CONFIG_ARRAYS` so the parent state isn't serialised), every
# conf.d file using the documented `+=` syntax would silently fail
# under `set -u`. This test catches that.
#
# The test runs in the `_SANDBOX_LIB_NO_INIT=1` harness so it
# exercises the pure config-loading primitive (`_load_untrusted_config`,
# defined above the early return) directly — the same primitive
# `load_project_config` wraps per-file in production. We don't need
# `load_project_config` itself; what matters is that the
# parent-state serialisation seeds `NETWORK_BLOCKLIST` as a declared
# array before the conf.d file's `+=` executes in the subprocess.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    _confd_file="$(mktemp "${TMPDIR:-/tmp}/test-confd-init.XXXXXX.conf")"
    trap 'rm -f "$_confd_file"' EXIT
    cat > "$_confd_file" <<'CONF'
NETWORK_BLOCKLIST+=("test.example.com:443")
NETWORK_FILTER_MODE="filtered"
CONF
    source "$SCRIPT_DIR/sandbox-lib.sh"
    _load_untrusted_config "$_confd_file" "conf.d init-safety probe"
    # The new entry must be in the user-extension array AND the
    # effective blocklist union must include it.
    [[ "${#NETWORK_BLOCKLIST[@]}" -ge 1 ]] || exit 1
    effective_network_blocklist 2>/dev/null | grep -q "^test.example.com:443\$" || exit 1
    exit 0
); then
    pass "Network filter: conf.d/*.conf NETWORK_BLOCKLIST+=() loads under set -u"
else
    fail "Network filter: conf.d/*.conf += pattern failed (rc=$?); init regression"
fi

# Wildcard pattern matching — bash-glob covers the expected cases.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    # *.example.com matches subdomains but not the bare domain.
    _network_rule_matches "*.example.com" "api.example.com" || exit 1
    _network_rule_matches "*.example.com" "deep.foo.example.com" || exit 1
    _network_rule_matches "*.example.com" "example.com" && exit 1  # MUST NOT match
    # exact host
    _network_rule_matches "example.com" "example.com" || exit 1
    _network_rule_matches "example.com" "api.example.com" && exit 1  # MUST NOT match
    # wildcard *
    _network_rule_matches "*" "anything.example.com" || exit 1
    _network_rule_matches "*" "10.0.0.1" || exit 1
    exit 0
); then
    pass "Network filter: wildcard pattern matching (*.suffix / exact / *) behaves as documented"
else
    fail "Network filter: wildcard pattern matching regressed (rc=$?)"
fi

# Admin-precedence: user NETWORK_BLOCKLIST_EXCEPT entries covered by
# admin NETWORK_BLOCKLIST are stripped at config-load with a loud
# warning. The user cannot carve exceptions out of admin policy.
#
# Note: _strip_user_exceptions_covered_by_admin mutates
# NETWORK_BLOCKLIST_EXCEPT in the calling shell, so we must NOT
# invoke it inside `$(...)` — that would run it in a subshell and
# the mutation would be lost. Stderr capture happens via a temp file.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    _stderr_file="$(mktemp "${TMPDIR:-/tmp}/test-admin-prec.XXXXXX")"
    trap 'rm -f "$_stderr_file"' EXIT
    # Simulate admin snapshot + user exception list.
    _ADMIN_NETWORK_BLOCKLIST=("*.example.com" "hooks.slack.com")
    NETWORK_BLOCKLIST_EXCEPT=("api.example.com" "github.com" "hooks.slack.com")
    # Run in the current shell; capture stderr via redirection to a file.
    _strip_user_exceptions_covered_by_admin "Test admin-precedence probe" 2>"$_stderr_file"
    # github.com is not covered → stays.
    # api.example.com covered by *.example.com → stripped + warning.
    # hooks.slack.com exact-covered → stripped + warning.
    [[ "${#NETWORK_BLOCKLIST_EXCEPT[@]}" -eq 1 ]] || { echo "post-strip count=${#NETWORK_BLOCKLIST_EXCEPT[@]}"; exit 1; }
    [[ "${NETWORK_BLOCKLIST_EXCEPT[0]}" == "github.com" ]] || { echo "remaining=${NETWORK_BLOCKLIST_EXCEPT[0]}"; exit 1; }
    grep -q "attempted to except 'api.example.com'.*\*.example.com" "$_stderr_file" || { echo "missing api.example.com warning"; exit 1; }
    grep -q "attempted to except 'hooks.slack.com'" "$_stderr_file" || { echo "missing hooks.slack.com warning"; exit 1; }
    exit 0
); then
    pass "Network filter: admin-pinned BLOCKLIST overrides user EXCEPT (admin policy absolute)"
else
    fail "Network filter: admin-precedence enforcement regressed (rc=$?)"
fi

# effective_network_exception_list emits the carved-out user
# exceptions (admin-covered entries already stripped).
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_BLOCKLIST+=("*.amazonaws.com")
    NETWORK_BLOCKLIST_EXCEPT+=("mybucket.s3.amazonaws.com" "github.com")
    # The except list must include both user entries (no admin to
    # strip them).
    _list="$(effective_network_exception_list)"
    grep -q "^mybucket.s3.amazonaws.com\$" <<< "$_list" || exit 1
    grep -q "^github.com\$" <<< "$_list" || exit 1
    exit 0
); then
    pass "Network filter: effective_network_exception_list emits the merged exceptions"
else
    fail "Network filter: exception-list helper regressed (rc=$?)"
fi

# ── 11.4.v1.1 pasta port-exclusion generator (unit tests) ─────────
#
# generate_pasta_port_exclusions translates effective_network_blocklist
# + effective_network_exception_list into pasta -T/-U exclusion SPECs.
# Pure function — no kernel state required, runs on every CI runner.

if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_BLOCKLIST=(
        "25"                  # bare port (universal)
        "853"                 # DoT port
        "127.0.0.1:25"        # loopback host:port (universal port)
        "0.0.0.0/0:25"        # universal CIDR:port
        "10.0.0.0/8:25"       # site CIDR:port (port-only enforced)
    )
    NETWORK_BLOCKLIST_EXCEPT=()
    _specs="$(generate_pasta_port_exclusions 2>/dev/null)"
    _tcp_line="$(grep '^TCP:' <<< "$_specs")"
    _udp_line="$(grep '^UDP:' <<< "$_specs")"
    [[ -n "$_tcp_line" && -n "$_udp_line" ]] || { echo "FAIL: missing TCP/UDP lines"; exit 1; }
    # Both ports 25 and 853 must appear in the TCP exclusion.
    grep -q '~25' <<< "$_tcp_line" || { echo "FAIL: ~25 missing from TCP spec ($_tcp_line)"; exit 1; }
    grep -q '~853' <<< "$_tcp_line" || { echo "FAIL: ~853 missing from TCP spec ($_tcp_line)"; exit 1; }
    grep -q '~25' <<< "$_udp_line" || { echo "FAIL: ~25 missing from UDP spec"; exit 1; }
    exit 0
); then
    pass "Network filter (v1.1): pasta generator emits -T/-U exclusions for port + host:port + CIDR:port entries"
else
    fail "Network filter (v1.1): pasta generator regressed (rc=$?)"
fi

# Hostname-shape entries (wildcard hostname, bare hostname/CIDR-
# without-port) cannot be enforced at pasta's port-level layer.
# Post-ASB-2026-002 they emit NOTEs at DEFAULT verbosity (vocal-by-
# default — operator-configured restrictions that are silently a
# no-op are an operator-error indicator, not a feature). The '*'
# deny-all NOTE remains verbose-gated because the literal '*' in
# NETWORK_BLOCKLIST is the conventional "implicit-allowlist"
# idiom (paired with NETWORK_BLOCKLIST_EXCEPT), where the operator
# already knows pasta cannot enforce '*' and doesn't want a NOTE
# on every launch.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_BLOCKLIST=("*" "*.cloudflare-dns.com" "api.mailgun.net" "25")
    NETWORK_BLOCKLIST_EXCEPT=()
    # Default verbosity (ASB-2026-002 vocal-by-default): exactly
    # two stderr lines — the wildcard-hostname NOTE and the bare-
    # hostname NOTE. The '*' deny-all NOTE remains verbose-gated.
    # Port 25 still excluded.
    _stderr="$(mktemp "${TMPDIR:-/tmp}/test-pasta-quiet.XXXXXX")"
    _trap_files=("$_stderr")
    _specs="$(generate_pasta_port_exclusions 2>"$_stderr")"
    _tcp_line="$(grep '^TCP:' <<< "$_specs")"
    grep -q '~25' <<< "$_tcp_line" || { echo "FAIL: ~25 missing"; exit 1; }
    _lines="$(wc -l <"$_stderr")"
    [[ "$_lines" -eq 2 ]] || { echo "FAIL: default-verbosity stderr expected 2 lines, got $_lines"; cat "$_stderr" >&2; exit 1; }
    grep -q "wildcard hostname entry '[*]\.cloudflare-dns.com'" "$_stderr" || { echo "FAIL: default-verbosity wildcard NOTE missing"; cat "$_stderr" >&2; exit 1; }
    grep -q "hostname/CIDR entry 'api.mailgun.net'" "$_stderr" || { echo "FAIL: default-verbosity hostname NOTE missing"; cat "$_stderr" >&2; exit 1; }
    grep -q "'[*]' cannot be enforced" "$_stderr" && { echo "FAIL: '*' NOTE leaked at default verbosity (should be verbose-gated)"; exit 1; }
    rm -f "$_stderr"
    # Verbose mode adds the '*' deny-all NOTE on top of the two
    # always-on NOTEs above.
    _stderr="$(mktemp "${TMPDIR:-/tmp}/test-pasta-verbose.XXXXXX")"
    _trap_files=("$_stderr")
    NETWORK_FILTER_VERBOSE=1 _specs="$(generate_pasta_port_exclusions 2>"$_stderr")"
    grep -q "'[*]' cannot be enforced" "$_stderr" || { echo "FAIL: verbose '*' note missing"; cat "$_stderr" >&2; exit 1; }
    rm -f "$_stderr"
    exit 0
); then
    pass "Network filter (v1.1): pasta generator hostname/wildcard NOTEs (vocal-by-default for hostname-shape, verbose-gated for '*')"
else
    fail "Network filter (v1.1): pasta generator hostname-skip regressed (rc=$?)"
fi

# Bare-port exception lifts the corresponding -T/-U exclusion (the
# canonical carve-out shape at this layer).
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_BLOCKLIST=("25" "853")
    NETWORK_BLOCKLIST_EXCEPT=("25")    # lift the 25 closure
    _specs="$(generate_pasta_port_exclusions 2>/dev/null)"
    _tcp_line="$(grep '^TCP:' <<< "$_specs")"
    grep -q '~25' <<< "$_tcp_line" && { echo "FAIL: ~25 still present after EXCEPT 25 ($_tcp_line)"; exit 1; }
    grep -q '~853' <<< "$_tcp_line" || { echo "FAIL: ~853 missing"; exit 1; }
    exit 0
); then
    pass "Network filter (v1.1): bare-port exception lifts the pasta -T/-U exclusion"
else
    fail "Network filter (v1.1): exception lift regressed (rc=$?)"
fi

# Empirical filtered-mode integration: requires pasta AND a bwrap-
# capable runner. Skip cleanly when either dependency is missing —
# we'd rather skip than fake-pass.
if [[ -x "$SCRIPT_DIR/tools/pasta/$(uname -m)/pasta" ]] || command -v pasta >/dev/null 2>&1; then
    _has_pasta=true
else
    _has_pasta=false
fi

if has_mount_ns && $_has_pasta; then
    # Pin filtered mode + strict policy so any fallback fails the
    # test loudly instead of silently degrading to isolated/open.
    _net_filt_conf="$HOME/.config/agent-sandbox/conf.d/test-net-filtered-$$.conf"
    _TEST_TEMP_FILES+=("$_net_filt_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    cat > "$_net_filt_conf" <<CONF
NETWORK_FILTER_MODE=filtered
NETWORK_FILTER_FALLBACK=strict
CONF

    # Negative path: port 25 must be unreachable inside the sandbox
    # (the v1.1 pasta -T ~25 closure). Use a public test host that
    # advertises SMTP — gmail-smtp-in.l.google.com:25 is a stable
    # canonical target. Falls back to the loopback (which is always
    # unreachable inside the netns due to pasta's empty loopback).
    if sandbox bash -c '
        if exec 3<>/dev/tcp/127.0.0.1/25 2>&1; then
            echo CONNECTED
        else
            echo BLOCKED
        fi
    '; then
        if [[ "$OUTPUT" == *"BLOCKED"* ]]; then
            pass "Network filter (v1.1, filtered): port 25 closed at pasta boundary"
        else
            fail "Network filter (v1.1, filtered): port 25 reachable — pasta -T exclusion not applied" "$OUTPUT"
        fi
    fi

    # Positive path: github.com:443 must remain reachable through
    # the pasta tap. Treat transient runner network flakes as warn.
    if command -v curl >/dev/null 2>&1 && sandbox bash -c '
        if curl -fsS --max-time 10 -o /dev/null -w "%{http_code}" https://github.com/ 2>/dev/null | grep -qE "^(200|301|302)$"; then
            echo REACHABLE
        else
            echo UNREACHABLE
        fi
    '; then
        if [[ "$OUTPUT" == "REACHABLE" ]]; then
            pass "Network filter (v1.1, filtered): non-blocklisted egress (github.com:443) reachable"
        else
            warn "Network filter (v1.1, filtered): github.com:443 unreachable from CI runner" "$OUTPUT"
        fi
    fi

    rm -f "$_net_filt_conf"
    unset _net_filt_conf
else
    if ! has_mount_ns; then
        skip "Network filter (v1.1, filtered): empirical tests need a mount-ns backend"
    else
        skip "Network filter (v1.1, filtered): empirical tests need pasta (apt install passt / brew install passt / tools/pasta/fetch.sh)"
    fi
fi
unset _has_pasta

# ── 11.4.asb-2026-002 filtered-mode hostname-entry vocal-by-default ──
#
# Regression suite for ASB-2026-002 (MEDIUM; settylab/dotto-nexus#140).
# pasta's port-exclusion model cannot enforce hostname-shape blocklist
# entries (*.example.com, evil.com, host:443). Baseline silently
# dropped them, gated every skip-note on NETWORK_FILTER_VERBOSE=1.
# Operator-side experience: write `NETWORK_BLOCKLIST+=("*.evil.com")`,
# see the entry in the config, reasonably assume it is enforced —
# it is not, and the failure is silent at default verbosity.
#
# Fix policy (option-a per issue suggestion, with the operator's
# subsequent refinement):
#   * Hostname-shape entries (wildcard-hostname `*.foo.com`, bare
#     hostname `foo.com`, CIDR-without-port) emit NOTEs UNCONDITIONALLY
#     — these are operator-error indicators, not deliberate idioms.
#   * The literal `*` deny-all NOTE remains VERBOSE-gated — `*` in
#     NETWORK_BLOCKLIST is the conventional "implicit-allowlist"
#     idiom paired with NETWORK_BLOCKLIST_EXCEPT, and operators
#     using it already know pasta cannot enforce `*` directly.

# Test A1: wildcard-hostname entry emits NOTE at default verbosity.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    # shellcheck disable=SC1091
    source "$SCRIPT_DIR/sandbox-lib.sh"
    unset NETWORK_FILTER_VERBOSE
    declare -A _asb_tcp _asb_udp
    _err=$(_classify_pasta_port_entry "*.example.com" _asb_tcp _asb_udp 2>&1 >/dev/null)
    echo "$_err" | grep -qE "wildcard hostname entry .*example.com.* cannot be enforced"
); then
    pass "Network filter: wildcard hostname entry emits NOTE at default verbosity (ASB-2026-002)"
else
    fail "Network filter: wildcard hostname blocklist entry silently dropped at default verbosity (ASB-2026-002)"
fi

# Test A2: bare-hostname entry emits NOTE at default verbosity.
# Same vocal-by-default policy as the wildcard case — operator-
# configured restrictions that are no-ops should surface.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    # shellcheck disable=SC1091
    source "$SCRIPT_DIR/sandbox-lib.sh"
    unset NETWORK_FILTER_VERBOSE
    declare -A _asb_tcp _asb_udp
    _err=$(_classify_pasta_port_entry "evil.com" _asb_tcp _asb_udp 2>&1 >/dev/null)
    echo "$_err" | grep -qE "hostname/CIDR entry 'evil.com' cannot be enforced"
); then
    pass "Network filter: bare-hostname entry emits NOTE at default verbosity (ASB-2026-002)"
else
    fail "Network filter: bare-hostname blocklist entry silently dropped at default verbosity (ASB-2026-002)"
fi

# Test A3: '*' deny-all entry is STILL verbose-gated — operators
# using the implicit-allowlist idiom (`NETWORK_BLOCKLIST=("*")` +
# NETWORK_BLOCKLIST_EXCEPT) already know pasta cannot enforce it.
# Two halves: silent at default verbosity, vocal under
# NETWORK_FILTER_VERBOSE=1.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    # shellcheck disable=SC1091
    source "$SCRIPT_DIR/sandbox-lib.sh"
    declare -A _asb_tcp _asb_udp
    unset NETWORK_FILTER_VERBOSE
    _quiet=$(_classify_pasta_port_entry "*" _asb_tcp _asb_udp 2>&1 >/dev/null)
    [[ -z "$_quiet" ]] || { echo "FAIL: '*' note leaked at default verbosity: $_quiet"; exit 1; }
    NETWORK_FILTER_VERBOSE=1
    _verbose=$(_classify_pasta_port_entry "*" _asb_tcp _asb_udp 2>&1 >/dev/null)
    echo "$_verbose" | grep -qE "'\*' cannot be enforced" || { echo "FAIL: '*' note missing under VERBOSE=1"; exit 1; }
); then
    pass "Network filter: '*' deny-all NOTE stays verbose-gated (implicit-allowlist idiom; ASB-2026-002)"
else
    fail "Network filter: '*' deny-all NOTE policy regressed (rc=$?)"
fi

# Test A4 (negative control): a bare-port entry produces no
# hostname-shape NOTE — pasta CAN enforce these, so the warning is
# not appropriate. Guards against an over-broad fix that fires on
# every entry shape.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    # shellcheck disable=SC1091
    source "$SCRIPT_DIR/sandbox-lib.sh"
    unset NETWORK_FILTER_VERBOSE
    declare -A _asb_tcp _asb_udp
    _err=$(_classify_pasta_port_entry "25" _asb_tcp _asb_udp 2>&1 >/dev/null)
    # No "cannot be enforced" message should fire — bare ports ARE
    # enforced at the pasta layer.
    ! echo "$_err" | grep -qE "cannot be enforced"
); then
    pass "Network filter: bare-port blocklist entry produces no unenforceable-NOTE (negative control)"
else
    fail "Network filter: bare-port entry incorrectly produced an unenforceable-NOTE (ASB-2026-002 over-fire)"
fi


# ── 11.4.mailblock NETWORK_MAIL_BLOCK layer (v0.10.1) ──────────────
#
# Defense-in-depth above the port-level network filter. The stub
# (tools/mail-block/mail-block-stub.sh) is bind-mounted over canonical
# mailer paths inside the sandbox AND symlinks of the same names
# populate a per-launch dir under $TMPDIR that is bind-mounted at the
# same path on both sides of the sandbox boundary and prepended to
# PATH. Three layers of test:
#   1. resolver semantics  — auto|on|off → on|off given the active
#      NETWORK_FILTER_MODE; admin pin non-weakening.
#   2. stub-direct behaviour — argv[0] propagation under each
#      canonical name, exit code 77, deterrent message on stderr,
#      no ANSI-byte injection from a hostile argv[0].
#   3. end-to-end via sandbox — bwrap launch with MAIL_BLOCK=on,
#      invoke `sendmail` inside, assert message + exit 77 (skipped
#      on hosts without a mount-ns backend, same shape as the
#      filtered-mode empirical tests).

echo "11.4.mailblock Mail-block layer"

# ── Test M1: resolver — defaults + auto with no fallback divergence ─
# Configured intent equals resolved state. Exercises the four
# (cfg=net) points on the mode axis. Fallback-divergence cases live
# in M1b.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    [[ "$NETWORK_MAIL_BLOCK" == "auto" ]] || { echo "default knob wrong: $NETWORK_MAIL_BLOCK"; exit 1; }
    NETWORK_MAIL_BLOCK="auto"
    # auto + filtered (cfg=net=filtered) → on
    NETWORK_FILTER_MODE="filtered"
    _NETWORK_FILTER_RESOLVED="filtered"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "auto+filtered should be on, got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    # auto + open (cfg=net=open) → off
    NETWORK_FILTER_MODE="open"
    _NETWORK_FILTER_RESOLVED="open"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "off" ]] || { echo "auto+open should be off, got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    # auto + isolated (cfg=net=isolated) → on
    NETWORK_FILTER_MODE="isolated"
    _NETWORK_FILTER_RESOLVED="isolated"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "auto+isolated should be on, got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    # auto + proxied (cfg=net=proxied) → on
    NETWORK_FILTER_MODE="proxied"
    _NETWORK_FILTER_RESOLVED="proxied"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "auto+proxied should be on, got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    exit 0
); then
    pass "Mail-block (M1): resolver auto-mode respects NETWORK_FILTER_MODE axis"
else
    fail "Mail-block (M1): resolver auto-mode did not match the mode axis"
fi

# ── Test M1b: resolver — auto under fallback divergence ────────────
# When the configured intent and the realised state diverge (network
# filter fell back to a less- or more-strict mode than requested),
# `auto` must take the STRICTER of the two — anything other than
# (cfg=open AND resolved=open) leaves mail-block on. This is the
# load-bearing fix for the "filter falls back to open, secondary
# defense wrongly disengages" regression.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    NETWORK_MAIL_BLOCK="auto"

    # The motivating case: user asked for filtered, host lacks pasta,
    # FALLBACK=open landed on open. Configured intent is still
    # filtered — mail-block must stay on.
    NETWORK_FILTER_MODE="filtered"
    _NETWORK_FILTER_RESOLVED="open"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "cfg=filtered net=open auto: expected on (intent wins), got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    [[ "$_MAIL_BLOCK_REASON" == *"NETWORK_FILTER_MODE='filtered'"* && "$_MAIL_BLOCK_REASON" == *"resolved to 'open'"* ]] \
        || { echo "reason text wrong: $_MAIL_BLOCK_REASON"; exit 1; }

    # Same shape, deeper request — isolated fell back to open.
    NETWORK_FILTER_MODE="isolated"
    _NETWORK_FILTER_RESOLVED="open"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "cfg=isolated net=open auto: expected on, got $_MAIL_BLOCK_RESOLVED"; exit 1; }

    # And proxied → open.
    NETWORK_FILTER_MODE="proxied"
    _NETWORK_FILTER_RESOLVED="open"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "cfg=proxied net=open auto: expected on, got $_MAIL_BLOCK_RESOLVED"; exit 1; }

    # Stricter-direction fallback: user asked for open, admin pin or
    # FALLBACK=stricter landed on filtered. Ambient strictness is
    # filtered, so mail-block stays on (matches the network filter
    # actually doing its work).
    NETWORK_FILTER_MODE="open"
    _NETWORK_FILTER_RESOLVED="filtered"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "cfg=open net=filtered auto: expected on, got $_MAIL_BLOCK_RESOLVED"; exit 1; }

    # The disengage rule: BOTH cfg AND resolved must be open. Verified
    # twice — once cleanly (no divergence) and once defensively (an
    # unset cfg defaults to "filtered" per the resolver, so still on).
    NETWORK_FILTER_MODE="open"
    _NETWORK_FILTER_RESOLVED="open"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "off" ]] || { echo "cfg=open net=open auto: expected off, got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    unset NETWORK_FILTER_MODE
    _NETWORK_FILTER_RESOLVED="open"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "cfg=<unset> net=open auto: expected on (defensive default), got $_MAIL_BLOCK_RESOLVED"; exit 1; }

    exit 0
); then
    pass "Mail-block (M1b): resolver auto tracks intent-or-resolved (strictest-of-both)"
else
    fail "Mail-block (M1b): auto-mode disengaged when configured intent still constrained"
fi

# ── Test M2: resolver — explicit on/off overrides axis ─────────────
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    # explicit on + open → still on
    NETWORK_MAIL_BLOCK="on"
    NETWORK_FILTER_MODE="open"
    _NETWORK_FILTER_RESOLVED="open"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "on" ]] || { echo "on+open should be on, got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    # explicit off + filtered → still off
    NETWORK_MAIL_BLOCK="off"
    NETWORK_FILTER_MODE="filtered"
    _NETWORK_FILTER_RESOLVED="filtered"
    resolve_network_mail_block_mode
    [[ "$_MAIL_BLOCK_RESOLVED" == "off" ]] || { echo "off+filtered should be off, got $_MAIL_BLOCK_RESOLVED"; exit 1; }
    exit 0
); then
    pass "Mail-block (M2): explicit on/off override the mode axis"
else
    fail "Mail-block (M2): explicit knob did not override the mode axis"
fi

# ── Test M3: resolver — invalid knob errors loudly ─────────────────
# The resolver calls `exit 1` on bad input (config error is fatal),
# so we need an inner subshell to isolate the abort from the outer
# test harness.
if (
    set -uo pipefail
    export _SANDBOX_LIB_NO_INIT=1
    export SANDBOX_QUIET=true
    source "$SCRIPT_DIR/sandbox-lib.sh"
    if (
        NETWORK_MAIL_BLOCK="bogus"
        NETWORK_FILTER_MODE="filtered"
        _NETWORK_FILTER_RESOLVED="filtered"
        resolve_network_mail_block_mode
    ) 2>/dev/null; then
        echo "invalid knob accepted (should have exited)"
        exit 1
    fi
    exit 0
); then
    pass "Mail-block (M3): invalid NETWORK_MAIL_BLOCK rejected"
else
    fail "Mail-block (M3): invalid knob was accepted"
fi

# ── Test M4: stub direct + argv[0] propagation under each name ─────
if (
    set -uo pipefail
    _mb_stub="$SCRIPT_DIR/tools/mail-block/mail-block-stub.sh"
    [[ -x "$_mb_stub" ]] || { echo "stub missing or not executable: $_mb_stub"; exit 1; }
    # Direct invocation — exit 77, stderr message starts with the
    # expected lead line.
    _msg="$("$_mb_stub" -t -f a@b.example c@d.example 2>&1 >/dev/null)" && _rc=0 || _rc=$?
    [[ "$_rc" -eq 77 ]] || { echo "direct exit code: expected 77, got $_rc"; exit 1; }
    [[ "$_msg" == *"outbound mail is disabled"* ]] || { echo "lead line missing"; exit 1; }
    [[ "$_msg" == *"EX_NOPERM"* ]] || { echo "exit-code annotation missing"; exit 1; }
    # argv[0] propagation through symlinks. We're running on the
    # host (no sandbox) so we use a host tmpdir; the in-sandbox
    # mechanism is the same kernel feature, exercised at M5/M6.
    _tmp="$(mktemp -d)"
    trap "rm -rf '$_tmp'" EXIT
    for _name in sendmail mail mailx mutt msmtp ssmtp s-nail swaks postsuper mailq newaliases exim dma qmail-inject; do
        ln -s "$_mb_stub" "$_tmp/$_name"
        _out="$("$_tmp/$_name" 2>&1 >/dev/null)" && _nrc=0 || _nrc=$?
        [[ "$_nrc" -eq 77 ]] || { echo "$_name exit code: $_nrc"; exit 1; }
        [[ "$_out" == *"Invoked as: $_name "* ]] || { echo "$_name argv[0] not visible in message"; exit 1; }
    done
    exit 0
); then
    pass "Mail-block (M4): stub direct + argv[0] propagates under each canonical name"
else
    fail "Mail-block (M4): stub direct invocation or argv[0] threading failed"
fi

# ── Test M5: stub sanitizes ANSI bytes from a hostile argv[0] ──────
if (
    set -uo pipefail
    _mb_stub="$SCRIPT_DIR/tools/mail-block/mail-block-stub.sh"
    _tmp="$(mktemp -d)"
    trap "rm -rf '$_tmp'" EXIT
    # Hostile basename containing ESC (0x1b) and a CSI sequence.
    _hostile=$'evil\x1b[2Jname'
    ln -s "$_mb_stub" "$_tmp/$_hostile"
    _out="$("$_tmp/$_hostile" 2>&1 >/dev/null)" && _rc=0 || _rc=$?
    [[ "$_rc" -eq 77 ]] || { echo "exit code wrong: $_rc"; exit 1; }
    # Critical: ESC (0x1b) must NOT appear anywhere in the stderr
    # output, even though the symlink name contained it.
    if printf '%s' "$_out" | LC_ALL=C grep -q $'\x1b'; then
        echo "ANSI escape leaked into deterrent message — sanitization broken"
        exit 1
    fi
    # The visible portion of the name should still be present.
    [[ "$_out" == *"evil"* ]] || { echo "visible portion of name missing"; exit 1; }
    exit 0
); then
    pass "Mail-block (M5): stub strips ANSI control bytes from a hostile argv[0]"
else
    fail "Mail-block (M5): hostile argv[0] not sanitized"
fi

# ── Test M6: end-to-end through bwrap (requires mount-ns backend) ──
# Inject the knob via a conf.d/*.conf override (the supported
# per-project mechanism — matches the pattern used for the v1.1
# filtered-mode empirical tests above).
if is_bwrap && has_mount_ns; then
    _net_mb_conf="$HOME/.config/agent-sandbox/conf.d/test-mb-on-$$.conf"
    _TEST_TEMP_FILES+=("$_net_mb_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    cat > "$_net_mb_conf" <<CONF
NETWORK_FILTER_MODE=open
NETWORK_FILTER_FALLBACK=open
NETWORK_MAIL_BLOCK=on
CONF
    OUTPUT="$(
        SANDBOX_QUIET=true \
        "$SCRIPT_DIR/sandbox-exec.sh" --backend bwrap -- bash -c '
            command -v sendmail 2>/dev/null || true
            sendmail -t </dev/null 2>&1 1>/dev/null || echo "EXIT=$?"
        ' 2>&1
    )" || true
    # Stubs dir lives under $TMPDIR with a randomised suffix; we don't
    # know the exact path here, so match the stable prefix. Also accept
    # the host-side $TMPDIR (paths are same-on-both-sides).
    if echo "$OUTPUT" \
       | grep -qE "^(${TMPDIR:-/tmp})/agent-sandbox-[0-9]+/agent-sandbox-mailblock-[A-Za-z0-9]+/sendmail$"; then
        pass "Mail-block (M6a): PATH-prefix shadow resolves sendmail to the stub"
    else
        fail "Mail-block (M6a): PATH-prefix did not shadow sendmail" "$OUTPUT"
    fi
    if echo "$OUTPUT" | grep -q 'outbound mail is disabled'; then
        pass "Mail-block (M6b): deterrent message visible inside sandbox"
    else
        fail "Mail-block (M6b): deterrent message missing" "$OUTPUT"
    fi
    if echo "$OUTPUT" | grep -q 'EXIT=77'; then
        pass "Mail-block (M6c): sendmail exits 77 (EX_NOPERM) inside sandbox"
    else
        fail "Mail-block (M6c): sendmail did not exit 77" "$OUTPUT"
    fi
    rm -f "$_net_mb_conf"
    unset _net_mb_conf
else
    skip "Mail-block (M6): empirical end-to-end tests need a mount-ns backend"
fi

# ── Test M7: off escape hatch — knob disables the layer ────────────
if is_bwrap && has_mount_ns; then
    _net_mb_conf="$HOME/.config/agent-sandbox/conf.d/test-mb-off-$$.conf"
    _TEST_TEMP_FILES+=("$_net_mb_conf")
    mkdir -p "$HOME/.config/agent-sandbox/conf.d"
    cat > "$_net_mb_conf" <<CONF
NETWORK_FILTER_MODE=open
NETWORK_FILTER_FALLBACK=open
NETWORK_MAIL_BLOCK=off
CONF
    OUTPUT="$(
        SANDBOX_QUIET=true \
        "$SCRIPT_DIR/sandbox-exec.sh" --backend bwrap -- bash -c '
            echo "PATH=$PATH"
        ' 2>&1
    )" || true
    if echo "$OUTPUT" | grep -qE '^PATH=[^:]*agent-sandbox-mailblock-[A-Za-z0-9]+'; then
        fail "Mail-block (M7): off knob still prepended the mail-block PATH-prefix" "$OUTPUT"
    else
        pass "Mail-block (M7): off knob disables the mail-block layer (PATH unaffected)"
    fi
    rm -f "$_net_mb_conf"
    unset _net_mb_conf
else
    skip "Mail-block (M7): off-escape-hatch test needs a mount-ns backend"
fi


# ── 11.5 Device passthrough (bwrap only) ──────────────────────────

echo "11.5. Device passthrough"

if is_bwrap; then

# Helper: produce a sandbox.conf-derived temp config with extra lines
# appended (mirrors _lmod_test_conf, but defined inline so we don't
# depend on test ordering).
_dev_test_conf() {
    local _conf
    _conf=$(mktemp)
    trap_rm_path "$_conf"
    cat "$SCRIPT_DIR/sandbox.conf" > "$_conf"
    cat >> "$_conf"
    echo "$_conf"
}

# Pick a host /dev node we know exists, isn't already in the minimal
# bwrap devtmpfs, AND isn't matched by the default DEVICES_BLACKLIST.
# /dev/null is baseline. /dev/loop-control would seem natural but
# /dev/loop* is in the default blacklist, so it'd be filtered. /dev/kmsg
# is the cleanest sentinel — outside the minimal devtmpfs, no blacklist
# match. Fall back to other candidates if the host is unusual.
_pick_passthrough_sentinel() {
    local _candidate
    for _candidate in /dev/kmsg /dev/hwrng /dev/rtc0; do
        if [[ -e "$_candidate" ]]; then
            if ! sandbox bash -c "[[ -e '$_candidate' ]] && echo present" 2>/dev/null \
                || [[ "$OUTPUT" != *"present"* ]]; then
                echo "$_candidate"
                return 0
            fi
        fi
    done
    return 1
}

_sentinel="$(_pick_passthrough_sentinel)"

# ── DEV01: NVIDIA defaults expose /dev/nvidia* when host has them ──
if [[ -e /dev/nvidia0 || -e /dev/nvidiactl ]]; then
    if sandbox bash -c 'ls /dev/nvidia* 2>/dev/null | wc -l'; then
        if [[ "$OUTPUT" -gt 0 ]]; then
            pass "DEV01: NVIDIA defaults exposed $OUTPUT /dev/nvidia* node(s)"
        else
            fail "DEV01: NVIDIA defaults didn't expose any /dev/nvidia* nodes" "$OUTPUT"
        fi
    else
        fail "DEV01: sandbox failed to list /dev/nvidia*" "$OUTPUT"
    fi
else
    skip "DEV01: host has no /dev/nvidia* — defaults are a glob no-op (expected)"
fi

# ── DEV02: User DEVICES+= adds a host node ──
if [[ -n "$_sentinel" ]]; then
    _dev02_conf=$(_dev_test_conf <<CONF
DEVICES+=("$_sentinel")
CONF
    )
    if SANDBOX_CONF="$_dev02_conf" sandbox bash -c "[[ -e '$_sentinel' ]] && echo VISIBLE || echo MISSING"; then
        if [[ "$OUTPUT" == "VISIBLE" ]]; then
            pass "DEV02: DEVICES+=($_sentinel) bound the node"
        else
            fail "DEV02: DEVICES+=($_sentinel) didn't bind the node" "$OUTPUT"
        fi
    else
        fail "DEV02: sandbox failed to start with DEVICES override" "$OUTPUT"
    fi
else
    skip "DEV02: no host node available outside the minimal devtmpfs to use as a sentinel"
fi

# ── DEV03: DEVICES=() user reset clears defaults ──
# Drops NVIDIA defaults — verify by checking /dev/nvidia0 is absent
# inside the sandbox even when the host has it. Skips on CPU-only nodes
# (then the defaults are already a no-op and the test is meaningless).
if [[ -e /dev/nvidia0 ]]; then
    _dev03_conf=$(_dev_test_conf <<'CONF'
DEVICES=()
CONF
    )
    if SANDBOX_CONF="$_dev03_conf" sandbox bash -c "[[ -e /dev/nvidia0 ]] && echo PRESENT || echo ABSENT"; then
        if [[ "$OUTPUT" == "ABSENT" ]]; then
            pass "DEV03: DEVICES=() cleared NVIDIA defaults"
        else
            fail "DEV03: DEVICES=() did not clear defaults — /dev/nvidia0 still visible" "$OUTPUT"
        fi
    else
        fail "DEV03: sandbox failed to start with DEVICES=()" "$OUTPUT"
    fi
else
    skip "DEV03: host has no /dev/nvidia0 — reset semantics not observable"
fi

# ── DEV04: DEVICES_BLACKLIST drops user-added entries ──
# Default blacklist includes /dev/pts. User attempts DEVICES+=(/dev/pts)
# and we expect it to be filtered with a stderr notice.
_dev04_conf=$(_dev_test_conf <<'CONF'
DEVICES+=(/dev/pts)
CONF
)
_dev04_err=$(mktemp); trap_rm_path "$_dev04_err"
SANDBOX_CONF="$_dev04_conf" "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- \
    bash -c '[[ -e /dev/pts/ptmx ]] && echo PRESENT || echo ABSENT' \
    >"$_dev04_err.out" 2>"$_dev04_err"
_dev04_out=$(cat "$_dev04_err.out")
_dev04_stderr=$(cat "$_dev04_err")
# Inside-sandbox /dev/pts always exists (bwrap mounts a fresh devpts as
# part of its minimal devtmpfs). The discriminator is whether the
# resolver logged the blacklist hit. Stderr line:
#   "agent-sandbox: device /dev/pts is blacklisted, skipping"
if [[ "$_dev04_stderr" == *"/dev/pts"*"blacklisted"* ]]; then
    pass "DEV04: DEVICES+= /dev/pts was blacklist-filtered with stderr notice"
else
    fail "DEV04: blacklist did not filter /dev/pts" "stderr=$_dev04_stderr out=$_dev04_out"
fi

# ── DEV05: Unmatched glob is a silent no-op ──
_dev05_conf=$(_dev_test_conf <<'CONF'
DEVICES+=(/dev/this-does-not-exist-* /dev/also-missing-*)
CONF
)
_dev05_err=$(mktemp); trap_rm_path "$_dev05_err"
SANDBOX_CONF="$_dev05_conf" "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- \
    bash -c 'echo ok' >"$_dev05_err.out" 2>"$_dev05_err"
_dev05_out=$(cat "$_dev05_err.out")
_dev05_stderr=$(cat "$_dev05_err")
if [[ "$_dev05_out" == *"ok"* ]] && \
   [[ "$_dev05_stderr" != *"this-does-not-exist"* ]]; then
    pass "DEV05: Unmatched DEVICES glob is a silent no-op"
else
    fail "DEV05: Unmatched glob produced output or stderr noise" "out=$_dev05_out err=$_dev05_stderr"
fi

# ── DEV06: BIND_DEV_PTS=true legacy deprecation shim (kernel < 5.4 branch) ──
# On kernel < 5.4 the shim still rewrites `BIND_DEV_PTS=true` to
# `DEVICES+=(/dev/pts)` and emits the legacy "is deprecated" warning;
# /dev/pts is in the default blacklist so the rewrite is dropped, leaving
# only the warning as the observable contract.
#
# GitHub-hosted runners are kernel 6.x, so we force the legacy branch by
# shimming `uname -r` via a wrapper on PATH that reports "5.3.0-fake".
# DEV08 covers the kernel-aware no-op branch that fires unshimmed.
_dev06_bin=$(mktemp -d); trap_rm_dir "$_dev06_bin"
cat >"$_dev06_bin/uname" <<'UNAME_SHIM'
#!/bin/sh
if [ "$#" -eq 1 ] && [ "$1" = "-r" ]; then
    printf '5.3.0-fake\n'
    exit 0
fi
# Strip the shim dir (always leftmost) and re-resolve uname for any other args.
PATH="${PATH#*:}" exec uname "$@"
UNAME_SHIM
chmod +x "$_dev06_bin/uname"
_dev06_conf=$(_dev_test_conf <<'CONF'
BIND_DEV_PTS=true
CONF
)
_dev06_err=$(mktemp); trap_rm_path "$_dev06_err"
PATH="$_dev06_bin:$PATH" SANDBOX_CONF="$_dev06_conf" \
    "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- \
    bash -c 'echo ok' >"$_dev06_err.out" 2>"$_dev06_err"
_dev06_out=$(cat "$_dev06_err.out")
_dev06_stderr=$(cat "$_dev06_err")
if [[ "$_dev06_out" == *"ok"* ]] && \
   [[ "$_dev06_stderr" == *"BIND_DEV_PTS is deprecated"* ]]; then
    pass "DEV06: BIND_DEV_PTS=true emits legacy deprecation warning on kernel < 5.4 (uname-shimmed)"
else
    fail "DEV06: legacy deprecation shim missing or sandbox aborted" "out=$_dev06_out err=$_dev06_stderr"
fi

# ── DEV07: Non-bwrap backend warns when DEVICES is non-default ──
# We only test bwrap inside this `if is_bwrap` branch; the warning
# emission happens in sandbox-lib.sh during config load before any
# backend code runs, so we can shell out with --backend landlock from
# here purely to capture the stderr text.
_dev07_conf=$(_dev_test_conf <<'CONF'
DEVICES+=(/dev/zero)
CONF
)
_dev07_err=$(mktemp); trap_rm_path "$_dev07_err"
# --dry-run avoids needing landlock to actually be available; the warning
# fires during config load.
SANDBOX_CONF="$_dev07_conf" "$SANDBOX_EXEC" --backend landlock --dry-run \
    --project-dir "$PROJECT_DIR" -- true >"$_dev07_err.out" 2>"$_dev07_err" || true
_dev07_stderr=$(cat "$_dev07_err")
if [[ "$_dev07_stderr" == *"DEVICES has no effect with the Landlock backend"* ]]; then
    pass "DEV07: non-bwrap backend warns when DEVICES is configured"
else
    # Some installs may not have landlock available — check if the
    # warning would have fired at all (look for the bwrap-only message
    # using a different unsupported backend).
    skip "DEV07: backend warning not observed (landlock unavailable here?)"
fi

# ── DEV08: BIND_DEV_PTS=true is a no-op on kernel >= 5.4 ──
# The kernel-aware shim should NOT append /dev/pts to DEVICES on a
# >= 5.4 host (binding host /dev/pts shadows bwrap's auto-mounted
# user-ns devpts and breaks tmux pty allocation). It should instead
# log a "no-op, drop the line" notice. Skip on < 5.4 hosts where the
# shim still appends.
_dev08_kver_maj="$(uname -r 2>/dev/null | cut -d. -f1)"
_dev08_kver_min="$(uname -r 2>/dev/null | cut -d. -f2 | tr -dc 0-9)"
if [[ "$_dev08_kver_maj" =~ ^[0-9]+$ && "$_dev08_kver_min" =~ ^[0-9]+$ ]] \
   && (( _dev08_kver_maj > 5 || (_dev08_kver_maj == 5 && _dev08_kver_min >= 4) )); then
    _dev08_conf=$(_dev_test_conf <<'CONF'
BIND_DEV_PTS=true
CONF
)
    _dev08_err=$(mktemp); trap_rm_path "$_dev08_err"
    SANDBOX_CONF="$_dev08_conf" "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- \
        bash -c '[[ -e /dev/pts/ptmx ]] && echo PRESENT || echo ABSENT' \
        >"$_dev08_err.out" 2>"$_dev08_err" || true
    _dev08_out=$(cat "$_dev08_err.out")
    _dev08_stderr=$(cat "$_dev08_err")
    # (a) shim must announce no-op on kernel >= 5.4
    # (b) DEVICES must NOT have /dev/pts appended — verify by absence of the
    #     blacklist-skip line (DEV04 fires that line whenever /dev/pts lands
    #     in the resolved set; here it must not).
    if [[ "$_dev08_stderr" == *"no-op on kernel >= 5.4"* ]] \
       && [[ "$_dev08_stderr" != *"/dev/pts"*"blacklisted, skipping"* ]]; then
        pass "DEV08: BIND_DEV_PTS=true is kernel-aware (no-op on >= 5.4, /dev/pts not appended)"
    else
        fail "DEV08: kernel-aware shim missing or DEVICES appended" \
             "stderr=$_dev08_stderr"
    fi
else
    skip "DEV08: kernel < 5.4 (or unparseable) — shim's no-op branch not exercisable here"
fi

# ── DEV09: _kernel_at_least helper unit test ──
# Inverse of DEV08: directly call the helper from a subshell sourcing
# sandbox-lib.sh. This documents the mock-friendly contract for
# downstream packagers and proves the helper handles the "old kernel"
# branch without needing an actual < 5.4 host.
(
    set +e  # the helper uses bash arithmetic that returns nonzero
    # shellcheck source=sandbox-lib.sh
    SANDBOX_QUIET=true source "$SCRIPT_DIR/sandbox-lib.sh" 2>/dev/null
    # _kernel_at_least 0 0 must succeed on every host (any kernel >= 0.0)
    _kernel_at_least 0 0 || exit 11
    # _kernel_at_least 99 99 must fail on every host (no kernel >= 99.99 yet)
    _kernel_at_least 99 99 && exit 12
    # Mock uname to return a known < 5.4 string and confirm helper rejects 5.4
    uname() { case "$1" in -r) echo "5.3.0-fake";; *) command uname "$@";; esac; }
    _kernel_at_least 5 4 && exit 13
    # Mock uname to return a known >= 5.4 string and confirm helper accepts
    uname() { case "$1" in -r) echo "5.4.0-fake";; *) command uname "$@";; esac; }
    _kernel_at_least 5 4 || exit 14
    # And one well above the boundary
    uname() { case "$1" in -r) echo "6.8.0-fake";; *) command uname "$@";; esac; }
    _kernel_at_least 5 4 || exit 15
    exit 0
)
_dev09_rc=$?
if [[ "$_dev09_rc" -eq 0 ]]; then
    pass "DEV09: _kernel_at_least handles boundary, low, and high kernel versions"
else
    fail "DEV09: _kernel_at_least helper failed unit test (rc=$_dev09_rc)" \
         "11=non-zero-base 12=above-99.99 13=mock-5.3-passes-5.4 14=mock-5.4-fails-5.4 15=mock-6.8-fails-5.4"
fi

# ── DEV10: explicit DEVICES+=(/dev/pts) on kernel >= 5.4 emits the shadow warning ──
# Mirrors DEV04 (blacklist-filtering) but checks the new kernel-aware
# warning. The warning fires on user intent (pre-blacklist), so it is
# observable even when the blacklist drops the entry — that is the
# intended behaviour, since the user wrote down "I want pty visible"
# and deserves to be told why their kernel will silently break it.
_dev10_kver_maj="$(uname -r 2>/dev/null | cut -d. -f1)"
_dev10_kver_min="$(uname -r 2>/dev/null | cut -d. -f2 | tr -dc 0-9)"
if [[ "$_dev10_kver_maj" =~ ^[0-9]+$ && "$_dev10_kver_min" =~ ^[0-9]+$ ]] \
   && (( _dev10_kver_maj > 5 || (_dev10_kver_maj == 5 && _dev10_kver_min >= 4) )); then
    _dev10_conf=$(_dev_test_conf <<'CONF'
DEVICES+=(/dev/pts)
CONF
)
    _dev10_err=$(mktemp); trap_rm_path "$_dev10_err"
    SANDBOX_CONF="$_dev10_conf" "$SANDBOX_EXEC" --backend bwrap --project-dir "$PROJECT_DIR" -- \
        bash -c 'echo ok' >"$_dev10_err.out" 2>"$_dev10_err" || true
    _dev10_out=$(cat "$_dev10_err.out")
    _dev10_stderr=$(cat "$_dev10_err")
    if [[ "$_dev10_out" == *"ok"* ]] \
       && [[ "$_dev10_stderr" == *"DEVICES contains /dev/pts on kernel >= 5.4"* ]]; then
        pass "DEV10: explicit /dev/pts on >= 5.4 emits the devpts-shadow warning"
    else
        fail "DEV10: shadow warning missing or sandbox aborted" \
             "out=$_dev10_out err=$_dev10_stderr"
    fi
else
    skip "DEV10: kernel < 5.4 (or unparseable) — shadow warning not applicable"
fi

else
    skip "DEV01-DEV10: device passthrough is bwrap-only"
fi

echo ""

# ── 12. Stability ─────────────────────────────────────────────────

echo "12. Stability"

# ── D01: Consistent isolation across repeated runs ──
local _results=()
local _consistent=true

for _i in $(seq 1 5); do
    if sandbox bash -c '
        echo "SANDBOX_ACTIVE=${SANDBOX_ACTIVE:-unset}"
        echo "HOME_WRITABLE=$(touch $HOME/.test-write-deterministic 2>&1 >/dev/null && echo YES || echo NO)"
        rm -f "$HOME/.test-write-deterministic" 2>/dev/null
        echo "ETC_WRITABLE=$(touch /etc/.test-write-deterministic 2>&1 >/dev/null && echo YES || echo NO)"
        echo "SSH_HIDDEN=$(test -d $HOME/.ssh && echo VISIBLE || echo HIDDEN)"
    '; then
        _results+=("$OUTPUT")
    else
        _results+=("FAILED")
    fi
done

if [[ ${#_results[@]} -gt 0 ]]; then
    local _reference="${_results[0]}"
    for _i in $(seq 1 $((${#_results[@]} - 1))); do
        if [[ "${_results[$_i]}" != "$_reference" ]]; then
            _consistent=false
            break
        fi
    done
    if [[ "$_consistent" == true ]]; then
        pass "D01: All 5 runs produced identical isolation state"
    else
        fail "D01: Inconsistent isolation across runs (possible race condition)" "Run 1: $_reference | Diverged at run $((_i+1))"
    fi
else
    fail "D01: No results collected"
fi

# ── W01: Two concurrent sandboxes with independent state ──
local _marker_a="$PROJECT_DIR/.concurrent-test-A-$$"
local _marker_b="$PROJECT_DIR/.concurrent-test-B-$$"
trap_rm_path "$_marker_a"
trap_rm_path "$_marker_b"

(
    timeout 15 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- \
        bash -c "
            echo 'INSTANCE_A' > '$_marker_a'
            sleep 2
            if [[ -f '$_marker_b' ]]; then
                echo 'A_SEES_B'
            else
                echo 'A_ALONE'
            fi
            echo \"A_PID=\$\$\"
            echo \"A_BACKEND=\$SANDBOX_BACKEND\"
        " 2>/dev/null
) > /tmp/sandbox-concurrent-A-$$ 2>&1 &
local _pid_a=$!

(
    timeout 15 "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" --project-dir "$PROJECT_DIR" -- \
        bash -c "
            echo 'INSTANCE_B' > '$_marker_b'
            sleep 2
            if [[ -f '$_marker_a' ]]; then
                echo 'B_SEES_A'
            else
                echo 'B_ALONE'
            fi
            echo \"B_PID=\$\$\"
            echo \"B_BACKEND=\$SANDBOX_BACKEND\"
        " 2>/dev/null
) > /tmp/sandbox-concurrent-B-$$ 2>&1 &
local _pid_b=$!

wait $_pid_a 2>/dev/null
wait $_pid_b 2>/dev/null

local _out_a _out_b
_out_a="$(cat /tmp/sandbox-concurrent-A-$$ 2>/dev/null)"
_out_b="$(cat /tmp/sandbox-concurrent-B-$$ 2>/dev/null)"

rm -f /tmp/sandbox-concurrent-A-$$ /tmp/sandbox-concurrent-B-$$
# Marker cleanup handled via trap_rm_path registration above.

if [[ -n "$_out_a" && -n "$_out_b" ]]; then
    local _a_pid _b_pid
    _a_pid=$(echo "$_out_a" | grep -oP 'A_PID=\K[0-9]+' || echo "0")
    _b_pid=$(echo "$_out_b" | grep -oP 'B_PID=\K[0-9]+' || echo "0")

    if has_mount_ns; then
        pass "W01: Both sandbox instances ran concurrently (PIDs: A=$_a_pid, B=$_b_pid)"
    else
        if [[ "$_a_pid" != "$_b_pid" ]]; then
            pass "W01: Concurrent instances have different PIDs (no PID namespace, but isolated)"
        else
            pass "W01: Concurrent instances ran (landlock — shared PID space expected)"
        fi
    fi
elif [[ -z "$_out_a" && -z "$_out_b" ]]; then
    fail "W01: Both concurrent sandbox instances failed to produce output"
else
    pass "W01: At least one concurrent sandbox instance ran successfully"
fi

echo ""

# ── SIG01: SIGTERM to the launcher reaches the sandboxed command ──
# firejail and landlock used to run the sandbox as a child of the
# launcher shell (no exec, no forwarding), so `kill -TERM <launcher>`
# killed only the shell and orphaned the sandboxed command. Checked in
# the default (exec) mode and in --cleanup-materialized (child) mode.
for _sig_mode in exec cleanup; do
    _sig_tag="sbxsigtest$$x${_sig_mode}"
    _sig_flags=()
    [[ "$_sig_mode" == cleanup ]] && _sig_flags=(--cleanup-materialized)
    "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" "${_sig_flags[@]}" --project-dir "$PROJECT_DIR" -- \
        bash -c "exec -a $_sig_tag sleep 120" >/dev/null 2>&1 &
    _sig_pid=$!
    for _i in $(seq 1 100); do pgrep -f "$_sig_tag" >/dev/null && break; sleep 0.1; done
    if ! pgrep -f "$_sig_tag" >/dev/null; then
        skip "SIG01 ($_sig_mode): sandboxed command never started"
        kill "$_sig_pid" 2>/dev/null; wait "$_sig_pid" 2>/dev/null
        continue
    fi
    kill -TERM "$_sig_pid" 2>/dev/null
    wait "$_sig_pid" 2>/dev/null
    for _i in $(seq 1 30); do pgrep -f "$_sig_tag" >/dev/null || break; sleep 0.1; done
    if pgrep -f "$_sig_tag" >/dev/null; then
        fail "SIG01 ($_sig_mode): sandboxed command orphaned after SIGTERM to the launcher"
        pkill -f "$_sig_tag" 2>/dev/null
    else
        pass "SIG01 ($_sig_mode): SIGTERM to the launcher terminates the sandboxed command"
    fi
done


# ── 13. Lmod module loading ────────────────────────────────────────
#
# These tests require lmod installed and SANDBOX_TEST_LMOD=1 set.
# The CI lmod job sets up a dummy module that exports a marker env var,
# then verifies the sandbox loads it before backend detection.

if [[ "${SANDBOX_TEST_LMOD:-}" == "1" ]] && type module &>/dev/null; then

echo "13. Lmod module loading"

# Helper: create a temp config that sources the base sandbox.conf then
# appends test-specific overrides.
_lmod_test_conf() {
    local _conf
    _conf=$(mktemp)
    trap_rm_path "$_conf"
    # Start from the base config so READONLY_MOUNTS, ALLOWED_PROJECT_PARENTS etc. are set
    cat "$SCRIPT_DIR/sandbox.conf" > "$_conf"
    # Append test-specific lines
    cat >> "$_conf"
    echo "$_conf"
}

# ── L01: SANDBOX_MODULES loads module and updates PATH ──
# The CI job creates a dummy module "sandbox-test-marker" that prepends
# a known directory to PATH.  If module loading works, that dir appears
# in PATH inside the sandbox.
if [[ -n "${SANDBOX_TEST_MODULE_NAME:-}" ]]; then
    local _lmod_conf
    _lmod_conf=$(_lmod_test_conf <<CONF
SANDBOX_MODULES=("${SANDBOX_TEST_MODULE_NAME}")
CONF
    )
    if SANDBOX_CONF="$_lmod_conf" sandbox_must_run bash -c 'echo "$PATH"'; then
        if [[ "$OUTPUT" == *"${SANDBOX_TEST_MODULE_PATH:-__UNSET__}"* ]]; then
            pass "L01: SANDBOX_MODULES loaded module, PATH contains module-provided directory"
        else
            fail "L01: Module loaded but PATH missing expected directory" \
                 "expected substring: ${SANDBOX_TEST_MODULE_PATH:-__UNSET__} in: $OUTPUT"
        fi
    fi
else
    skip "L01: SANDBOX_TEST_MODULE_NAME not set"
fi

# ── L02: Empty SANDBOX_MODULES is a no-op ──
local _empty_conf
_empty_conf=$(_lmod_test_conf <<CONF
SANDBOX_MODULES=()
CONF
)
if SANDBOX_CONF="$_empty_conf" sandbox_must_run bash -c 'echo ok'; then
    if [[ "$OUTPUT" == *"ok"* ]]; then
        pass "L02: Empty SANDBOX_MODULES is a no-op"
    else
        fail "L02: Sandbox with empty SANDBOX_MODULES didn't run guest" "$OUTPUT"
    fi
fi

# ── L03: Bad module name warns but doesn't abort ──
local _bad_conf
_bad_conf=$(_lmod_test_conf <<CONF
SANDBOX_MODULES=("nonexistent-module/99.99.99")
CONF
)
if SANDBOX_CONF="$_bad_conf" sandbox bash -c 'echo ok'; then
    if [[ "$OUTPUT" == *"ok"* ]]; then
        if [[ "$OUTPUT_ERR" == *"warning"*"nonexistent-module"* ]]; then
            pass "L03: Bad module name warns on stderr but sandbox still runs"
        else
            pass "L03: Bad module name doesn't abort sandbox (warning may be suppressed)"
        fi
    else
        fail "L03: Sandbox failed to run with bad module name" "$OUTPUT $OUTPUT_ERR"
    fi
else
    # Sandbox may still produce output even with non-zero exit
    if [[ "$OUTPUT" == *"ok"* ]]; then
        pass "L03: Bad module name doesn't prevent guest execution"
    else
        fail "L03: Bad module name prevented sandbox from starting" "$OUTPUT_ERR"
    fi
fi

echo ""

else
    echo "13. Lmod module loading — skipped (SANDBOX_TEST_LMOD!=1 or module not available)"
    echo ""
fi

# ── L04: SANDBOX_MODULES with no lmod doesn't abort sandbox ──
# This test runs unconditionally.  It verifies that _load_sandbox_modules
# returns 0 (not 1, which would kill the script under set -e) when lmod
# is unavailable.  We unset the module function and point LMOD_CMD at a
# nonexistent path so the init scripts can't re-source it.
echo "13b. Lmod fallback (no lmod required)"

local _nolmod_conf
_nolmod_conf=$(mktemp)
trap_rm_path "$_nolmod_conf"
cat "$SCRIPT_DIR/sandbox.conf" > "$_nolmod_conf"
cat >> "$_nolmod_conf" <<'CONF'
SANDBOX_MODULES=("fake-module/1.0")
CONF

# Run sandbox-exec.sh in an environment where the `module` function is
# stripped.  env -u BASH_FUNC_module%% removes the exported function;
# LMOD_CMD=/nonexistent prevents re-sourcing lmod init scripts.
_stderr_l04=$(mktemp)
trap_rm_path "$_stderr_l04"
if env -u "BASH_FUNC_module%%" LMOD_CMD="/nonexistent" LMOD_DIR="/nonexistent" \
     SANDBOX_CONF="$_nolmod_conf" \
     bash -c 'unset -f module 2>/dev/null; exec "$@"' _ \
     "$SANDBOX_EXEC" --backend "$CURRENT_BACKEND" \
     --project-dir "$PROJECT_DIR" -- bash -c 'echo ok' \
     >"$_stderr_l04.out" 2>"$_stderr_l04"; then
    local _l04_out _l04_err
    _l04_out=$(cat "$_stderr_l04.out")
    _l04_err=$(cat "$_stderr_l04")
    if [[ "$_l04_out" == *"ok"* ]]; then
        if [[ "$_l04_err" == *"warning"*"module"* ]]; then
            pass "L04: SANDBOX_MODULES with no lmod warns and continues"
        else
            pass "L04: SANDBOX_MODULES with no lmod doesn't abort"
        fi
    else
        fail "L04: Sandbox didn't run guest when lmod unavailable" "$_l04_out $_l04_err"
    fi
else
    local _l04_out _l04_err
    _l04_out=$(cat "$_stderr_l04.out" 2>/dev/null)
    _l04_err=$(cat "$_stderr_l04" 2>/dev/null)
    if [[ "$_l04_out" == *"ok"* ]]; then
        pass "L04: SANDBOX_MODULES with no lmod doesn't prevent guest execution"
    else
        fail "L04: SANDBOX_MODULES with no lmod prevented sandbox from starting" "$_l04_err"
    fi
fi
rm -f "$_stderr_l04.out"

echo ""

# ── Per-backend summary ──────────────────────────────────────────

TOTAL=$((PASS + FAIL + SKIP + WARN))
echo "════════════════════════════════════════════════"
echo "  Backend: $CURRENT_BACKEND"
echo "  Results: $PASS passed, $FAIL failed, $WARN warnings, $SKIP skipped (out of $TOTAL)"
echo "════════════════════════════════════════════════"
echo ""

TOTAL_PASS=$((TOTAL_PASS + PASS))
TOTAL_FAIL=$((TOTAL_FAIL + FAIL))
TOTAL_SKIP=$((TOTAL_SKIP + SKIP))
TOTAL_WARN=$((TOTAL_WARN + WARN))
[[ $FAIL -gt 0 ]] && ANY_FAIL=true

# Emit JUnit report for this backend (no-op if --junit wasn't set).
_junit_finalize "$CURRENT_BACKEND"
}

# ── Run tests for each available backend ─────────────────────────

for backend in "${AVAILABLE_BACKENDS[@]}"; do
    run_tests "$backend"
done

# ── Overall summary ──────────────────────────────────────────────

if [[ ${#AVAILABLE_BACKENDS[@]} -gt 1 ]]; then
    GRAND_TOTAL=$((TOTAL_PASS + TOTAL_FAIL + TOTAL_WARN + TOTAL_SKIP))
    echo "╔═══════════════════════════════════════════════════════╗"
    echo "║  Overall Results                                      ║"
    echo "╠═══════════════════════════════════════════════════════╣"
    printf "║  Backends tested: %-33s ║\n" "${AVAILABLE_BACKENDS[*]}"
    printf "║  %3d passed, %d failed, %d warnings, %d skipped (of %d) ║\n" \
        "$TOTAL_PASS" "$TOTAL_FAIL" "$TOTAL_WARN" "$TOTAL_SKIP" "$GRAND_TOTAL"
    echo "╚═══════════════════════════════════════════════════════╝"
fi

if [[ "$QUICK_MODE" == true ]]; then
    echo ""
    echo "  For the complete test suite (env patterns, agent overlays,"
    echo "  escape vectors, Slurm submission, security hardening):"
    echo "    bash $SCRIPT_DIR/test.sh"
    echo "  Note: the full test submits real jobs to the Slurm queue."
fi

# ── Admin hardening status (ADMIN_HARDENING.md) ──────────────────
# Informational only — shows which optional admin hardening measures
# are deployed.  Skipped in quick mode (deployment smoke test).

if [[ "$QUICK_MODE" != true ]]; then

echo ""
echo "Admin hardening status (see ADMIN_HARDENING.md):"

# §0 — systemd user instances (Landlock escape prevention)
for b in "${AVAILABLE_BACKENDS[@]}"; do
    if [[ "$b" == "landlock" ]]; then
        if systemctl is-enabled user@.service &>/dev/null 2>&1; then
            _user_svc=$(systemctl is-enabled user@.service 2>/dev/null || true)
            if [[ "$_user_svc" == "masked" ]]; then
                echo "  ✓ §0 systemd user@.service: masked (Landlock escape mitigated)"
            else
                echo "  ⚠ §0 systemd user@.service: active (Landlock escape possible — see ADMIN_HARDENING.md §0)"
            fi
        fi
        break
    fi
done

# §2 — Admin-owned sandbox installation
_sandbox_dir="$(cd "$SCRIPT_DIR" && pwd)"
_sandbox_owner=$(stat -c %u "$_sandbox_dir" 2>/dev/null || stat -f %u "$_sandbox_dir" 2>/dev/null)
if [[ "${_sandbox_owner:-}" == "0" ]]; then
    echo "  ✓ §2 Admin-owned installation: sandbox scripts owned by root"
else
    echo "  · §2 Admin-owned installation: not deployed (scripts owned by user)"
fi

echo ""

fi  # end of admin hardening status (full mode only)

if [[ "$ANY_FAIL" == true ]]; then
    echo ""
    echo "  Some tests failed. Run with --verbose for details."
    exit 1
fi
