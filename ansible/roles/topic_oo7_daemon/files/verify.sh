#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# verify.sh — Soll/Ist comparison for topic_oo7_daemon.
#
# Compares observed state against the end-state declared in
# docs/reference/topics/oo7-daemon.md, two layers:
#   layer 1  a system-wide user-unit drop-in switches off the seven
#            sandbox directives of oo7-daemon.service that need a mount
#            namespace; the remaining four directives stay effective; a
#            transient canary unit proves the policy gap still exists.
#   layer 2  the executable carries gkeyringd_exec_t, the one-rule module
#            allows staff_t -> staff_gkeyringd_t under NoNewPrivileges, and
#            the daemon runs in staff_gkeyringd_t (staff_t is drift: the
#            silent fallback when the rule is missing).
#
# The verify split is driven by the caller's SELinux domain:
#   - session pass (any non-sysadm_t login domain, normally staff_t, run
#     from the operator's own session): the user manager and the session
#     bus are reachable only from there. Runs the file, label and module
#     checks, the effective-directive checks, the runtime checks, the
#     socket and login-collection checks, and the canary.
#   - sysadm_t pass (role-switched): the user-session checks report SKIP;
#     the file, label and module checks and the denial read since the
#     daemon's start run here.
# SKIP is accepted as a non-drift outcome.
#
# Liveness uses /proc/<pid>, never `kill -0`: from a non-privileged
# context `kill -0` on a foreign-uid PID returns EPERM, not ESRCH.
# Every systemctl property is read in its own call.
#
# Usage: bash verify.sh [--defer-collection]
#   --defer-collection  report the daemon-domain, socket and
#                       login-collection checks as SKIP (for sessions that
#                       did not log in through pam_oo7, such as a headless
#                       component scenario).
#
# Exit codes:
#   0  state matches expectation (SKIP accepted for gated checks)
#   1  drift detected (includes the canary's removal-candidate report)
#   2  invocation error (unknown argument, missing tool, no user manager)

set -euo pipefail

readonly PKG="oo7-daemon"
readonly UNIT="oo7-daemon.service"
readonly VENDOR_UNIT="/usr/lib/systemd/user/${UNIT}"
readonly DROPIN_DIR="/etc/systemd/user/${UNIT}.d"
readonly DROPIN_FILE="${DROPIN_DIR}/50-confined-user-no-mountns.conf"
readonly COLLECTION_PATH="/org/freedesktop/secrets/collection/login"
readonly BINARY="/usr/libexec/oo7-daemon"
readonly EXEC_TYPE="gkeyringd_exec_t"
readonly LOGIN_DOMAIN="staff_t"
readonly TARGET_DOMAIN="staff_gkeyringd_t"
readonly SOCKET_NAME="oo7-pam.sock"
readonly SOCKET_TYPE="gkeyringd_tmp_t"

# Directives the drop-in switches off (they need a mount namespace).
readonly -a OFF_DIRECTIVES=(
  PrivateTmp
  PrivateDevices
  ProtectSystem
  ProtectKernelTunables
  ProtectKernelModules
  ProtectControlGroups
  PrivateNetwork
)
# Vendor sandbox that stays effective (assertion survives the drop-in).
readonly -a KEEP_DIRECTIVES=(
  PrivateUsers
  ProtectClock
  NoNewPrivileges
  MemoryDenyWriteExecute
)
# Exact vendor lines the drop-in is written against.
readonly -a VENDOR_LINES=(
  "NoNewPrivileges=true"
  "PrivateUsers=yes"
  "ProtectSystem=full"
  "PrivateTmp=yes"
  "PrivateDevices=yes"
  "PrivateNetwork=yes"
  "ProtectKernelTunables=yes"
  "ProtectKernelModules=yes"
  "ProtectControlGroups=yes"
  "MemoryDenyWriteExecute=yes"
  "ProtectClock=yes"
)

declare -i fail_state=0
defer_login_checks="no"

require_tool() {
  local tool="$1"
  if ! command -v "${tool}" >/dev/null 2>&1; then
    printf 'verify: required tool not found: %s\n' "${tool}" >&2
    exit 2
  fi
}

report_ok() {
  printf 'OK   %-34s %s\n' "$1" "$2"
}

report_skip() {
  printf 'SKIP %-34s %s\n' "$1" "$2"
}

report_fail() {
  printf 'FAIL %-34s %s\n' "$1" "$2"
  fail_state=1
}

current_type() {
  local ctx
  ctx="$(id -Z 2>/dev/null || true)"
  if [[ "${ctx}" =~ ^[^:]*:[^:]*:([^:]*): ]]; then
    printf '%s\n' "${BASH_REMATCH[1]}"
  else
    printf 'unknown\n'
  fi
}

expected_dropin_content() {
  cat <<'EOF'
# SPDX-License-Identifier: AGPL-3.0-or-later
# Managed by the topic_oo7_daemon hardening role; do not edit by hand.
#
# Under a confined SELinux user the per-user service manager runs in the
# user's own domain and cannot set up a mount namespace for a user unit.
# Without this drop-in the unit does not start under enforcing. Only the
# directives that need a mount namespace are switched off; PrivateUsers,
# ProtectClock, NoNewPrivileges and MemoryDenyWriteExecute stay in effect.
[Service]
PrivateTmp=no
PrivateDevices=no
ProtectSystem=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectControlGroups=no
PrivateNetwork=no
EOF
}

show_prop() {
  systemctl --user show -p "$1" --value "${UNIT}" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Checks valid in every pass.
# ---------------------------------------------------------------------------

verify_vendor_unit() {
  if [[ ! -r "${VENDOR_UNIT}" ]]; then
    report_fail "vendor_unit" "${VENDOR_UNIT} not readable"
    return
  fi
  local -a missing=()
  local line
  for line in "${VENDOR_LINES[@]}"; do
    if ! grep -qFx -- "${line}" "${VENDOR_UNIT}"; then
      missing+=("${line}")
    fi
  done
  if (( ${#missing[@]} == 0 )); then
    report_ok "vendor_unit" "all eleven expected sandbox lines present"
  else
    report_fail "vendor_unit" \
      "upstream sandbox changed, missing: ${missing[*]} (re-assess topic)"
  fi
}

verify_dropin_file() {
  if [[ ! -f "${DROPIN_FILE}" ]]; then
    report_fail "dropin_present" "${DROPIN_FILE} missing"
    return
  fi
  report_ok "dropin_present" "${DROPIN_FILE}"
  if [[ "$(cat "${DROPIN_FILE}")" == "$(expected_dropin_content)" ]]; then
    report_ok "dropin_content" "equals expected content"
  else
    report_fail "dropin_content" "differs from expected content"
  fi
}

verify_mode_owner() {
  local label="$1" path="$2" expected="$3" actual
  actual="$(stat -c '%a %U:%G' "${path}" 2>/dev/null || printf 'unreadable')"
  if [[ "${actual}" == "${expected}" ]]; then
    report_ok "${label}" "${actual}"
  else
    report_fail "${label}" "expected=${expected} actual=${actual}"
  fi
}

# Prints the matchpathcon mode hint for a path, derived from the file type
# under LC_ALL=C (the stat output is localized otherwise). Empty output
# means the type could not be determined.
mode_hint() {
  local kind
  kind="$(LC_ALL=C stat -c '%F' "$1" 2>/dev/null || true)"
  case "${kind}" in
    directory) printf 'dir\n' ;;
    "regular file" | "regular empty file") printf 'file\n' ;;
    *) ;;
  esac
}

verify_context() {
  local label="$1" path="$2" actual expected mode
  mode="$(mode_hint "${path}")"
  if [[ -z "${mode}" ]]; then
    report_fail "${label}" "cannot determine file type of ${path}"
    return
  fi
  actual="$(stat -c '%C' "${path}" 2>/dev/null || true)"
  expected="$(matchpathcon -n -m "${mode}" "${path}" 2>/dev/null || true)"
  if [[ -z "${expected}" ]]; then
    report_fail "${label}" "matchpathcon gave no answer for ${path}"
  elif [[ "${actual}" == "${expected}" ]]; then
    report_ok "${label}" "${actual}"
  else
    report_fail "${label}" "expected=${expected} actual=${actual}"
  fi
}

verify_files() {
  verify_dropin_file
  if [[ -d "${DROPIN_DIR}" ]]; then
    verify_mode_owner "dropin_dir_mode" "${DROPIN_DIR}" "755 root:root"
    verify_context "dropin_dir_context" "${DROPIN_DIR}"
  fi
  if [[ -f "${DROPIN_FILE}" ]]; then
    verify_mode_owner "dropin_file_mode" "${DROPIN_FILE}" "644 root:root"
    verify_context "dropin_file_context" "${DROPIN_FILE}"
  fi
}

verify_binary_label() {
  local actual expected
  actual="$(stat -c '%C' "${BINARY}" 2>/dev/null || true)"
  expected="$(matchpathcon -n -m file "${BINARY}" 2>/dev/null || true)"
  if [[ "${actual}" == *":${EXEC_TYPE}:"* ]]; then
    report_ok "binary_label" "${actual}"
  else
    report_fail "binary_label" \
      "expected type ${EXEC_TYPE} actual=${actual:-unreadable}"
  fi
  if [[ -n "${expected}" && "${actual}" == "${expected}" ]]; then
    report_ok "binary_label_matchpathcon" "equals matchpathcon -m file"
  else
    report_fail "binary_label_matchpathcon" \
      "matchpathcon=${expected:-no answer} actual=${actual:-unreadable}"
  fi
}

verify_nnp_rule() {
  local out rc=0
  out="$(sesearch -A -s "${LOGIN_DOMAIN}" -t "${TARGET_DOMAIN}" \
    -c process2 -p nnp_transition 2>&1)" || rc=$?
  if (( rc != 0 )); then
    report_fail "nnp_transition_rule" "sesearch failed (rc=${rc})"
  elif [[ "${out}" == *nnp_transition* ]]; then
    report_ok "nnp_transition_rule" \
      "${LOGIN_DOMAIN} -> ${TARGET_DOMAIN} present in the loaded policy"
  else
    report_fail "nnp_transition_rule" \
      "missing; the daemon silently stays in ${LOGIN_DOMAIN}"
  fi
}

verify_domain_enforcing() {
  local out rc=0
  out="$(seinfo --permissive 2>&1)" || rc=$?
  if (( rc != 0 )); then
    report_fail "target_domain_enforcing" "seinfo failed (rc=${rc})"
  elif [[ "${out}" =~ (^|[[:space:]])${TARGET_DOMAIN}($|[[:space:]]) ]]; then
    report_fail "target_domain_enforcing" "${TARGET_DOMAIN} is permissive"
  else
    report_ok "target_domain_enforcing" "${TARGET_DOMAIN} not permissive"
  fi
}

verify_policy() {
  verify_binary_label
  verify_nnp_rule
  verify_domain_enforcing
}

# ---------------------------------------------------------------------------
# Session pass (operator's login domain).
# ---------------------------------------------------------------------------

verify_dropin_paths() {
  local paths
  paths="$(show_prop DropInPaths)"
  if [[ " ${paths} " == *" ${DROPIN_FILE} "* ]]; then
    report_ok "dropin_in_merged_unit" "listed in DropInPaths"
  else
    report_fail "dropin_in_merged_unit" \
      "not in DropInPaths (daemon-reload pending?): ${paths}"
  fi
  if [[ " ${paths}" == *" ${HOME}/"* ]]; then
    report_fail "no_home_override" "per-user drop-in present: ${paths}"
  else
    report_ok "no_home_override" "no drop-in under ${HOME}/"
  fi
}

verify_directives() {
  local d v
  for d in "${OFF_DIRECTIVES[@]}"; do
    v="$(show_prop "${d}")"
    if [[ "${v}" == "no" ]]; then
      report_ok "${d}" "no"
    else
      report_fail "${d}" "expected=no actual=${v}"
    fi
  done
  for d in "${KEEP_DIRECTIVES[@]}"; do
    v="$(show_prop "${d}")"
    if [[ "${v}" == "yes" ]]; then
      report_ok "${d}" "yes (kept)"
    else
      report_fail "${d}" "expected=yes actual=${v}"
    fi
  done
}

status_field() {
  local status="$1" field="$2" key value
  while IFS=: read -r key value; do
    if [[ "${key}" == "${field}" ]]; then
      printf '%s\n' "${value//[[:space:]]/}"
      return 0
    fi
  done <<<"${status}"
}

verify_daemon_domain() {
  local caller_type="$1" ctx="$2"
  if [[ "${defer_login_checks}" == "yes" ]]; then
    report_skip "daemon_domain" "deferred (--defer-collection)"
  elif [[ "${caller_type}" != "${LOGIN_DOMAIN}" ]]; then
    report_skip "daemon_domain" \
      "caller is ${caller_type}; ${TARGET_DOMAIN} applies to staff_u"
  elif [[ "${ctx}" == *":${TARGET_DOMAIN}:"* ]]; then
    report_ok "daemon_domain" "${ctx}"
  elif [[ "${ctx}" == *":${LOGIN_DOMAIN}:"* ]]; then
    report_fail "daemon_domain" \
      "${ctx}: silent NNP fallback or no fresh login since deploy"
  else
    report_fail "daemon_domain" \
      "expected=${TARGET_DOMAIN} actual=${ctx:-unreadable}"
  fi
}

# First uid_map line of a process, whitespace collapsed; empty if unreadable.
uid_map_of() {
  local inside outside count
  read -r inside outside count 2>/dev/null <"/proc/$1/uid_map" || return 0
  printf '%s %s %s\n' "${inside}" "${outside}" "${count}"
}

verify_runtime() {
  local caller_type="$1" state pid ctx status v
  state="$(show_prop ActiveState)"
  pid="$(show_prop MainPID)"
  if [[ "${state}" != "active" || -z "${pid}" || "${pid}" == "0" \
        || ! -d "/proc/${pid}" ]]; then
    report_fail "unit_active" \
      "ActiveState=${state} MainPID=${pid} Result=$(show_prop Result)"
    return
  fi
  report_ok "unit_active" "active, MainPID ${pid} present in /proc"

  ctx="$(tr -d '\0' <"/proc/${pid}/attr/current" 2>/dev/null || true)"
  verify_daemon_domain "${caller_type}" "${ctx}"

  # The uid map identifies the namespace here. Reading the ns/user link needs
  # ptrace access into the namespace, which stock policy denies staff_t.
  local own_map caller_map
  own_map="$(uid_map_of "${pid}")"
  caller_map="$(uid_map_of self)"
  if [[ -n "${own_map}" && "${own_map}" != "${caller_map}" ]]; then
    report_ok "own_user_namespace" \
      "uid_map '${own_map}' != '${caller_map}'"
  else
    report_fail "own_user_namespace" \
      "uid_map daemon='${own_map:-unreadable}' caller='${caller_map}'"
  fi

  status="$(cat "/proc/${pid}/status" 2>/dev/null || true)"
  v="$(status_field "${status}" NoNewPrivs)"
  if [[ "${v}" == "1" ]]; then
    report_ok "NoNewPrivs" "1"
  else
    report_fail "NoNewPrivs" "expected=1 actual=${v}"
  fi
  v="$(status_field "${status}" Seccomp)"
  if [[ "${v}" == "2" ]]; then
    report_ok "Seccomp" "2 (filter mode)"
  else
    report_fail "Seccomp" "expected=2 actual=${v}"
  fi
  v="$(status_field "${status}" CapEff)"
  if [[ "${v}" =~ ^0+$ ]]; then
    report_ok "CapEff" "${v}"
  else
    report_fail "CapEff" "expected=all zero actual=${v}"
  fi
}

verify_socket() {
  local caller_type="$1" runtime_dir sock ctx
  if [[ "${defer_login_checks}" == "yes" ]]; then
    report_skip "pam_socket" "deferred (--defer-collection)"
    return
  fi
  runtime_dir="${XDG_RUNTIME_DIR:-/run/user/${UID}}"
  sock="${runtime_dir}/${SOCKET_NAME}"
  if [[ ! -S "${sock}" ]]; then
    report_fail "pam_socket" \
      "${sock} missing (pam_oo7 cannot unlock at login)"
    return
  fi
  ctx="$(stat -c '%C' "${sock}" 2>/dev/null || true)"
  if [[ "${caller_type}" != "${LOGIN_DOMAIN}" ]]; then
    report_skip "pam_socket" \
      "present; type ${SOCKET_TYPE} applies to staff_u (${ctx})"
  elif [[ "${ctx}" == *":${SOCKET_TYPE}:"* ]]; then
    report_ok "pam_socket" "${ctx}"
  else
    report_fail "pam_socket" \
      "${ctx} (expected ${SOCKET_TYPE}; a user_tmp_t socket means a fresh login is pending)"
  fi
}

verify_collection() {
  if [[ "${defer_login_checks}" == "yes" ]]; then
    report_skip "login_collection_unlocked" "deferred (--defer-collection)"
    return
  fi
  local v
  v="$(busctl --user get-property org.freedesktop.secrets \
    "${COLLECTION_PATH}" org.freedesktop.Secret.Collection Locked 2>&1 \
    || true)"
  if [[ "${v}" == "b false" ]]; then
    report_ok "login_collection_unlocked" "Locked=false"
  else
    report_fail "login_collection_unlocked" \
      "${v} (locked is expected after a mid-session restart; re-run after a fresh login)"
  fi
}

run_transient() {
  local unit="$1"
  shift
  systemd-run --user --wait --quiet --collect --unit="${unit}" "$@" \
    /usr/bin/true >/dev/null 2>&1
}

verify_canary() {
  # Control: a transient unit without sandbox must start, otherwise a
  # failing canary would prove nothing.
  if ! run_transient "oo7-canary-control-$$"; then
    report_fail "canary" "control unit without sandbox failed; inconclusive"
    return
  fi
  local d
  local -a props=()
  for d in "${OFF_DIRECTIVES[@]}"; do
    if [[ "${d}" == "ProtectSystem" ]]; then
      props+=(-p "${d}=full")
    else
      props+=(-p "${d}=yes")
    fi
  done
  if run_transient "oo7-canary-sandbox-$$" "${props[@]}"; then
    report_fail "canary" \
      "sandboxed unit starts: policy now covers it; removal candidate (confirm at the policy source)"
  else
    report_ok "canary" "sandboxed unit fails to start; policy gap persists"
  fi
}

run_session_pass() {
  local caller_type="$1"
  require_tool systemctl
  require_tool systemd-run
  require_tool busctl
  if ! systemctl --user show-environment >/dev/null 2>&1; then
    printf 'verify: no user manager reachable; run from the operator session\n' >&2
    exit 2
  fi
  verify_dropin_paths
  verify_directives
  verify_runtime "${caller_type}"
  verify_socket "${caller_type}"
  verify_collection
  verify_canary
}

# ---------------------------------------------------------------------------
# sysadm_t pass.
# ---------------------------------------------------------------------------

daemon_start_epoch() {
  # Earliest start among running oo7-daemon processes (one per user).
  local now max=-1 line
  now="$(date +%s)"
  while IFS= read -r line; do
    line="${line//[[:space:]]/}"
    if [[ "${line}" =~ ^[0-9]+$ ]] && (( line > max )); then
      max="${line}"
    fi
  done < <(ps -C oo7-daemon -o etimes= 2>/dev/null || true)
  if (( max >= 0 )); then
    printf '%s\n' "$(( now - max ))"
  fi
}

# A record is relevant when a type of the dedicated domain family appears
# in it (source, target, or SELINUX_ERR context), when it is an
# nnp_transition denial, or when the forked unit child is the subject.
# The filter is by type, not by the daemon's comm: the daemon's threads
# carry the name tokio-rt-worker. The canary's expected denials
# (relabelto/mounton with staff_t source and comm "(true)" or "systemd")
# match none of these terms.
is_relevant_record() {
  local line="$1"
  [[ "${line}" == *gkeyringd* ]] && return 0
  [[ "${line}" == *nnp_transition* ]] && return 0
  [[ "${line}" == *'comm="(oo7-daemon)"'* ]] && return 0
  return 1
}

verify_avc_clean() {
  require_tool ausearch
  require_tool ps
  local since out rc=0 line epoch hits=0
  since="$(daemon_start_epoch)"
  if [[ -z "${since}" ]]; then
    report_skip "avc_clean_since_start" \
      "no running oo7-daemon process; start time unknown"
    return
  fi
  out="$(ausearch -m AVC,USER_AVC,SELINUX_ERR -ts boot 2>&1)" || rc=$?
  if (( rc != 0 )) && [[ "${out}" != *"<no matches>"* ]]; then
    report_fail "avc_clean_since_start" "ausearch failed (rc=${rc})"
    return
  fi
  local re_epoch='msg=audit\(([0-9]+)\.'
  while IFS= read -r line; do
    [[ "${line}" =~ ${re_epoch} ]] || continue
    epoch="${BASH_REMATCH[1]}"
    (( epoch >= since )) || continue
    is_relevant_record "${line}" || continue
    hits=$(( hits + 1 ))
    printf '     %s\n' "${line}"
  done <<<"${out}"
  if (( hits == 0 )); then
    report_ok "avc_clean_since_start" \
      "no denials of the domain family since $(date -d "@${since}" '+%F %T')"
  else
    report_fail "avc_clean_since_start" "${hits} record(s) listed above"
  fi
}

run_sysadm_pass() {
  local label
  for label in dropin_in_merged_unit effective_directives unit_runtime \
    daemon_domain pam_socket login_collection_unlocked canary; do
    report_skip "${label}" "needs the operator session"
  done
  verify_avc_clean
}

parse_args() {
  while (( $# > 0 )); do
    case "$1" in
      --defer-collection) defer_login_checks="yes" ;;
      *)
        printf 'verify: unknown argument: %s\n' "$1" >&2
        printf 'usage: bash verify.sh [--defer-collection]\n' >&2
        exit 2
        ;;
    esac
    shift
  done
}

main() {
  parse_args "$@"
  require_tool id
  require_tool stat
  require_tool grep
  require_tool rpm
  require_tool matchpathcon
  require_tool sesearch
  require_tool seinfo
  local caller_type
  caller_type="$(current_type)"
  printf '=== verify: %s (caller domain %s) ===\n' "${UNIT}" "${caller_type}"

  if ! rpm -q "${PKG}" >/dev/null 2>&1; then
    report_skip "package" "${PKG} not installed; topic not applicable"
    exit 0
  fi
  report_ok "package" "$(rpm -q "${PKG}")"
  verify_vendor_unit
  verify_files
  verify_policy

  if [[ "${caller_type}" == "sysadm_t" ]]; then
    run_sysadm_pass
  elif (( EUID == 0 )); then
    printf 'verify: run as the operator or role-switched to sysadm_t\n' >&2
    exit 2
  else
    run_session_pass "${caller_type}"
  fi
  exit "${fail_state}"
}

main "$@"
